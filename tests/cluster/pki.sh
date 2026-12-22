#!/usr/bin/env bash
# OIKOS-006: the internal PKI from infrastructure/00-networking-pki. Leaf certificates and the
# intermediate rotate by themselves, and a client that knows only the published bundle trusts
# every generation. Tailscale needs a real tailnet and is not covered.
source "$(dirname "$0")/../lib/cluster.sh"
start_kind pki
alpine=docker.io/library/alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412

kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
install cert-manager
install trust-manager

# Stands in for the root from the offline store (docs/runbooks/01-cold-bootstrap.md).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3650 -subj '/CN=oikos-root-test' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$work/root.key" -out "$work/root.pem" 2>/dev/null
kubectl -n cert-manager create secret tls oikos-root-ca --cert "$work/root.pem" --key "$work/root.key"
yq 'select(.metadata.name != "letsencrypt")' infrastructure/00-networking-pki/pki.yaml | kubectl apply -f -
if kubectl -n cert-manager wait certificate/oikos-internal-ca --for=condition=Ready --timeout=120s; then ok "the root signed the intermediate"; else bad "no intermediate"; finish; fi

yq 'select(.kind == "Namespace")' apps/praxis/praxis.yaml | kubectl apply -f -
kubectl create namespace unlabelled
bundle() { kubectl -n "$1" get configmap oikos-internal-ca -o jsonpath='{.data.oikos-internal-ca\.pem}' 2>/dev/null; }
for _ in {1..30}; do bundle praxis > "$work/bundle.pem"; [[ -s $work/bundle.pem ]] && break; sleep 2; done
if [[ $(openssl x509 -in "$work/bundle.pem" -noout -fingerprint) == "$(openssl x509 -in "$work/root.pem" -noout -fingerprint)" ]]; then
  ok "oikos-internal-ca.pem in an mtls namespace is the root"; else bad "the bundle in praxis is not the root"; fi
if [[ -z $(bundle unlabelled) ]]; then ok "a namespace without the label gets no bundle"; else bad "the bundle leaks into an unlabelled namespace"; fi
kubectl -n praxis delete configmap oikos-internal-ca >/dev/null
for _ in {1..30}; do [[ $(bundle praxis) ]] && break; sleep 2; done
if [[ $(bundle praxis) ]]; then ok "a deleted bundle is published again"; else bad "the bundle does not come back"; fi

# The certificate Praxis really asks for, and one with the shortest life cert-manager accepts:
# it renews 59 minutes before its hour ends, so about every minute.
yq 'select(.kind == "Certificate")' apps/praxis/praxis.yaml | kubectl apply -f -
kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: short, namespace: praxis}
spec:
  secretName: short-tls
  duration: 1h
  renewBefore: 59m
  dnsNames: [short.praxis.svc]
  usages: [server auth, client auth]
  privateKey: {algorithm: ECDSA, size: 256}
  issuerRef: {name: oikos-internal, kind: ClusterIssuer}
EOF
kubectl -n praxis wait certificate --all --for=condition=Ready --timeout=120s
leaf() { # secret file: chain and key
  kubectl -n praxis get secret "$1" -o jsonpath='{.data.tls\.crt}' | base64 -d > "$2.pem"
  kubectl -n praxis get secret "$1" -o jsonpath='{.data.tls\.key}' | base64 -d > "$2.key"
}
trusted() { # label file: verified with nothing but the bundle and the chain the server sends
  local out; if out=$(openssl verify -CAfile "$work/bundle.pem" -untrusted "$2.pem" "$2.pem" 2>&1); then ok "$1 verifies against the bundle"; else bad "$1: $out"; fi
}
serial() { openssl x509 -in "$1.pem" -noout -serial; }
leaf praxis-tls "$work/praxis"; trusted "the certificate of Praxis" "$work/praxis"
hours=$(( ($(date -d "$(openssl x509 -in "$work/praxis.pem" -noout -enddate | cut -d= -f2)" +%s) - $(date +%s) + 1800) / 3600 ))
if ((hours == 72)); then ok "it lives 72 hours"; else bad "it lives $hours hours"; fi

rotated() { # old file, new file: waits for another serial in short-tls
  for _ in {1..60}; do leaf short-tls "$2"; if [[ $(serial "$1") != "$(serial "$2")" ]]; then return 0; fi; sleep 3; done; return 1
}
leaf short-tls "$work/one"
if rotated "$work/one" "$work/two"; then ok "the leaf rotated without anyone asking: $(serial "$work/one") to $(serial "$work/two")"; else bad "the leaf never rotated"; fi
if cmp -s "$work/one.key" "$work/two.key"; then bad "the renewed leaf reuses its private key"; else ok "with a new private key"; fi
trusted "the old leaf" "$work/one"; trusted "the new leaf" "$work/two"

intermediate() { kubectl -n cert-manager get secret oikos-internal-ca -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial; }
before=$(intermediate)
# What `cmctl renew` does (docs/runbooks/02-key-rotation.md).
kubectl -n cert-manager get certificate oikos-internal-ca -o json \
  | jq --arg now "$(date -u +%FT%TZ)" '.status.conditions += [{type: "Issuing", status: "True", reason: "ManuallyTriggered", message: "test", lastTransitionTime: $now}]' \
  | kubectl replace --subresource=status -f - >/dev/null
for _ in {1..40}; do [[ $(intermediate) != "$before" ]] && break; sleep 3; done
if [[ $(intermediate) != "$before" ]]; then ok "the intermediate was renewed"; else bad "the intermediate was not renewed"; fi
leaf short-tls "$work/three"; rotated "$work/three" "$work/four" || true
leaf short-tls "$work/five"; rotated "$work/five" "$work/six" || true
trusted "a leaf from before the new intermediate" "$work/two"; trusted "a leaf from the new intermediate" "$work/six"
issuer_key() { openssl x509 -in "$1.pem" -noout -ext authorityKeyIdentifier; }
if [[ $(issuer_key "$work/two") != "$(issuer_key "$work/six")" ]]; then ok "they really have different issuers"; else bad "both leaves come from one intermediate"; fi

# Mutual TLS inside the cluster, both sides trusting only the mounted bundle.
kubectl -n praxis apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: mtls}
spec:
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 1000, fsGroup: 1000, seccompProfile: {type: RuntimeDefault}}
  volumes:
  - {name: tls, secret: {secretName: praxis-tls}}
  - {name: ca, configMap: {name: oikos-internal-ca}}
  - {name: tools, emptyDir: {}}
  initContainers:
  - name: fetch # Alpine's signed openssl package, unpacked without root
    image: $alpine
    command: [sh, -ec, "cd /tools && apk fetch --no-cache openssl && tar -xzf openssl-*.apk 2>/dev/null"]
    volumeMounts: [{name: tools, mountPath: /tools}]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
  containers:
  - name: mtls
    image: $alpine
    command:
    - sh
    - -c
    - |
      s=/tools/usr/bin/openssl ca=/ca/oikos-internal-ca.pem
      \$s s_server -accept 8443 -cert /tls/tls.crt -cert_chain /tls/tls.crt -key /tls/tls.key -CAfile \$ca -Verify 3 -verify_return_error -www >/dev/null 2>&1 &
      sleep 2
      host=\$(\$s x509 -in /tls/tls.crt -noout -ext subjectAltName | sed -n 's/.*DNS:\([^,]*\).*/\1/p' | head -1)
      call() { printf 'GET / HTTP/1.0\r\n\r\n' | \$s s_client -connect localhost:8443 -CAfile \$ca -verify_return_error -verify_hostname "\$host" -ign_eof "\$@" 2>&1; }
      call -cert /tls/tls.crt -cert_chain /tls/tls.crt -key /tls/tls.key | grep -q '200 ok' && echo "with certificate: accepted"
      call | grep -q '200 ok' || echo "without certificate: refused"
    volumeMounts: [{name: tls, mountPath: /tls}, {name: ca, mountPath: /ca}, {name: tools, mountPath: /tools}]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
kubectl -n praxis wait pod/mtls --for=jsonpath='{.status.phase}'=Succeeded --timeout=120s || kubectl -n praxis describe pod mtls | tail -15
kubectl -n praxis logs mtls | tee "$work/mtls"
for line in "with certificate: accepted" "without certificate: refused"; do
  if grep -q "$line" "$work/mtls"; then ok "mutual TLS $line"; else bad "mutual TLS, expected '$line'"; fi
done
finish
