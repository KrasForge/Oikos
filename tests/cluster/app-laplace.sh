#!/usr/bin/env bash
# The real Laplace under KVM in its real pod: a Techne worker finds the write that clobbered a variable
# over MCP, and Cilium drops everybody else on both debugger ports.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
[[ -w /dev/kvm ]] || { echo "needs /dev/kvm"; exit 1; }
seccomp_and_no_cni "$work/kind.yaml"
start_kind app-laplace "$work/kind.yaml" || true   # nodes only become ready with Cilium
trap 'diagnose laplace' ERR

# shellcheck disable=SC2154 # refs.sh
build_image laplace-runner Laplace "$laplace_ref" & build1=$!
build_image techne Techne "$techne_ref" & build2=$!
install_cilium
platform
wait "$build1"; wait "$build2"

# Debian, and with it kind, gives /dev/kvm the mode 0660; systemd's default, which Talos keeps, is 0666.
docker exec app-laplace-control-plane chmod 0666 /dev/kvm
# The device plugin that hands /dev/kvm to unprivileged pods, as in production.
kubectl label node --all oikos.io/kvm=true oikos.io/role=core
kustomize build infrastructure/50-virtualization > "$work/kubevirt.yaml"
yq 'select(.kind != "KubeVirt")' "$work/kubevirt.yaml" | kubectl apply --server-side -f - >/dev/null
kubectl wait crd/kubevirts.kubevirt.io --for=condition=Established --timeout=60s
yq 'select(.kind == "KubeVirt")' "$work/kubevirt.yaml" | kubectl apply --server-side -f -
# shellcheck disable=SC2329 # called by eventually
offers_kvm() { kubectl get node -o json | jq -e '.items[0].status.allocatable["devices.kubevirt.io/kvm"] // "0" | . != "0"' >/dev/null; } # "1k"
eventually "the node offers /dev/kvm to pods" 420 offers_kvm || diagnose kubevirt

token=$(openssl rand -hex 24)
bao_put apis/laplace "{\"LAPLACE_MCP_TOKEN\": \"$token\"}"
bao_apply
deploy laplace
kubectl -n laplace rollout status statefulset/laplace --timeout=180s
ok "Laplace runs in an unprivileged pod"
machine() { kubectl -n laplace logs laplace-0 -c machine; }
# shellcheck disable=SC2329
stopped() { machine | grep >/dev/null 'monitor: stopped'; }
eventually "the machine stopped at the planted bug" 180 stopped
machine | tr -d '\r' | grep -E 'kvm|KVM|PMU|monitor: stopped' || true
# shellcheck disable=SC2016 # expands in the pod
if kubectl -n laplace exec laplace-0 -c machine -- sh -c 'tr "\0" " " < /proc/$(grep -lz qemu-system /proc/[0-9]*/cmdline | head -1 | cut -d/ -f3)/cmdline' | grep >/dev/null -- '-enable-kvm'; then ok "with hardware virtualisation"; else bad "without KVM"; fi

pod() { # namespace, name, label
  kubectl -n "$1" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $2, labels: {app: $3}}
spec:
  containers:
  - name: client
    image: oikos.test/techne:ci
    command: [sleep, infinity]
    volumeMounts: [{name: call, mountPath: /call}, {name: ca, mountPath: /ca}, {name: client, mountPath: /tls}]
  volumes:
  - {name: call, configMap: {name: call}}
  - {name: ca, configMap: {name: oikos-internal-ca}}
  - {name: client, secret: {secretName: client}}
YAML
}
for ns in techne elsewhere; do
  client_namespace "$ns"
  kubectl -n "$ns" create configmap call --from-file=tests/lib/laplace_debug.py
done
pod techne worker techne-worker; pod techne other something-else; pod elsewhere stranger techne-worker
kubectl -n techne wait pod/worker pod/other --for=condition=Ready --timeout=120s
kubectl -n elsewhere wait pod/stranger --for=condition=Ready --timeout=120s

# batch_limit lies behind the 64 slots of the ring in `g`; the planted bug writes one slot too far.
# shellcheck disable=SC2016 # expands in the pod
g=$(kubectl -n laplace exec laplace-0 -c machine -- awk '$3 == "g" {print $1}' /opt/laplace/build/heisenbug.sym)
address=$(printf '0x%x' $((0x$g + 64 * 4)))
answer=$(kubectl -n techne exec worker -- env TOKEN="$token" python /call/laplace_debug.py "$address" 2>&1) || true
echo "$answer"
if grep -q '^without a grant: capability_not_granted' <<<"$answer" && grep -q '^hit: .*last write at' <<<"$answer"; then ok "a Techne worker ran watch_last_write over MCP"; else bad "watch_last_write"; fi
# Techne's bridge calls every failed connection server_unavailable, so the gateway itself is asked: it answers a GET
# with 405 if the token is right.
status() { kubectl -n techne exec worker -- env TOKEN="$1" python -c "
import os, ssl, urllib.error, urllib.request
context = ssl.create_default_context(cafile='/ca/oikos-internal-ca.pem')
context.load_cert_chain('/tls/tls.crt', '/tls/tls.key')
request = urllib.request.Request('https://laplace.laplace.svc:1236/mcp', headers={'Authorization': 'Bearer ' + os.environ['TOKEN']})
try: print(urllib.request.urlopen(request, context=context, timeout=10).status)
except urllib.error.HTTPError as e: print(e.code)
except OSError as e: print(e)"; }
expect "a GET with the right token" 405 "$(status "$token")"
expect "a GET with a wrong token" 401 "$(status "$(openssl rand -hex 24)")"

connects() { kubectl -n "$1" exec "$2" -- python -c "
import socket
try: socket.create_connection(('laplace.laplace.svc', $3), 5); print('connected')
except TimeoutError: print('dropped')
except OSError as e: print(e)"; }
expect "gdb port from a worker" connected "$(connects techne worker 1235)"
for port in 1235 1236; do
  expect "port $port from another pod in techne" dropped "$(connects techne other $port)"
  expect "port $port from another namespace, same label" dropped "$(connects elsewhere stranger $port)"
done
drops=$(kubectl -n kube-system exec ds/cilium -c cilium-agent -- hubble observe --verdict DROPPED --to-namespace laplace --last 50 2>/dev/null || true)
echo "$drops" | tail -4
if grep -q 'elsewhere/stranger.*laplace/laplace-0:1236.*Policy denied' <<<"$drops"; then ok "Cilium reports the drop as a policy decision"; else bad "no policy drop in Hubble"; fi

kubectl -n laplace create job selftest --from=cronjob/laplace-selftest
if kubectl -n laplace wait job/selftest --for=condition=Complete --timeout=600s; then ok "the nightly self-test passes under KVM"; else bad "the self-test"; fi
kubectl -n laplace logs job/selftest | tr -d '\r' | tail -8
((fail == 0)) || diagnose laplace
finish
