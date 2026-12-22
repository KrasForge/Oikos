#!/usr/bin/env bash
# OIKOS-005: Cilium without kube-proxy, with our chart values, on real Talos nodes. The
# application policies exactly as Argo CD applies them drop everything they do not list,
# and Hubble shows each drop.
source "$(dirname "$0")/../lib/cluster.sh"
source "$(dirname "$0")/../lib/talos.sh"
start_talos
agnhost=registry.k8s.io/e2e-test-images/agnhost:2.53@sha256:99c6b4bb4a1e1df3f0b3752168c89358794d02258ebebc26bf21c29399011a85

if kubectl -n kube-system get daemonset kube-proxy >/dev/null 2>&1; then bad "kube-proxy runs"; else ok "no kube-proxy"; fi
kubectl -n kube-system exec ds/cilium -c cilium-agent -- cilium-dbg status | tee "$work/status" | grep -E 'KubeProxyReplacement|Hubble|Cilium:'
if grep -Eq 'KubeProxyReplacement: +True' "$work/status"; then ok "Cilium replaces kube-proxy"; else bad "kube-proxy replacement is off"; fi

expect() { if [[ $3 == "$2" ]]; then ok "$1: $3"; else bad "$1: $3, expected $2"; fi; } # label, wanted, got
# No pod may start on a machine whose agent does not enforce policies yet.
taint='[.items[] | select(any(.spec.taints[]?; .key == "node.cilium.io/agent-not-ready" and .effect == "NoExecute"))] | length'
expect "machines closed to pods before Cilium runs" 2 "$(jq "$taint" "$work/nodes-before-cilium.json")"
expect "machines still closed with Cilium running" 0 "$(kubectl get nodes -o json | jq "$taint")"

pod() { # namespace name port node-selector
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1, labels: {probe: $2}}
spec:
  nodeSelector: {$4}
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: probe
    image: $agnhost
    args: [netexec, --http-port=$3, --udp-port=-1]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
}

kvm_node='oikos.io/kvm: "true"' core_node='oikos.io/role: core'
ip() { kubectl -n "$1" get pod probe -o jsonpath='{.status.podIP}'; }
now() { date -u +%T.%3N; }
agents=$(kubectl -n kube-system get pods -l k8s-app=cilium -o name)
flows() { for a in $agents; do echo "-- flows $1 -> $2 on $a"; kubectl -n kube-system exec "$a" -c cilium-agent -- hubble observe --from-namespace "$1" --to-namespace "$2" --last 60 -o compact 2>&1 | grep -v 'EVENTS LOST' | tail -30; done; }
endpoints() { for a in $agents; do echo "-- endpoints on $a"; kubectl -n kube-system exec "$a" -c cilium-agent -- cilium-dbg endpoint list 2>&1 | grep -E "POLICY|ENFORCEMENT|namespace=(metron|techne|praxis)|io.kubernetes.pod.namespace|abled" | cut -c1-170; done; }
# shellcheck disable=SC2086
round() {
  local n=$1 t out code
  for app in praxis noesis metron techne laplace modulo; do
    yq 'select(.kind == "Namespace")' "apps/$app/$app.yaml" | kubectl apply -f - >/dev/null
    kustomize build "policies/cilium/$app" | kubectl apply -f - >/dev/null
  done
  kubectl create namespace open >/dev/null
  echo "round $n: policies applied $(now)"
  pod praxis probe 8443 "$kvm_node"; pod noesis probe 8443 "$kvm_node"
  pod techne probe 8710 "$core_node"; pod metron probe 9999 "$core_node"; pod open probe 8080 "$core_node"
  for ns in techne metron; do kubectl -n $ns wait pod/probe --for=condition=Ready --timeout=180s >/dev/null; done
  t=$(ip techne); echo "round $n: metron $(ip metron), techne $t ready $(now)"
  leaks=0
  for try in 1 2 3; do
    code=0; out=$(kubectl -n metron exec probe -- sh -c "echo began; /agnhost connect $t:8710 --timeout=1s; echo code \$?" 2>&1) || code=$?
    echo "round $n try $try $(now): kubectl $code, inside: $(tr '\n' ' ' <<<"$out")"
    grep -q "code 0" <<<"$out" && leaks=$((leaks+1))
  done
  # The original form, once more, on a second pair of eyes: exit code only.
  if out=$(kubectl -n metron exec probe -- /agnhost connect "$t:8710" --timeout=1s 2>&1); then echo "round $n: plain exec says open"; leaks=$((leaks+1)); fi
  if ((leaks)); then bad "round $n: $leaks connections"; endpoints; flows metron techne; kubectl -n metron get ciliumendpoints,cnp -o wide; kubectl -n techne get ciliumendpoints,cnp -o wide; else ok "round $n closed"; fi
  kubectl delete namespace praxis noesis metron techne laplace modulo open --wait >/dev/null 2>&1
}
for n in 1 2 3 4 5 6; do round $n; done
finish
