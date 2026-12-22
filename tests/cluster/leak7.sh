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

for app in praxis noesis metron techne laplace modulo; do
  yq 'select(.kind == "Namespace")' "apps/$app/$app.yaml" | kubectl apply -f - >/dev/null
  kustomize build "policies/cilium/$app" | kubectl apply -f - >/dev/null
done
# A namespace without any policy: what the same probe does when nothing forbids it.
kubectl create namespace open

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
pod praxis probe 8443 "$kvm_node"; pod noesis probe 8443 "$kvm_node"
pod techne probe 8710 "$core_node"; pod metron probe 9999 "$core_node"
pod open probe 8080 "$core_node"
for ns in praxis noesis techne metron open; do kubectl -n $ns wait pod/probe --for=condition=Ready --timeout=180s; done
ip() { kubectl -n "$1" get pod probe -o jsonpath='{.status.podIP}'; }
probe() { kubectl -n "$1" exec probe -- /agnhost connect "$2" --timeout=5s 2>&1; } # namespace host:port

hubble_drop() { # label, hubble filters: a dropped flow must be recorded
  local label=$1 pod out; shift
  for _ in 1 2 3 4 5; do
    for pod in $(kubectl -n kube-system get pods -l k8s-app=cilium -o name); do
      out=$(kubectl -n kube-system exec "$pod" -c cilium-agent -- hubble observe --verdict DROPPED --last 200 -o compact "$@" 2>/dev/null | tail -1)
      if [[ $out ]]; then ok "$label in Hubble: $out"; return; fi
    done
    sleep 2
  done
  bad "$label: no dropped flow in Hubble"
}
denied() { # label, namespace, host:port, hubble filters
  local label=$1 from=$2 to=$3 out; shift 3
  if out=$(probe "$from" "$to"); then
    bad "$label got through, exec said: '$out' at $(date -u +%T.%3N)"
    for try in 1 2 3; do echo "again $try: $(kubectl -n "$from" exec probe -- sh -c "/agnhost connect $to --timeout=1s; echo code \$?" 2>&1 | tr '\n' ' ') $(date -u +%T.%3N)"; done
    for pod in $(kubectl -n kube-system get pods -l k8s-app=cilium -o name); do
      echo "-- $pod: every flow between the two"
      kubectl -n kube-system exec "$pod" -c cilium-agent -- hubble observe --from-namespace "$from" --last 100 -o compact 2>&1 | tail -40
      kubectl -n kube-system exec "$pod" -c cilium-agent -- cilium-dbg endpoint list 2>&1 | cut -c1-150
      kubectl -n kube-system logs "$pod" -c cilium-agent --since=90s | tail -120 | cut -c1-260
    done
    return
  fi
  if [[ $out == *TIMEOUT* ]]; then ok "$label dropped"; else bad "$label failed, but not as a drop: $out"; fi
  hubble_drop "$label" --from-namespace "$from" "$@"
}
allowed() { if out=$(probe "$2" "$3"); then ok "$1 allowed"; else bad "$1: $out"; fi; } # label namespace host:port

# The control group: the targets are up and reachable where no policy stands in the way.
allowed "unrestricted namespace to the internet" open 1.1.1.1:443
allowed "unrestricted namespace to another pod" open "$(ip open):8080"

denied "pod to pod, no flow listed (metron to techne)" metron "$(ip techne):8710" --to-namespace techne
finish
