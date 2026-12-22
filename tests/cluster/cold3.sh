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

date -u +"nodes ready %T.%3N"
kubectl create namespace open
kubectl create deployment target -n open --image="$agnhost" -- /agnhost netexec --http-port=8080 --udp-port=-1 >/dev/null
for app in praxis noesis metron techne laplace modulo; do
  yq 'select(.kind == "Namespace")' "apps/$app/$app.yaml" | kubectl apply -f - >/dev/null
  kustomize build "policies/cilium/$app" | kubectl apply -f - >/dev/null
done
date -u +"policies applied %T.%3N"
# The first seconds of a pod: it tries a forbidden address from its first instruction on.
early() { # label, source namespace, address, number of pods
  local label=$1 ns=$2 to=$3 count=$4 out
  kubectl -n "$ns" create -f - >/dev/null <<EOF
apiVersion: batch/v1
kind: Job
metadata: {name: early}
spec:
  completions: $count
  parallelism: $count
  template:
    metadata: {labels: {early: "yes"}}
    spec:
      restartPolicy: Never
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: probe
        image: $agnhost
        command: [sh, -c, 'for i in \$(seq 60); do t=\$(cut -d" " -f1 /proc/uptime); /agnhost connect $to --timeout=200ms >/dev/null 2>&1 && echo "open try \$i at \$t"; done; echo end']
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
  kubectl -n "$ns" wait job/early --for=condition=Complete --timeout=120s >/dev/null || { bad "$label: pods did not finish"; kubectl -n "$ns" get pods -l early=yes; }
  out=$(kubectl -n "$ns" logs -l early=yes --tail=-1 --prefix --max-log-requests=40)
  echo "$label: $(grep -c ' end$' <<<"$out") pods, $(grep ' open ' <<<"$out" | cut -d' ' -f1 | sort -u | wc -l) of them got through, $(grep -c ' open ' <<<"$out") connections"
  if grep -q ' open ' <<<"$out"; then bad "$label got through"; grep ' open ' <<<"$out" | head -20; else ok "$label dropped from the first moment"; fi
  kubectl -n "$ns" delete job early --wait >/dev/null
}

state() {
  for pod in $(kubectl -n kube-system get pods -l k8s-app=cilium -o name); do
    echo "== $pod"; kubectl -n kube-system exec "$pod" -c cilium-agent -- cilium-dbg endpoint list 2>/dev/null | grep -E "ENDPOINT|metron|early" | cut -c1-150
    kubectl -n kube-system logs "$pod" -c cilium-agent --timestamps 2>/dev/null | grep -iE "polic(y|ies).*(import|add|upsert|process)|CiliumNetworkPolicy|crd|initial.*sync|Daemon init|restor|ready" | cut -c1-260 | tail -40
  done
}

# The pods are made right after the policies, on an agent that has only just started; the target needs a moment too.
target_ready() { kubectl -n open rollout status deployment/target --timeout=120s >/dev/null; kubectl -n open get pod -l app=target -o jsonpath='{.items[0].status.podIP}'; }
address=$(target_ready); date -u +"pods start %T.%3N"
early "cold: metron, seconds after the first start" metron "$address:8080" 16
early "cold: praxis, right after" praxis "$address:8080" 16
state
finish
