# shellcheck shell=bash
source "$(dirname "$0")/../lib/cluster.sh"
source "$(dirname "$0")/../lib/talos.sh"
agnhost=registry.k8s.io/e2e-test-images/agnhost:2.53@sha256:99c6b4bb4a1e1df3f0b3752168c89358794d02258ebebc26bf21c29399011a85
sed -i "s/policyEnforcementMode: .*/policyEnforcementMode: $mode/" infrastructure/00-networking-pki/applications.yaml
if [[ $mode == always ]]; then
  # Cilium's own pods need it before their installation can end.
  (until kubectl apply -f infrastructure/00-networking-pki/platform-open.yaml 2>/dev/null; do sleep 1; done) &
fi
start_talos
kubectl -n kube-system get cm cilium-config -o jsonpath='enforcement: {.data.enable-policy}{"\n"}'
for app in praxis noesis metron techne laplace modulo; do
  yq 'select(.kind == "Namespace")' "apps/$app/$app.yaml" | kubectl apply -f - >/dev/null
  kustomize build "policies/cilium/$app" | kubectl apply -f - >/dev/null
done
kubectl create namespace open >/dev/null
# Pods that try the kubelet of the other machine twice a second for as long as they live.
try() { # namespace, node label, target
  kubectl apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: try-${2%%=*}, namespace: $1}
spec:
  replicas: 6
  selector: {matchLabels: {app: try-${2%%=*}}}
  template:
    metadata: {labels: {app: try-${2%%=*}}}
    spec:
      nodeSelector: {oikos.io/${2%%=*}: "${2#*=}"}
      terminationGracePeriodSeconds: 0
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: probe
        image: $agnhost
        command: [sh, -c, 'echo "began \$(date +%T)"; while true; do if /agnhost connect $3:10250 --timeout=300ms >/dev/null 2>&1; then echo "OPEN \$(date +%T)"; else echo "shut \$(date +%T)"; fi; sleep 0.5; done']
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
}
report() { # label
  local ns pod state log
  for ns in metron open; do
    for pod in $(kubectl -n $ns get pods -o name); do
      log=$(kubectl -n $ns logs "$pod" --tail=-1 2>&1)
      echo "$1 $ns $pod: $(head -1 <<<"$log"), open $(grep -c OPEN <<<"$log"), shut $(grep -c shut <<<"$log"), last open $(grep OPEN <<<"$log" | tail -1), first shut $(grep shut <<<"$log" | head -1)"
      if [[ $ns == metron ]] && grep -q OPEN <<<"$log"; then bad "$1: $pod had a forbidden connection"; fi
      if [[ $ns == open ]] && ! grep -q OPEN <<<"$log"; then bad "$1: control $pod never connected"; fi
    done
  done
}
try metron role=core "$kvm"; try metron kvm=true "$core"; try open role=core "$kvm"
kubectl -n metron rollout status deploy --timeout=180s >/dev/null; kubectl -n open rollout status deploy --timeout=180s >/dev/null
sleep 45
report "fresh"
kubectl -n kube-system get pods -o wide | grep -vE "Running|Completed" || true
as_root env TALOSCONFIG="$TALOSCONFIG" talosctl -n $kvm -e $core reboot --wait --timeout 8m 2>&1 | tail -3
kubectl wait node --all --for=condition=Ready --timeout=300s
kubectl -n kube-system rollout status daemonset/cilium --timeout=300s
kubectl -n metron rollout status deploy/try-kvm --timeout=300s
sleep 60
report "after a reboot"
for pod in $(kubectl -n metron get pods -l app=try-kvm -o name); do kubectl -n metron logs "$pod" --previous --tail=3 2>/dev/null || true; done
finish
