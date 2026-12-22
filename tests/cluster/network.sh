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
  if out=$(probe "$from" "$to"); then bad "$label got through"; return; fi
  if [[ $out == *TIMEOUT* ]]; then ok "$label dropped"; else bad "$label failed, but not as a drop: $out"; fi
  hubble_drop "$label" --from-namespace "$from" "$@"
}
allowed() { if out=$(probe "$2" "$3"); then ok "$1 allowed"; else bad "$1: $out"; fi; } # label namespace host:port

# The control group: the targets are up and reachable where no policy stands in the way.
allowed "unrestricted namespace to the internet" open 1.1.1.1:443
allowed "unrestricted namespace to another pod" open "$(ip open):8080"

denied "pod to pod, no flow listed (metron to techne)" metron "$(ip techne):8710" --to-namespace techne
denied "pod to pod, wrong port (techne to praxis:9000)" techne "$(ip praxis):9000" --to-namespace praxis
denied "pod from a namespace without policy into praxis" open "$(ip praxis):8443" --to-namespace praxis
denied "pod to internet by address (techne)" techne 1.1.1.1:443 --to-ip 1.1.1.1
denied "pod to internet by address (praxis)" praxis 1.1.1.1:443 --to-ip 1.1.1.1
denied "pod to internet by name (techne to example.com)" techne example.com:443 --to-identity world

# The same for every application namespace. Noesis, Metron and Modulo fetch public sources, so
# their policies open 80 and 443 to the internet; nothing opens another port.
allowed "unrestricted namespace to the internet, port 853" open 1.1.1.1:853
for ns in modulo laplace; do pod $ns probe 9999 "$kvm_node"; kubectl -n $ns wait pod/probe --for=condition=Ready --timeout=120s; done
for ns in praxis techne noesis metron modulo laplace; do denied "$ns to the internet, port 853" $ns 1.1.1.1:853 --to-ip 1.1.1.1; done
for ns in noesis techne metron modulo laplace; do denied "a foreign namespace into $ns" open "$(ip $ns):9998" --to-namespace $ns; done

denied "laplace to the internet" laplace 1.1.1.1:443 --to-ip 1.1.1.1
allowed "listed flow (techne to praxis:8443)" techne "$(ip praxis):8443"
allowed "listed flow (praxis to its own namespace)" praxis "$(ip praxis):8443"
allowed "listed name (techne to api.anthropic.com)" techne api.anthropic.com:443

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
        command: [sh, -c, 'for i in \$(seq 25); do t=\$(cut -d" " -f1 /proc/uptime); /agnhost connect $to --timeout=200ms >/dev/null 2>&1 && echo "open try \$i at \$t"; done; echo end']
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
  kubectl -n "$ns" wait job/early --for=condition=Complete --timeout=120s >/dev/null || { bad "$label: pods did not finish"; kubectl -n "$ns" get pods -l early=yes; }
  out=$(kubectl -n "$ns" logs -l early=yes --tail=-1 --prefix --max-log-requests=40)
  echo "$label: $(grep -c ' end$' <<<"$out") pods, $(grep ' open ' <<<"$out" | cut -d' ' -f1 | sort -u | wc -l) of them got through, $(grep -c ' open ' <<<"$out") connections"
  if grep -q ' open ' <<<"$out"; then bad "$label got through"; grep ' open ' <<<"$out" | head -20; else ok "$label dropped from the first moment"; fi
  kubectl -n "$ns" delete job early --wait >/dev/null
}
target="$(ip open):8080"
allowed "unrestricted namespace to the target" open "$target"
early "measure: control group without policy (must get through)" open "$target" 4
for round in 1 2 3; do early "measure: new pods, policy long there, round $round" metron "$target" 12; done
for round in 1 2 3; do
  kubectl create namespace fresh >/dev/null
  yq ".metadata.namespace = \"fresh\" | .metadata.name = \"fresh\"" policies/cilium/metron/policy.yaml | kubectl apply -f - >/dev/null
  early "measure: namespace, policy and pods at once, round $round" fresh "$target" 12
  kubectl delete namespace fresh --wait >/dev/null
done
for round in 1 2; do
  kubectl -n kube-system rollout restart ds/cilium >/dev/null
  early "measure: new pods while the agent restarts, round $round" metron "$target" 12
  kubectl -n kube-system rollout status ds/cilium --timeout=180s >/dev/null
done

# Tailscale's proxies are privileged pods. Talos refuses those unless the namespace says otherwise.
labels=$(yq 'select(.metadata.name == "tailscale-operator") | .spec.syncPolicy.managedNamespaceMetadata.labels | to_entries | .[] | .key + "=" + .value' infrastructure/00-networking-pki/applications.yaml)
kubectl create namespace tailscale
# shellcheck disable=SC2086 # one label per line
kubectl label namespace tailscale $labels
privileged=(run proxy --image="$agnhost" --privileged)
refused "a privileged pod in an ordinary namespace" PodSecurity -n open "${privileged[@]}"
admitted "a privileged pod in the tailscale namespace" -n tailscale "${privileged[@]}"
finish
