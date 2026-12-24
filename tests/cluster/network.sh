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

for app in praxis noesis metron morphe chora techne laplace logos audit-core garden modulo; do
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
pod techne probe 8710 "$core_node"; pod metron probe 8150 "$core_node"
pod morphe probe 8250 "$core_node"; pod chora probe 8200 "$core_node"
pod open probe 8080 "$core_node"
pod logos probe 8300 "$core_node"; pod audit-core probe 8350 "$core_node"
pod garden probe 8080 "$core_node"
for ns in praxis noesis techne metron morphe chora logos audit-core garden open; do kubectl -n $ns wait pod/probe --for=condition=Ready --timeout=180s; done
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
for ns in praxis techne noesis metron morphe chora modulo laplace logos audit-core garden; do denied "$ns to the internet, port 853" $ns 1.1.1.1:853 --to-ip 1.1.1.1; done
for ns in noesis techne metron morphe chora modulo laplace logos audit-core garden; do denied "a foreign namespace into $ns" open "$(ip $ns):9998" --to-namespace $ns; done

# Metron's MCP servers: only for Techne's workers, and only that port.
denied "techne to morphe:8250 without the workers' label" techne "$(ip morphe):8250" --to-namespace morphe
denied "techne to chora:8200 without the workers' label" techne "$(ip chora):8200" --to-namespace chora
denied "techne to metron:8150 without the workers' label" techne "$(ip metron):8150" --to-namespace metron
kubectl -n techne label pod probe app=techne-worker >/dev/null
for _ in {1..15}; do probe techne "$(ip metron):8150" >/dev/null && break; sleep 2; done
allowed "listed flow (Techne's worker to metron:8150)" techne "$(ip metron):8150"
denied "Techne's worker to another port of metron" techne "$(ip metron):8151" --to-namespace metron
for ns in praxis noesis modulo open; do denied "$ns to metron:8150" $ns "$(ip metron):8150" --to-namespace metron; done

# Morphe runs the CAD modules of its projects: it answers two callers and reaches nothing itself.
allowed "listed flow (Techne's worker to morphe:8250)" techne "$(ip morphe):8250"
allowed "listed flow (praxis to morphe:8250)" praxis "$(ip morphe):8250"
for ns in noesis metron modulo open; do denied "$ns to morphe:8250" $ns "$(ip morphe):8250" --to-namespace morphe; done
denied "morphe to the internet" morphe 1.1.1.1:443 --to-ip 1.1.1.1
denied "morphe to praxis" morphe "$(ip praxis):8443" --to-namespace praxis
denied "morphe to the name server" morphe "$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}'):53" --to-namespace kube-system

# Logos: only for its three callers, only that port, and it opens nothing itself.
for ns in praxis techne modulo; do allowed "listed flow ($ns to logos:8300)" $ns "$(ip logos):8300"; done
for ns in noesis metron open; do denied "$ns to logos:8300" $ns "$(ip logos):8300" --to-namespace logos; done
denied "praxis to another port of logos" praxis "$(ip logos):8301" --to-namespace logos
denied "logos to the internet" logos 1.1.1.1:443 --to-ip 1.1.1.1
denied "logos to one of its callers" logos "$(ip praxis):8443" --to-namespace praxis

# audit-core runs hostile repositories: whatever one of them tries, by address or by name, is dropped.
for ns in techne modulo; do allowed "listed flow ($ns to audit-core:8350)" $ns "$(ip audit-core):8350"; done
for ns in praxis noesis metron open; do denied "$ns to audit-core:8350" $ns "$(ip audit-core):8350" --to-namespace audit-core; done
denied "techne to another port of audit-core" techne "$(ip audit-core):8351" --to-namespace audit-core
denied "audit-core to the internet" audit-core 1.1.1.1:443 --to-ip 1.1.1.1
denied "audit-core to one of its callers" audit-core "$(ip techne):8710" --to-namespace techne
denied "audit-core to the name server" audit-core "$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}'):53" --to-namespace kube-system

# The public garden: no way to the notes it was compiled from, nor to anything else.
for ns in modulo techne noesis open; do denied "$ns to garden:8080" $ns "$(ip garden):8080" --to-namespace garden; done
denied "garden to modulo" garden "$(ip modulo):9999" --to-namespace modulo
denied "garden to the internet" garden 1.1.1.1:443 --to-ip 1.1.1.1
denied "garden to the name server" garden "$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}'):53" --to-namespace kube-system

# Chora simulates layouts that an agent sent: the same two callers, and no way out.
allowed "listed flow (Techne's worker to chora:8200)" techne "$(ip chora):8200"
allowed "listed flow (praxis to chora:8200)" praxis "$(ip chora):8200"
for ns in noesis metron modulo open; do denied "$ns to chora:8200" $ns "$(ip chora):8200" --to-namespace chora; done
denied "chora to the internet" chora 1.1.1.1:443 --to-ip 1.1.1.1
denied "chora to praxis" chora "$(ip praxis):8443" --to-namespace praxis
denied "chora to the name server" chora "$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}'):53" --to-namespace kube-system

denied "laplace to the internet" laplace 1.1.1.1:443 --to-ip 1.1.1.1
allowed "listed flow (techne to praxis:8443)" techne "$(ip praxis):8443"
allowed "listed flow (praxis to its own namespace)" praxis "$(ip praxis):8443"
allowed "listed name (techne to generativelanguage.googleapis.com)" techne generativelanguage.googleapis.com:443

# The first seconds of a pod: it tries a forbidden address from its first instruction on.
early() { # source namespace, address, number of pods; prints how many got through
  kubectl -n "$1" create -f - >/dev/null <<EOF
apiVersion: batch/v1
kind: Job
metadata: {name: early}
spec:
  completions: $3
  parallelism: $3
  template:
    metadata: {labels: {early: "yes"}}
    spec:
      restartPolicy: Never
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: probe
        image: $agnhost
        command: [sh, -c, 'n=0; for i in \$(seq 25); do /agnhost connect $2 --timeout=200ms >/dev/null 2>&1 && n=\$((n+1)); done; echo "connections \$n"']
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
  kubectl -n "$1" wait job/early --for=condition=Complete --timeout=120s >/dev/null
  kubectl -n "$1" logs -l early=yes --tail=-1 --max-log-requests=40 | awk '/^connections/ {pods++; if ($2 > 0) open++} END {print open + 0 " of " pods}'
  kubectl -n "$1" delete job early --wait >/dev/null
}
early_denied() { # label namespace
  local got; got=$(early "$2" "$target" 12)
  if [[ $got == "0 of 12" ]]; then ok "$1: none of 12 new pods got through"; else
    bad "$1: $got new pods got through"
    for pod in $(kubectl -n kube-system get pods -l k8s-app=cilium -o name); do
      kubectl -n kube-system exec "$pod" -c cilium-agent -- cilium-dbg endpoint list; kubectl -n kube-system logs "$pod" -c cilium-agent --tail=80
    done
  fi
}
target="$(ip open):8080"
got=$(early open "$target" 3)
if [[ $got == "3 of 3" ]]; then ok "new pods without a policy reach the target"; else bad "control group: $got"; fi
early_denied "policy in place" metron
kubectl create namespace fresh >/dev/null
yq '.metadata.namespace = "fresh"' policies/cilium/metron/policy.yaml | kubectl apply -f - >/dev/null
early_denied "namespace, policy and pods at once" fresh
# The basic rule alone: an application whose own policy is missing or not in force yet.
kubectl create namespace bare >/dev/null
kubectl label namespace bare oikos.io/tier=apps >/dev/null
early_denied "an application without a policy of its own" bare
kubectl -n kube-system rollout restart daemonset/cilium >/dev/null
early_denied "while the agents restart" metron
kubectl -n kube-system rollout status daemonset/cilium --timeout=180s >/dev/null

# Tailscale's proxies are privileged pods. Talos refuses those unless the namespace says otherwise.
labels=$(yq 'select(.metadata.name == "tailscale-operator") | .spec.syncPolicy.managedNamespaceMetadata.labels | to_entries | .[] | .key + "=" + .value' infrastructure/00-networking-pki/applications.yaml)
kubectl create namespace tailscale
# shellcheck disable=SC2086 # one label per line
kubectl label namespace tailscale $labels
privileged=(run proxy --image="$agnhost" --privileged)
refused "a privileged pod in an ordinary namespace" PodSecurity -n open "${privileged[@]}"
admitted "a privileged pod in the tailscale namespace" -n tailscale "${privileged[@]}"
finish
