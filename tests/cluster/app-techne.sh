#!/usr/bin/env bash
# The real Techne workers and the real Praxis host under the real network policies: scaling from zero
# on the Praxis queue, drain on SIGTERM, and egress refused by the harness proxy and by Cilium.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
seccomp_and_no_cni "$work/kind.yaml"
start_kind app-techne "$work/kind.yaml" || true   # nodes only become ready with Cilium
allow_user_namespaces
trap 'diagnose praxis techne' ERR

build_image praxis Praxis "$praxis_ref" & build1=$!
build_image techne Techne "$techne_ref" & build2=$!
install_cilium
platform
install keda
wait "$build1"; wait "$build2"

token() { openssl rand -hex 24; }
modulo=$(token) monitoring=$(token)
bao_put apis/praxis "$(jq -n --arg m "$modulo" --arg n "$monitoring" --arg o "$(token)" --arg r "$(token)" --arg k "$(token)" \
  '{PRAXIS_MODULO_TOKEN: $m, PRAXIS_OPS_TOKEN: $o, PRAXIS_MONITORING_TOKEN: $n, PRAXIS_HARNESS_REGISTRY_TOKEN: $r, PRAXIS_HARNESS_KERNEL_TOKEN: $k}')"
bao_put apis/gemini '{"GEMINI_API_KEY": "not-a-key"}'
bao_put apis/noesis "{\"NOESIS_MCP_TOKEN_TECHNE\": \"$(token)\", \"PRAXIS_NOESIS_TOKEN\": \"nn_$(token)\", \"MODULO_NOESIS_TOKEN\": \"nn_$(token)\"}"
bao_put apis/laplace "{\"LAPLACE_MCP_TOKEN\": \"$(token)\"}"
bao_put apis/metron "{\"METRON_MCP_TOKEN_TECHNE\": \"$(token)\"}"
bao_put apis/logos "{\"LOGOS_MCP_TOKEN_TECHNE\": \"$(token)\", \"LOGOS_MCP_TOKEN_PRAXIS\": \"$(token)\"}"
bao_put apis/morphe "$(jq -n --arg t "$(token)" --arg p "$(token)" --arg k "$(openssl genpkey -algorithm ed25519 | openssl pkey -pubout)" \
  '{MORPHE_MCP_TOKEN_TECHNE: $t, MORPHE_TOKEN_PRAXIS: $p, RECEIPT_PUBLIC_KEY: $k}')"
bao_put apis/chora "{\"CHORA_MCP_TOKEN_TECHNE\": \"$(token)\", \"CHORA_TOKEN_PRAXIS\": \"$(token)\"}"
bao_put infra/oikos/ghcr-pull '{"username": "nobody", "token": "not-a-token"}'
bao_apply
deploy praxis
kubectl -n praxis rollout status statefulset/praxis --timeout=240s

# Two changes for the test: a scripted model next to the worker, and no five minutes of cooldown.
scripted_model_files tests/lib/egress_probe.py
# shellcheck disable=SC2329 # deploy calls it
techne_patch() {
  scripted_worker | yq '(select(.kind == "ScaledObject") | .spec.cooldownPeriod) = 20
    | (select(.kind == "ScaledObject") | .spec.advanced.horizontalPodAutoscalerConfig.behavior.scaleDown.stabilizationWindowSeconds) = 20'
}
deploy techne techne_patch

# Morphe's own manifests, with a stand-in for its private image (tests/lib/morphe_stub.py).
kubectl create namespace morphe --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n morphe create configmap stub --from-file=tests/lib/morphe_stub.py >/dev/null
# shellcheck disable=SC2329 # deploy calls it
morphe_patch() {
  yq '(select(.kind == "Deployment") | .spec.template.spec) |= (del(.initContainers)
    | .containers[0].image = "oikos.test/techne:ci" | .containers[0].command = ["python", "/stub/morphe_stub.py"]
    | .containers[0].resources = {"requests": {"cpu": "50m", "memory": "128Mi"}}
    | .containers[0].volumeMounts += [{"name": "stub", "mountPath": "/stub"}]
    | .volumes += [{"name": "stub", "configMap": {"name": "stub"}}])'
}
deploy morphe morphe_patch

client_namespace modulo
kubectl -n modulo create configmap call --from-file=tests/lib/praxis_call.py
call_pod modulo praxis
call() { kubectl -n modulo exec client -- python /call/praxis_call.py "$@"; }
monitor() { kubectl -n modulo exec client -- python /call/praxis_call.py GET /metrics --token "$monitoring" | sed -n "s/^\(200 \)\?$1 //p"; }
submit_checked() { # shell command: it completes only if Morphe accepts the receipt in fab/
  call POST /v1/processes --token "$modulo" --user alice --data "$(jq -nc --arg c "$1" \
    '{objective: "make fabrication files", executor: "harness", inputs: {argv: ["sh", "-c", $c]},
      contract: {required_outputs: ["fab/receipt.json"], validators: [{check_id: "fabrication", validator: "morphe"}]}}')" \
    | sed 's/^202 //' | jq -r .process_id
}
submit() { # shell command that ends by writing result.txt
  call POST /v1/processes --token "$modulo" --user alice --data "$(jq -nc --arg c "$1" \
    '{objective: "run it", executor: "harness", inputs: {argv: ["sh", "-c", $c]}, contract: {required_outputs: ["result.txt"]}}')" \
    | sed 's/^202 //' | jq -r .process_id
}
view() { call GET "/v1/processes/$1" --token "$modulo" --user alice | sed 's/^200 //'; }
# shellcheck disable=SC2329 # called by eventually
state_is() { [[ $(view "$1" | jq -r .state) == "$2" ]]; }
# shellcheck disable=SC2329
workers_are() { [[ $(kubectl -n techne get pods -l app=techne-worker -o name | wc -l) == "$1" ]]; }

eventually "the ScaledObject reads Praxis" 180 kubectl -n techne wait scaledobject/techne-worker --for=condition=Ready --timeout=1s
eventually "no work, no workers" 240 workers_are 0
# shellcheck disable=SC2329
morphe_runs() { [[ $(kubectl -n morphe get deployment morphe -o jsonpath='{.status.readyReplicas}') == "$1" ]]; }
expect "no work, no Morphe" "" "$(kubectl -n morphe get deployment morphe -o jsonpath='{.status.readyReplicas}')"

a=$(submit 'sleep 20; echo a > result.txt') b=$(submit 'sleep 20; echo b > result.txt')
expect "both processes wait" 2 "$(monitor praxis_dispatch_queue_pending)"
eventually "KEDA starts two workers for them" 180 workers_are 2
eventually "the first process is verified and completed" 180 state_is "$a" completed
eventually "the second too" 60 state_is "$b" completed
expect "nothing waits any more" 0 "$(monitor praxis_dispatch_queue_pending)"
# Two processes, two turns each, 90 cached tokens per turn: usage from a worker must not break the scrape.
expect "the workers' prompt cache usage is counted" 360 "$(monitor praxis_usage_cache_read_input_tokens_total)"
expect "no event was unreadable for the metrics" "" "$(monitor praxis_metrics_events_skipped_total)"

# Morphe came with the work. Praxis asks it about a receipt, a worker calls its tools.
eventually "KEDA started Morphe for them" 120 morphe_runs 1
good=$(submit_checked 'mkdir fab; echo "{\"signed\": true}" > fab/receipt.json')
forged=$(submit_checked 'mkdir fab; echo "{\"signed\": false}" > fab/receipt.json')
eventually "a receipt that Morphe accepts completes the process" 180 state_is "$good" completed
eventually "a receipt that Morphe refuses fails it" 180 state_is "$forged" failed
expect "only Praxis asked for the verdicts" "/v1/validate praxis allowed" "$(kubectl -n morphe logs deployment/morphe | grep validate | sort -u)"

# A worker that is told to stop while it works.
c=$(submit 'sleep 60; echo c > result.txt')
eventually "a third process runs" 180 state_is "$c" running
worker=$(kubectl -n praxis exec praxis-0 -c praxis -- python -c "
import json, sqlite3
row = sqlite3.connect('file:/data/runtime.db?mode=ro', uri=True).execute('SELECT worker_id FROM worker_assignments WHERE process_id = ?', ('$c',)).fetchone()
print(row[0])")
check=$(kubectl -n techne exec "$worker" -c worker -- praxis-harness check --config /etc/techne/config/worker.toml 2>&1 || true)
expect "praxis-harness check in the cluster, playbook included" ok "$check"
tools() { kubectl -n techne exec -i "$worker" -c worker -- python - "$1" < tests/lib/morphe_tools.py 2>&1 | tail -1; }
expect "granted: the worker uses a tool of Morphe" '{"status": "PASS", "project": "reference-node"}' "$(tools mcp:morphe/build_parametric_cad)"
expect "granted for another tool only: refused" capability_not_granted "$(tools mcp:morphe/audit_bom)"
kubectl -n techne logs -f "$worker" -c worker > "$work/worker.log" 2>&1 & logs=$!
kubectl -n techne delete pod "$worker" --wait=false
sleep 8
expect "it is still there and working" running "$(view "$c" | jq -r .state)"
eventually "the process completes on the stopping worker" 120 state_is "$c" completed
wait "$logs" || true
if grep -q '^drained$' "$work/worker.log" && ! grep -q 'fence lost' "$work/worker.log"; then ok "the worker drained and kept its fence"; else bad "drain"; cat "$work/worker.log"; fi
expect "one attempt was enough" 1 "$(kubectl -n praxis exec praxis-0 -c praxis -- python -c "
import sqlite3
print(sqlite3.connect('file:/data/runtime.db?mode=ro', uri=True).execute('SELECT count(*) FROM worker_assignments WHERE process_id = ?', ('$c',)).fetchone()[0])")"

# Egress. Cilium allows generativelanguage.googleapis.com; the grant decides what the harness proxy allows.
d=$(submit 'sleep 240; echo d > result.txt')
eventually "a worker for the egress checks" 180 state_is "$d" running
worker=$(kubectl -n techne get pods -l app=techne-worker --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
kubectl -n techne wait pod "$worker" --for=condition=Ready --timeout=60s
sandboxed() { kubectl -n techne exec "$worker" -c worker -- python /model/egress_probe.py "$1" "$2" 2>&1; }
pod_connects() { kubectl -n techne exec "$worker" -c worker -- python -c "
import socket
s = socket.socket(socket.AF_INET); s.settimeout(8)   # the cluster has no IPv6
try: s.connect(('$1', 443)); print('connected')
except TimeoutError: print('dropped')
except OSError as e: print(e)"; }
like() { if [[ $3 == *"$2"* ]]; then ok "$1: $3"; else bad "$1: wanted '$2', got '$3'"; fi; }
like "granted and approved: the request arrives" "status " "$(sandboxed generativelanguage.googleapis.com https://generativelanguage.googleapis.com/v1beta/models)"
like "not granted: the harness proxy refuses" "403" "$(sandboxed generativelanguage.googleapis.com https://example.com/)"
like "granted but not approved: Cilium drops it behind the proxy" "502" "$(sandboxed example.com https://example.com/)"
expect "the worker itself reaches the model API" connected "$(pod_connects generativelanguage.googleapis.com)"
expect "the worker itself reaches nothing else" dropped "$(pod_connects example.com)"
if kubectl -n kube-system exec ds/cilium -c cilium-agent -- hubble observe --verdict DROPPED --from-namespace techne --last 100 2>/dev/null \
  | grep >/dev/null "techne/$worker.*:443.*Policy denied"; then ok "Cilium reports the drop as a policy decision"; else bad "no policy drop in Hubble"; fi
((fail == 0)) || diagnose praxis techne
finish
