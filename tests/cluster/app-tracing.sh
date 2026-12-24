#!/usr/bin/env bash
# One traceparent through the real Modulo, Praxis, Techne and Noesis is one tree in Tempo: a signed-in
# user submits a task, Praxis reads its context from Noesis and dispatches it to a Techne worker.
# Alloy, Tempo and the network policies are ours. Stand-ins: the model behind the worker, and
# Authelia, of which only the key set is served. The same Modulo shows an alert of our Alertmanager in the
# reviewer inbox.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
seccomp_and_no_cni "$work/kind.yaml"
start_kind app-tracing "$work/kind.yaml" || true   # nodes only become ready with Cilium
allow_user_namespaces
trap 'diagnose modulo praxis techne noesis' ERR

# shellcheck disable=SC2154 # refs.sh
{ build_image praxis Praxis "$praxis_ref"; build_image techne Techne "$techne_ref"
  build_image noesis Noesis "$noesis_ref" --build-arg "packs_ref=$noesis_packs_ref"; } & build1=$!
# shellcheck disable=SC2154
{ docker build --quiet -t oikos.test/modulo-backend:ci "https://github.com/KrasForge/Modulo.git#$modulo_ref:backend" >/dev/null
  kind load docker-image oikos.test/modulo-backend:ci --name "$cluster" >/dev/null 2>&1
  echo "built modulo-backend from Modulo ${modulo_ref:0:8}"; } & build2=$!
install_cilium
platform
install cloudnative-pg

token() { openssl rand -hex 24; }
bao_put apis/praxis "$(jq -n --arg m "$(token)" --arg n "$(token)" --arg o "$(token)" --arg r "$(token)" --arg k "$(token)" \
  '{PRAXIS_MODULO_TOKEN: $m, PRAXIS_OPS_TOKEN: $o, PRAXIS_MONITORING_TOKEN: $n, PRAXIS_HARNESS_REGISTRY_TOKEN: $r, PRAXIS_HARNESS_KERNEL_TOKEN: $k}')"
bao_put apis/noesis "$(jq -n --arg p "$(token)" --arg t "$(token)" --arg m "$(token)" --arg a "nn_$(token)" --arg k "nn_$(token)" --arg j "$(token)" --arg s "$(token)" \
  '{NOESIS_JWT_SECRET: $j, NOESIS_API_KEY_SALT: $s, NOESIS_MCP_TOKEN_PRAXIS: $p, NOESIS_MCP_TOKEN_TECHNE: $t, NOESIS_MCP_TOKEN_MODULO: $m, PRAXIS_NOESIS_TOKEN: $a, MODULO_NOESIS_TOKEN: $k}')"
bao_put apis/modulo "$(jq -n --arg j "$(token)" --arg a "mod_$(token)" --arg e "$(token)" --arg r "$(openssl rand -base64 32)" \
  '{MODULO_SECURITY_JWT_SECRET: $j, MODULO_SECURITY_API_KEY: $a, MODULO_SECURITY_ENCRYPTION_KEY: $e, MODULO_REMOTE_CREDENTIAL_KEY: $r}')"
bao_put apis/gemini '{"GEMINI_API_KEY": "not-a-key"}'
bao_put apis/laplace "{\"LAPLACE_MCP_TOKEN\": \"$(token)\"}"
bao_put apis/metron "{\"METRON_MCP_TOKEN_TECHNE\": \"$(token)\"}"
bao_put apis/logos "{\"LOGOS_MCP_TOKEN_TECHNE\": \"$(token)\", \"LOGOS_MCP_TOKEN_PRAXIS\": \"$(token)\"}"
bao_put apis/chora "{\"CHORA_MCP_TOKEN_TECHNE\": \"$(token)\", \"CHORA_TOKEN_PRAXIS\": \"$(token)\"}"
bao_put apis/morphe "{\"MORPHE_MCP_TOKEN_TECHNE\": \"$(token)\", \"MORPHE_TOKEN_PRAXIS\": \"$(token)\"}"
bao_apply

echo "--- Tempo and Alloy"
kustomize build infrastructure/60-observability-dr | yq 'select((.kind == "Namespace" and .metadata.name == "observability")
  or (.metadata.namespace == "observability" and (.metadata.name | test("^(alloy-config|alloy-client|praxis-monitoring)$"))))' | kubectl apply -f - >/dev/null
kubectl -n observability wait certificate/alloy-client externalsecret/praxis-monitoring --for=condition=Ready --timeout=120s >/dev/null
install tempo & a=$!; install alloy & b=$!
wait "$a"; wait "$b"; wait "$build1"

echo "--- applications"
# shellcheck disable=SC2329 # deploy calls these
with_document() { # Noesis with less memory than its models need, without Metron's tables, and with one document that the task asks for
  yq '(select(.kind == "Deployment") | .spec.template.spec) |= (
      .volumes += [{"name": "document", "configMap": {"name": "test-document"}}]
      | .containers[0].resources = {"requests": {"cpu": "100m", "memory": "512Mi"}}
      | del(.containers[] | select(.name == "lakehouse"))
      | .initContainers += [{"name": "document", "image": "oikos.test/noesis:ci", "command": ["python", "/document/noesis_document.py"],
          "env": .containers[0].env, "securityContext": .containers[0].securityContext,
          "volumeMounts": [{"name": "document", "mountPath": "/document"}, {"name": "data", "mountPath": "/data"}, {"name": "tmp", "mountPath": "/tmp"}]}])
    | (select(.kind == "PersistentVolumeClaim") | .spec.resources.requests.storage) = "1Gi"'
}
# shellcheck disable=SC2329
one_worker() { scripted_worker | yq 'select(.apiVersion | test("^keda.sh") | not) | (select(.kind == "StatefulSet") | .spec.replicas) = 1'; }
# shellcheck disable=SC2329 # without the canary, the edge and the backups, which other tests prove
backend_only() {
  yq 'select((.kind == "Namespace" and .metadata.name == "modulo") or .kind == "CiliumNetworkPolicy" or .kind == "PersistentVolumeClaim" or .kind == "Certificate"
        or (.kind == "ExternalSecret" and .metadata.name == "modulo") or (.kind == "Service" and .metadata.name == "modulo-backend") or .kind == "Rollout" or .kind == "Cluster")
    | (select(.kind == "Rollout") | .apiVersion) = "apps/v1" | (select(.kind == "Rollout") | .kind) = "Deployment"
    | (select(.kind == "Deployment") | .spec) |= (del(.strategy) | .replicas = 1 | .template.spec.containers[0].resources = {"requests": {"cpu": "200m", "memory": "1Gi"}, "limits": {"memory": "2Gi"}})
    | (select(.kind == "Deployment") | .spec.template.spec.containers[0].env[] | select(.name == "MODULO_INBOX_REVIEWER_SUBJECT") | .value) = "u1"
    | (select(.kind == "Cluster") | .spec) |= (del(.plugins, .postgresql.synchronous) | .instances = 1 | .storage.size = "1Gi")
    | (select(.kind == "PersistentVolumeClaim") | .spec.resources.requests.storage) = "1Gi"'
}
python3 tests/edge/tokens.py "$work"
kubectl create namespace authelia >/dev/null
kubectl -n authelia create secret generic stub-tokens --from-file="$work/jwks.json" --from-file="$work/tokens.json" >/dev/null
kubectl -n authelia create configmap stub --from-file=tests/edge/stub/idp.py >/dev/null
kubectl -n authelia apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: stub-idp, labels: {app: stub-idp}}
spec:
  containers:
  - name: idp
    image: oikos.test/techne:ci
    command: [python, /stub/idp.py]
    volumeMounts: [{name: tokens, mountPath: /tokens}, {name: stub, mountPath: /stub}]
  volumes: [{name: tokens, secret: {secretName: stub-tokens}}, {name: stub, configMap: {name: stub}}]
---
apiVersion: v1
kind: Service
metadata: {name: authelia}
spec: {selector: {app: stub-idp}, ports: [{port: 8080}]}
YAML
scripted_model_files tests/lib/tracing_probe.py
kubectl create namespace noesis --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n noesis create configmap test-document --from-file=tests/lib/noesis_document.py >/dev/null
deploy praxis; deploy noesis with_document; deploy techne one_worker
wait "$build2"
deploy modulo backend_only
kubectl -n praxis rollout status statefulset/praxis --timeout=240s
kubectl -n techne rollout status statefulset/techne-worker --timeout=240s
kubectl -n noesis rollout status deployment/noesis --timeout=400s
kubectl -n modulo wait cluster/modulo-db --for=condition=Ready --timeout=300s
kubectl -n modulo rollout status deployment/modulo-backend --timeout=400s
ok "Modulo, Praxis, Techne and Noesis run"

kubectl -n modulo port-forward svc/modulo-backend 8080:8080 >/dev/null 2>&1 &
kubectl -n observability port-forward svc/tempo 3200:3200 >/dev/null 2>&1 &
user=$(jq -r .editor "$work/tokens.json")
modulo() { curl -s --max-time 60 -H "Authorization: Bearer $user" "$@"; }
submit() { # traceparent [curl arguments]: prints the process id
  local parent=$1; shift
  modulo -H "traceparent: $parent" -H "Idempotency-Key: $(token)" -H 'Content-Type: application/json' "$@" http://localhost:8080/api/praxis/processes --data '{
    "objective": "private-marker", "executor": "harness", "inputs": {"argv": ["sh", "-c", "echo private-marker > result.txt"]},
    "context": [{"context_id": "background", "provider": "noesis", "request": {"query": "private-marker", "filters": [["domain", "news"]], "max_results": 3}}]}' | jq -r '.process_id // .'
}
# shellcheck disable=SC2329 # called by eventually
completed() { [[ $(modulo "http://localhost:8080/api/praxis/processes/$1" | jq -r .state) == completed ]]; }
# shellcheck disable=SC2329
reachable() { [[ $(modulo -o /dev/null -w '%{http_code}' http://localhost:8080/api/praxis/processes) == 200 ]]; }
eventually "the user is signed in at Modulo" 60 reachable
trace_id=$(openssl rand -hex 16) caller=$(openssl rand -hex 8)
process=$(submit "00-$trace_id-$caller-01")
echo "process $process, trace $trace_id"
eventually "the task runs on the worker and is verified" 120 completed "$process" || modulo "http://localhost:8080/api/praxis/processes/$process"
check() { # label, arguments of trace_check.py
  local label=$1 out; shift
  if out=$(python3 tests/lib/trace_check.py "$@" 2>&1); then echo "$out"; ok "$label"; else echo "$out"; bad "$label"; fi
}
check "the request of a user is one tree through all four services" request "$trace_id" "$caller"

worker_trace=$(openssl rand -hex 16)
expect "Techne's bridge asks Noesis over MCP" answered \
  "$(kubectl -n techne exec techne-worker-0 -c worker -- env TRACEPARENT="00-$worker_trace-$caller-01" python /model/tracing_probe.py 2>&1 | tail -1)"
check "an MCP call from Techne continues its trace in Noesis" mcp "$worker_trace" "$caller"

given=$(modulo -o /dev/null -w '%header{x-trace-id}' -H "traceparent: 00-$trace_id-$caller-01-and-more" http://localhost:8080/api/praxis/processes)
if [[ $given =~ ^[0-9a-f]{32}$ && $given != "$trace_id" ]]; then ok "an invalid header starts a new trace"; else bad "an invalid header gave the trace '$given'"; fi

echo "--- alerts in the reviewer inbox"
# Alertmanager as Argo CD would install it, without vmalert. That a failed restore fires this alert is what
# `restore` proves; here the same alert has to become a card, through the real network policies.
app=victoria-metrics-alert yq 'select(.metadata.name == strenv(app))' infrastructure/60-observability-dr/applications.yaml > "$work/alert.yaml"
yq .spec.source.helm.valuesObject "$work/alert.yaml" > "$work/alert.values.yaml"
helm template victoria-metrics-alert "$(yq .spec.source.chart "$work/alert.yaml")" --repo "$(yq .spec.source.repoURL "$work/alert.yaml")" \
  --version "$(yq .spec.source.targetRevision "$work/alert.yaml")" --namespace observability -f "$work/alert.values.yaml" |
  yq 'select((.metadata.name | test("^alertmanager")) or .kind == "ServiceAccount")' | kubectl -n observability apply -f - >/dev/null
kubectl -n observability rollout status deployment/alertmanager --timeout=180s || { state_of observability; exit 1; }
kubectl -n observability port-forward svc/alertmanager 9093:9093 >/dev/null 2>&1 &
restore_alert() { # when it ends
  yq -o json '.. | select(has("alert")) | select(.alert == "OikosDrVerificationFailed")' infrastructure/60-observability-dr/dr-verify/alerts.yml |
    jq --arg end "$1" '[{labels: (.labels + {alertname: .alert}), annotations, endsAt: $end}]' |
    curl -sf --max-time 10 -H 'Content-Type: application/json' --data @- http://localhost:9093/api/v2/alerts
}
cards() { modulo "http://localhost:8080/api/inbox/cards?state=$1" | jq -r '[.cards[] | select(.source == "alertmanager") | .kind + " " + .title] | join(", ")'; }
# shellcheck disable=SC2329 # called by eventually
inbox_has() { [[ $(cards "$1") == "operational_alert critical: A backup could not be restored" ]]; }
expect "no alert, no card" "" "$(cards OPEN)"
eventually "the restore alert fires" 60 restore_alert "$(date -u -d '+1 hour' +%FT%TZ)"
eventually "a failed restore is a card in the reviewer inbox" 60 inbox_has OPEN || cards OPEN
restore_alert "$(date -u +%FT%TZ)" || bad "the alert did not end"
eventually "the card goes when the alert does" 60 inbox_has WITHDRAWN || cards WITHDRAWN

# Without a collector everything goes on.
restarts() { kubectl get pods -A -o json | jq '[.items[] | select(.metadata.namespace | test("^(modulo|praxis|techne|noesis)$")) | .status.containerStatuses[]?.restartCount] | add'; }
before=$(restarts)
kubectl -n observability scale statefulset/alloy --replicas=0 >/dev/null
kubectl -n observability wait pod/alloy-0 --for=delete --timeout=120s >/dev/null
began=$SECONDS
process=$(submit "00-$(openssl rand -hex 16)-$caller-01")
if eventually "a task completes while the collector is down" 60 completed "$process"; then echo "     after $((SECONDS - began)) s"; fi
expect "and no application restarted" "$before" "$(restarts)"
((fail == 0)) || diagnose modulo praxis techne noesis
finish
