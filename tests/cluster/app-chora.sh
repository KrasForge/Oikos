#!/usr/bin/env bash
# The real Chora, Praxis host and Techne worker under the real network policies: Chora starts with the work,
# a worker's tools sweep a model and tune a worker pool within 1.5 GB, Praxis lets only a pool pass that cannot
# run out of memory, and the results have the same bits as on every other machine.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
seccomp_and_no_cni "$work/kind.yaml"
start_kind app-chora "$work/kind.yaml" || true   # nodes only become ready with Cilium
allow_user_namespaces
trap 'diagnose praxis techne chora' ERR

build_image praxis Praxis "$praxis_ref" & build1=$!
build_image techne Techne "$techne_ref" & build2=$!
# Chora's own Dockerfile: it pins the software renderer.
{ docker build --quiet -t oikos.test/chora:ci -f deploy/Dockerfile "https://github.com/KrasForge/Chora.git#$chora_ref" >/dev/null \
  && kind load docker-image oikos.test/chora:ci --name "$cluster" >/dev/null 2>&1 && echo "built chora ${chora_ref:0:8}"; } & build3=$!
git init -q "$work/Chora" && git -C "$work/Chora" fetch -q --depth 1 https://github.com/KrasForge/Chora.git "$chora_ref"
git -C "$work/Chora" checkout -q FETCH_HEAD
install_cilium
platform
install keda
wait "$build1"; wait "$build2"; wait "$build3"

token() { openssl rand -hex 24; }
modulo=$(token)
docker run --rm --network none --user "$(id -u)" -v "$work:/keys" -w /keys oikos.test/chora:ci keygen chora.pem > "$work/trusted.json"
bao_put apis/praxis "$(jq -n --arg m "$modulo" --arg n "$(token)" --arg o "$(token)" --arg r "$(token)" --arg k "$(token)" \
  '{PRAXIS_MODULO_TOKEN: $m, PRAXIS_OPS_TOKEN: $o, PRAXIS_MONITORING_TOKEN: $n, PRAXIS_HARNESS_REGISTRY_TOKEN: $r, PRAXIS_HARNESS_KERNEL_TOKEN: $k}')"
bao_put apis/anthropic '{"ANTHROPIC_API_KEY": "not-a-key"}'
bao_put apis/noesis "{\"NOESIS_MCP_TOKEN_TECHNE\": \"$(token)\", \"PRAXIS_NOESIS_TOKEN\": \"nn_$(token)\", \"MODULO_NOESIS_TOKEN\": \"nn_$(token)\"}"
bao_put apis/laplace "{\"LAPLACE_MCP_TOKEN\": \"$(token)\"}"
bao_put apis/metron "{\"METRON_MCP_TOKEN_TECHNE\": \"$(token)\"}"
bao_put apis/logos "{\"LOGOS_MCP_TOKEN_TECHNE\": \"$(token)\", \"LOGOS_MCP_TOKEN_PRAXIS\": \"$(token)\"}"
bao_put apis/morphe "{\"MORPHE_MCP_TOKEN_TECHNE\": \"$(token)\", \"MORPHE_TOKEN_PRAXIS\": \"$(token)\"}"
bao_put apis/chora "$(jq -n --arg t "$(token)" --arg p "$(token)" --rawfile k "$work/chora.pem" --arg j "$(jq -c . "$work/trusted.json")" \
  '{CHORA_MCP_TOKEN_TECHNE: $t, CHORA_TOKEN_PRAXIS: $p, RECEIPT_PRIVATE_KEY: $k, TRUSTED_KEYS: $j}')"
bao_apply
deploy praxis
kubectl -n praxis rollout status statefulset/praxis --timeout=240s
scripted_model_files
deploy techne scripted_worker
# shellcheck disable=SC2329 # deploy calls it
smaller() { yq '(select(.kind == "Deployment") | .spec.template.spec.containers[0].resources) = {"requests": {"cpu": "200m", "memory": "512Mi"}, "limits": {"memory": "1536Mi"}}'; }
deploy chora smaller

client_namespace modulo
kubectl -n modulo create configmap call --from-file=tests/lib/praxis_call.py
call_pod modulo praxis
submit() { # shell command [contract]
  # shellcheck disable=SC2016 # the pod's shell expands them
  kubectl -n modulo exec -i client -- sh -c 'python /call/praxis_call.py POST /v1/processes --token "$0" --user alice --data "$(cat)"' "$modulo" \
    < <(jq -nc --arg c "$1" --argjson k "${2:-"{\"required_outputs\": [\"result.txt\"]}"}" \
      '{objective: "check a pool", executor: "harness", inputs: {argv: ["sh", "-c", $c]}, contract: $k}') | sed 's/^202 //' | jq -r .process_id
}
# shellcheck disable=SC2329 # called by state_is
view() { kubectl -n modulo exec client -- python /call/praxis_call.py GET "/v1/processes/$1" --token "$modulo" --user alice | sed 's/^200 //'; }
# shellcheck disable=SC2329 # called by eventually
state_is() { [[ $(view "$1" | jq -r .state) == "$2" ]]; }
# shellcheck disable=SC2329
chora_runs() { [[ $(kubectl -n chora get deployment chora -o jsonpath='{.status.readyReplicas}') == 1 ]]; }
# shellcheck disable=SC2329
no_chora() { [[ -z $(kubectl -n chora get pods -l app=chora -o name) ]]; }

eventually "the ScaledObject reads Praxis" 180 kubectl -n chora wait scaledobject/chora --for=condition=Ready --timeout=1s
eventually "no work, no Chora" 240 no_chora
a=$(submit 'sleep 240; echo a > result.txt')
eventually "KEDA starts Chora with the work" 240 chora_runs
eventually "a worker runs the process" 180 state_is "$a" running
worker=$(kubectl -n techne get pods -l app=techne-worker --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
in_chora() { kubectl -n chora exec -i deployment/chora -- "$@"; }
tar cf - -C "$work/Chora" examples -C "$root/apps/metron" --transform 's/^workers.json$/metron.json/' workers.json \
  | in_chora tar xf - -C /work --no-same-owner

missions() { kubectl -n techne exec -i "$worker" -c worker -- python - "$@" < tests/lib/chora_missions.py 2>"$work/missions.err" | tail -1; }
expect "without a grant for the sweep: refused" capability_not_granted "$(missions validate_model)"
missions validate_model run_sweep rewind_inspect render_frame > "$work/missions.json"
got() { jq -r "$1" "$work/missions.json"; }
receipt_of() { in_chora cat "/work/.chora/runs/$(got ".$1.run" | sed 's#run://##')/receipt.json"; }
expect "a sweep of 10,000 runs finds the cascade" "true 10000 false true" "$(got '"\(.valid) \(.sweep.runs) \(.sweep.approved) \(.sweep.signed)"')" || cat "$work/missions.err"
expect "with the results of every other machine" "$(sed -n 's/^RESULTS = "\(.*\)"/\1/p' "$work/Chora/deploy/smoke.py")" "$(receipt_of sweep | jq -r .results_sha256)"
expect "and the state of every other machine" "$(sed -n 's/^STATE = "\(.*\)"/\1/p' "$work/Chora/deploy/smoke.py")" "$(receipt_of sweep | jq -r .finding.state_sha256)"
expect "the run goes back to the breach" BREACH "$(got .past)"
expect "a picture is drawn without a GPU" 89504e47 "$(in_chora sh -c "head -c 4 /work/.praxis/artifacts/$(got .image | sed 's#artifact://##') | od -An -tx1" | tr -d ' ')"
expect "a sweep that is too large is refused before it starts" limit.memory "$(got .huge)"
expect "Metron's two queries at a time fit in its memory" true "$(got .pool.approved)"
expect "four would not" "false no OOM cascade" "$(got '"\(.crowded.approved) \(.crowded.finding.where)"')"
expect "the failure leaves a card with the run" "workers $(receipt_of crowded | jq -r .finding.state_sha256)" \
  "$(in_chora cat "/work/$(got .crowded.card)/card.json" | jq -r '"\(.kind) \(.run.state_sha256)"')"

# workers.json has to say what the manifest says.
expect "workers.json has Metron's memory limit" "$(jq -r '"\(.memory_limit_mb / 1024)Gi"' apps/metron/workers.json)" \
  "$(kustomize build apps/metron | yq 'select(.kind == "Deployment" or .kind == "StatefulSet") | .spec.template.spec.containers[] | select(.command[1] == "serve") | .resources.limits.memory' | grep -v '^---')"

# Praxis: a change holds the pool and Chora's run. The worker only unpacks them.
judged() { # run of the receipt, workers in the pool under review
  local archive
  archive=$(in_chora sh -c "rm -rf /tmp/c && mkdir -p /tmp/c && cp -r /work/.chora/runs/$1 /tmp/c/run \
    && python -c \"import json; p = json.load(open('/work/metron.json')); p['workers'] = $2; json.dump(p, open('/tmp/c/workers.json', 'w'))\" \
    && tar czf - -C /tmp/c ." | base64 -w0)
  submit "echo $archive | base64 -d | tar xzf -" '{"required_outputs": ["run/receipt.json"], "validators": [{"check_id": "pool",
    "validator": "chora", "parameters": {"kind": "workers", "subject": "workers.json", "run": "run", "limits": {"oom_kills": 0, "retry_share": 0.5, "stall_seconds": 300}}}]}'
}
two=$(got .pool.run | sed 's#run://##') four=$(got .crowded.run | sed 's#run://##')
good=$(judged "$two" 2) bad=$(judged "$four" 4) borrowed=$(judged "$two" 4)
eventually "a pool that fits completes its process" 300 state_is "$good" completed
eventually "a pool that would run out of memory fails it" 300 state_is "$bad" failed
eventually "an approved receipt of another pool fails it" 300 state_is "$borrowed" failed
kept=$(in_chora sh -c 'cat /work/.praxis/quarantine/*/reason.json')
if [[ $kept == *"no OOM cascade"* && $kept == *receipt.other_subject* ]]; then ok "both are in quarantine with the reason"; else bad "quarantine: $kept"; fi

# No way out, and nobody else gets in.
reach() { kubectl -n "$1" exec "$2" -- python -c "
import socket
s = socket.socket(); s.settimeout(6)
try: s.connect(('$3', $4)); print('connected')
except TimeoutError: print('dropped')
except OSError as e: print(e)"; }
expect "Chora cannot reach the internet" dropped "$(reach chora deployment/chora 1.1.1.1 443)"
expect "Chora cannot reach Praxis" dropped "$(reach chora deployment/chora "$(kubectl -n praxis get pod praxis-0 -o jsonpath='{.status.podIP}')" 8443)"
expect "another namespace cannot reach Chora" dropped "$(reach modulo client "$(kubectl -n chora get pods -l app=chora -o jsonpath='{.items[0].status.podIP}')" 8200)"
((fail == 0)) || diagnose praxis techne chora
finish
