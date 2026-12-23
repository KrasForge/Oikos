#!/usr/bin/env bash
# The real Chora, Praxis host and Techne worker under the real network policies: Chora starts with the work,
# a worker's tools measure and simulate a layout, Praxis lets only an approved layout pass, and the state
# hashes and pictures are the same as on every other machine.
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
lobby=$work/Chora/examples/lobby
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
smaller() { yq '(select(.kind == "Deployment") | .spec.template.spec.containers[0].resources) = {"requests": {"cpu": "200m", "memory": "512Mi"}, "limits": {"memory": "4Gi"}}'; }
deploy chora smaller

client_namespace modulo
kubectl -n modulo create configmap call --from-file=tests/lib/praxis_call.py
call_pod modulo praxis
submit() { # shell command [contract]
  # shellcheck disable=SC2016 # the pod's shell expands them
  kubectl -n modulo exec -i client -- sh -c 'python /call/praxis_call.py POST /v1/processes --token "$0" --user alice --data "$(cat)"' "$modulo" \
    < <(jq -nc --arg c "$1" --argjson k "${2:-"{\"required_outputs\": [\"result.txt\"]}"}" \
      '{objective: "check a layout", executor: "harness", inputs: {argv: ["sh", "-c", $c]}, contract: $k}') | sed 's/^202 //' | jq -r .process_id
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
tar cf - -C "$lobby/.." lobby | in_chora tar xf - -C /work --no-same-owner

layouts() { kubectl -n techne exec -i "$worker" -c worker -- python - "$@" < tests/lib/chora_layouts.py 2>"$work/layouts.err" | tail -1; }
expect "without a grant for the simulation: refused" capability_not_granted "$(layouts import_scene)"
layouts import_scene simulate_scenario render_snapshot > "$work/layouts.json"
got() { jq -c "$1" "$work/layouts.json"; }
expect "the blocked exit fails width and evacuation" '["min_clearance","max_evacuation"]' "$(got .blocked.failed)" || cat "$work/layouts.err"
expect "the moved crate is approved" '[true,[]]' "$(got '[.moved.approved, .moved.failed]')"
expect "both receipts are signed" '[true,true]' "$(got '[.blocked.signed, .moved.signed]')"
for name in blocked moved; do
  expect "$name: the pictures of every other machine" "$(awk -v n="$name-" 'index($2, n) == 1 {print $1}' "$lobby/expected.sha256" | sort | xargs)" \
    "$(got ".$name.pictures[]" | tr -d '"' | xargs)"
  expect "$name: the state hashes of every other machine" "$(jq -Sc ".$name" "$lobby/expected-simulation.json")" \
    "$(in_chora cat "/work/.chora/runs/$(got ".$name.run" | tr -d '"')/receipt.json" | jq -Sc .simulation)"
done
expect "render_snapshot draws the plan of every other machine" '"5827d4097d802830c36e24e425b6dac4a3e346980fcbfe6861c64d61055c5167"' "$(got .snapshot)"

# Praxis: a change holds the layout, the scenario and Chora's run. The worker only unpacks what a run left.
judged() { # run of the receipt, run whose layout is under review
  local archive
  archive=$(in_chora sh -c "cd /work/.chora/runs && mkdir -p /tmp/c && rm -rf /tmp/c/* && cp -r $1 /tmp/c/run \
    && cp $2/scene/scene.json /tmp/c/scene.json && cp $2/scenario.json /tmp/c/scenario.json && tar czf - -C /tmp/c ." | base64 -w0)
  submit "echo $archive | base64 -d | tar xzf -" '{"required_outputs": ["run/receipt.json"], "validators": [{"check_id": "layout",
    "validator": "chora", "parameters": {"scene": "scene.json", "scenario": "scenario.json", "run": "run"}}]}'
}
blocked=$(got .blocked.run | tr -d '"') moved=$(got .moved.run | tr -d '"')
good=$(judged "$moved" "$moved") bad=$(judged "$blocked" "$blocked") borrowed=$(judged "$moved" "$blocked")
eventually "an approved layout completes its process" 300 state_is "$good" completed
eventually "a layout that is not approved fails it" 300 state_is "$bad" failed
eventually "an approved receipt of another layout fails it" 300 state_is "$borrowed" failed
kept=$(in_chora sh -c 'cat /work/.praxis/quarantine/*/reason.json')
if [[ $kept == *min_clearance* && $kept == *receipt.other_layout* ]]; then ok "both are in quarantine with the reason"; else bad "quarantine: $kept"; fi
heatmap=$(in_chora sh -c 'ls /work/.praxis/quarantine/*/renders')
expect "with the heatmap of the narrow exit" 1 "$(grep -c "$(awk '$2 == "blocked-heatmap.png" {print $1}' "$lobby/expected.sha256")" <<<"$heatmap")"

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
