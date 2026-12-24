#!/usr/bin/env bash
# The published images of Morphe and Logos behind their real manifests and network policies: both do their
# work without any way out. The images are private, so this needs a login to ghcr.io that may read them; CI
# has one. It prints verdicts, never what is in the images.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
published() { # app: its image by the digest that production uses, under the name `deploy` puts in
  local ref; ref=$(kustomize build "apps/$1" | grep -oE "ghcr\.io/krasforge/$1@sha256:[0-9a-f]{64}" | head -1)
  docker pull --quiet "$ref" >/dev/null || { echo "cannot read $ref"; return 1; }
  docker tag "$ref" "oikos.test/$1:ci"
}
published morphe & pull1=$!
published logos & pull2=$!
wait "$pull1"; wait "$pull2"

seccomp_and_no_cni "$work/kind.yaml"
start_kind app-engines "$work/kind.yaml" || true   # nodes only become ready with Cilium
allow_user_namespaces
# No logs of the containers here: a stack trace would show private code.
trap 'state_of morphe; state_of logos' ERR
kind load docker-image oikos.test/morphe:ci oikos.test/logos:ci --name "$cluster" >/dev/null 2>&1 & load=$!

# Fabrication files as a person makes them: written by Morphe, signed in a run of its own.
mkdir -p "$work"/{fab,key}; chmod 777 "$work/fab"
openssl genpkey -algorithm ed25519 -out "$work/key/receipt.pem" 2>/dev/null
chmod 755 "$work" "$work/key"; chmod 644 "$work/key/receipt.pem"
offline() { docker run --rm --network none --read-only --tmpfs /tmp:size=1g --cap-drop ALL -v "$work/fab:/out" "$@"; }
fabricate() {
  offline oikos.test/morphe:ci morphe export-fab /opt/morphe-examples/reference-node --output /out/node
  offline -v "$work/key:/key:ro" oikos.test/morphe:ci sh -ec \
    'cp /key/receipt.pem /tmp/; chmod 600 /tmp/receipt.pem; morphe sign-receipt /out/node --key /tmp/receipt.pem; chmod -R a+rX /out/node'
}
fabricate >"$work/fab.log" 2>&1 & fab=$!
install_cilium
platform
wait "$load"
wait "$fab" || { tail -5 "$work/fab.log"; exit 1; }

token() { openssl rand -hex 24; }
morphe_techne=$(token) morphe_praxis=$(token) logos_techne=$(token) logos_praxis=$(token)
bao_put apis/morphe "$(jq -n --arg t "$morphe_techne" --arg p "$morphe_praxis" --arg k "$(openssl pkey -in "$work/key/receipt.pem" -pubout)" \
  '{MORPHE_MCP_TOKEN_TECHNE: $t, MORPHE_TOKEN_PRAXIS: $p, RECEIPT_PUBLIC_KEY: $k}')"
bao_put apis/logos "{\"LOGOS_MCP_TOKEN_TECHNE\": \"$logos_techne\", \"LOGOS_MCP_TOKEN_PRAXIS\": \"$logos_praxis\"}"
bao_put apis/praxis "{\"PRAXIS_MONITORING_TOKEN\": \"$(token)\"}"
bao_put infra/oikos/ghcr-pull '{"username": "nobody", "token": "not-a-token"}'
bao_apply
# Scaling with Praxis' queue is proven by app-techne; without KEDA a Deployment has one pod.
# shellcheck disable=SC2329 # deploy calls it
no_keda() { yq 'select(.kind != "ScaledObject" and .kind != "TriggerAuthentication")'; }
deploy morphe no_keda
deploy logos no_keda
kubectl -n morphe rollout status deployment/morphe --timeout=300s
kubectl -n logos rollout status deployment/logos --timeout=300s
ok "Morphe and Logos are ready; Logos' health covers every solver"

client_namespace praxis
kubectl -n praxis create configmap call --from-file=tests/lib/mcp_call.py >/dev/null
call_pod praxis logos
ask() { # engine:port, token, tool or path, JSON or file
  kubectl -n praxis exec client -- env TOKEN="$2" CERT="${CERT:-}" python /call/mcp_call.py "${1%%:*}.${1%%:*}.svc:${1##*:}" "$3" "$4"
}
morphe() { ask morphe:8250 "$morphe_techne" "$@"; }
logos() { ask logos:8300 "$logos_techne" "$@"; }
status() { jq -r '.status // .error' <<<"$1" 2>/dev/null || echo "$1"; }

# Morphe
node='{"project": "reference-node"}'
built=$(morphe build_parametric_cad '{"project": "reference-node", "changes": {"base": {"wall": 2.4}}}')
expect "Morphe builds the parts of its reference project" PASS "$(status "$built")"
candidate=$(jq -c '{project: "reference-node", candidate: .candidate}' <<<"$built")
expect "KiCad's checks pass" PASS "$(status "$(morphe run_eda_checks "$node")")"
expect "no part collides with another in the new candidate" PASS "$(status "$(morphe check_assembly_interference "$candidate")")"
question() { python3 tests/lib/morphe_request.py "$work/fab/node" | kubectl -n praxis exec -i client -- sh -c 'cat > /tmp/question.json'; }
verdict() { ask morphe:8250 "${1:-$morphe_praxis}" /v1/validate /tmp/question.json; }
question
expect "Praxis asks about signed fabrication files" "pass morphe.receipt_verified" "$(verdict | jq -r '.status + " " + .reason')"
expect "a worker may not ask that" 403 "$(verdict "$morphe_techne")"
sudo=(); [[ -w $work/fab/node ]] || sudo=(sudo)
# The receipt promises the files below fab/, so one of them has to change.
changed=$(find "$work/fab/node/fab" -type f ! -name manifest.json | sort | head -1)
[[ $changed ]] || { echo "no fabrication files"; exit 1; }
echo " " | "${sudo[@]}" tee -a "$changed" >/dev/null
question
expect "one byte more in a file" "fail morphe.receipt_refused" "$(verdict | jq -r '.status + " " + .reason')"
"${sudo[@]}" rm -rf "$work/fab/node"

# Logos: one question for each solver, and false statements next to the true ones
sum='(declare-const x Int)(declare-const violation Bool)(assert (> x 0))(assert (= violation (= (* x x) %s)))'
smt() { # shellcheck disable=SC2059 # the format is above
  jq -nc --arg s "$(printf "$sum" "$1")" '{smt2: $s}'; }
tla() { jq -nc --arg p "$1" --arg b "$2" '{module: "S", backend: $b, cfg: "INIT Init\nNEXT Next\nINVARIANT P",
  tla: ("---- MODULE S ----\nEXTENDS Integers\nVARIABLE\n  \\* @type: Int;\n  x\nInit == x = 0\nNext == x\u0027 = 1 - x\nP == x < " + $p + "\n====")}'; }
expect "Z3 proves" PROVEN_UNBOUNDED "$(status "$(logos run_z3_check "$(smt 2)")")"
expect "Z3 refutes" REFUTED "$(status "$(logos run_z3_check "$(smt 49)")")"
expect "TLC checks" VERIFIED_BOUNDED "$(status "$(logos run_model_check "$(tla 2 tlc)")")"
expect "TLC refutes" REFUTED "$(status "$(logos run_model_check "$(tla 1 tlc)")")"
expect "Apalache checks" VERIFIED_BOUNDED "$(status "$(logos run_model_check "$(tla 2 apalache)")")"
expect "Lean proves" PROVEN_UNBOUNDED "$(status "$(logos run_lean_proof '{"main": "M", "modules": {"M": "theorem x : 1 = 1 := rfl"}}')")"
expect "Lean refuses sorry" UNPROVEN_AXIOM "$(logos run_lean_proof '{"main": "M", "modules": {"M": "theorem x : 1 = 2 := sorry"}}' | jq -r .error.code)"
expect "Soufflé and Clingo derive the same" VERIFIED_BOUNDED "$(status "$(logos verify_datalog_equivalence '{"check": {"contract": "logos.datalog-check-v1",
  "name": "reachability", "rules": "reach(A, B) :- edge(A, B).\nreach(A, C) :- edge(A, B), reach(B, C).\n", "facts": {"edge": [["a", "b"], ["b", "c"]]},
  "outputs": ["reach"], "expected": {"reach": [["a", "b"], ["b", "c"], ["a", "c"]]}}}')")"
expect "its solvers run in Bubblewrap" bwrap "$(kubectl -n logos exec deployment/logos -- python -c 'from logos.runners import process; print(process.sandbox())')"

# Who may ask
expect "Logos without a client certificate" refused "$(CERT=none logos run_z3_check "$(smt 2)")"
expect "Logos with a foreign token" 401 "$(ask logos:8300 "$(token)" run_z3_check "$(smt 2)")"
expect "Morphe with a foreign token" 401 "$(ask morphe:8250 "$(token)" run_eda_checks "$node")"

# No way out
dns=$(kubectl -n kube-system get service kube-dns -o jsonpath='{.spec.clusterIP}')
client=$(kubectl -n praxis get pod client -o jsonpath='{.status.podIP}')
reach() { kubectl -n "$1" exec "deployment/$1" -- python -c "
import socket
s = socket.socket(); s.settimeout(6)
try: s.connect(('$2', $3)); print('connected')
except TimeoutError: print('dropped')
except OSError as e: print(e)"; }
for app in morphe logos; do
  expect "$app cannot reach the internet" dropped "$(reach $app 1.1.1.1 443)"
  expect "$app cannot reach DNS" dropped "$(reach $app "$dns" 53)"
  expect "$app cannot reach its caller" dropped "$(reach $app "$client" 8443)"
done
((fail == 0)) || { state_of morphe; state_of logos; }
finish
