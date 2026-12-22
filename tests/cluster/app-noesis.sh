#!/usr/bin/env bash
# The real Noesis with its real manifests: three clients query it over MCP while it ingests, areas from
# noesis-packs, access only with certificate and token, and the watch outbox arrives in NATS.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
start_kind app-noesis
trap 'diagnose noesis' ERR

# shellcheck disable=SC2154 # refs.sh
build_image noesis Noesis "$noesis_ref" --build-arg "packs_ref=$noesis_packs_ref" & build=$!
platform
install nats
wait "$build"

token() { openssl rand -hex 24; }
praxis=$(token) techne=$(token) modulo=$(token) api=nn_$(token) modulo_api=nn_$(token)
bao_put apis/noesis "$(jq -n --arg p "$praxis" --arg t "$techne" --arg m "$modulo" --arg a "$api" --arg k "$modulo_api" --arg j "$(token)" --arg s "$(token)" \
  '{NOESIS_JWT_SECRET: $j, NOESIS_API_KEY_SALT: $s, NOESIS_MCP_TOKEN_PRAXIS: $p, NOESIS_MCP_TOKEN_TECHNE: $t, NOESIS_MCP_TOKEN_MODULO: $m, PRAXIS_NOESIS_TOKEN: $a, MODULO_NOESIS_TOKEN: $k}')"
bao_apply

# For the test: a watch event that waits in the outbox when Noesis starts, a caller that may write, and less memory than the models need.
kubectl create namespace noesis --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n noesis create configmap test-event --from-file=tests/lib/noesis_event.py
# shellcheck disable=SC2329 # deploy calls it
noesis_patch() {
  yq '(select(.kind == "Deployment") | .spec.template.spec) |= (
      .volumes += [{"name": "event", "configMap": {"name": "test-event"}}]
      | .containers[0].resources = {"requests": {"cpu": "100m", "memory": "1Gi"}}
      | .initContainers += [{"name": "event", "image": "oikos.test/noesis:ci", "command": ["python", "/event/noesis_event.py"],
          "env": .containers[0].env, "securityContext": .containers[0].securityContext,
          "volumeMounts": [{"name": "event", "mountPath": "/event"}, {"name": "data", "mountPath": "/data"}, {"name": "tmp", "mountPath": "/tmp"}]}])
    | (select(.kind == "ConfigMap") | .data."mcp-tokens.json") |= sub("^{", "{\"" + strenv(writer) + "\": {\"client_id\": \"test-writer\", \"scopes\": [\"knowledge:source-identity:read\", \"knowledge:source-identity:write\", \"namespace:load:read\", \"namespace:load:write\", \"operator\"]},")
    | (select(.kind == "PersistentVolumeClaim") | .spec.resources.requests.storage) = "1Gi"'
}
writer=$(token); export writer
deploy noesis noesis_patch
kubectl -n noesis rollout status deployment/noesis --timeout=400s
ok "Noesis serves API and MCP from one process"

for ns in praxis techne modulo; do
  client_namespace "$ns"
  kubectl -n "$ns" create configmap call --from-file=tests/lib/noesis_client.py --from-file=tests/lib/nats_read.py >/dev/null
  call_pod "$ns" noesis
done
client() { local ns=$1 token=$2; shift 2; kubectl -n "$ns" exec client -- env TOKEN="$token" ${cert:+CERT=$cert} python /call/noesis_client.py "$@"; }

expect "MCP without a client certificate" refused "$(cert=none client praxis "$praxis" status POST /mcp)"
expect "MCP without a token" 401 "$(client praxis "" status POST /mcp)"
expect "MCP with a wrong token" 401 "$(client praxis "$(token)" status POST /mcp)"
expect "ingest with a wrong API key" 401 "$(client praxis "nn_$(token)" status POST /documents/ingest)"

# The route and key of Praxis' context provider (praxis/knowledge/noesis.py).
expect "Praxis reads a domain with its API key" 200 "$(client praxis "$api" status GET '/api/v1/kb/news/search?q=harbour&limit=5')"
expect "a wrong key reads nothing" 401 "$(client praxis "nn_$(token)" status GET '/api/v1/kb/news/search?q=harbour&limit=5')"
# Every route needs credentials, also on the port without TLS that Modulo uses.
expect "no key, no documents" 401 "$(client praxis "" status GET /documents)"
expect "no key, no deletion" 401 "$(client praxis "" status DELETE /documents/d1)"
expect "a key does not delete" 403 "$(client praxis "$api" status DELETE /documents/d1)"
expect "Modulo reads with its own key" 200 "$(client modulo "$modulo_api" status GET '/api/v1/kb/news/search?q=harbour&limit=5')"
expect "Modulo's key does not write" 403 "$(client modulo "$modulo_api" ingest)"

tools=$(client techne "$techne" tools)
for tool in query_knowledge list_election_contests list_vulnerability_components; do
  if grep -qx "$tool" <<<"$tools"; then ok "tool $tool is offered"; else bad "tool $tool is missing"; fi
done
if grep -qx list_weather_station_matches <<<"$tools"; then bad "an area that is off offers tools"; else ok "areas that are off offer nothing"; fi

echo "--- three clients query for 60 seconds while documents are written"
client praxis "$api" write 60 > "$work/write" & w=$!
client praxis "$writer" register 60 > "$work/register" & r=$!
sleep 2
client praxis "$praxis" read 60 > "$work/praxis" & a=$!
client techne "$techne" read 60 > "$work/techne" & b=$!
client modulo "$modulo" read 60 > "$work/modulo" & c=$!
wait "$w"; wait "$r"; wait "$a"; wait "$b"; wait "$c"
for who in write register praxis techne modulo; do
  cat "$work/$who"
  if jq -e '.errors == 0 and .done >= 10 and .found' "$work/$who" >/dev/null; then ok "$who: $(jq .done "$work/$who") requests, no error"; else bad "$who"; fi
done
log=$(kubectl -n noesis logs deployment/noesis -c noesis)
if grep -iE 'could not set lock|different configuration|conflict on' <<<"$log"; then bad "the server log has DuckDB conflicts"; else ok "no lock error in the server log"; fi

# As Alloy does it: address, path and parameter from the pod's annotations, more often than anonymous callers may.
mapfile -t target < <(kubectl -n noesis get pod -l app=noesis -o json \
  | jq -r '.items[0] | .status.podIP, (.metadata.annotations | .["prometheus.io/port"], .["prometheus.io/path"], .["prometheus.io/param_fmt"])')
scraped=$(kubectl -n modulo exec client -- python -c "
import httpx, sys
ip, port, path, fmt = sys.argv[1:]
answers = [httpx.get(f'http://{ip}:{port}{path}', params={'fmt': fmt}, timeout=20) for _ in range(90)]
print(sorted({a.status_code for a in answers}), '# TYPE ' in answers[-1].text)
" "${target[@]}")
expect "Alloy's scrape works 90 times in a row" "[200] True" "$scraped"

messages=$(kubectl -n modulo exec client -- python /call/nats_read.py NOESIS_WATCHES)
echo "$messages" | cut -c1-300
if [[ $(wc -l <<<"$messages") == 1 && $messages == "noesis.watches.changed "* && $messages == *doc-1* ]]; then ok "the watch event is in the NATS stream, once"; else bad "the watch event in NATS"; fi
((fail == 0)) || diagnose noesis
finish
