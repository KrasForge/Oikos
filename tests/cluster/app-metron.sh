#!/usr/bin/env bash
# The real Metron with its real manifests, against real Garage and NATS: a due asset is built, checked,
# copied and announced, once also when it is sent twice; bad data changes nothing; an outage of the storage
# loses nothing. Sensors on the real bucket and the real stream start one run for each change, and a source
# that changed its shape opens its circuit. `metron serve` answers over MCP, only with certificate and token.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
start_kind app-metron
trap 'diagnose metron garage' ERR

# shellcheck disable=SC2154 # refs.sh
build_image metron Metron "$metron_ref" & build=$!
platform
install nats
install nack
# The streams as committed, with the policy that says who reaches the broker.
yq 'select(.kind == "Stream" or .kind == "NetworkPolicy")' infrastructure/40-messaging-scaling/streams.yaml | kubectl apply -f - >/dev/null
kubectl -n nats wait stream --all --for=condition=Ready --timeout=120s >/dev/null
wait "$build"

# Garage alone, in memory; how it is deployed is proven elsewhere.
kubectl create namespace garage
kubectl -n garage create configmap garage --from-literal=garage.toml="$(cat <<TOML
metadata_dir = "/data/meta"
data_dir = "/data/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "$(openssl rand -hex 32)"
[s3_api]
s3_region = "us-east-1"
api_bind_addr = "[::]:3900"
TOML
)"
kubectl -n garage apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: garage, labels: {app: garage}}
spec:
  containers:
  - name: garage
    image: dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013
    env: [{name: GARAGE_CONFIG_FILE, value: /etc/garage/garage.toml}]
    volumeMounts: [{name: config, mountPath: /etc/garage}, {name: data, mountPath: /data}]
  volumes: [{name: config, configMap: {name: garage}}, {name: data, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: garage}
spec: {selector: {app: garage}, ports: [{port: 3900}]}
YAML
kubectl -n garage wait pod/garage --for=condition=Ready --timeout=120s
garage() { kubectl -n garage exec garage -- /garage "$@" 2>/dev/null; }
sleep 3
garage layout assign -z test -c 1G "$(garage node id -q | cut -d@ -f1)" >/dev/null
garage layout apply --version 1 >/dev/null
garage bucket create metron-lakehouse >/dev/null
key=$(garage key create metron)
id=$(awk '/Key ID/ {print $NF}' <<<"$key") secret=$(awk '/Secret key/ {print $NF}' <<<"$key")
garage bucket allow --read --write metron-lakehouse --key "$id" >/dev/null
bao_put infra/oikos/garage-metron "$(jq -n --arg a "$id" --arg s "$secret" '{access_key: $a, secret_key: $s}')"
bao_put infra/oikos/metron-receipts "$(jq -n --arg k "$(openssl rand -hex 32)" '{key: $k}')"
token() { openssl rand -hex 24; }
techne=$(token) builder=$(token); export builder
bao_put apis/metron "{\"METRON_MCP_TOKEN_TECHNE\": \"$techne\"}"
bao_apply

# The test's own assets instead of the public ones, one directory each below $work/assets.
kubectl create namespace metron --dry-run=client -o yaml | kubectl apply -f - >/dev/null
define() { # asset, its lines beside the usual ones
  mkdir -p "$work/assets/$1"
  cat > "$work/assets/$1/asset.toml" <<TOML
id = "$1"
title = "Test"
version = 1
key = ["id"]
source = { path = "data.csv", format = "csv" }
columns = [{ name = "id", type = "integer" }, { name = "amount", type = "number", required = true, unit = "EUR" }]
$2
TOML
}
data() { echo "$2" > "$work/assets/$1/data.csv"; }
publish_assets() {
  local file files=()
  for file in "$work"/assets/*/*; do files+=("--from-file=$(basename "$(dirname "$file")").$(basename "$file")=$file"); done
  kubectl -n metron create configmap test-assets --dry-run=client -o yaml "${files[@]}" | kubectl apply -f - >/dev/null
}
often='schedule = { every_minutes = 0.05 }'
define demo "$often"; define fragile "$often"
define dropped 'sensor = { kind = "s3", bucket = "metron-lakehouse", prefix = "incoming/", every_seconds = 1, burst_seconds = 1 }'
define told 'sensor = { kind = "nats", stream = "NOESIS_WATCHES", subject = "noesis.watches.prices", every_seconds = 1, burst_seconds = 1 }'
for name in demo fragile dropped told; do data $name $'id,amount\n1,5\n2,7'; done
publish_assets
kubectl -n metron create configmap test-big --from-file=tests/lib/metron_big.py >/dev/null
items=$(cd "$work/assets" && for f in */*; do echo "{\"key\": \"${f/\//.}\", \"path\": \"$f\"}"; done | jq -sc .)
export items
# The limits stay those of production; only the assets and the size of the disk differ.
# shellcheck disable=SC2329 # deploy calls it
metron_patch() {
  yq '(select(.kind == "Deployment") | .spec.template.spec) |= (
      .volumes += [{"name": "assets", "configMap": {"name": "test-assets", "items": env(items)}}, {"name": "big", "emptyDir": {}},
        {"name": "script", "configMap": {"name": "test-big"}}]
      | .containers[0].volumeMounts += [{"name": "assets", "mountPath": "/test-assets"}, {"name": "big", "mountPath": "/big"}]
      | (.containers[0].env[] | select(.name == "METRON_ASSETS") | .value) = "/test-assets/..data:/big"
      | (.containers[] | select(.name == "mcp")) |= (
          .volumeMounts += [{"name": "assets", "mountPath": "/test-assets"}, {"name": "big", "mountPath": "/big"}]
          | (.env[] | select(.name == "METRON_ASSETS") | .value) = "/test-assets/..data:/big")
      | .initContainers += [{"name": "big", "image": "oikos.test/metron:ci", "command": ["python", "/script/metron_big.py", "/big"],
          "securityContext": .initContainers[0].securityContext,
          "volumeMounts": [{"name": "big", "mountPath": "/big"}, {"name": "script", "mountPath": "/script"}]}])
    | (select(.metadata.name == "metron-clients") | .spec.target.template.data."mcp-tokens.json") |= sub("^\{", "{\"" + strenv(builder)
        + "\": {\"client_id\": \"test-builder\", \"scopes\": [\"metron:read\", \"metron:materialize:dropped\"]}, ")
    | (select(.kind == "PersistentVolumeClaim") | .spec.resources.requests.storage) = "5Gi"'
}
deploy metron metron_patch
follow() { # the log of the pod that runs now, kept in one file for all of them
  kubectl -n metron rollout status deployment/metron --timeout=400s
  kubectl -n metron logs -f deployment/metron -c metron >> "$work/metron.log" 2>/dev/null &
}
stop() { kubectl -n metron scale deployment/metron --replicas=0 >/dev/null; kubectl -n metron wait pod -l app=metron --for=delete --timeout=150s >/dev/null; }
start() { kubectl -n metron scale deployment/metron --replicas=1 >/dev/null; follow; }
follow
metron() { kubectl -n metron exec deployment/metron -c metron -- "$@"; }
runs() { grep -cE "Z $1: (published|unchanged)," "$work/metron.log" || true; }

check() { metron env AWS_REGION=us-east-1 python -c "$(cat tests/lib/metron_check.py)"; }
# shellcheck disable=SC2329
sees() { check | jq -e "$1" >/dev/null; }
eventually "a published table is in Garage, and NATS says where" 180 sees '.events == 1 and .rows == 2 and .sum == 12 and .announced == .current' || check

big=$(metron sh -c 'du -m /state/big/snapshots/*/data.parquet | cut -f1')
expect "3 million rows were built within the limits" 3000000 "$(metron metron list | awk '$1 == "big" {print $2}')"
echo "their snapshot has $big MB; most memory the process ever had: $(metron grep VmHWM /proc/1/status)"
expect "and nothing was killed" "oom_kill 0" "$(metron grep '^oom_kill ' /sys/fs/cgroup/memory.events)"

data demo $'id,amount\n1,5\n2,not a number\n3,8'; publish_assets
# shellcheck disable=SC2329
refused_build() { grep -q 'demo was not published' "$work/metron.log"; }
eventually "bad rows are refused by the contract" 180 refused_build
expect "and nothing changes for readers" '1 2' "$(check | jq -r '"\(.events) \(.rows)"')"

garage bucket deny --write metron-lakehouse --key "$id" >/dev/null
data demo $'id,amount\n1,5\n2,7\n3,8'; publish_assets
# shellcheck disable=SC2329
undelivered() { kubectl -n metron logs deployment/metron -c metron --tail=20 | grep >/dev/null 'not delivered'; }
eventually "without the bucket nothing is announced" 180 undelivered
expect "still one event" 1 "$(check | jq .events)"
stop; start
garage bucket allow --write metron-lakehouse --key "$id" >/dev/null
eventually "after the outage and a restart the new table arrives" 180 sees '.events == 2 and .rows == 3 and .sum == 20 and .announced == .current'

echo "--- repeated deliveries"
stream() { metron python -c "$(cat tests/lib/nats_read.py)" "$1"; }
ids=$(stream METRON_ASSET | awk '{print $2}' | sort)
expect "every event carries its own ID" "$(wc -l <<<"$ids")" "$(uniq <<<"$ids" | wc -l)"
before=$(check | jq -c .)
# As if Metron had died after the send and before it noted that.
metron rm /state/demo/delivered.json
# shellcheck disable=SC2329
sent_again() { metron test -f /state/demo/delivered.json && tail -30 "$work/metron.log" | grep -E 'demo: .*2 delivered'; }
eventually "Metron sends both events of demo again" 120 sent_again
expect "the stream takes neither twice" "$before" "$(check | jq -c .)"

echo "--- receipts and expiry"
current=$(metron metron path demo | xargs dirname | xargs basename)
if metron metron audit "$current" | tee "$work/audit" | grep 'signature: valid' && grep -qx approved "$work/audit"; then ok "the receipt is signed with the key from OpenBao"; else bad "audit"; cat "$work/audit"; fi
if kubectl -n metron logs deployment/metron -c expire | tee /dev/stderr | grep -q '^0 deleted'; then ok "expire ran and has nothing to delete yet"; else bad "expire did not run"; fi
# A table that is being built is passed over, so it may take a second try.
# shellcheck disable=SC2329
expired() { metron metron expire --days 0 --keep 1 --apply; [[ $(metron ls /state/demo/snapshots) == "$current" ]]; }
eventually "with a stricter rule only the current snapshot stays" 60 expired
if metron metron doctor; then ok "doctor finds nothing wrong after that"; else bad "doctor"; fi

echo "--- sensors"
put() { metron python -c '
import boto3, os, sys
from botocore.config import Config
boto3.client("s3", region_name="us-east-1", endpoint_url=os.environ["METRON_S3_ENDPOINT"], config=Config(s3={"addressing_style": "path"})).put_object(
    Bucket="metron-lakehouse", Key="incoming/" + sys.argv[1], Body=sys.argv[1].encode())' "$1"; }
tell() { metron python -c '
import asyncio, nats, sys
async def main():
    client = await nats.connect("nats://nats.nats.svc:4222")
    await client.jetstream().publish("noesis.watches.prices", b"new", headers={"Nats-Msg-Id": sys.argv[1]})
    await client.close()
asyncio.run(main())' "$1"; }
settled() { # the runs of both, once 45 seconds (three rounds of Metron) brought no more
  local was='' now
  now="$(runs dropped) $(runs told)"
  until [[ $was == "$now" ]]; do was=$now; sleep 45; now="$(runs dropped) $(runs told)"; done
  echo "$now"
}
more() { # label, additional runs of dropped and of told
  local now; now=$(settled)
  expect "$1" "$((seen_dropped + $2)) $((seen_told + $3))" "$now"
  read -r seen_dropped seen_told <<<"$now"
}
read -r seen_dropped seen_told <<<"$(settled)"
put a; more "a new object below the prefix is one run, for the asset that watches it" 1 0
tell a; more "a new message is one run, for the asset that watches it" 0 1
put a; tell a; more "the same object and a repeated message are none" 0 0
stop; start; more "a restart is none" 0 0
# What arrives while Metron is down; another pod delivers it.
kubectl -n metron run courier --image=oikos.test/metron:ci --restart=Never --overrides="$(kubectl -n metron get deployment metron -o json |
  jq -c '.spec.template.spec | {spec: {securityContext, containers: [.containers[0] | {name: "courier", image, command: ["sleep", "infinity"], env, envFrom, securityContext}]}}')" >/dev/null
kubectl -n metron wait pod/courier --for=condition=Ready --timeout=60s >/dev/null
stop
(metron() { kubectl -n metron exec courier -- "$@"; }; put b; tell b)
start; more "what came while Metron was down is one run each" 1 1

echo "--- MCP"
client_namespace techne
kubectl -n techne create configmap call --from-file=tests/lib/metron_mcp.py >/dev/null
call_pod techne metron
mcp() { local token=$1; shift; kubectl -n techne exec client -- env TOKEN="$token" ${cert:+CERT=$cert} python /call/metron_mcp.py "$@" 2>&1; }
for surface in metron orchestrator; do
  expect "$surface-mcp without a client certificate" refused "$(cert=none mcp "$techne" status $surface)"
  expect "$surface-mcp without a token" 401 "$(mcp "" status $surface)"
  expect "$surface-mcp with a wrong token" 401 "$(mcp "$(token)" status $surface)"
  expect "$surface-mcp with Techne's token" 200 "$(mcp "$techne" status $surface)"
done
expect "Techne sees the tools that change nothing" "explain_staleness inspect_partition_matrix plan_backfill" "$(mcp "$techne" tools orchestrator | paste -sd' ')"
expect "Techne reads a table" true "$(mcp "$techne" call metron query_published_vintage \
  "{\"asset\": \"dropped\", \"as_of\": \"$(date -u +%FT%TZ)\", \"sql\": \"SELECT count(*)::VARCHAR AS n, sum(amount)::DOUBLE AS total FROM dropped\"}" | jq '.rows == [["2", 12]]')"
backfills() { mcp "$techne" call orchestrator inspect_partition_matrix '{"asset": "dropped"}' | jq -r '[.backfills[].state] | join(" ")'; }
answer=$(mcp "$techne" backfill dropped) || true
if [[ $answer == "error: techne may not do this: it needs the scope metron:materialize:"* ]]; then ok "Techne plans a backfill and may not start it"; else bad "Techne asked for a backfill: $answer"; fi
expect "nothing was started" "" "$(backfills)"
if metron cat /state/mcp-audit.jsonl | jq -e 'select(.caller == "techne" and .tool == "execute_backfill" and .outcome == "refused")' >/dev/null; then ok "the audit log has the refusal"; else bad "the audit log"; fi
before=$(runs dropped)
answer=$(mcp "$builder" backfill dropped) || true
if jq -e '.backfill' <<<"$answer" >/dev/null; then ok "a caller with the scope starts it"; else bad "the backfill: $answer"; fi
# shellcheck disable=SC2329
built() { [[ $(backfills) == DONE ]]; }
eventually "the orchestrator, in the other container, builds it" 120 built
echo "backfills: $(backfills); runs of dropped: $before, then $(runs dropped)"
old=$techne techne=$(token)
bao_put apis/metron "{\"METRON_MCP_TOKEN_TECHNE\": \"$techne\"}"; bao_apply
kubectl -n metron annotate externalsecret metron-clients force-sync=now --overwrite >/dev/null
# shellcheck disable=SC2329
accepted() { [[ $(mcp "$techne" status metron) == 200 ]]; }
eventually "a new token counts without a restart" 240 accepted
expect "the old one is refused" 401 "$(mcp "$old" status metron)"
expect "the server never restarted" 0 "$(kubectl -n metron get pod -l app=metron -o json | jq '.items[0].status.containerStatuses[] | select(.name == "mcp") | .restartCount')"

echo "--- circuit"
data fragile $'id,total\n1,5\n2,7'; publish_assets
# shellcheck disable=SC2329
tripped() { [[ $(stream METRON_CIRCUIT | wc -l) == 1 ]]; }
eventually "a source that lost a column opens the circuit, and NATS says so" 180 tripped
stream METRON_CIRCUIT | tee "$work/circuit"
if [[ $(cat "$work/circuit") == "metron.circuit.tripped fragile/"* ]] && cut -d' ' -f3- "$work/circuit" | jq -e '.asset == "fragile" and (.reason | test("amount"))' >/dev/null; then ok "the event names the asset and the column"; else bad "the event"; fi
expect "the published table stays" 2 "$(metron metron list | awk '$1 == "fragile" {print $2}')"
metron python -c 'import sqlite3; db = sqlite3.connect("/state/orchestrator.db", isolation_level=None); db.execute("UPDATE asset_circuits SET announced = 0")'
# shellcheck disable=SC2329
announced() { metron python -c 'import sqlite3, sys; sys.exit(sqlite3.connect("/state/orchestrator.db").execute("SELECT announced FROM asset_circuits").fetchone() != (1,))'; }
eventually "Metron sends it again" 60 announced
expect "the stream has it once" 1 "$(stream METRON_CIRCUIT | wc -l)"
expect "METRON_ASSET holds only metron.asset.materialized" metron.asset.materialized "$(stream METRON_ASSET | awk '{print $1}' | sort -u)"
data fragile $'id,amount\n1,5\n2,7\n3,9'; publish_assets
stopped=$(runs fragile); sleep 45
expect "it stays stopped although the source is right again" "$stopped" "$(runs fragile)"
metron metron circuit reset fragile --reason "the column is back"
# shellcheck disable=SC2329
goes_on() { [[ $(metron metron list | awk '$1 == "fragile" {print $2}') == 3 ]]; }
eventually "after the reset it goes on" 120 goes_on
((fail == 0)) || diagnose metron garage
finish
