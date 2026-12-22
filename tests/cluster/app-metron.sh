#!/usr/bin/env bash
# The real Metron with its real manifests, against real Garage and NATS: a due asset is built, checked,
# copied and announced; bad data changes nothing; an outage of the storage loses nothing.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
start_kind app-metron
trap 'diagnose metron garage' ERR

# shellcheck disable=SC2154 # refs.sh
build_image metron Metron "$metron_ref" & build=$!
platform
install nats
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
bao_apply

# The test's own asset instead of the public ones, due every few seconds.
kubectl create namespace metron --dry-run=client -o yaml | kubectl apply -f - >/dev/null
asset() { # rows
  kubectl -n metron create configmap test-asset --dry-run=client -o yaml --from-literal=data.csv="$1" --from-literal=asset.toml='
id = "demo"
title = "Demo"
version = 1
key = ["id"]
source = { path = "data.csv", format = "csv" }
columns = [{ name = "id", type = "integer" }, { name = "amount", type = "number", required = true, unit = "EUR" }]
schedule = { every_minutes = 0.05 }' | kubectl apply -f - >/dev/null
}
asset $'id,amount\n1,5\n2,7'
# shellcheck disable=SC2329 # deploy calls it
metron_patch() {
  yq '(select(.kind == "Deployment") | .spec.template.spec) |= (
      .volumes += [{"name": "assets", "configMap": {"name": "test-asset"}}]
      | .containers[0].volumeMounts += [{"name": "assets", "mountPath": "/test-assets"}]
      | (.containers[0].env[] | select(.name == "METRON_ASSETS") | .value) = "/test-assets/..data"
      | .containers[0].resources = {"requests": {"cpu": "100m", "memory": "256Mi"}})
    | (select(.kind == "PersistentVolumeClaim") | .spec.resources.requests.storage) = "1Gi"'
}
deploy metron metron_patch
# Production declares the stream with NACK.
kubectl -n nats run stream --image=oikos.test/metron:ci --restart=Never --command -- python -c "
import asyncio, nats
async def main():
    c = await nats.connect('nats://nats.nats.svc:4222'); await c.jetstream().add_stream(name='METRON_ASSET', subjects=['metron.asset.*']); await c.close()
asyncio.run(main())"
kubectl -n metron rollout status deployment/metron --timeout=180s

check() { kubectl -n metron exec deployment/metron -- env AWS_REGION=us-east-1 python -c "$(cat tests/lib/metron_check.py)"; }
# shellcheck disable=SC2329
sees() { check | jq -e "$1" >/dev/null; }
eventually "a published table is in Garage, and NATS says where" 180 sees '.events == 1 and .rows == 2 and .sum == 12 and .announced == .current' || check

asset $'id,amount\n1,5\n2,not a number\n3,8'
# shellcheck disable=SC2329
refused_build() { kubectl -n metron logs deployment/metron | grep >/dev/null 'demo was not published'; }
eventually "bad rows are refused by the contract" 180 refused_build
expect "and nothing changes for readers" '1 2' "$(check | jq -r '"\(.events) \(.rows)"')"

garage bucket deny --write metron-lakehouse --key "$id" >/dev/null
asset $'id,amount\n1,5\n2,7\n3,8'
# shellcheck disable=SC2329
undelivered() { kubectl -n metron logs deployment/metron --tail=20 | grep >/dev/null 'not delivered'; }
eventually "without the bucket nothing is announced" 180 undelivered
expect "still one event" 1 "$(check | jq .events)"
kubectl -n metron rollout restart deployment/metron; kubectl -n metron rollout status deployment/metron --timeout=180s
garage bucket allow --write metron-lakehouse --key "$id" >/dev/null
eventually "after the outage and a restart the new table arrives" 180 sees '.events == 2 and .rows == 3 and .sum == 20 and .announced == .current'
((fail == 0)) || diagnose metron garage
finish
