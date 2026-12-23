#!/usr/bin/env bash
# OIKOS-024: the weekly restore job as committed (its account, verify.sh, restore.yaml, the policy
# that confines it) against real backups in Garage. A healthy run finishes by itself, publishes
# the gauge and leaves nothing behind. Damaged backups make it fail and raise the critical alert.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
source "$(dirname "$0")/../lib/storage.sh"
start_storage restore
# shellcheck disable=SC2154 # refs.sh
build_image metron Metron "$metron_ref" & c=$!
install kyverno & a=$!; install victoria-metrics & b=$!
wait "$a"; wait "$b"; wait "$c"
# The webhook's Service can lag a few seconds behind its ready pod.
for _ in {1..12}; do kubectl apply -f policies/kyverno/policies/confine-dr-verify.yaml && break; sleep 5; done
kubectl wait validatingpolicies.policies.kyverno.io/confine-dr-verify --for=jsonpath='{.status.conditionStatus.ready}'=true --timeout=120s
kubectl apply -k infrastructure/60-observability-dr/dr-verify >/dev/null

echo "--- applications with data"
apply_backups modulo praxis noesis
build_data_image
cat > "$work/seed.py" <<'PY'
import pathlib, sqlite3, sys, time
kind, path = sys.argv[1], pathlib.Path(sys.argv[2])
if kind == "sqlite":
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY, body TEXT)")
        db.executemany("INSERT INTO jobs (body) VALUES (?)", (("job " * 50,) for _ in range(5000)))
elif kind == "duckdb":
    import duckdb
    with duckdb.connect(str(path)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS documents AS SELECT range AS id, 'text ' || range AS body FROM range(10000)")
else:
    path.write_text("an uploaded file")
pathlib.Path("/tmp/done").touch()
time.sleep(10**6)
PY
# The applications' own workloads with the image replaced and only the data volume kept.
workload() { # app, seed arguments
  kubectl -n "$1" create configmap seed --from-file="$work/seed.py" >/dev/null
  app_objects "$1" '.kind == "StatefulSet" or .kind == "Deployment"' | app=$1 image=$data_image kind=$2 path=$3 yq '
    del(.spec.template.spec.initContainers) | .spec.template.spec.containers |= map(select(.name == strenv(app)))
    | .spec.template.spec.containers[0] |= (del(.envFrom, .env, .livenessProbe, .startupProbe, .resources) | .image = strenv(image)
      | .command = ["python", "/seed/seed.py", strenv(kind), strenv(path)]
      | .readinessProbe = {"exec": {"command": ["test", "-f", "/tmp/done"]}}
      | .volumeMounts |= (map(select(.name == "data" or .name == "tmp")) + [{"name": "seed", "mountPath": "/seed"}]))
    | .spec.template.spec.volumes |= (map(select(.name == "data" or .name == "tmp")) + [{"name": "seed", "configMap": {"name": "seed"}}])' |
    kubectl apply -f - >/dev/null
  kubectl -n "$1" rollout status "$(kubectl -n "$1" get statefulset,deployment -l "app=$1" -o name)" --timeout=4m >/dev/null || { kubectl -n "$1" describe pods | tail -30; return 1; }
}
workload praxis sqlite /data/praxis.db
workload noesis duckdb /data/noesis.duckdb
kubectl -n modulo apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: uploads}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 1001, runAsGroup: 1001, fsGroup: 1001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: uploads
      image: $data_image
      command: [sh, -c, "echo uploaded > /uploads/file.txt && touch /tmp/done && sleep infinity"]
      readinessProbe: {exec: {command: [test, -f, /tmp/done]}}
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: data, mountPath: /uploads}]
  volumes: [{name: data, persistentVolumeClaim: {claimName: modulo-uploads}}]
YAML
kubectl -n modulo wait pod/uploads --for=condition=Ready --timeout=4m
kubectl -n modulo wait cluster/modulo-db --for=condition=Ready --timeout=10m
# The table Flyway keeps; the application itself is not started here.
psql_modulo <<'SQL'
create table flyway_schema_history (installed_rank int primary key, version text, success boolean not null);
insert into flyway_schema_history select n, n::text, true from generate_series(1, 42) n;
create table notes as select n as id, repeat('note ', 40) as body from generate_series(1, 20000) n;
SQL

echo "--- the real Metron, backed up while it writes"
# apps/metron without the network policy and the MCP server; the assets come from the writer below.
app_objects metron '.kind != "CiliumNetworkPolicy" and .kind != "ReplicationSource" and .kind != "Certificate" and .metadata.name != "metron-clients"' | sed -E 's#ghcr\.io/krasforge/metron@sha256:0{64}#oikos.test/metron:ci#' |
  yq '(select(.kind == "Deployment") | .spec.template.spec) |= (.containers |= map(select(.name != "mcp"))
      | .volumes |= map(select(.name | test("^(clients|tls|ca|mcp-tmp)$") | not)))
    | (select(.kind == "Deployment") | .spec.template.spec.containers[0].env) |= map(select(.name != "METRON_NATS_URL")
    | select(.name == "METRON_ASSETS").value = "/tmp/none")' | kubectl apply -f - >/dev/null
kubectl -n metron rollout status deployment/metron --timeout=5m
metron() { kubectl -n metron exec -i deployment/metron -c metron -- "$@"; }
# shellcheck disable=SC2024
metron python - /state < tests/lib/metron_writer.py > "$work/writer.log" 2>&1 & writer=$!
for _ in {1..60}; do (($(wc -l < "$work/writer.log") > 20)) && break; sleep 1; done
expect "VolSync copies a snapshot and not the live volume" Snapshot "$(app_objects metron '.kind == "ReplicationSource"' | yq .spec.restic.copyMethod)"
# One backup may be consistent by luck, so five more snapshots of the same kind.
instants=(1 2 3 4 5)
for n in "${instants[@]}"; do
  kubectl -n metron apply -f - >/dev/null <<YAML
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata: {name: instant-$n}
spec: {volumeSnapshotClassName: local-nvme, source: {persistentVolumeClaimName: metron-state}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: instant-$n}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: local-nvme-scratch
  dataSource: {apiGroup: snapshot.storage.k8s.io, kind: VolumeSnapshot, name: instant-$n}
  resources: {requests: {storage: 50Gi}}
YAML
  kubectl -n metron wait "volumesnapshot/instant-$n" --for=jsonpath='{.status.readyToUse}'=true --timeout=2m >/dev/null
done
snapshot metron metron-state good
if kill -0 "$writer" 2>/dev/null; then ok "Metron wrote all the time: $(wc -l < "$work/writer.log") tables, the last one $(tail -1 "$work/writer.log")"; else bad "the writer stopped"; tail "$work/writer.log"; fi
metron python -c 'import os, signal
for pid in filter(str.isdigit, os.listdir("/proc")):
    if b"python\0-\0/state" in open(f"/proc/{pid}/cmdline", "rb").read(): os.kill(int(pid), signal.SIGKILL)'
wait "$writer" || true
printf '%s\n' "${instants[@]}" | jq -Rnc '{apiVersion: "v1", kind: "Pod", metadata: {name: "instants"}, spec: {
  securityContext: {runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000, seccompProfile: {type: "RuntimeDefault"}},
  containers: [{name: "check", image: "oikos.test/metron:ci", command: ["sleep", "infinity"],
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}, volumeMounts: ([inputs] | map({name: "v\(.)", mountPath: "/instants/\(.)"}))}]}}
  | .spec.volumes = [.spec.containers[0].volumeMounts[] | {name, persistentVolumeClaim: {claimName: ("instant-" + .name[1:])}}]' | kubectl -n metron apply -f - >/dev/null
kubectl -n metron wait pod/instants --for=condition=Ready --timeout=4m || kubectl -n metron describe pod/instants | tail -20
for n in "${instants[@]}"; do
  wal=$(kubectl -n metron exec instants -- sh -c "cd /instants/$n && stat -c %s catalog.db-wal orchestrator.db-wal" | paste -sd' ')
  # doctor compares DuckLake with the catalog, if it is there.
  if [[ $wal =~ ^[1-9][0-9]*\ [1-9][0-9]*$ ]] && kubectl -n metron exec instants -- test -s "/instants/$n/ducklake.db" && out=$(kubectl -n metron exec instants -- metron --root "/instants/$n" doctor 2>&1); then ok "instant $n, with $wal bytes in the two -wal files: $out"
  else bad "instant $n (-wal: $wal): $out"; fi
  # catalog.db gets a publication first, so a snapshot can hold a DuckLake that is one behind. It has to catch up.
  if out=$(kubectl -n metron exec instants -- env METRON_DUCKLAKE=on metron --root "/instants/$n" doctor 2>&1) && ! grep -q "ducklake.db" <<<"$out"; then ok "instant $n: DuckLake has every table"
  else bad "instant $n: DuckLake did not catch up: $out"; fi
done
kubectl -n metron delete pod/instants --wait >/dev/null
kubectl -n metron delete pvc,volumesnapshot "${instants[@]/#/instant-}" >/dev/null

snapshot praxis praxis-data good
snapshot noesis noesis-data good
snapshot modulo modulo-uploads good
database_backup good
# Written after the base backup, so it comes back only through the WAL.
psql_modulo -c "insert into flyway_schema_history values (43, '43', true)"
archive_wal

echo "--- alerting"
# vmalert evaluates the committed rules against the platform's VictoriaMetrics.
kubectl apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: vmalert, namespace: observability, labels: {app: vmalert}}
spec:
  containers:
    - name: vmalert
      image: victoriametrics/vmalert:v1.158.0@sha256:1c6ba1e3f3e627f8220f5e694ee15882958c0369b14bf2affc0d5058479950f1
      args:
        - -rule=/rules/*.yml
        - -datasource.url=http://victoria-metrics-victoria-metrics-single-server:8428
        - -notifier.blackhole
        - -evaluationInterval=5s
      volumeMounts: [{name: rules, mountPath: /rules}]
  volumes: [{name: rules, configMap: {name: dr-verify-alerts}}]
YAML
kubectl -n observability wait pod/vmalert --for=condition=Ready --timeout=3m
api() { kubectl get --raw "/api/v1/namespaces/observability/$1"; }
alert() { api "pods/vmalert:8880/proxy/api/v1/alerts" | jq -r --arg name "$1" '[.data.alerts[] | select(.name == $name)][0] | "\(.state) \(.labels.severity)"'; }
gauge() { api "services/victoria-metrics-victoria-metrics-single-server:8428/proxy/api/v1/query?nocache=1&query=last_over_time($1%5B1h%5D)" | jq -r '.data.result[0].value[1] // empty'; }
eventually() { # expected, command...
  local expected=$1 got; shift
  for _ in {1..24}; do got=$("$@" || true); [[ $got == "$expected" ]] && return; sleep 5; done
  echo "got '$got', expected '$expected'"; return 1
}
if eventually "pending critical" alert OikosDrVerificationStale; then ok "no verified restore yet: the staleness alert is pending"; else bad "staleness alert does not react"; fi

verify() { # name: runs the CronJob now; succeeds when the job does
  # Only the patience differs from the weekly run: a good volume takes seconds here, not hours.
  kubectl -n observability create job "$1" --from=cronjob/dr-verify --dry-run=client -o yaml |
    yq '.spec.template.spec.containers[0].env = [{"name": "RESTORE_TIMEOUT_MINUTES", "value": "4"}]' | kubectl apply -f - >/dev/null
  for _ in {1..100}; do
    case $(kubectl -n observability get job "$1" -o jsonpath='{.status.succeeded}/{.status.failed}') in
      1/*) kubectl -n observability logs "job/$1" | tail -8; return 0 ;;
      */1) kubectl -n observability logs "job/$1" --tail=45; return 1 ;;
    esac
    sleep 6
  done
  kubectl -n observability logs "job/$1" --tail=25; echo "job $1 did not finish"; return 2
}
gone() { kubectl wait namespace/dr-verify --for=delete --timeout=4m >/dev/null 2>&1; }

echo "--- healthy backups"
start=$(date +%s)
if verify healthy; then ok "healthy run completed unattended in $(($(date +%s) - start)) s"; else bad "healthy run failed"; kubectl -n dr-verify get all,replicationdestination,externalsecret 2>/dev/null; finish; fi
if kubectl -n observability logs job/healthy | grep -E 'checked metron: .* 4 published, 0 problems'; then ok "metron doctor finds nothing wrong in the restored lakehouse"; else bad "metron doctor was not run"; fi
if kubectl -n observability logs job/healthy | grep -q '(43 migrations)'; then ok "the newest WAL was replayed"; else bad "the last transaction is missing"; fi
for _ in {1..24}; do verified=$(gauge oikos_dr_verified_timestamp_seconds); [[ $verified ]] && break; sleep 5; done
if [[ $verified && ${verified%.*} -ge $start ]]; then ok "gauge oikos_dr_verified_timestamp_seconds updated"; else bad "gauge is '$verified'"; fi
if eventually "null null" alert OikosDrVerificationStale && [[ $(alert OikosDrVerificationFailed) == "null null" ]]; then ok "no alert after a verified restore"; else bad "alert after a good run"; fi
if gone; then ok "scratch namespace removed"; else bad "scratch namespace left behind"; fi

damaged() { # name, message expected in the log
  local before result=0; before=$(gauge oikos_dr_verified_timestamp_seconds)
  verify "$1" || result=$?
  if [[ $result == 1 ]] && kubectl -n observability logs "job/$1" | grep -q "$2"; then ok "$1: job failed and names the backup"; else bad "$1: result $result"; fi
  if eventually "firing critical" alert OikosDrVerificationFailed; then ok "$1: critical alert is firing"; else bad "$1: no alert"; fi
  if [[ $(gauge oikos_dr_verified_timestamp_seconds) == "$before" ]]; then ok "$1: the gauge did not move"; else bad "$1: gauge moved"; fi
  gone || bad "$1: scratch namespace left behind"
}

# As the next good run would, so that every case has to raise the alert itself.
clear_alert() {
  echo 'oikos_dr_verify_success 1' | kubectl create --raw \
    "/api/v1/namespaces/observability/services/victoria-metrics-victoria-metrics-single-server:8428/proxy/api/v1/import/prometheus" -f - >/dev/null
  eventually "null null" alert OikosDrVerificationFailed || bad "the alert does not clear"
}
kubectl -n garage run s3 --image=rclone/rclone:1.76.1@sha256:62dae32d3bf7a5d665b6bdb184ae8a154f94a4ef3481de0172d9f25768166134 \
  --overrides='{"spec": {"securityContext": {"runAsNonRoot": true, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}}, "containers": [{"name": "s3",
    "image": "rclone/rclone:1.76.1@sha256:62dae32d3bf7a5d665b6bdb184ae8a154f94a4ef3481de0172d9f25768166134", "command": ["sleep", "infinity"],
    "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}, "env": [
      {"name": "HOME", "value": "/tmp"}, {"name": "RCLONE_CONFIG_S_TYPE", "value": "s3"}, {"name": "RCLONE_CONFIG_S_PROVIDER", "value": "Other"},
      {"name": "RCLONE_CONFIG_S_ENDPOINT", "value": "http://garage.garage:3900"}, {"name": "RCLONE_CONFIG_S_REGION", "value": "us-east-1"},
      {"name": "RCLONE_CONFIG_S_ACCESS_KEY_ID", "valueFrom": {"secretKeyRef": {"name": "garage-keys", "key": "volsync.id"}}},
      {"name": "RCLONE_CONFIG_S_SECRET_ACCESS_KEY", "valueFrom": {"secretKeyRef": {"name": "garage-keys", "key": "volsync.secret"}}}]}]}}' >/dev/null
kubectl -n garage wait pod/s3 --for=condition=Ready --timeout=3m

echo "--- a repository without snapshots"
kubectl -n garage exec s3 -- rclone delete s:volsync-restic/modulo/snapshots
damaged missing-snapshot "volume modulo-uploads has no snapshot"

snapshot modulo modulo-uploads again

echo "--- a snapshot of a damaged table"
clear_alert
# One bit in the data of a Parquet file. Both databases are whole, and DuckDB still counts its rows.
metron python -c '
import pathlib, duckdb
path = sorted(pathlib.Path("/state/t0/snapshots").glob("*/data.parquet"))[-1]
with open(path, "r+b") as file:
    file.seek(100); byte = file.read(1)[0]; file.seek(100); file.write(bytes([byte ^ 1]))
print(duckdb.execute(f"SELECT count(*) FROM read_parquet(\"{path}\")".replace(chr(34), chr(39))).fetchall()[0][0], "rows")'
snapshot metron metron-state damaged
damaged damaged-table "is not the file of its receipt"

echo "--- a snapshot of a damaged database"
clear_alert
kubectl -n praxis exec praxis-0 -- python -c '
import sqlite3
sqlite3.connect("/data/praxis.db").execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
with open("/data/praxis.db", "r+b") as f:
    f.seek(40 * 4096); f.write(b"\xff" * 8192)'
snapshot praxis praxis-data damaged
damaged damaged-data "data of praxis is damaged"

echo "--- a damaged object in the bucket"
clear_alert
# Overwrites every pack of the Praxis repository, as a failing disk or a bad copy would.
# shellcheck disable=SC2016 # expands in the container
kubectl -n garage exec s3 -- sh -euc '
  rclone lsf -R --files-only s:volsync-restic/praxis/data | while read -r pack; do
    head -c 4096 /dev/urandom | rclone rcat "s:volsync-restic/praxis/data/$pack"
  done'
damaged damaged-object "ciphertext verification failed"
finish
