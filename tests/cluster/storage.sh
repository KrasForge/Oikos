#!/usr/bin/env bash
# OIKOS-011: a CNPG cluster (WAL and base backup through the barman plugin) and an RWO volume
# (TopoLVM snapshot, VolSync) both back up to Garage, and what Garage has on disk is encrypted.
# Also: generated keys end up in OpenBao and stay stable, and the off-site copy works.
source "$(dirname "$0")/../lib/cluster.sh"
source "$(dirname "$0")/../lib/storage.sh"
start_storage storage
marker=oikos-plaintext-marker

echo "--- keys"
before=$(bao kv get -format=json secret/infra/oikos/garage-cnpg | jq -c .data.data)
sse=$(bao kv get -field=key secret/infra/oikos/cnpg-encryption)
if [[ $(jq -r .access_key <<<"$before") =~ ^GK[0-9a-f]{24}$ && $(jq -r .secret_key <<<"$before") =~ ^[0-9a-f]{64}$ && $(base64 -d <<<"$sse" | wc -c) == 32 ]]; then
  ok "S3 key and AES-256 key generated and pushed to OpenBao"
else bad "generated keys have the wrong form"; fi
kubectl -n garage annotate pushsecret --all force-sync="$(date +%s)" --overwrite >/dev/null
sleep 10
init_garage
if [[ $(bao kv get -format=json secret/infra/oikos/garage-cnpg | jq -c .data.data) == "$before" && $(bao kv get -field=key secret/infra/oikos/cnpg-encryption) == "$sse" ]]; then
  ok "a second push and a second garage-init change no key"
else bad "keys were overwritten"; fi

echo "--- backups"
apply_backups modulo praxis
build_data_image
kubectl -n praxis apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: writer}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 10002, runAsGroup: 10002, fsGroup: 10002, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: writer
      image: $data_image
      command: [sh, -c, "for i in \$(seq 20000); do echo $marker \$i; done > /data/marker.txt && touch /tmp/done && sleep infinity"]
      readinessProbe: {exec: {command: [test, -f, /tmp/done]}}
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: data, mountPath: /data}]
  volumes: [{name: data, persistentVolumeClaim: {claimName: praxis-data}}]
YAML
kubectl -n praxis wait pod/writer --for=condition=Ready --timeout=4m
kubectl -n praxis exec writer -- sync
snapshot praxis praxis-data ci-1
if kubectl get events -n praxis -o json | jq -e '.items[] | select(.involvedObject.kind == "VolumeSnapshot")' >/dev/null; then
  ok "the copy was taken from a CSI snapshot of a TopoLVM volume"
else bad "no VolumeSnapshot was made"; fi

kubectl -n modulo wait cluster/modulo-db --for=condition=Ready --timeout=10m
psql_modulo <<SQL
create table marker as select '$marker ' || n as text from generate_series(1, 20000) n;
checkpoint;
SQL
archive_wal
database_backup ci-1

echo "--- failover"
# A client that commits one row after another through the Service, and notes each row it was promised.
kubectl -n modulo apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: client}
spec:
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 26, runAsGroup: 26, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: client
      image: $(kubectl -n modulo get cluster modulo-db -o jsonpath='{.spec.imageName}')
      env:
        - {name: PGHOST, value: modulo-db-rw}
        - {name: PGDATABASE, value: modulodb}
        - {name: PGUSER, valueFrom: {secretKeyRef: {name: modulo-db-app, key: username}}}
        - {name: PGPASSWORD, valueFrom: {secretKeyRef: {name: modulo-db-app, key: password}}}
        - {name: PGCONNECT_TIMEOUT, value: "2"}
      command:
        - bash
        - -c
        - |
          psql -qc 'create table promised (n int primary key)'
          for ((n = 1; ; n++)); do
            timeout 3 psql -qc "insert into promised values (\$n)" 2>/dev/null && echo "\$(date +%s%3N) \$n"
            sleep 0.1
          done
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
YAML
kubectl -n modulo wait pod/client --for=condition=Ready --timeout=2m >/dev/null
sleep 10
primary=$(kubectl -n modulo get cluster modulo-db -o jsonpath='{.status.currentPrimary}')
kubectl -n modulo delete pod "$primary" --grace-period=0 --force >/dev/null 2>&1
sleep 45
kubectl -n modulo logs client > "$work/promised"
new=$(kubectl -n modulo get cluster modulo-db -o jsonpath='{.status.currentPrimary}')
if [[ $new != "$primary" ]]; then ok "$new took over from $primary"; else bad "$primary is still the primary"; fi
gap=$(awk 'NR > 1 && $1 - last > gap {gap = $1 - last} {last = $1} END {print gap + 0}' "$work/promised")
if ((gap > 0 && gap < 10000 && $(date +%s%3N) - $(tail -1 "$work/promised" | cut -d' ' -f1) < 10000)); then ok "writes stopped for $gap ms"; else
  bad "writes stopped for $gap ms, the limit is 10000"
  echo "     last rows before and first rows after the gap, then what the operator and the new primary did"
  awk -v g="$gap" 'NR > 1 && $1 - last == g {print "     " last " -> " $1} {last = $1}' "$work/promised"
  operator=$(kubectl get pods -A -l app.kubernetes.io/name=cloudnative-pg -o jsonpath='{.items[0].metadata.namespace} {.items[0].metadata.name}')
  kubectl -n "${operator% *}" logs "${operator#* }" --since=70s | grep -iE 'fail|primary|promot|switch|unhealthy' | cut -c1-330 | tail -40 || true
  kubectl -n modulo logs "$new" -c postgres --since=70s | grep -iE 'promot|primary|wal receiver|recovery|ready to accept|terminat' | cut -c1-330 | tail -40 || true
fi
kubectl -n modulo exec "$new" -c postgres -- psql -U postgres -d modulodb -qAtc 'select n from promised' | sort > "$work/kept"
lost=$(cut -d' ' -f2 "$work/promised" | sort | comm -23 - "$work/kept" | wc -l)
if ((lost == 0)); then ok "all $(wc -l < "$work/promised") committed rows are there"; else bad "$lost committed rows are gone"; fi
kubectl -n modulo delete pod client --grace-period=1 >/dev/null
kubectl -n modulo wait cluster/modulo-db --for=condition=Ready --timeout=5m

echo "--- what Garage stores"
# The off-site job's container has both buckets configured, with the encryption key.
bao kv put secret/infra/oikos/offsite endpoint=http://garage.garage:3900 region=us-east-1 bucket=offsite-test \
  access_key="GK$(openssl rand -hex 12)" secret_key="$(openssl rand -hex 32)" >/dev/null
target=$(bao kv get -format=json secret/infra/oikos/offsite | jq .data.data)
jq '{accessKeyId: .access_key, secretAccessKey: .secret_key, name: "offsite"}' <<<"$target" | garage json-api ImportKey - >/dev/null
garage bucket create offsite-test </dev/null >/dev/null
garage bucket allow --read --write offsite-test --key "$(jq -r .access_key <<<"$target")" </dev/null >/dev/null
kubectl create namespace observability
kustomize build "$storage/offsite" | kubectl apply -f - >/dev/null
kubectl -n garage wait pushsecret/offsite-encryption externalsecret/offsite --for=condition=Ready --timeout=3m
kustomize build "$storage/offsite" | yq 'select(.kind == "CronJob") | {"apiVersion": "v1", "kind": "Pod",
  "metadata": {"name": "s3", "namespace": "garage"}, "spec": .spec.jobTemplate.spec.template.spec}
  | .spec.containers[0].command = ["sleep", "infinity"]' | kubectl apply -f - >/dev/null
kubectl -n garage wait pod/s3 --for=condition=Ready --timeout=3m
rclone() { kubectl -n garage exec -i s3 -- rclone "$@"; }
keyless() { # the same credentials without the encryption key
  kubectl -n garage exec -i s3 -- env -u RCLONE_CONFIG_CNPG_SSE_CUSTOMER_KEY_BASE64 -u RCLONE_CONFIG_CNPG_SSE_CUSTOMER_ALGORITHM rclone --retries 1 --low-level-retries 1 "$@"
}

# The bytes of an object as they lie on Garage's disk, without going through S3.
data_dir=$(docker exec "$node" sh -c "echo /var/lib/kubelet/pods/$(kubectl -n garage get pod garage-0 -o jsonpath='{.metadata.uid}')/volumes/kubernetes.io~csi/$(kubectl -n garage get pvc data-garage-0 -o jsonpath='{.spec.volumeName}')/mount")
inspect() { # bucket, key
  jq -nc --arg id "$(garage json-api GetBucketInfo "{\"globalAlias\": \"$1\"}" </dev/null | jq -r .id)" --arg key "$2" '{bucketId: $id, key: $key}' |
    garage json-api InspectObject - | jq -c '[.versions[] | select((.uploading or .aborted or .deleteMarker) | not)][0]'
}
raw() { # bucket, key
  local hash file
  for hash in $(inspect "$1" "$2" | jq -r '.blocks | sort_by(.partNumber, .offset)[].hash'); do
    file=$data_dir/${hash:0:2}/${hash:2:2}/$hash
    docker exec "$node" sh -c "if [ -f $file.zst ]; then zstd -dcq $file.zst; else cat $file; fi"
  done
}

base=$(rclone lsf -R --files-only cnpg:cnpg-wal | grep 'base/.*/data.tar' | tail -1)
raw cnpg-wal "$base" > "$work/raw"
rclone cat "cnpg:cnpg-wal/$base" > "$work/plain"
# Every block of the object was read: Garage lists them with their plain sizes.
listed=$(inspect cnpg-wal "$base" | jq '[.blocks[].size] | add')
echo "base backup $base: $(stat -c %s "$work/raw") bytes on disk, $(stat -c %s "$work/plain") with the key"
# The same bytes stored without a key: proves that this check would see plain text.
keyless rcat cnpg:cnpg-wal/control/data.tar.gz < "$work/plain"
raw cnpg-wal control/data.tar.gz > "$work/control"
if [[ $(gzip -dc "$work/control" 2>/dev/null | grep -ac "$marker") -gt 0 ]]; then ok "control: an unencrypted copy is readable on disk"; else bad "the check cannot see plain text, so it proves nothing"; fi
keyless deletefile cnpg:cnpg-wal/control/data.tar.gz
# Garage compresses blocks before it encrypts them, so "not gzip" alone would also hold for
# compressed plain text; the first bytes must not be a zstd frame either.
if [[ -s $work/raw && $listed == "$(stat -c %s "$work/plain")" && $(head -c 4 "$work/raw" | xxd -p) != 28b52ffd ]] &&
  ! gzip -t "$work/raw" 2>/dev/null && ! grep -aq "$marker" "$work/raw" && [[ $(gzip -dc "$work/plain" | grep -ac "$marker") -gt 0 ]]; then
  ok "base backup is ciphertext on disk and holds the data when read with the key"
else bad "base backup is readable on disk"; fi

plain=0 count=0
while read -r key <&3; do
  count=$((count + 1))
  [[ $(inspect cnpg-wal "$key" | jq -r .encrypted) == true ]] || { echo "not encrypted: $key"; plain=$((plain + 1)); }
done 3< <(rclone lsf -R --files-only cnpg:cnpg-wal)
if ((count > 3 && plain == 0)); then ok "all $count database objects (WAL, base backup, catalogue) are encrypted"; else bad "$plain of $count database objects are plain"; fi
wal=$(rclone lsf -R --files-only cnpg:cnpg-wal | grep '/wals/.*[0-9A-F]\{24\}\.gz$' | tail -1)
if keyless cat "cnpg:cnpg-wal/$wal" </dev/null >/dev/null 2>&1; then
  bad "Garage hands out $wal without the encryption key"
else ok "Garage refuses to read WAL without the encryption key"; fi

# Restic objects carry no Garage encryption, so S3 returns what is on disk.
rclone copy volsync:volsync-restic/praxis /tmp/restic -q
kubectl -n garage exec s3 -- tar c -C /tmp restic | tar x -C "$work"
files=$(find "$work/restic" -type f | wc -l)
# Plain metadata would be JSON. Only the key files are: they hold the wrapped repository key.
json=$(cd "$work/restic" && find config snapshots index -type f -exec head -c2 {} \; | grep -aoF '{"' | wc -l || true)
raw volsync-restic "praxis/$(cd "$work/restic" && find data -type f -size +4k | head -1)" > "$work/pack"
if ((files > 4)) && [[ -s $work/pack ]] && ! grep -aqr -e "$marker" -e marker.txt "$work/restic" "$work/pack" && ((json == 0)); then
  ok "all $files restic objects are ciphertext"
else bad "restic repository leaks plain text ($files files, $json look like JSON)"; fi

if rclone lsf volsync:cnpg-wal --retries 1 --low-level-retries 1 >/dev/null 2>&1; then bad "the volume key opens the database bucket"; else ok "each key opens only its own bucket"; fi
if kubectl -n default run outsider --image="$data_image" --restart=Never --rm -i --command -- python -c 'import socket; socket.create_connection(("garage.garage", 3900), 5)' >/dev/null 2>&1; then
  bad "any namespace reaches Garage"
else ok "a namespace without backups cannot reach Garage"; fi

echo "--- off-site copy"
install victoria-metrics
kubectl -n garage create job offsite --from=cronjob/offsite-copy >/dev/null
if kubectl -n garage wait job/offsite --for=condition=Complete --timeout=6m; then
  # shellcheck disable=SC2016 # expands in the container
  export_password='RCLONE_CONFIG_OFFSITE_PASSWORD=$(printf %s "$OFFSITE_PASSWORD" | rclone obscure -); export RCLONE_CONFIG_OFFSITE_PASSWORD;'
  kubectl -n garage exec s3 -- sh -c "$export_password rclone cat 'offsite:cnpg-wal/$base'" > "$work/offsite"
  if cmp -s "$work/offsite" "$work/plain" && ! rclone lsf -R target:offsite-test | grep -q -e modulo -e praxis; then
    ok "off-site copy restores bit for bit and hides names from the provider"
  else bad "off-site copy is wrong"; fi
else kubectl -n garage logs job/offsite --tail=30; bad "off-site copy failed"; fi
finish
