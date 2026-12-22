#!/usr/bin/env bash
# shellcheck shell=bash disable=SC2154 # work, cluster and fail come from cluster.sh
# Real storage for the cluster tests: TopoLVM thin volumes and snapshots on a loop device, Garage,
# CloudNativePG with barman, VolSync, and an OpenBao that External Secrets fills and reads.
# Usage: source tests/lib/cluster.sh and this file, then start_storage NAME.
storage=infrastructure/20-storage-databases
# The one user of the images below; the applications' own images are not published yet.
data_image=oikos-test/data:1

# Volumes are thin and the backing file is sparse, so the real sizes from apps/ fit on a runner.
start_storage() {
  local loop
  sudo modprobe -a dm_thin_pool dm_snapshot xfs
  truncate -s 2T "$work/disk.img"
  loop=$(sudo losetup --find --show "$work/disk.img")
  start_kind "$1"
  node=$1-control-plane
  # shellcheck disable=SC2064 # the loop device is known now
  trap "storage_diagnosis; cleanup; sudo losetup -d $loop || true" EXIT

  docker exec "$node" bash -ec "
    apt-get update -qq && apt-get install -qq -y lvm2 thin-provisioning-tools zstd >/dev/null
    # No udev in the node container: LVM makes the device nodes itself.
    printf '%s\n' 'activation { udev_sync = 0 udev_rules = 0 monitoring = 0 }' \
      'devices { obtain_device_list_from_udev = 0 use_devicesfile = 0 }' > /etc/lvm/lvmlocal.conf
    vgcreate -q oikos $loop
    lvcreate -q --type thin-pool -L 1900G --poolmetadatasize 1G -n pool0 oikos"

  kubectl annotate storageclass standard storageclass.kubernetes.io/is-default-class- >/dev/null
  kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
  install_git snapshot-crds
  install_git snapshot-controller
  install cert-manager
  kubectl create namespace topolvm-system
  kubectl label namespace topolvm-system pod-security.kubernetes.io/enforce=privileged >/dev/null
  install topolvm & a=$!; install cloudnative-pg & b=$!; install volsync & c=$!; install external-secrets & d=$!
  wait "$a"; wait "$b"; wait "$c"; wait "$d"
  install plugin-barman-cloud
  kustomize build "$storage" | yq 'select(.kind == "StorageClass" or .kind == "VolumeSnapshotClass")' | kubectl apply -f -

  start_openbao
  start_garage
}

storage_diagnosis() {
  [[ $? == 0 ]] && return
  echo "--- state at failure"
  kubectl get pods,pvc -A 2>/dev/null | grep -v kube-system || true
  kubectl get events -A --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -30 || true
  kubectl get externalsecret,pushsecret,cluster,backup,replicationsource,replicationdestination -A 2>/dev/null || true
}

# The same source Argo CD would take, for applications that live in a git repository.
install_git() {
  local app=$1 dir=$work/$1 url path ref
  file=$(grep -l "^  name: $app\$" infrastructure/*/applications.yaml)
  app=$app yq 'select(.metadata.name == strenv(app))' "$file" > "$dir.yaml"
  url=$(yq .spec.source.repoURL "$dir.yaml"); path=$(yq .spec.source.path "$dir.yaml"); ref=$(yq .spec.source.targetRevision "$dir.yaml")
  git clone -q --depth 1 -b "$ref" -c advice.detachedHead=false "$url" "$dir" 2>/dev/null
  if [[ -f $dir/$path/Chart.yaml ]]; then
    yq '.spec.source.helm.valuesObject // {}' "$dir.yaml" > "$dir.values.yaml"
    helm template "$app" "$dir/$path" --namespace "$(yq .spec.destination.namespace "$dir.yaml")" -f "$dir.values.yaml" |
      kubectl -n "$(yq .spec.destination.namespace "$dir.yaml")" apply --server-side -f - >/dev/null
  else
    images=$(yq '.spec.source.kustomize.images // [] | .[]' "$dir.yaml")
    if [[ $images ]]; then (cd "$dir/$path" && kustomize edit set image "$images"); fi
    kubectl apply --server-side -k "$dir/$path" >/dev/null
  fi
  echo "installed $app"
}

bao() { kubectl -n openbao exec -i openbao -- env BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=root bao "$@"; }

# A throwaway OpenBao. The secret store is the real one except for its address and login; the
# token carries only the documented policy plus read access.
start_openbao() {
  kubectl create namespace openbao
  kubectl -n openbao run openbao --image=openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908 \
    --port=8200 --expose --env=SKIP_SETCAP=1 -- server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200 >/dev/null
  kubectl -n openbao wait pod/openbao --for=condition=Ready --timeout=3m
  until bao status >/dev/null 2>&1; do sleep 1; done
  echo 'path "secret/data/*" { capabilities = ["read"] }' | bao policy write external-secrets -
  bao policy write oikos-keys - < "$storage/openbao-policy.hcl"
  kubectl -n external-secrets create secret generic openbao-token \
    --from-literal=token="$(bao token create -policy=external-secrets -policy=oikos-keys -field=token)"
  yq 'select(.kind == "ClusterSecretStore") | .spec.provider.vault.server = "http://openbao.openbao:8200"
      | del(.spec.provider.vault.caProvider)
      | .spec.provider.vault.auth = {"tokenSecretRef": {"name": "openbao-token", "namespace": "external-secrets", "key": "token"}}' \
    infrastructure/10-security-policy/runtime-and-secrets.yaml | kubectl apply -f -
  kubectl wait clustersecretstore/openbao --for=condition=Ready --timeout=2m
}

# Garage, its keys and buckets, exactly as committed.
start_garage() {
  kustomize build "$storage" | yq 'select(.metadata.namespace == "garage" or (.kind == "Namespace" and .metadata.name == "garage"))
    | select(.kind != "Job")' | kubectl apply -f - >/dev/null
  install_git garage
  kubectl -n garage wait pushsecret,externalsecret --all --for=condition=Ready --timeout=5m
  init_garage
}
init_garage() {
  kubectl -n garage delete job garage-init --ignore-not-found >/dev/null
  kustomize build "$storage" | yq 'select(.kind == "Job")' | kubectl apply -f - >/dev/null
  kubectl -n garage wait job/garage-init --for=condition=Complete --timeout=6m || { kubectl -n garage logs job/garage-init --tail=30; return 1; }
}
garage() { kubectl -n garage exec -i garage-0 -- /garage "$@" 2>/dev/null; }

# The backup objects of one application, as committed in apps/.
app_objects() { # app, yq filter
  kustomize build "apps/$1" | yq "select($2)"
}
backup_objects='.kind == "Namespace" or .kind == "ObjectStore" or .kind == "Cluster" or .kind == "ScheduledBackup"
  or (.kind == "PersistentVolumeClaim" and .metadata.name != "noesis-models")
  or (.kind == "ExternalSecret" and (.metadata.name | test("-(restic|db-s3)$")))'

# apps/modulo has to name the encryption key of the backups; the same change is prepared for it in
# this file until it is merged there (then this function changes nothing).
encrypted() {
  yq '(select(.kind == "ObjectStore") | .spec.configuration.s3Credentials.sseCustomerKey) = {"name": "modulo-db-s3", "key": "SSE_CUSTOMER_KEY"}
    | (select(.kind == "ExternalSecret" and .metadata.name == "modulo-db-s3") | .spec.data) |= ((. // []) | map(select(.secretKey != "SSE_CUSTOMER_KEY"))
      + [{"secretKey": "SSE_CUSTOMER_KEY", "remoteRef": {"key": "infra/oikos/cnpg-encryption", "property": "key"}}])'
}

apply_backups() { # applications...
  local app
  for app in "$@"; do
    app_objects "$app" "$backup_objects" | encrypted | kubectl apply -f - >/dev/null
    kubectl -n "$app" wait externalsecret --all --for=condition=Ready --timeout=3m
  done
}

# An image with Python and DuckDB, standing in for the applications' images.
build_data_image() {
  docker build -q -t "$data_image" - <<'DOCKER' >/dev/null
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
RUN pip install --no-cache-dir --root-user-action=ignore duckdb==1.5.6
DOCKER
  kind load docker-image "$data_image" --name "$cluster" >/dev/null 2>&1
}

# Runs the volume snapshot now instead of at the next full hour.
snapshot() { # namespace, ReplicationSource, tag
  app_objects "$1" '.kind == "ReplicationSource"' | tag=$3 yq '.spec.trigger = {"manual": strenv(tag)}' | kubectl apply -f - >/dev/null
  if kubectl -n "$1" wait "replicationsource/$2" --for=jsonpath='{.status.lastManualSync}'="$3" --timeout=8m >/dev/null &&
    [[ $(kubectl -n "$1" get replicationsource "$2" -o jsonpath='{.status.latestMoverStatus.result}') == Successful ]]; then
    ok "volume $1/$2 snapshotted and sent to Garage by restic"
  else
    kubectl -n "$1" get replicationsource "$2" -o yaml | tail -40; bad "volume $1/$2 was not backed up"
  fi
}

database_backup() { # name
  kustomize build apps/modulo | name=$1 yq 'select(.kind == "ScheduledBackup") | {"apiVersion": "postgresql.cnpg.io/v1", "kind": "Backup",
    "metadata": {"name": strenv(name), "namespace": "modulo"}, "spec": {"cluster": .spec.cluster, "method": .spec.method, "pluginConfiguration": .spec.pluginConfiguration}}' | kubectl apply -f - >/dev/null
  if kubectl -n modulo wait "backup/$1" --for=jsonpath='{.status.phase}'=completed --timeout=5m >/dev/null; then
    ok "base backup of modulo-db completed through the barman plugin"
  else
    kubectl -n modulo get backup "$1" -o yaml | yq .status; bad "base backup failed"
  fi
}
psql_modulo() { kubectl -n modulo exec -i modulo-db-1 -c postgres -- psql -v ON_ERROR_STOP=1 -U postgres -d modulodb -qAt "$@"; }

# Waits until every WAL segment written so far is in the bucket.
archive_wal() {
  local segment
  segment=$(psql_modulo -c 'select pg_walfile_name(pg_switch_wal())')
  for _ in {1..60}; do
    [[ $(psql_modulo -c "select last_archived_wal >= '$segment' from pg_stat_archiver") == t ]] && { ok "WAL $segment archived"; return; }
    sleep 3
  done
  bad "WAL $segment was not archived"
}
