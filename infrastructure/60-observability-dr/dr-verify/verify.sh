#!/bin/sh
# Weekly scratch restore (OIKOS-INV-05): a backup counts only after it has been restored and
# checked. Restores Modulo's newest database backup and the newest volume snapshots into the
# dr-verify namespace, checks the data, publishes oikos_dr_verified_timestamp_seconds and
# deletes the namespace. Any failure publishes oikos_dr_verify_success 0, which raises an alert
# at once.
set -eu
ns=dr-verify
metrics=http://victoria-metrics-victoria-metrics-single-server.observability:8428/api/v1/import/prometheus
publish() { curl -fsS --retry 5 --retry-all-errors --data-binary @- "$metrics"; }
# shellcheck disable=SC2329 # runs from the trap
finish() {
  status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    echo "dr-verify: FAILED" >&2
    echo 'oikos_dr_verify_success 0' | publish || true
  fi
  kubectl delete namespace "$ns" --wait=false --ignore-not-found >/dev/null || true
  exit "$status"
}
trap finish EXIT
trap 'exit 1' TERM INT
# A leftover from an aborted run must not pass for a fresh restore.
kubectl delete namespace "$ns" --ignore-not-found --timeout=10m
kubectl create namespace "$ns"
kubectl -n "$ns" create configmap dr-verify-check --from-file=check_data.py=/restore/check_data.py
kubectl -n "$ns" apply -f /restore/restore.yaml
kubectl -n "$ns" wait externalsecret --all --for=condition=Ready --timeout=5m

# 1. Volumes: every snapshot restored, then opened by the image that owns the data.
# Restic retries a damaged object for a long time before VolSync reports a failure, so the wait has
# its own limit and shows what the mover said.
restored() { # claim
  tries=$((${RESTORE_TIMEOUT_MINUTES:-45} * 6))
  while [ "$tries" -gt 0 ]; do
    state=$(kubectl -n "$ns" get replicationdestination "$1" \
      -o jsonpath='{.status.lastManualSync} {.status.latestMoverStatus.result}')
    case $state in
      "dr-verify Successful")
        # VolSync also calls it a success when the repository holds no snapshot at all.
        if kubectl -n "$ns" get replicationdestination "$1" -o jsonpath='{.status.latestMoverStatus.logs}' |
          grep -q 'No data will be restored'; then
          echo "volume $1 has no snapshot to restore" >&2
          return 1
        fi
        echo "restored $1"
        return 0 ;;
      *Failed) break ;;
    esac
    tries=$((tries - 1))
    sleep 10
  done
  kubectl -n "$ns" get replicationdestination "$1" -o jsonpath='{.status.latestMoverStatus.logs}' >&2 || true
  kubectl -n "$ns" logs "job/volsync-dst-$1" --tail=20 >&2 || true
  echo "volume $1 was not restored" >&2
  return 1
}
for claim in praxis-data noesis-data metron-state modulo-uploads; do restored "$claim"; done
for app in praxis noesis metron; do
  claim=$app-data check='python /check/check_data.py'
  if [ "$app" = metron ]; then
    # A database can be whole and name files that are not. Metron compares each file with its
    # receipt; a lakehouse without a single table is no backup either.
    claim=metron-state
    check="$check; ls /restore/*/current_manifest.json; metron --root /restore doctor"
  fi
  spec=$(kubectl -n "$app" get statefulset,deployment -l "app=$app" \
    -o jsonpath="{.items[0].spec.template.spec.containers[?(@.name==\"$app\")].image} {.items[0].spec.template.spec.securityContext.runAsUser}")
  sed "s#IMAGE#${spec% *}#; s#UID#${spec#* }#g; s#APP#$app#g; s#CLAIM#$claim#; s#CHECK#$check#" /restore/check-job.yaml | kubectl -n "$ns" apply -f -
  tries=360
  until [ "$(kubectl -n "$ns" get job "check-$app" -o jsonpath='{.status.succeeded}')" = 1 ]; do
    tries=$((tries - 1))
    if [ "$tries" -eq 0 ] || [ "$(kubectl -n "$ns" get job "check-$app" -o jsonpath='{.status.failed}')" = 1 ]; then
      kubectl -n "$ns" logs "job/check-$app" --tail=50 >&2 || true
      echo "data of $app is damaged" >&2
      exit 1
    fi
    sleep 5
  done
  echo "checked $app: $(kubectl -n "$ns" logs "job/check-$app" --tail=1)"
done

# 2. PostgreSQL: a new CNPG cluster recovered from the backup store. The dump reads every row.
kubectl -n "$ns" wait cluster/modulo-restore --for=condition=Ready --timeout=45m
db() { kubectl -n "$ns" exec modulo-restore-1 -c postgres -- "$@"; }
db pg_isready -q
migrations=$(db psql -U postgres -d modulodb -Atc 'select count(*) from flyway_schema_history where success')
[ "$migrations" -gt 0 ] || { echo "restored database has no migrations" >&2; exit 1; }
db pg_dump -U postgres -d modulodb -f /dev/null

# 3. Freshness gauge; the alert OikosDrVerificationStale fires when it ages past 8 days.
printf 'oikos_dr_verified_timestamp_seconds %s\noikos_dr_verify_success 1\n' "$(date +%s)" | publish
echo "dr-verify: restore verified ($migrations migrations)"
