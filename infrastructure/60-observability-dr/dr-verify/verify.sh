#!/bin/sh
# Weekly scratch restore (OIKOS-INV-05): a backup counts only after it has been restored and
# checked. Restores Modulo's newest database backup and the newest volume snapshots into the
# dr-verify namespace, checks the data, publishes oikos_dr_verified_timestamp_seconds and
# deletes the namespace. Metron joins once it has an image and a running job (apps/metron).
set -eu
ns=dr-verify
cleanup() { kubectl delete namespace "$ns" --wait=false --ignore-not-found >/dev/null; }
trap cleanup EXIT
# A leftover from an aborted run must not pass for a fresh restore.
kubectl delete namespace "$ns" --ignore-not-found --timeout=10m
kubectl create namespace "$ns"
kubectl -n "$ns" create configmap dr-verify-check --from-file=check_data.py=/restore/check_data.py
kubectl -n "$ns" apply -f /restore/restore.yaml
kubectl -n "$ns" wait externalsecret --all --for=condition=Ready --timeout=5m

# 1. PostgreSQL: a new CNPG cluster recovered from the production backup store.
kubectl -n "$ns" wait cluster/modulo-restore --for=condition=Ready --timeout=45m
migrations=$(kubectl -n "$ns" exec modulo-restore-1 -c postgres -- \
  psql -U postgres -d modulodb -Atc 'select count(*) from flyway_schema_history where success')
[ "$migrations" -gt 0 ] || { echo "restored database has no migrations" >&2; exit 1; }

# 2. Volumes: every snapshot restored, then opened by the image that owns the data.
for claim in praxis-data noesis-data modulo-uploads; do
  kubectl -n "$ns" wait "replicationdestination/$claim" \
    --for=jsonpath='{.status.lastManualSync}'=dr-verify --timeout=45m
done
for app in praxis noesis; do
  image=$(kubectl -n "$app" get statefulset,deployment -l "app=$app" \
    -o jsonpath='{.items[0].spec.template.spec.containers[0].image}')
  sed "s#IMAGE#$image#; s#APP#$app#g" /restore/check-job.yaml | kubectl -n "$ns" apply -f -
  if ! kubectl -n "$ns" wait "job/check-$app" --for=condition=Complete --timeout=30m; then
    kubectl -n "$ns" logs "job/check-$app" --tail=50 >&2 || true
    exit 1
  fi
done

# 3. Freshness gauge; the alert OikosDrVerificationStale fires when it ages past 8 days.
printf 'oikos_dr_verified_timestamp_seconds %s\n' "$(date +%s)" |
  curl -fsS --data-binary @- http://victoria-metrics-victoria-metrics-single-server.observability:8428/api/v1/import/prometheus
echo "dr-verify: restore verified ($migrations migrations)"
