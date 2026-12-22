#!/usr/bin/env bash
# Boots a throwaway kind cluster with the pinned cert-manager, Kyverno and CloudNativePG and
# proves the admission policies against a real API server: sabotaged and unsigned workloads
# are refused, the platform's own pods get in. KEEP=1 leaves the cluster running.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
name=oikos-smoke
work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig
# shellcheck disable=SC2329 # runs from the trap
cleanup() {
  if [[ ${KEEP:-} ]]; then echo "KUBECONFIG=$KUBECONFIG"; return; fi
  kind delete cluster --name "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
kind create cluster --name "$name" --wait 120s

install() { # application-name: the same chart, version and values Argo CD would use
  local app=$1 file
  file=$(grep -l "^  name: $app\$" infrastructure/*/applications.yaml)
  app=$app yq 'select(.metadata.name == strenv(app))' "$file" > "$work/$app.yaml"
  yq '.spec.source.helm.valuesObject // {}' "$work/$app.yaml" > "$work/$app.values.yaml"
  helm install "$app" "$(yq .spec.source.chart "$work/$app.yaml")" --repo "$(yq .spec.source.repoURL "$work/$app.yaml")" \
    --version "$(yq .spec.source.targetRevision "$work/$app.yaml")" --namespace "$(yq .spec.destination.namespace "$work/$app.yaml")" \
    --create-namespace -f "$work/$app.values.yaml" --wait --timeout 6m >/dev/null 2>"$work/$app.log" || { cat "$work/$app.log"; return 1; }
  echo "installed $app"
}
kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
install cert-manager & a=$!; install kyverno & b=$!; install cloudnative-pg & c=$!
wait "$a"; wait "$b"; wait "$c"
install plugin-barman-cloud
kubectl apply -f policies/kyverno/policies
for kind in validatingpolicies.policies.kyverno.io imagevalidatingpolicies.policies.kyverno.io; do
  kubectl wait "$kind" --all --for=jsonpath='{.status.conditionStatus.ready}'=true --timeout=120s
done
for app in praxis noesis metron techne laplace modulo; do
  yq 'select(.kind == "Namespace")' "apps/$app/$app.yaml" | kubectl apply -f -
done
kubectl create namespace observability; kubectl create namespace dr-verify

fail=0
refused() { # label, policy that must refuse it, kubectl arguments
  local label=$1 policy=$2 out; shift 2
  if out=$(kubectl "$@" --dry-run=server 2>&1); then echo "FAIL $label was admitted"; fail=1
  elif grep -q "$policy" <<<"$out"; then echo "ok   $label refused by $policy"
  else echo "FAIL $label refused for another reason: $out"; fail=1; fi
}
admitted() {
  local label=$1 out; shift
  if out=$(kubectl "$@" --dry-run=server 2>&1); then echo "ok   $label admitted"; else echo "FAIL $label: $out"; fail=1; fi
}
refused "mutable tag" require-image-digest apply -f tests/sabotage/latest-tag.yaml
refused "foreign registry" restrict-image-registries apply -f tests/sabotage/unsigned-image.yaml
refused "privileged pod" disallow-privileged apply -f tests/sabotage/privileged.yaml
refused "two writers" enforce-rwo-single-writer apply -f tests/sabotage/dual-replica-rwo.yaml
refused "unsigned suite image" verify-images apply -f policies/kyverno/tests/good.yaml
refused "sandbox without user namespace" require-user-namespaces apply -f policies/kyverno/tests/bwrap-bad.yaml
as=(--as=system:serviceaccount:observability:dr-verify)
kubectl create clusterrolebinding dr-verify-test --clusterrole=cluster-admin --serviceaccount=observability:dr-verify >/dev/null
refused "restore job writing to an app" confine-dr-verify "${as[@]}" -n praxis create configmap x
refused "restore job deleting an app namespace" confine-dr-verify "${as[@]}" delete namespace praxis
admitted "restore job in its own namespace" "${as[@]}" -n dr-verify create configmap x

# The suite's own workloads pass every rule except the signature, which needs published images.
kubectl delete -f policies/kyverno/policies/verify-images.yaml >/dev/null
for app in praxis noesis metron techne laplace modulo; do
  kustomize build "apps/$app" | yq 'select(.kind == "Deployment" or .kind == "StatefulSet" or .kind == "CronJob" or .kind == "Service" or .kind == "PersistentVolumeClaim" or .kind == "ConfigMap")' > "$work/$app.workloads.yaml"
  admitted "workloads of $app" apply -f "$work/$app.workloads.yaml"
  # Pods are judged on their own too: Pod Security rejects them only when they are created.
  yq 'select(.spec.template.spec.containers) | {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": .metadata.name, "namespace": .metadata.namespace, "labels": .spec.template.metadata.labels}, "spec": .spec.template.spec} | del(.spec.serviceAccountName)' "$work/$app.workloads.yaml" > "$work/$app.pods.yaml"
  if [[ -s $work/$app.pods.yaml ]]; then admitted "pods of $app" apply -f "$work/$app.pods.yaml"; fi
done
kustomize build apps/modulo | yq 'select(.kind == "Rollout") | {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "modulo-backend", "namespace": "modulo"}, "spec": .spec.template.spec}' > "$work/backend.yaml"
admitted "pod of the modulo backend" apply -f "$work/backend.yaml"

# A real database pod under the real policies, with the pinned image and the pgvector setup.
yq 'select(.kind == "Cluster") | .spec.instances = 1 | .spec.storage = {"size": "1Gi"} | del(.spec.plugins)' apps/modulo/modulo.yaml | kubectl apply -f -
if kubectl -n modulo wait cluster/modulo-db --for=condition=Ready --timeout=5m; then
  version=$(kubectl -n modulo exec modulo-db-1 -c postgres -- psql -U postgres -d modulodb -Atc "select extversion from pg_extension where extname = 'vector'")
  if [[ $version ]]; then echo "ok   database pod admitted and running, pgvector $version"; else echo "FAIL pgvector missing"; fail=1; fi
else
  kubectl -n modulo get events --sort-by=.lastTimestamp | tail -15; fail=1
fi
exit "$fail"
