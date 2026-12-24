#!/usr/bin/env bash
# Proves the admission policies against a real API server: sabotaged and unsigned workloads are
# refused, the platform's own pods and the suite's workloads get in.
source "$(dirname "$0")/../lib/cluster.sh"
start_kind admission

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
yq 'select(.kind == "Cluster") | .spec.instances = 1 | .spec.storage = {"size": "1Gi"} | del(.spec.plugins, .spec.postgresql.synchronous)' apps/modulo/modulo.yaml | kubectl apply -f -
if kubectl -n modulo wait cluster/modulo-db --for=condition=Ready --timeout=5m; then
  version=$(kubectl -n modulo exec modulo-db-1 -c postgres -- psql -U postgres -d modulodb -Atc "select extversion from pg_extension where extname = 'vector'")
  if [[ $version ]]; then echo "ok   database pod admitted and running, pgvector $version"; else echo "FAIL pgvector missing"; fail=1; fi
else
  kubectl -n modulo get events --sort-by=.lastTimestamp | tail -15; fail=1
fi
finish
