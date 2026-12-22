#!/usr/bin/env bash
# Proves the load gate: the k6 Operator runs the suite of apps/modulo/release-gates against a
# backend, passes a healthy one, and fails one that is too slow, one that answers 5xx and one
# that is not there. The canary uses the same script (tests/cluster/modulo.sh).
source "$(dirname "$0")/../lib/cluster.sh"
# shellcheck source=tests/lib/edge.sh
source "$root/tests/lib/edge.sh"
start_kind slo
{ stub_image good; stub_image slow --build-arg FAULT=slow; stub_image errors --build-arg FAULT=errors; } & a=$!
# install() creates the namespace, and so does this chart unless told not to; Argo CD copes with both.
{ operator=$(yq 'select(.metadata.name == "k6-operator") | .spec' infrastructure/60-observability-dr/applications.yaml)
  yq '.source.helm.valuesObject // {}' <<<"$operator" > "$work/k6-operator.yaml"
  helm install k6-operator k6-operator --repo "$(yq .source.repoURL <<<"$operator")" --version "$(yq .source.targetRevision <<<"$operator")" \
    --namespace "$(yq .destination.namespace <<<"$operator")" --create-namespace -f "$work/k6-operator.yaml" --set namespace.create=false --wait --timeout 6m >/dev/null
  echo "installed k6-operator"; } & b=$!
wait "$a"; wait "$b"
stub_idp
deploy_release_gates
kubectl create namespace modulo
kubectl -n modulo create deployment modulo-backend --image=oikos-stub:good --port=8080
kubectl -n modulo expose deployment modulo-backend --port=8080

run() { # label, image tag, expected exit code of k6, limit that has to be exceeded, duration
  local label=$1 tag=$2 want=$3 limit=${4:-} code pod
  kubectl -n modulo set image deployment/modulo-backend "*=oikos-stub:$tag" >/dev/null
  kubectl -n modulo rollout status deployment/modulo-backend --timeout=2m >/dev/null
  kubectl -n release-gates delete testrun modulo-slo --ignore-not-found --wait >/dev/null
  kubectl -n release-gates wait pod -l k6_cr=modulo-slo --for=delete --timeout=60s >/dev/null 2>&1 || true
  kustomize build tests/load | duration=${5:-60s} yq '.spec.runner.env += [{"name": "DURATION", "value": strenv(duration)}]' | kubectl apply -f - >/dev/null
  for _ in $(seq 100); do
    [[ $(kubectl -n release-gates get testrun modulo-slo -o jsonpath='{.status.stage}') == @(finished|error) ]] && break
    sleep 3
  done
  pod=$(kubectl -n release-gates get pod -l k6_cr=modulo-slo,runner=true -o jsonpath='{.items[0].metadata.name}' || true)
  code=$(kubectl -n release-gates get pod "$pod" -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}' || true)
  kubectl -n release-gates logs "$pod" > "$work/k6.log" 2>&1 || true
  grep -E 'p\(95\)|rate|count|✗|crossed' "$work/k6.log" | head -20 || true
  if [[ $code != "$want" ]]; then bad "$label: k6 exited with '$code', expected $want"; kubectl -n release-gates get testrun,jobs,pods; tail -30 "$work/k6.log"
  elif [[ $limit ]] && ! grep crossed "$work/k6.log" | grep -qF "$limit"; then bad "$label failed for another reason"; tail -30 "$work/k6.log"
  else ok "$label: k6 exited with $want ${limit:+because of $limit}"; fi
}
run "healthy backend" good 0
run "slow backend" slow 99 'http_req_duration{operation:read}'
run "backend with 5xx" errors 99 'http_req_failed{scenario:notes}'
run "too few requests to judge" good 99 'http_reqs{operation:read}' 10s
kubectl -n modulo delete service modulo-backend >/dev/null
run "no backend at all" good 99 'http_req_failed{scenario:notes}'
finish
