#!/usr/bin/env bash
# Proves the canary of Modulo's backend with our real Rollout, AnalysisTemplates, HTTPRoute and
# plugin settings: a release that answers 5xx, is slow, publishes no metrics or leaks data is
# aborted and gets no more traffic, a good one goes to 100%. The images are stubs with the
# backend's ports and metric names (tests/edge/stub); only waiting times are shortened.
source "$(dirname "$0")/../lib/cluster.sh"
# shellcheck source=tests/lib/edge.sh
source "$root/tests/lib/edge.sh"
start_kind modulo
local_nvme

{ stub_image good; stub_image errors --build-arg FAULT=errors; stub_image slow --build-arg FAULT=slow
  stub_image unmeasured --build-arg FAULT=unmeasured; stub_image leak --build-arg FAULT=leak; stub_image better; } & a=$!
install_envoy_gateway & b=$!
install argo-rollouts & c=$!
# VictoriaMetrics under its real name. It scrapes by the pod annotations and sets the labels that
# the Alloy configuration sets on the platform (tests/cluster/observability.sh proves that one).
{ metrics=$(yq 'select(.metadata.name == "victoria-metrics") | .spec.source' infrastructure/60-observability-dr/applications.yaml)
  yq '.helm.valuesObject' <<<"$metrics" > "$work/metrics.yaml"
  cat > "$work/scrape.yaml" <<'YAML'
server:
  scrape:
    enabled: true
    config:
      global: {scrape_interval: 5s}
      scrape_configs:
        - job_name: pods
          kubernetes_sd_configs: [{role: pod}]
          relabel_configs:
            - {source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_scrape], regex: "true", action: keep}
            - {source_labels: [__meta_kubernetes_pod_ip, __meta_kubernetes_pod_annotation_prometheus_io_port], separator: ":", target_label: __address__}
            - {source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_path], regex: (.+), target_label: __metrics_path__}
            - {source_labels: [__meta_kubernetes_namespace], target_label: namespace}
            - {source_labels: [__meta_kubernetes_pod_name], target_label: pod}
            - {source_labels: [__meta_kubernetes_pod_label_rollouts_pod_template_hash], target_label: rollouts_pod_template_hash}
YAML
  helm install victoria-metrics "$(yq .chart <<<"$metrics")" --repo "$(yq .repoURL <<<"$metrics")" --version "$(yq .targetRevision <<<"$metrics")" \
    --namespace observability --create-namespace -f "$work/metrics.yaml" -f "$work/scrape.yaml" --wait --timeout 6m >/dev/null
  echo "installed victoria-metrics"; } & d=$!
wait "$a"; wait "$b"; wait "$c"; wait "$d"
stub_idp
deploy_edge

# What the operators and External Secrets would create.
kustomize build apps/modulo > "$work/modulo.yaml"
yq 'select(.kind == "Namespace" and .metadata.name == "modulo")' "$work/modulo.yaml" | kubectl apply -f -
kubectl -n modulo create secret generic modulo --from-literal=PRAXIS_MODULO_TOKEN=stub-token-0123456789
kubectl -n modulo create secret generic modulo-db-app --from-literal=username=modulo --from-literal=password=stub
kubectl -n modulo create secret generic modulo-praxis-client --from-literal=tls.crt=stub --from-literal=tls.key=stub
kubectl -n modulo create secret generic modulo-noesis-client --from-literal=tls.crt=stub --from-literal=tls.key=stub
kubectl -n modulo create configmap oikos-internal-ca --from-literal=oikos-internal-ca.pem=stub
deploy_release_gates

# The real objects. Shortened: pauses, intervals, the wait before the final reading, the load.
yq 'select(.metadata.namespace == "modulo") | select(.kind == "Service" or .kind == "HTTPRoute" or .kind == "SecurityPolicy" or .kind == "PersistentVolumeClaim")' "$work/modulo.yaml" | kubectl apply -f -
yq 'select(.kind == "AnalysisTemplate")
  | (.spec.metrics[] | select(.interval) | .interval) = "10s"
  | (.spec.args[] | select(.name == "delay") | .value) = "45s" | (.spec.args[] | select(.name == "window") | .value) = "3m"
  | (.spec.metrics[] | select(.name == "k6") | .provider.job.spec.template.spec.containers[0].env) += [{"name": "DURATION", "value": "90s"}]' "$work/modulo.yaml" | kubectl apply -f -
rollout() { # stub tag: the release under test
  tag=$1 yq 'select(.kind == "Rollout")
    | .spec.template.spec.containers[0].image = "oikos-stub:" + strenv(tag)
    | (.spec.strategy.canary.steps[] | select(.pause) | .pause.duration) = "20s"' "$work/modulo.yaml" | kubectl apply -f - >/dev/null
}
state() { kubectl -n modulo get rollout modulo-backend -o json; }
weights() { kubectl -n modulo get httproute modulo -o json | jq -r '[.spec.rules[0].backendRefs[] | "\(.name)=\(.weight)"] | join(" ")'; }
analyses() { # name, phase and failed measurements of this release's analysis runs
  kubectl -n modulo get analysisruns -l "rollouts-pod-template-hash=$(state | jq -r .status.currentPodHash)" -o json |
    jq -r '.items[] | "     \(.metadata.name): \(.status.phase) \([.status.metricResults[]? | select(.phase != "Successful" and .phase != "Running") | "\(.name)=\(.phase) \(.measurements[-1].value // .message // "")"] | join(", "))"'
}
wait_for() { # seconds, jq condition on the rollout
  local end=$((SECONDS + $1))
  while ((SECONDS < end)); do state | jq -e "(.metadata.generation | tostring) == .status.observedGeneration and ($2)" >/dev/null && return 0; sleep 2; done
  return 1
}

rollout good
if ! wait_for 240 '.status.phase == "Healthy"'; then state | jq .status; kubectl -n modulo get pods,events; exit 1; fi
find_edge
editor=(-H "Authorization: Bearer $(token editor)")
settled 200 "${editor[@]}" /api/me
expect "stable version, no token" 401 /api/me

# Users: 10 requests a second through the edge for the rest of the test, one line per answer.
(while sleep 0.1; do printf '%s %s\n' "$(date +%s)" "$(edge -o /dev/null -w '%{http_code} %header{x-served-by}' "${editor[@]}" /api/notes || true)" >> "$work/traffic"; done) & users=$!
trap 'kill $users 2>/dev/null || true; cleanup' EXIT

bad_release() { # tag, metric that has to fail
  local tag=$1 metric=$2 since stop verdict
  since=$(date +%s)
  rollout "$tag"
  if ! wait_for 600 '.status.abort == true'; then bad "release $tag was not aborted"; state | jq .status; analyses; return; fi
  echo "     aborted after $(($(date +%s) - since)) s: $(state | jq -r .status.message)"; analyses
  if [[ $(analyses) =~ $metric=(Failed|Error) ]]; then ok "release $tag aborted by $metric"; else bad "release $tag aborted, but not by $metric"; fi
  awk -v s="$since" '$1 >= s' "$work/traffic" > "$work/before"
  if grep -q "backend $tag" "$work/before"; then ok "release $tag had real traffic before"; else bad "release $tag never had traffic"; fi
  for _ in {1..60}; do [[ $(weights) == "modulo-backend=100 modulo-backend-canary=0" ]] && break; sleep 1; done
  stop=$(date +%s)
  if [[ $(weights) == "modulo-backend=100 modulo-backend-canary=0" ]]; then ok "route is back at 100/0"; else bad "route is at $(weights)"; fi
  # From the reading that found the violation to the last request the bad release can get.
  verdict=$(kubectl -n modulo get analysisruns -l "rollouts-pod-template-hash=$(state | jq -r .status.currentPodHash)" -o json |
    jq --arg m "$metric" '[.items[].status.metricResults[]? | select(.name == $m) | .measurements[]? | select(.phase == "Failed" or .phase == "Error") | .finishedAt | fromdate] | max // 0')
  if ((verdict > 0 && stop - verdict <= 60)); then ok "release $tag rolled back $((stop - verdict)) s after the verdict"; else bad "rollback of $tag took $((stop - verdict)) s after the verdict"; fi
  sleep 3; stop=$(date +%s)
  sleep 15
  awk -v s="$stop" '$1 > s' "$work/traffic" > "$work/after"
  if [[ $(wc -l < "$work/after") -gt 20 ]] && ! grep -qv '200 backend good$' "$work/after"; then ok "after the abort every answer is a 200 from the stable version ($(wc -l < "$work/after") requests)"
  else bad "after the abort: $(cut -d' ' -f2- "$work/after" | sort | uniq -c)"; fi
  # Back to the stable version, which ends the aborted update without a new rollout.
  rollout good
  wait_for 120 '.status.phase == "Healthy"' || bad "stable version is not healthy again"
}

bad_release errors error-rate
bad_release slow read-latency-p95
bad_release unmeasured requests
bad_release leak zap

rollout better
if wait_for 600 '.status.phase == "Healthy" and .status.stableRS == .status.currentPodHash'; then ok "good release promoted to 100%"; analyses
else bad "good release not promoted"; state | jq .status; analyses; kubectl -n release-gates logs -l job-name --tail=40 --prefix; fi
sleep 5
if [[ $(edge "${editor[@]}" -o /dev/null -w '%header{x-served-by}' /api/notes) == "backend better" ]]; then ok "users get the new version"; else bad "users do not get the new version"; fi
finish
