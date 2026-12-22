#!/usr/bin/env bash
# Trivy Operator with the platform's values: a running image with known holes gets a report, the
# report follows our severity settings, and its numbers are where Alloy scrapes them.
source "$(dirname "$0")/../lib/cluster.sh"
start_kind trivy
install trivy-operator
kubectl create namespace scan-test
kubectl -n scan-test create deployment old-nginx \
  --image=nginx:1.14.2@sha256:f7988fb6c02e0ce69257d9bd9cf37ae20a60f1df7563c3a2a6abe24160306b8d

report() { kubectl -n scan-test get vulnerabilityreports.aquasecurity.github.io -o json; }
for _ in {1..120}; do
  [[ $(report | jq '.items | length') -gt 0 ]] && break
  sleep 5
done
report > "$work/report.json"
if jq -e '.items | length > 0' "$work/report.json" >/dev/null; then
  ok "report: $(jq -c '.items[0].report | {image: .artifact.repository, tag: .artifact.tag, summary}' "$work/report.json")"
else
  bad "no vulnerability report after ten minutes"
  kubectl -n trivy-system get pods; kubectl -n trivy-system logs deployment/trivy-operator --tail=40
  finish
fi
check() { if jq -e "$2" "$work/report.json" >/dev/null; then ok "$1"; else bad "$1"; fi; }
check "critical vulnerabilities are found" '.items[0].report.summary.criticalCount > 0'
check "only high and critical ones are reported" '[.items[].report.vulnerabilities[].severity] | unique - ["HIGH", "CRITICAL"] == []'
check "only ones with a fix are reported" '[.items[].report.vulnerabilities[].fixedVersion] | all(. != "")'

pod=$(kubectl -n trivy-system get pods -l app.kubernetes.io/name=trivy-operator -o json |
  jq -r '.items[] | select(.metadata.annotations["prometheus.io/scrape"] == "true") | [.metadata.name, .metadata.annotations["prometheus.io/port"]] | join(" ")')
read -r name port <<<"$pod"
found=
for _ in {1..30}; do
  kubectl get --raw "/api/v1/namespaces/trivy-system/pods/$name:$port/proxy/metrics" > "$work/metrics" || true
  if grep -E '^trivy_image_vulnerabilities\{.*namespace="scan-test".*severity="Critical"' "$work/metrics" | grep -vq ' 0$'; then found=1; break; fi
  sleep 2
done
if [[ $found ]]; then ok "critical count exported on the annotated port $port"; else bad "no metric for scan-test"; grep -m5 '^trivy_' "$work/metrics"; fi
finish
