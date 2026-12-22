#!/usr/bin/env bash
# Proves the ZAP scan after every sync: Argo CD, installed with our values, syncs the real PostSync
# job. A site with a finding of high risk turns the sync red, a clean site and a reviewed finding
# do not, and a site that does not answer is a failure too.
source "$(dirname "$0")/../lib/cluster.sh"
# shellcheck source=tests/lib/edge.sh
source "$root/tests/lib/edge.sh"

python3 - <<'PY'
import sys
sys.path.insert(0, "apps/modulo/release-gates")
import scan
known = scan.reviewed("# comment\n10062\t^http://site/a$\twhy\n")
alert = lambda uris, risk="3", rule="10062", **more: {"pluginid": rule, "name": "x", "riskcode": risk, "instances": [{"uri": u} for u in uris], **more}
new = lambda *alerts: len(list(scan.new_high_alerts({"site": [{"alerts": list(alerts)}]}, known)))
assert new(alert(["http://site/a"])) == 0, "reviewed"
assert new(alert(["http://site/a", "http://site/b"])) == 1, "one instance is not reviewed"
assert new(alert(["http://site/a"], rule="40018")) == 1, "another rule"
assert new(alert(["http://site/a"], count="7")) == 1, "instances the report does not list"
assert new(alert([])) == 1, "no instances"
assert new(alert(["http://site/b"], risk="2")) == 0, "medium"
print("ok   reviewed findings are skipped only when every instance matches")
PY

start_kind dast
{ stub_image site --build-arg ROLE=frontend; stub_image site-leak --build-arg ROLE=frontend --build-arg FAULT=leak; } & a=$!
{ yq 'select(.metadata.name == "argocd" and .kind == "Application")' clusters/prod/argocd-root/platform.yaml > "$work/argocd.yaml"
  yq '.spec.source.helm.valuesObject' "$work/argocd.yaml" > "$work/argocd.values.yaml"
  helm install argocd argo-cd --repo "$(yq .spec.source.repoURL "$work/argocd.yaml")" --version "$(yq .spec.source.targetRevision "$work/argocd.yaml")" \
    --namespace argocd --create-namespace -f "$work/argocd.values.yaml" --wait --timeout 8m >/dev/null; echo "installed argocd"; } & b=$!
wait "$a"; wait "$b"
kubectl apply -f clusters/prod/argocd-root/projects.yaml
if ! yq 'select(.metadata.name == "apps") | .spec.destinations[].namespace' clusters/prod/argocd-root/projects.yaml | grep -qx release-gates; then
  echo "NOTE the project apps in clusters/prod/argocd-root/projects.yaml still has to allow the namespace release-gates"
  kubectl -n argocd patch appproject apps --type json -p '[{"op": "add", "path": "/spec/destinations/-", "value": {"server": "https://kubernetes.default.svc", "namespace": "release-gates"}}]'
fi

# Argo CD reads the commit under test from GitHub, as in production.
sync() { # stub image tag, kustomize patches: syncs once and prints the phase
  kubectl -n argocd delete application dast --ignore-not-found --wait >/dev/null
  kubectl apply -f - >/dev/null <<YAML
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: dast, namespace: argocd, finalizers: [resources-finalizer.argocd.argoproj.io]}
spec:
  project: apps
  source:
    repoURL: https://github.com/${GITHUB_REPOSITORY:-KrasForge/Oikos}.git
    path: tests/edge/dast
    targetRevision: $(git rev-parse HEAD)
    kustomize: {images: ['oikos-stub=oikos-stub:$1'], patches: ${2:-[]}}
  destination: {server: https://kubernetes.default.svc, namespace: release-gates}
YAML
  kubectl -n argocd patch application dast --type merge -p '{"operation": {"sync": {"syncOptions": ["CreateNamespace=true"]}}}' >/dev/null
  for _ in $(seq 200); do
    phase=$(kubectl -n argocd get application dast -o jsonpath='{.status.operationState.phase}')
    [[ $phase == @(Succeeded|Failed|Error) ]] && break
    sleep 3
  done
  kubectl -n argocd get application dast -o json | jq -r '.status.operationState | "     \(.phase): \(.message)", (.syncResult.resources[]? | select(.hookType) | "     \(.hookType) \(.kind)/\(.name): \(.hookPhase) \(.message)")'
  kubectl -n release-gates logs job/modulo-zap-baseline --tail=8 2>/dev/null || true
}

sync site
if [[ $phase == Succeeded ]]; then ok "clean site: sync succeeded after the scan"; else bad "clean site: sync $phase"; fi
sync site-leak
if [[ $phase == Failed ]] && kubectl -n release-gates logs job/modulo-zap-baseline | grep -q '^HIGH 10062'; then ok "finding of high risk: sync failed"
else bad "finding of high risk: sync $phase"; fi
sync site-leak '[{target: {kind: ConfigMap, name: modulo-dast}, patch: "[{\"op\": \"replace\", \"path\": \"/data/false-positives.tsv\", \"value\": \"10062\\t^http://site.release-gates.svc:8080(/.*)?$\\ttest\"}]"}]'
if [[ $phase == Succeeded ]] && kubectl -n release-gates logs job/modulo-zap-baseline | grep -q '^reviewed, not counted: 10062'; then ok "reviewed finding: sync succeeded"
else bad "reviewed finding: sync $phase"; fi
sync site '[{target: {kind: Service, name: site}, patch: "[{\"op\": \"add\", \"path\": \"/spec/ports/0/targetPort\", \"value\": 9999}]"}]'
if [[ $phase == Failed ]]; then ok "site not reachable: sync failed"; else bad "site not reachable: sync $phase"; fi
finish
