#!/usr/bin/env bash
# shellcheck shell=bash
# Shared by tests/cluster/*.sh. Usage:
#   source "$(dirname "$0")/../lib/cluster.sh"; start_kind NAME
# Every script in tests/cluster/ becomes its own CI job (.github/workflows/ci.yml).
set -Eeuo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig
fail=0
# The newest 1.36 there is a node image for; clusters/prod runs a later patch release.
node_image=kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5

start_kind() { # NAME [kind config file]; KEEP=1 leaves the cluster running
  cluster=$1
  # shellcheck disable=SC2329 # runs from the trap
  cleanup() {
    if [[ ${KEEP:-} ]]; then echo "KUBECONFIG=$KUBECONFIG"; return; fi
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    rm -rf "$work"
  }
  trap cleanup EXIT
  kind create cluster --name "$cluster" --wait 120s --image "$node_image" ${2:+--config "$2"}
}

ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
finish() { exit "$fail"; }
state_of() { # namespace: why an installation did not end
  kubectl -n "$1" get pods -o wide || true
  kubectl -n "$1" get events --field-selector type=Warning --sort-by=.lastTimestamp | tail -20 | cut -c1-300 || true
}

# Installs a chart exactly as Argo CD would: same version and values from infrastructure/.
install() { # application-name: the same chart, version and values Argo CD would use
  local app=$1 file
  file=$(grep -l "^  name: $app\$" infrastructure/*/applications.yaml)
  app=$app yq 'select(.metadata.name == strenv(app))' "$file" > "$work/$app.yaml"
  yq '.spec.source.helm.valuesObject // {}' "$work/$app.yaml" > "$work/$app.values.yaml"
  helm install "$app" "$(yq .spec.source.chart "$work/$app.yaml")" --repo "$(yq .spec.source.repoURL "$work/$app.yaml")" \
    --version "$(yq .spec.source.targetRevision "$work/$app.yaml")" --namespace "$(yq .spec.destination.namespace "$work/$app.yaml")" \
    --create-namespace -f "$work/$app.values.yaml" --wait --timeout 6m >/dev/null 2>"$work/$app.log" || { cat "$work/$app.log"; state_of "$(yq .spec.destination.namespace "$work/$app.yaml")"; return 1; }
  echo "installed $app"
}
# The internal CA and its trust bundle, without the public issuer. A webhook's pod can be ready a moment
# before its Service leads to it. Argo CD would try again, so this does too, but only for that error.
apply_pki() {
  local out
  yq 'select(.metadata.name != "letsencrypt")' infrastructure/00-networking-pki/pki.yaml > "$work/pki.yaml"
  for _ in {1..30}; do
    if out=$(kubectl apply -f "$work/pki.yaml" 2>&1); then echo "applied the internal CA"; return 0; fi
    grep -q 'failed calling webhook' <<<"$out" || break
    sleep 2
  done
  echo "$out" >&2; return 1
}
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
