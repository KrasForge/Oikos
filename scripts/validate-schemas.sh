#!/usr/bin/env bash
# Builds every kustomization and validates each object against its Kubernetes or CRD schema.
# A kind without a published schema is an error, so nothing is skipped silently.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export cache=${KUBECONFORM_CACHE:-.cache/schemas}
mkdir -p "$cache"
check() {
  local out
  if out=$(set -o pipefail; kustomize build "$1" | kubeconform -strict -summary -cache "$cache" -kubernetes-version 1.34.1 \
    -skip CustomResourceDefinition \
    -schema-location default \
    -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' 2>&1); then
    echo "ok   $1: $out"
  else
    echo "FAIL $1: $out"; return 1
  fi
}
export -f check
# shellcheck disable=SC2016 # $1 expands in the child shell
for dir in clusters/prod/argocd-root infrastructure/[0-9]* infrastructure/[0-9]*/* apps/*; do
  [[ -f $dir/kustomization.yaml ]] && printf '%s\0' "$dir"
done | xargs -0 -P 6 -I{} bash -c 'check "$1"' _ {}
