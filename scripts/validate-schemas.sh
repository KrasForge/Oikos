#!/usr/bin/env bash
# Builds every kustomization and validates each object against its Kubernetes or CRD schema.
# A kind without a published schema is an error, so nothing is skipped silently.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
export cache=${KUBECONFORM_CACHE:-.cache/schemas}
mkdir -p "$cache"
check() {
  # A cache of its own, and one worker: kubeconform reads files that another is still writing ("EOF").
  local out own=$cache/${1//\//_}
  mkdir -p "$own"
  if out=$(set -o pipefail; kustomize build "$1" | kubeconform -strict -summary -cache "$own" -n 1 -kubernetes-version 1.36.8 \
    -skip CustomResourceDefinition \
    -schema-location default \
    -schema-location 'policies/tetragon/schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' \
    -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' 2>&1); then
    echo "ok   $1: $out"
  else
    echo "FAIL $1: $out"; return 1
  fi
}
export -f check
# shellcheck disable=SC2016 # $1 expands in the child shell
for dir in clusters/prod/argocd-root infrastructure/[0-9]* infrastructure/[0-9]*/* apps/* policies/tetragon; do
  [[ -f $dir/kustomization.yaml ]] && printf '%s\0' "$dir"
done | xargs -0 -P 6 -I{} bash -c 'check "$1"' _ {}
