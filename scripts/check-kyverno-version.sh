#!/usr/bin/env bash
# The CLI that tests the policies must be the version the cluster runs: an older one accepts
# policy formats the server refuses.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
chart=$(yq 'select(.metadata.name == "kyverno") | .spec.source.targetRevision' infrastructure/10-security-policy/applications.yaml)
server=$(helm show chart kyverno --repo https://kyverno.github.io/kyverno --version "$chart" | yq .appVersion)
cli=$(kyverno version | awk '/^Version:/ {print $2}')
[[ ${server#v} == "${cli#v}" ]] || { echo "Kyverno CLI $cli does not match chart $chart (server $server); change .mise.toml" >&2; exit 1; }
