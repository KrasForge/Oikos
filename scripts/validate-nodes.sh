#!/usr/bin/env bash
# Validates the node definitions without touching a machine: OpenTofu, and a throwaway Talos
# config with the real patches applied.
set -Eeuo pipefail
cd "$(dirname "$0")/../clusters/prod"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TF_VAR_state_passphrase=validation-only-passphrase
tofu -chdir=opentofu fmt -check
tofu -chdir=opentofu init -backend=false -input=false >/dev/null
tofu -chdir=opentofu validate -no-color
talosctl gen config oikos https://192.0.2.10:6443 --output "$work" >/dev/null 2>&1 \
  --config-patch @talos/patches/common.yaml --config-patch @talos/patches/role-core.yaml \
  --config-patch @talos/patches/role-kvm.yaml
for role in controlplane worker; do talosctl validate --config "$work/$role.yaml" --mode metal --strict; done
