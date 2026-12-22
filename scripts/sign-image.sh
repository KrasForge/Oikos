#!/usr/bin/env bash
# Signs NAME@DIGEST keyless with Cosign and attaches a signed CycloneDX SBOM, in the form
# policies/kyverno/policies/verify-images.yaml checks. Needs cosign, syft, a registry login and
# the OIDC token of a GitHub Actions job.
set -Eeuo pipefail
image=$1
[[ $image == *@sha256:* ]] || { echo "Sign a digest, not a tag: $image" >&2; exit 1; }
sbom=$(mktemp)
trap 'rm -f "$sbom"' EXIT
syft scan "registry:$image" -q -o cyclonedx-json | jq -c . > "$sbom"
# Kyverno reads at most 10 MB per attestation, and the envelope is base64: refuse here what the
# cluster would refuse later.
size=$(wc -c < "$sbom")
((size < 7000000)) || { echo "SBOM of $size bytes is too large for admission" >&2; exit 1; }
echo "SBOM: $size bytes, $(jq '.components | length' "$sbom") components"
cosign sign --yes "$image"
cosign attest --yes --type cyclonedx --predicate "$sbom" "$image"
