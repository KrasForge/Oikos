#!/usr/bin/env bash
# Checks NAME@DIGEST with Cosign against the identity in an ImageValidatingPolicy file, so the
# publisher learns at once whether the cluster will accept the image.
set -Eeuo pipefail
image=$1 policy=$2
keyless=$(yq -o=json '.spec.attestors[0].cosign.keyless' "$policy")
get() { jq -er "$1" <<<"$keyless"; }
who=(--certificate-oidc-issuer "$(get '.identities[0].issuer')" --certificate-identity "$(get '.identities[0].subject')"
  --certificate-github-workflow-ref "$(get '.additionalExtensions.githubWorkflowRef')")
cosign verify "${who[@]}" "$image" >/dev/null
cosign verify-attestation --type cyclonedx "${who[@]}" "$image" >/dev/null
echo "$image: signature and SBOM verified"
