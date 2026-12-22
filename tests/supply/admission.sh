#!/usr/bin/env bash
# Proves image admission end to end with images really signed by GitHub's OIDC identity: only a
# signed image with a signed SBOM from the expected workflow and branch gets in.
#
# Runs in .github/workflows/supply-chain.yml, which may push and sign. A pull request can never
# get the production identity, and that is the first thing checked here. The other cases use a
# copy of the policy that differs from production only in the identity.
source "$(dirname "$0")/../lib/cluster.sh"
image=ghcr.io/krasforge/oikos-admission-test
policy=policies/kyverno/policies/verify-images.yaml
: "${GITHUB_REF:?}" "${GITHUB_WORKFLOW_REF:?}" "${RUN:=$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT}"

fixture() { # VARIANT: builds and pushes an image of its own, prints NAME@DIGEST
  docker build -q --provenance=false --build-arg "VARIANT=$RUN-$1" -t "$image:$RUN-$1" tests/supply >/dev/null
  echo "$image@$(docker push "$image:$RUN-$1" | sed -nE 's/.*digest: (sha256:[0-9a-f]{64}).*/\1/p')"
}
pod() { # NAME, with n=NAME i=IMAGE in the environment
  yq -n '{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": strenv(n), "namespace": "praxis"}, "spec": {
    "securityContext": {"runAsNonRoot": true, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{"name": "app", "image": strenv(i), "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]}}' > "$work/$1.yaml"
}
apply_policy() { # FILE: replaces the policy and waits until the webhook enforces it
  kubectl delete imagevalidatingpolicies.policies.kyverno.io --all >/dev/null
  # Kyverno's own webhook can refuse connections for some seconds after its pods are ready.
  for _ in {1..30}; do kubectl apply -f "$1" 2>"$work/apply.log" && break; sleep 2; done
  kubectl get imagevalidatingpolicies.policies.kyverno.io verify-images >/dev/null || { cat "$work/apply.log"; return 1; }
  kubectl wait imagevalidatingpolicies.policies.kyverno.io --all --for=jsonpath='{.status.conditionStatus.ready}'=true --timeout=120s >/dev/null
  # Ready means compiled; an unsigned image must really be refused before anything is concluded.
  for _ in {1..30}; do
    kubectl apply -f "$work/unsigned.yaml" --dry-run=server >/dev/null 2>&1 || return 0
    sleep 2
  done
  bad "the policy in $1 never took effect"
}

good=$(fixture good)
nosbom=$(fixture nosbom)
# shellcheck disable=SC2034 # read through ${!case}
unsigned=$(fixture unsigned)
scripts/sign-image.sh "$good"
# The real Metron, as large as an application with its real SBOM.
source tests/images/refs.sh
docker build -q --provenance=false --label "run=$RUN" -t "$image:$RUN-metron" -f - "https://github.com/KrasForge/Metron.git#${metron_ref:?}" < tests/images/metron.Dockerfile >/dev/null
metron=$image@$(docker push "$image:$RUN-metron" | sed -nE 's/.*digest: (sha256:[0-9a-f]{64}).*/\1/p')
scripts/sign-image.sh "$metron"
cosign sign --yes "$nosbom"
for case in good nosbom unsigned; do n=$case i=${!case} pod "$case"; done

# The pod of apps/metron as committed, with all its containers; first= is the image of the init container.
metron_pod() { # NAME, with i=IMAGE first=IMAGE in the environment
  yq 'select(.kind == "Deployment") | {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "metron", "namespace": "metron"}, "spec": .spec.template.spec}
    | (.spec.initContainers[], .spec.containers[]).image = strenv(i) | .spec.initContainers[0].image = strenv(first)' apps/metron/metron.yaml > "$work/$1.yaml"
}
i=$metron first=$metron metron_pod metron
i=$metron first=$unsigned metron_pod metron-unsigned-init

start_kind supply
install kyverno
for app in praxis metron; do yq 'select(.kind == "Namespace")' "apps/$app/$app.yaml" | kubectl apply -f -; done

echo "--- the production policy"
apply_policy "$policy"
refused "image signed by another workflow" "must be signed by the Oikos publish workflow" apply -f "$work/good.yaml"
refused "unsigned image" "must be signed by the Oikos publish workflow" apply -f "$work/unsigned.yaml"
refused "Metron's image signed by another workflow" "must be signed by the Oikos publish workflow" apply -f "$work/metron.yaml"
if [[ ${PUBLISHED_DIGEST:-} ]]; then # only on main, where publish-image.yml really publishes
  n=published i=$image@$PUBLISHED_DIGEST pod published
  admitted "image from the publish workflow on main" apply -f "$work/published.yaml"
fi

echo "--- the same policy with the identity of this workflow run"
identity='.spec.attestors[0].cosign.keyless.identities[0].subject'
branch='.spec.attestors[0].cosign.keyless.additionalExtensions.githubWorkflowRef'
s="https://github.com/$GITHUB_WORKFLOW_REF" r=$GITHUB_REF yq "$identity = strenv(s) | $branch = strenv(r)" "$policy" > "$work/test-policy.yaml"
if diff <(yq "del($identity, $branch)" "$policy") <(yq "del($identity, $branch)" "$work/test-policy.yaml"); then
  ok "the test policy differs from production only in the identity"
else bad "the test policy differs in more than the identity"; fi
apply_policy "$work/test-policy.yaml"
admitted "signed image with SBOM" apply -f "$work/good.yaml"
admitted "Metron's pod, its image signed with SBOM" apply -f "$work/metron.yaml"
refused "Metron's pod with one unsigned init container" "must be signed by the Oikos publish workflow" apply -f "$work/metron-unsigned-init.yaml"
refused "signed image without SBOM" "must carry a signed CycloneDX SBOM" apply -f "$work/nosbom.yaml"
refused "unsigned image" "must be signed by the Oikos publish workflow" apply -f "$work/unsigned.yaml"

echo "--- right workflow, wrong branch of the caller"
r=refs/heads/not-this-branch yq "$branch = strenv(r)" "$work/test-policy.yaml" > "$work/wrong-branch.yaml"
apply_policy "$work/wrong-branch.yaml"
refused "image built from another branch" "must be signed by the Oikos publish workflow" apply -f "$work/good.yaml"

[[ $fail == 0 ]] || kubectl -n kyverno logs -l app.kubernetes.io/component=admission-controller --tail=60
finish
