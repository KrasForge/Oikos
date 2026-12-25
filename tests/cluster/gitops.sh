#!/usr/bin/env bash
# OIKOS-007: Argo CD with the values and Applications from clusters/prod/argocd-root, reading this
# very commit from GitHub. Waves follow in order and manual changes disappear within one sync
# interval. What a kind cluster cannot run (Cilium, the tailnet, the later waves) is patched out
# through the root Application, everything else keeps the settings from Git.
source "$(dirname "$0")/../lib/cluster.sh"
revision=${OIKOS_REVISION:-$(git rev-parse HEAD)}
start_kind gitops
# The registry of the chart's Redis often breaks off on GitHub's machines. The same image, by its digest, from
# Docker Hub, built once because kind cannot load an image of several platforms. If that fails too, or the chart
# has another version by now, the node pulls it as usual.
redis=ecr-public.aws.com/docker/library/redis:8.6.4-alpine
if echo 'FROM docker.io/library/redis:8.6.4-alpine@sha256:2cc044fc5a07c9b701f8f1255a309ae9ad7856e694ac03513bf3648c01e40763' |
  docker build -q -t "$redis" - >/dev/null && kind load docker-image "$redis" --name gitops; then echo "Redis is loaded"; else echo "note: Redis was not loaded beforehand"; fi

# The bootstrap from docs/operations/cold-bootstrap.md: Argo CD by Helm, the first secret, the root.
mkdir -p "$work/argo/infrastructure/argocd"
cp clusters/prod/argocd-root/platform.yaml "$work/argo/infrastructure/argocd/applications.yaml"
(cd "$work/argo" && install argocd)
kubectl create namespace cert-manager
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj '/CN=oikos-root-test' \
  -addext 'basicConstraints=critical,CA:TRUE' -keyout "$work/root.key" -out "$work/root.pem" 2>/dev/null
kubectl -n cert-manager create secret tls oikos-root-ca --cert "$work/root.pem" --key "$work/root.key"

kubectl -n argocd create secret generic sign-in-clients --from-literal=argocd=test-client-secret
kubectl -n argocd label secret sign-in-clients app.kubernetes.io/part-of=argocd

# shellcheck disable=SC2016 # $patch is kustomize's
application() { printf 'apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: %s, namespace: argocd}\n$patch: delete\n' "$1"; }
export revision
wave0=$(jq -nc --arg a "$(application cilium)" --arg b "$(application tailscale-operator)" --arg c "$(application external-dns)" \
  --arg d $'apiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata: {name: apps-closed}\n$patch: delete\n' '{patches: [{patch: $a}, {patch: $b}, {patch: $c}, {patch: $d}]}') # no Cilium here
wave1=$(jq -nc --arg a "$(application kyverno)" --arg b "$(application kyverno-policies)" --arg c "$(application trivy-operator)" \
  --arg d $'apiVersion: external-secrets.io/v1\nkind: ClusterSecretStore\nmetadata: {name: openbao}\n$patch: delete\n' \
  --arg e $'apiVersion: external-secrets.io/v1\nkind: ExternalSecret\nmetadata: {name: ghcr-pull, namespace: kyverno}\n$patch: delete\n' \
  --arg f "$(application tetragon)" --arg g "$(application tetragon-policies)" \
  '{patches: [{patch: $a}, {patch: $b}, {patch: $c}, {patch: $d}, {patch: $e}, {patch: $f}, {patch: $g}]}') # no OpenBao, Kyverno or Tetragon here
names=$(yq 'select(.kind == "Application") | .metadata.name' clusters/prod/argocd-root/{platform,apps}.yaml | grep -v '^---$')
root=$(for name in $names; do
  case $name in
    argocd) continue ;;
    wave-00-networking-pki) extra=$wave0 ;;
    wave-10-security-policy) extra=$wave1 ;;
    *) application "$name" | jq -Rsc '{patch: .}'; continue ;; # oikos-root too: Git's copy would point it back at main
  esac
  jq -nc --arg name "$name" --arg rev "$revision" --argjson extra "$extra" '{target: {kind: "Application", name: $name},
    patch: ([{op: "replace", path: "/spec/source/targetRevision", value: $rev}, {op: "add", path: "/spec/source/kustomize", value: $extra}] | tojson)}'
done | jq -sc --arg secret $'apiVersion: external-secrets.io/v1\nkind: ExternalSecret\nmetadata: {name: sign-in-clients, namespace: argocd}\n$patch: delete\n' '{patches: (. + [{patch: $secret}])}') # no OpenBao here
export root
yq 'select(.kind == "AppProject")' clusters/prod/argocd-root/projects.yaml | kubectl apply -f -
yq 'select(.metadata.name == "oikos-root") | .spec.source.targetRevision = strenv(revision) | .spec.source.kustomize = env(root)' clusters/prod/argocd-root/platform.yaml | kubectl apply -f -

app_state() { kubectl -n argocd get application "$1" -o jsonpath='{.status.sync.status} {.status.health.status}' 2>/dev/null; }
report() { kubectl -n argocd get applications; kubectl -n argocd get applications -o json | jq -r '.items[] | select(.status.health.status != "Healthy" or .status.sync.status != "Synced") | .metadata.name, (.status.conditions // [] | .[].message), .status.operationState.message, (.status.resources // [] | .[] | select(.status != "Synced" or (.health.status // "Healthy") != "Healthy") | "  \(.kind)/\(.name) \(.status) \(.health // {} | tostring)")' | cut -c1-600; }
settled() { # application seconds
  local deadline=$((SECONDS + $2))
  until [[ $(app_state "$1") == "Synced Healthy" ]]; do if ((SECONDS > deadline)); then bad "$1 is '$(app_state "$1")'"; report; return 1; fi; sleep 3; done
  ok "$1 is Synced and Healthy"
}
settled oikos-root 900 || finish
for name in argocd wave-00-networking-pki wave-10-security-policy cert-manager trust-manager gateway-api-crds external-secrets; do settled "$name" 120 || true; done

# Wave order: a wave's Applications are created only once the wave before is healthy.
created() { date -d "$(kubectl -n argocd get application "$1" -o jsonpath='{.metadata.creationTimestamp}')" +%s; }
if (( $(created wave-10-security-policy) > $(created wave-00-networking-pki) )) && (( $(created trust-manager) > $(created cert-manager) )) && (( $(created cert-manager) > $(created gateway-api-crds) )); then
  ok "waves were created in order"; else bad "waves out of order"; kubectl -n argocd get applications --sort-by=.metadata.creationTimestamp; fi

echo "--- login"
kubectl -n argocd port-forward service/argocd-server 8443:443 >/dev/null 2>&1 & forward=$!
settings=
for _ in {1..20}; do settings=$(curl -sk https://localhost:8443/api/v1/settings) && [[ $settings ]] && break; sleep 1; done
if [[ $(jq -r '"\(.oidcConfig.name) \(.oidcConfig.issuer) \(.oidcConfig.clientID)"' <<<"$settings") == "Authelia https://modulo.oikos.example/sso argocd" ]]; then
  ok "the login page offers Authelia"; else bad "no Authelia login: $settings"; fi
code=$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:8443/api/v1/applications)
if [[ $code == 401 ]]; then ok "without a login the API answers 401"; else bad "without a login the API answers $code"; fi
kill "$forward"
can() { # expected answer, group, action, resource
  local got; got=$(kubectl -n argocd exec deploy/argocd-server -- argocd admin settings rbac can "$2" "$3" "$4" '*/*' --namespace argocd 2>/dev/null | tail -1 || true)
  if [[ $got == "$1" ]]; then ok "$2 may $3 $4: $1"; else bad "$2 may $3 $4: '$got', expected $1"; fi
}
can Yes platform-admin delete applications
can Yes platform-viewer get applications
can No platform-viewer sync applications
can No editor get applications
can No nobody get projects

interval=$(kubectl -n argocd get configmap argocd-cm -o jsonpath='{.data.timeout\.reconciliation}'); interval=${interval%s}
[[ $interval =~ ^[0-9]+$ ]] || interval=180
echo "sync interval: ${interval} s"
reverts() { # label, command that prints the state; the drift was just made
  local label=$1 start=$SECONDS want=$3 now
  until now=$(eval "$2" 2>/dev/null) && [[ $now == "$want" ]]; do
    if ((SECONDS - start > interval)); then bad "$label is still there after $interval s: '$now' instead of '$want'"; return; fi; sleep 1
  done
  ok "$label reverted after $((SECONDS - start)) s"
}
drift() { # label, read command, kubectl arguments that change it
  local label=$1 read=$2 want; shift 2
  want=$(eval "$read"); kubectl "$@" >/dev/null
  if [[ $(eval "$read" 2>/dev/null) == "$want" ]]; then echo "note: $label was undone before it could be read back"; fi
  reverts "$label" "$read" "$want"
}
drift "kubectl label on a Deployment" "kubectl -n cert-manager get deployment cert-manager -o jsonpath='{.metadata.labels.app\.kubernetes\.io/component}'" \
  -n cert-manager label deployment cert-manager app.kubernetes.io/component=drift --overwrite
drift "an edited replica count" "kubectl -n cert-manager get deployment cert-manager -o jsonpath='{.spec.replicas}'" \
  -n cert-manager patch deployment cert-manager --type merge -p '{"spec":{"replicas":3}}'
drift "an edited platform resource" "kubectl -n cert-manager get certificate oikos-internal-ca -o jsonpath='{.spec.duration}'" \
  -n cert-manager patch certificate oikos-internal-ca --type merge -p '{"spec":{"duration":"4320h"}}'
drift "an edited Argo CD project" "kubectl -n argocd get appproject apps -o jsonpath='{.spec.sourceRepos}'" \
  -n argocd patch appproject apps --type merge -p '{"spec":{"sourceRepos":["*"]}}'
drift "an Application with self-healing switched off" "kubectl -n argocd get application wave-00-networking-pki -o jsonpath='{.spec.syncPolicy.automated.selfHeal}'" \
  -n argocd patch application wave-00-networking-pki --type merge -p '{"spec":{"syncPolicy":{"automated":{"selfHeal":false}}}}'
drift "a deleted issuer" "kubectl get clusterissuer oikos-internal -o name" delete clusterissuer oikos-internal
drift "an edited setting of Argo CD itself" "kubectl -n argocd get configmap argocd-cm -o jsonpath='{.data.url}'" \
  -n argocd patch configmap argocd-cm --type merge -p '{"data":{"url":"https://drift.invalid"}}'
# Argo CD compares only what Git declares: a label Git knows nothing about is not drift.
kubectl -n cert-manager label deployment cert-manager oikos.io/unknown=yes >/dev/null; sleep 20
echo "note: an extra label that Git does not declare is now '$(kubectl -n cert-manager get deployment cert-manager -o jsonpath='{.metadata.labels.oikos\.io/unknown}')'"
finish
