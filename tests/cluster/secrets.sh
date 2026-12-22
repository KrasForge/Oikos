#!/usr/bin/env bash
# The way of a secret, with the real parts: SOPS file -> root CA -> OpenBao's TLS certificate ->
# External Secrets logging in with its service account -> every ExternalSecret in this repository.
# Also proves that a plaintext credential cannot be committed.
source "$(dirname "$0")/../lib/cluster.sh"
security=infrastructure/10-security-policy

echo "--- nothing in plaintext"
if scripts/check-secrets.sh; then ok "no plaintext Secret object in the repository"; else bad "plaintext Secret object"; fi
git clone -q . "$work/clone" 2>/dev/null && cp .pre-commit-config.yaml "$work/clone/"
commit() { # FILE, content on stdin: 0 when the pre-commit hook lets the commit through
  (cd "$work/clone"; mkdir -p "$(dirname "$1")"; cat > "$1"; git add -A
    if git -c user.name=t -c user.email=t@example.invalid commit -qm t >"$work/commit.log" 2>&1; then exit 0; fi
    git rm -qrf --cached "$1"; rm -f "$1"; exit 1)
}
mise trust -q "$work/clone/.mise.toml"
pipx install -q pre-commit==4.6.2 >/dev/null
(cd "$work/clone" && pre-commit install --install-hooks >/dev/null)
# Built at run time, so that this file itself holds nothing that looks like a credential.
random() { openssl rand -hex "$1"; }
if printf 'token: gh%s_%s\n' p "$(random 18)" | commit apps/leak.yaml; then bad "a GitHub token was committed"
elif grep -q 'leaks found' "$work/commit.log"; then ok "the hook refuses a GitHub token"
else bad "commit refused for another reason"; cat "$work/commit.log"; fi
if printf 'apiVersion: v1\nkind: Secret\nmetadata: {name: leak}\ndata: {pin: MTIzNA==}\n' | commit apps/leak.yaml; then bad "a plaintext Secret was committed"
elif grep -q 'leak/pin is not encrypted' "$work/commit.log"; then ok "the hook refuses a plaintext Secret object"
else bad "commit refused for another reason"; cat "$work/commit.log"; fi

echo "--- SOPS file"
age-keygen -o "$work/age.key" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=oikos-root-ca \
  -keyout "$work/root.key" -out "$work/root.crt" 2>/dev/null
r=$(age-keygen -y "$work/age.key") yq '.creation_rules[].age = strenv(r)' .sops.yaml > "$work/sops-config.yaml"
plain=$work/bootstrap.sops.yaml
crt=$(<"$work/root.crt") key=$(<"$work/root.key") value=$(random 16) yq '
  (select(.metadata.name == "oikos-root-ca") | .stringData) = {"tls.crt": strenv(crt), "tls.key": strenv(key)}
  | (.stringData[] | select(. == "REPLACE-ME")) = strenv(value)' "$security/bootstrap.example.yaml" > "$plain"
if sops --config .sops.yaml encrypt "$plain" >/dev/null 2>&1; then bad "sops encrypts to the placeholder recipient"
else ok "sops refuses until the owner's recipient is set"; fi
if commit "$security/bootstrap.sops.yaml" < "$plain"; then bad "the bootstrap file was committed before encryption"
else ok "the hook refuses the bootstrap file before encryption"; fi
sops --config "$work/sops-config.yaml" encrypt "$plain" > "$work/encrypted.yaml"
if commit "$security/bootstrap.sops.yaml" < "$work/encrypted.yaml"; then ok "the encrypted bootstrap file can be committed"
else bad "the hook refuses the encrypted file"; cat "$work/commit.log"; fi

echo "--- OpenBao, TLS from the internal CA"
start_kind secrets
# cert-manager is configured for the Gateway API and does not start without its types.
kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
install cert-manager
install trust-manager & a=$!; install external-secrets & b=$!
wait "$a"; wait "$b"
# Argo CD labels the namespace; trust-manager publishes the CA bundle by that label.
yq -o=json '.spec.syncPolicy.managedNamespaceMetadata' "$work/external-secrets.yaml" |
  jq '{metadata: .}' > "$work/labels.json"
kubectl patch namespace external-secrets --type merge --patch-file "$work/labels.json"
for ns in tailscale external-dns openbao; do kubectl create namespace "$ns"; done
SOPS_AGE_KEY_FILE=$work/age.key sops decrypt "$work/clone/$security/bootstrap.sops.yaml" | kubectl apply -f -
yq 'select(.metadata.name != "letsencrypt")' infrastructure/00-networking-pki/pki.yaml | kubectl apply -f -
kubectl -n cert-manager wait certificate/oikos-internal-ca --for=condition=Ready --timeout=2m
kubectl apply -f tests/cluster/secrets/openbao.yaml
# In production this name points to a machine outside the cluster.
kubectl -n kube-system get configmap coredns -o yaml |
  yq '.data.Corefile |= sub("ready\n", "ready\n    rewrite name openbao.oikos.internal openbao.openbao.svc.cluster.local\n")' | kubectl apply -f - 2>/dev/null
kubectl -n kube-system rollout restart deployment/coredns
kubectl -n openbao rollout status deployment/openbao --timeout=3m
mkdir "$work/bin"
cat > "$work/bin/bao" <<'BAO'
#!/usr/bin/env bash
exec kubectl -n openbao exec -i deployment/openbao -- env BAO_TOKEN="${BAO_TOKEN:-}" bao "$@"
BAO
chmod +x "$work/bin/bao"; export PATH=$work/bin:$PATH
bao operator init -key-shares=1 -key-threshold=1 -format=json </dev/null > "$work/init.json"
bao operator unseal "$(jq -r '.unseal_keys_b64[0]' "$work/init.json")" </dev/null >/dev/null
BAO_TOKEN=$(jq -r .root_token "$work/init.json"); export BAO_TOKEN
bao secrets enable -path=secret -version=2 kv </dev/null
kubectl get configmap kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' > "$work/cluster-ca.crt"
"$security/openbao/configure.sh" https://kubernetes.default.svc "$work/cluster-ca.crt"

echo "--- every ExternalSecret of the platform"
find apps infrastructure -name '*.yaml' -not -path '*/templates/*' -print0 | xargs -0 yq 'select(.kind == "ExternalSecret")
  | .metadata.namespace = (.metadata.namespace // "dr-verify")' > "$work/external-secrets.all.yaml"
yq -o=json -I0 "$work/external-secrets.all.yaml" | jq -s 'map(select(. != null))' > "$work/all.json"
# What some of them need beside OpenBao: ConfigMaps their templates read, and key generators.
templates=$(jq -c '[.[].spec.target.template.templateFrom // [] | .[].configMap.name | select(.)] | unique' "$work/all.json")
for dir in apps/* infrastructure/[0-9]*; do
  if [[ -f $dir/kustomization.yaml ]]; then kustomize build "$dir"; echo ---; fi
done | templates=$templates yq 'select((.kind == "ConfigMap" and ([.metadata.name] - env(templates) | length == 0))
  or .apiVersion == "generators.external-secrets.io/v1alpha1")' > "$work/support.yaml"
[[ $(jq length "$work/all.json") -gt 0 ]] || { bad "no ExternalSecret found"; finish; }
# One random value per key and property they ask for.
jq '[.[].spec | (.data // [])[].remoteRef, ((.dataFrom // [])[].extract | select(.) | {key, property: "EXAMPLE"})]
  | unique_by([.key, .property]) | group_by(.key) | map({key: .[0].key, properties: map(.property)})' "$work/all.json" > "$work/wanted.json"
jq -r '.[] | [.key, .properties[]] | @tsv' "$work/wanted.json" | while read -r path properties; do
  args=(); for p in $properties; do args+=("$p=$(random 12)"); done
  bao kv put -mount=secret "$path" "${args[@]}" </dev/null >/dev/null
  bao kv get -mount=secret -format=json "$path" </dev/null | jq --arg k "$path" '{($k): .data.data}'
done | jq -s add > "$work/expected.json"
for ns in $(jq -r '.[].metadata.namespace' "$work/all.json" | sort -u); do
  kubectl get namespace "$ns" >/dev/null 2>&1 || kubectl create namespace "$ns"
done
yq 'select(.kind == "ClusterSecretStore" or .kind == "ClusterRoleBinding")' "$security/runtime-and-secrets.yaml" | kubectl apply -f -
kubectl wait clustersecretstore/openbao --for=condition=Ready --timeout=2m || kubectl describe clustersecretstore openbao
if grep -q '^kind:' "$work/support.yaml"; then kubectl apply -f "$work/support.yaml" >/dev/null; fi
kubectl apply -f "$work/external-secrets.all.yaml" >/dev/null
while read -r ns name target; do
  if ! kubectl -n "$ns" wait "externalsecret/$name" --for=condition=Ready --timeout=90s >/dev/null; then
    bad "$ns/$name"; kubectl -n "$ns" describe externalsecret "$name" | tail -8; continue
  fi
  kubectl -n "$ns" get secret "$target" -o json | jq '.data | map_values(@base64d)' > "$work/got.json"
  # Templated secrets are only checked for readiness.
  if jq -e --arg ns "$ns" --arg name "$name" --slurpfile want "$work/expected.json" --slurpfile got "$work/got.json" '
    .[] | select(.metadata.namespace == $ns and .metadata.name == $name) | .spec
    | .target.template != null or ([(.data // [])[] | $got[0][.secretKey] == $want[0][.remoteRef.key][.remoteRef.property]] | all)' "$work/all.json" >/dev/null
  then ok "$ns/$target holds the values from OpenBao"; else bad "$ns/$target holds other values"; fi
done < <(jq -r '.[] | [.metadata.namespace, .metadata.name, (.spec.target.name // .metadata.name)] | @tsv' "$work/all.json")

echo "--- rotation, and what the cluster may not read"
new=$(random 12)
bao kv patch -mount=secret apis/praxis PRAXIS_API_TOKEN="$new" </dev/null >/dev/null
bao kv put -mount=secret desktop/example password="$(random 12)" </dev/null >/dev/null
bao kv put -mount=secret infra/other password="$(random 12)" </dev/null >/dev/null
kubectl apply -f - <<YAML
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: rotated, namespace: praxis}
spec:
  refreshInterval: 2s
  secretStoreRef: {kind: ClusterSecretStore, name: openbao}
  target: {name: rotated}
  data: [{secretKey: token, remoteRef: {key: apis/praxis, property: PRAXIS_API_TOKEN}}]
YAML
token() { kubectl -n praxis get secret rotated -o jsonpath='{.data.token}' 2>/dev/null | base64 -d; }
for value in "$new" "$(random 12)"; do
  [[ $value == "$new" ]] || bao kv patch -mount=secret apis/praxis PRAXIS_API_TOKEN="$value" </dev/null >/dev/null
  for _ in {1..30}; do [[ $(token) == "$value" ]] && break; sleep 1; done
  if [[ $(token) == "$value" ]]; then ok "the cluster follows the value in OpenBao"; else bad "the secret kept its old value"; fi
done
login() { # NAMESPACE SERVICEACCOUNT: an OpenBao token for that account
  bao write -field=token auth/kubernetes/login role=external-secrets jwt="$(kubectl -n "$1" create token "$2")" </dev/null
}
reader=$(login external-secrets external-secrets)
if BAO_TOKEN=$reader bao kv get -mount=secret apis/praxis </dev/null >/dev/null; then ok "External Secrets' own login reads apis/"; else bad "External Secrets' login reads nothing"; fi
for path in desktop/example infra/other; do
  if out=$(BAO_TOKEN=$reader bao kv get -mount=secret "$path" </dev/null 2>&1); then bad "$path is readable from the cluster"
  elif grep -q 'permission denied' <<<"$out"; then ok "OpenBao refuses $path to the cluster"
  else bad "$path failed for another reason: $out"; fi
done
if out=$(login praxis default 2>&1); then bad "another service account can log in to OpenBao"
elif grep -q 'not authorized' <<<"$out"; then ok "OpenBao refuses the login of any other service account"
else bad "the login failed for another reason: $out"; fi
finish
