#!/usr/bin/env bash
# ops-mcp on a real API server: every tool is called over TLS with the token, from where a tailnet
# proxy would be; without the token, from elsewhere and beyond the bounds it refuses; and its account
# cannot change anything. The metric and log stores are the real ones, GitHub is a fake.
source "$(dirname "$0")/../lib/cluster.sh"
dir=infrastructure/60-observability-dr/ops-mcp
python3 -m venv "$work/venv" && "$work/venv/bin/pip" -q install --require-hashes -r tools/ops-mcp/requirements.txt
"$work/venv/bin/python" -m unittest discover -s tools/ops-mcp/tests 2>&1 | grep -v 'HTTP Request' | tail -4
kustomize build "$dir" | kubeconform -strict -summary -kubernetes-version 1.36.8 -schema-location default \
  -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'

start_kind opsmcp
image=ghcr.io/krasforge/oikos-ops-mcp:test
docker build -q -t "$image" tools/ops-mcp >/dev/null
kind load docker-image "$image" --name opsmcp >/dev/null
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: local-nvme}
provisioner: rancher.io/local-path
volumeBindingMode: WaitForFirstConsumer
EOF
# cert-manager does not start without the Gateway API, which our values turn on.
kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
install cert-manager & a=$!; install victoria-metrics & b=$!; install victoria-logs & c=$!
wait "$a"; wait "$b"; wait "$c"
kubectl create namespace argocd >/dev/null; kubectl create namespace tailscale >/dev/null
argo=$(helm show chart argo-cd --repo https://argoproj.github.io/argo-helm \
  --version "$(yq 'select(.metadata.name == "argocd") | .spec.source.targetRevision' clusters/prod/argocd-root/platform.yaml)" | yq .appVersion)
kubectl apply --server-side -f "https://raw.githubusercontent.com/argoproj/argo-cd/$argo/manifests/crds/application-crd.yaml" >/dev/null
timeout 60 sh -c 'until kubectl -n argocd get applications.argoproj.io >/dev/null 2>&1; do sleep 1; done'

# The internal CA as pki.yaml builds it, with a root made for this test.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=test-root -days 2 \
  -addext keyUsage=critical,keyCertSign -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
kubectl -n cert-manager create secret tls oikos-root-ca --cert="$work/ca.crt" --key="$work/ca.key" >/dev/null
yq 'select((.kind == "ClusterIssuer" and .metadata.name != "letsencrypt") or .kind == "Certificate")' infrastructure/00-networking-pki/pki.yaml | kubectl apply -f - >/dev/null

# Our manifest; only the kinds of operators that are not here are left out, and the image and the
# address of GitHub are the test's.
export image
kustomize build "$dir" | yq 'select(.kind != "ExternalSecret" and .kind != "CiliumNetworkPolicy") |
  (select(.kind == "Deployment") | .spec.template.spec.containers[0]) |= (.image = strenv(image) |
  .env += [{"name": "OPS_MCP_GITHUB", "value": "http://github.fake:8000"}])' > "$work/ops-mcp.yaml"
yq 'select(.kind == "Namespace")' "$work/ops-mcp.yaml" | kubectl apply -f - >/dev/null
token=$(openssl rand -hex 24)
openssl genrsa -out "$work/app.key" 2048 2>/dev/null
kubectl -n ops-mcp create secret generic ops-mcp --from-literal=token="$token" --from-literal=github-app-id=12 \
  --from-literal=github-app-installation=7 --from-file=github-app-key="$work/app.key" >/dev/null
kubectl apply -f "$work/ops-mcp.yaml" >/dev/null

# Data for the tools: an Application, a restore proof from yesterday, a log line, a fake GitHub.
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: app-praxis, namespace: argocd}
spec:
  project: apps
  source: {repoURL: https://github.com/KrasForge/Oikos.git, path: apps/praxis, targetRevision: main}
  destination: {server: https://kubernetes.default.svc, namespace: praxis}
status:
  sync: {status: OutOfSync, revision: abc123}
  health: {status: Degraded}
EOF
kubectl create namespace fake >/dev/null
kubectl -n fake create configmap github --from-file=tools/ops-mcp/tests/fake_github.py >/dev/null
kubectl -n fake run github --image="$image" --image-pull-policy=Never --labels=app=github --port=8000 --expose \
  --overrides='{"spec":{"containers":[{"name":"github","image":"'"$image"'","imagePullPolicy":"Never","command":["python","/t/fake_github.py","8000"],"volumeMounts":[{"name":"t","mountPath":"/t"}]}],"volumes":[{"name":"t","configMap":{"name":"github"}}]}}' >/dev/null
client() { # namespace: a pod with the test client and the CA
  kubectl -n "$1" create configmap client --from-file=tests/opsmcp/client.py --from-file=ca.crt="$work/ca.crt" >/dev/null
  kubectl -n "$1" run client --image="$image" --image-pull-policy=Never --env=TOKEN="$token" \
    --overrides='{"spec":{"containers":[{"name":"client","image":"'"$image"'","imagePullPolicy":"Never","command":["sleep","3600"],"env":[{"name":"TOKEN","value":"'"$token"'"}],"volumeMounts":[{"name":"c","mountPath":"/c"}]}],"volumes":[{"name":"c","configMap":{"name":"client"}}]}}' >/dev/null
}
client tailscale; client fake
kubectl -n fake wait pod --all --for=condition=Ready --timeout=2m >/dev/null
kubectl -n tailscale wait pod/client --for=condition=Ready --timeout=2m >/dev/null
kubectl -n ops-mcp rollout status deployment/ops-mcp --timeout=3m || { kubectl -n ops-mcp describe pod; kubectl -n ops-mcp logs deployment/ops-mcp; exit 1; }

if kubectl -n tailscale exec client -- python /c/client.py; then ok "every tool, authentication and bounds"; else
  bad "tools"; kubectl -n ops-mcp logs deployment/ops-mcp --tail=40; fi
if kubectl -n fake exec client -- python -c 'import socket; socket.create_connection(("ops-mcp.ops-mcp.svc", 443), 5)' 2>/dev/null; then
  bad "reachable from outside the tailnet proxies"; else ok "unreachable from another namespace"; fi

# Every right of the account, as the API server expands it from all roles and bindings. What remains
# for writing are the reviews by which any account asks about itself; they change nothing.
kubectl get namespaces -o name | cut -d/ -f2 > "$work/namespaces"
while read -r namespace; do
  kubectl create --validate=false -o json -f - --as=system:serviceaccount:ops-mcp:ops-mcp --as-group=system:serviceaccounts \
    --as-group=system:serviceaccounts:ops-mcp --as-group=system:authenticated <<<"{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectRulesReview\",\"spec\":{\"namespace\":\"$namespace\"}}"
done < "$work/namespaces" | jq -s '[.[].status.resourceRules[]]' > "$work/rules.json"
allowed='selfsubjectaccessreviews selfsubjectrulesreviews selfsubjectreviews'
if jq -e --arg allowed "$allowed" 'length > 0 and all(.[]; (.verbs - ["get", "list", "watch"] == []) or (.resources - ($allowed | split(" ")) == []))' "$work/rules.json" >/dev/null &&
  jq -e 'any(.[]; .resources == ["applications"] and .verbs == ["get", "list"])' "$work/rules.json" >/dev/null; then
  ok "no create, patch, update or delete in any of $(wc -l < "$work/namespaces") namespaces"
else bad "the account may write"; jq -c 'unique | .[]' "$work/rules.json"; fi
# And asked one by one, for every resource the server knows.
export account=system:serviceaccount:ops-mcp:ops-mcp
if kubectl auth can-i list applications.argoproj.io -n argocd --as="$account" -q; then ok "it can list Applications"; else bad "cannot list Applications"; fi
# shellcheck disable=SC2016 # expands in the child shell
may=$(kubectl api-resources -o name | grep -vE '^selfsubject' | xargs -P 8 -I{} bash -c '
  for verb in create update patch delete deletecollection; do for scope in -A -nargocd -nops-mcp; do
    answer=$(kubectl auth can-i "$verb" "$1" "$scope" --as="$account" 2>/dev/null) || true
    [[ $answer == no ]] || echo "$verb $1 $scope: ${answer:-no answer}"
  done; done' _ {})
if [[ $may ]]; then bad "writes: $may"; else ok "no write verb on any of $(kubectl api-resources -o name | wc -l) resources"; fi
for resource in secrets configmaps pods pods/log pods/exec; do
  if kubectl auth can-i get "$resource" -A --as="$account" -q; then bad "reads $resource"; fi
done
finish
