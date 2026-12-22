#!/usr/bin/env bash
# shellcheck shell=bash
# Helpers for the edge, modulo, slo and dast tests; source it after cluster.sh.
# shellcheck disable=SC2154 # work and root come from cluster.sh
host=modulo.oikos.example

local_nvme() { # the platform's storage class, served by kind's provisioner
  kubectl get storageclass standard -o yaml | yq '.metadata = {"name": "local-nvme"}' | kubectl apply -f - >/dev/null
}

install_envoy_gateway() { # install() in cluster.sh cannot read a chart from an OCI registry
  local app
  app=$(yq 'select(.metadata.name == "envoy-gateway") | .spec.source' infrastructure/30-identity-gateway/applications.yaml)
  helm install envoy-gateway "oci://$(yq .repoURL <<<"$app")/$(yq .chart <<<"$app")" --version "$(yq .targetRevision <<<"$app")" \
    --namespace envoy-gateway-system --create-namespace --wait --timeout 6m >/dev/null
  kubectl label namespace envoy-gateway-system oikos.io/public=true --overwrite >/dev/null
  echo "installed envoy-gateway"
}

# Our Gateway, OPA and its policy exactly as in infrastructure/30-identity-gateway, with a
# certificate of our own instead of the one from Let's Encrypt.
deploy_edge() {
  kustomize build infrastructure/30-identity-gateway > "$work/identity.yaml"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" \
    -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  kubectl -n envoy-gateway-system create secret tls public-tls --cert="$work/tls.crt" --key="$work/tls.key" >/dev/null
  yq 'select(.metadata.namespace == "envoy-gateway-system" or .kind == "GatewayClass")' "$work/identity.yaml" | kubectl apply -f - >/dev/null
  kubectl -n envoy-gateway-system rollout status deployment/opa-ext-authz --timeout=3m
}

# Sets edge_address and edge_port: the data plane as the outside world reaches it.
find_edge() {
  local service=()
  for _ in $(seq 60); do
    mapfile -t service < <(kubectl -n envoy-gateway-system get service -l gateway.envoyproxy.io/owning-gateway-name=public -o name)
    if ((${#service[@]})) && kubectl -n envoy-gateway-system rollout status deployment -l gateway.envoyproxy.io/owning-gateway-name=public --timeout=60s >/dev/null 2>&1; then break; fi
    sleep 2
  done
  edge_port=$(kubectl -n envoy-gateway-system get "${service[0]}" -o jsonpath='{.spec.ports[?(@.port==443)].nodePort}')
  edge_address=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
}

edge() { # curl arguments, last one a path: a request through the gateway under its public name
  curl -s --max-time 20 --path-as-is --cacert "$work/tls.crt" --connect-to "$host:443:$edge_address:$edge_port" "${@:1:$#-1}" "https://$host${*: -1}"
}

expect() { # name, status, curl arguments ending in a path
  local name=$1 want=$2 got; shift 2
  got=$(edge -o "$work/body" -D "$work/headers" -w '%{http_code}' "$@" || true)
  if [[ $got == "$want" ]]; then ok "$name -> $got"; else bad "$name -> $got, expected $want: $(head -c 200 "$work/body" 2>/dev/null)"; fi
}

settled() { # status, curl arguments: waits until the edge answers with that status
  local want=$1; shift
  for _ in $(seq 90); do
    [[ $(edge -o /dev/null -w '%{http_code}' "$@" || true) == "$want" ]] && return 0
    sleep 2
  done
  echo "the edge never answered $want for ${*: -1}"; kubectl get gateway,httproute,securitypolicy -A -o wide; return 1
}

stub_image() { # tag [build arguments]: builds the stub and loads it into the cluster
  local tag=$1; shift
  docker build -q -t "oikos-stub:$tag" --build-arg "VERSION=$tag" "$@" tests/edge/stub >/dev/null
  kind load docker-image "oikos-stub:$tag" --name "$cluster" >/dev/null 2>&1
}

# The stub Keycloak under the name of the real one: key set and token endpoint.
stub_idp() {
  python3 tests/edge/tokens.py "$work"
  kubectl create namespace keycloak >/dev/null 2>&1 || true
  kubectl -n keycloak create secret generic stub-tokens --from-file="$work/jwks.json" --from-file="$work/tokens.json" >/dev/null
  kubectl apply -f - >/dev/null <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: {name: stub-idp, namespace: keycloak}
spec:
  selector: {matchLabels: {app: stub-idp}}
  template:
    metadata: {labels: {app: stub-idp}}
    spec:
      containers:
        - name: idp
          image: oikos-stub:good
          command: [python, /stub/idp.py]
          readinessProbe: {tcpSocket: {port: 8080}}
          volumeMounts: [{name: tokens, mountPath: /tokens}]
      volumes: [{name: tokens, secret: {secretName: stub-tokens}}]
---
apiVersion: v1
kind: Service
metadata: {name: keycloak-service, namespace: keycloak}
spec:
  selector: {app: stub-idp}
  ports: [{port: 8080}]
YAML
  kubectl -n keycloak rollout status deployment/stub-idp --timeout=2m
}

token() { jq -r ".$1" "$work/tokens.json"; }

# The release gate's namespace, script and settings, with the secret External Secrets would bring.
deploy_release_gates() {
  yq 'select(.kind == "Namespace" and .metadata.name == "release-gates")' apps/modulo/modulo.yaml | kubectl apply -f - >/dev/null
  kustomize build apps/modulo/release-gates | yq 'select(.kind == "ConfigMap")' | kubectl apply -f - >/dev/null
  kubectl -n release-gates create secret generic modulo-load-test --from-literal=CLIENT_SECRET=stub-secret >/dev/null
}
