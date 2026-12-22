#!/usr/bin/env bash
# Proves the public edge with the real parts: Envoy Gateway asks OPA for every request to Modulo's
# API, OPA checks tokens a real Keycloak issued from our realm import, everything else fails
# closed, and a decision takes less than 20 ms at the 95th percentile.
source "$(dirname "$0")/../lib/cluster.sh"
# shellcheck source=tests/lib/edge.sh
source "$root/tests/lib/edge.sh"
start_kind edge
local_nvme

stub_image good & a=$!
stub_image frontend --build-arg ROLE=frontend & b=$!
install_envoy_gateway & c=$!
install cloudnative-pg & d=$!
wait "$a"; wait "$b"; wait "$c"; wait "$d"
deploy_edge

# --- Keycloak: operator, database, realms ---
operator=$(yq 'select(.metadata.name == "keycloak-operator") | .spec.source | .repoURL + "//" + .path + "?ref=" + .targetRevision' infrastructure/30-identity-gateway/applications.yaml)
kubectl create namespace keycloak
kubectl apply --server-side -k "$operator" >/dev/null
kubectl -n keycloak rollout status deployment/keycloak-operator --timeout=5m
secret=$(openssl rand -hex 16)
kubectl -n keycloak create secret generic keycloak-clients --from-literal=modulo_load_test="$secret" \
  --from-literal=argocd="$(openssl rand -hex 16)" --from-literal=grafana="$(openssl rand -hex 16)" >/dev/null
yq 'select((.metadata.namespace == "keycloak" and .kind != "ExternalSecret" and .kind != "KeycloakRealmImport") or .kind == "Namespace")' "$work/identity.yaml" | kubectl apply -f -

# --- Modulo's routes and SecurityPolicy, with stubs behind the real Services ---
kustomize build apps/modulo > "$work/modulo.yaml"
yq 'select(.kind == "Namespace" and .metadata.name == "modulo")' "$work/modulo.yaml" | kubectl apply -f -
yq 'select(.kind == "Service" or .kind == "HTTPRoute" or .kind == "SecurityPolicy") | select(.metadata.namespace == "modulo")' "$work/modulo.yaml" | kubectl apply -f -
for app in backend frontend; do
  tag=good; [[ $app == frontend ]] && tag=frontend
  kubectl apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: modulo-$app, namespace: modulo}
spec:
  selector: {matchLabels: {app: modulo-$app}}
  template:
    metadata: {labels: {app: modulo-$app}}
    spec:
      securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}, sysctls: [{name: net.ipv4.ip_unprivileged_port_start, value: '0'}]}
      containers:
        - name: stub
          image: oikos-stub:$tag
          securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
YAML
done
kubectl -n modulo rollout status deployment/modulo-backend --timeout=2m
kubectl -n modulo rollout status deployment/modulo-frontend --timeout=2m
find_edge

if kubectl -n modulo wait securitypolicy/modulo-authz --for=jsonpath='{.status.ancestors[0].conditions[?(@.type=="Accepted")].status}'=True --timeout=2m >/dev/null; then
  ok "Envoy Gateway accepted the SecurityPolicy that asks OPA"
else bad "SecurityPolicy not accepted"; kubectl -n modulo get securitypolicy modulo-authz -o yaml; fi

settled 200 /api/health
# Keycloak is not there yet, so OPA has no keys: public routes work, tokens do not.
python3 tests/edge/tokens.py "$work"
expect "no keys yet, token refused" 401 -H "Authorization: Bearer $(token admin)" /api/me

kubectl -n keycloak wait cluster/keycloak-db --for=condition=Ready --timeout=5m
if ! kubectl -n keycloak wait keycloak/keycloak --for=condition=Ready --timeout=8m; then
  kubectl -n keycloak get keycloak keycloak -o yaml; kubectl -n keycloak logs statefulset/keycloak --tail=60; exit 1
fi
yq 'select(.kind == "KeycloakRealmImport")' "$work/identity.yaml" | kubectl apply -f -
for realm in modulo oikos; do
  if kubectl -n keycloak wait "keycloakrealmimport/$realm" --for=condition=Done --timeout=5m; then ok "realm $realm imported by the operator"
  else bad "realm $realm"; kubectl -n keycloak get "keycloakrealmimport/$realm" -o yaml; kubectl -n keycloak logs "job/$realm" --tail=40; fi
done
settled 200 /auth/realms/modulo/.well-known/openid-configuration

# --- Tokens from the real realm ---
access=$(edge -d grant_type=client_credentials -d client_id=modulo-load-test --data-urlencode "client_secret=$secret" /auth/realms/modulo/protocol/openid-connect/token | jq -r .access_token)
claims=$(jq -rR 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - length % 4) % 4)) | @base64d' <<<"$access")
jq -c '{iss, aud, azp, roles: .realm_access.roles}' <<<"$claims"
if [[ $(jq -r .iss <<<"$claims") == "https://$host/auth/realms/modulo" ]]; then ok "issuer is the public address"; else bad "issuer $(jq -r .iss <<<"$claims")"; fi
bearer=(-H "Authorization: Bearer $access")
settled 200 "${bearer[@]}" /api/me # OPA keeps a failed key lookup for a moment at most

expect "no token on the API"                    401 /api/me
expect "no token, writing"                      401 -X POST -d '{}' /api/notes
expect "no token on an unknown API path"        401 /api/whatever
expect "no token on the actuator"               401 /api/actuator/env
expect "editor from Keycloak reads"             200 "${bearer[@]}" /api/notes
expect "editor from Keycloak writes"            201 "${bearer[@]}" -X POST -d '{"title":"x"}' /api/notes
expect "editor on an admin route"               403 "${bearer[@]}" /api/plugins
expect "editor on an admin route, with a query" 403 "${bearer[@]}" '/api/plugins?x=1'
expect "editor, encoded letter"                 403 "${bearer[@]}" /api/%70lugins
expect "editor, path parameter"                 403 "${bearer[@]}" '/api/plugins;a=b/install'
expect "editor, dot segments"                   403 "${bearer[@]}" /api/health/../plugins
expect "token signed with another key"          401 -H "Authorization: Bearer $(token wrong_key)" /api/me
expect "unsigned token"                         401 -H "Authorization: Bearer $(token forged_none)" /api/me
expect "identity headers instead of a token"    401 -H 'x-roles: admin' -H 'x-envoy-auth: admin' -H 'x-jwt-payload: {"realm_access":{"roles":["admin"]}}' /api/plugins
expect "last character of the token changed"    401 -H "Authorization: Bearer ${access%?????}AAAAA" /api/me
expect "share link without a token"             404 /api/s/grant
expect "the application itself is public"       200 /
served() { grep -qi "^x-served-by: $1" "$work/headers"; }
if served frontend; then ok "/ is served by the frontend"; else bad "/ is not served by the frontend"; fi

# Paths that miss the prefix /api must not end at the backend.
for path in /%61pi/notes /API/notes //api/notes /x/../api/notes /apix '/;/api/notes' /ws/../api/notes; do
  code=$(edge -o "$work/body" -D "$work/headers" -w '%{http_code}' "$path" || true)
  if served backend; then bad "$path reached the backend without a token ($code)"; else ok "$path does not reach the backend ($code)"; fi
done

# Of Keycloak only the two realms are public.
for path in /auth/admin/ /auth/realms/master /auth/realms/master/protocol/openid-connect/token /auth/metrics /auth/health; do
  edge -o "$work/body" -D "$work/headers" "$path" || true
  if served frontend; then ok "$path is not Keycloak's"; else bad "$path is public: $(head -c 100 "$work/body")"; fi
done

# --- The realms ---
kubectl -n keycloak port-forward service/keycloak-service 18080:8080 >/dev/null & forward=$!
for _ in $(seq 30); do curl -s -o /dev/null http://127.0.0.1:18080/auth/ && break; sleep 1; done
admin_secret() { kubectl -n keycloak get secret keycloak-initial-admin -o jsonpath="{.data.$1}" | base64 -d; }
root_token=$(curl -s http://127.0.0.1:18080/auth/realms/master/protocol/openid-connect/token -d grant_type=password -d client_id=admin-cli \
  --data-urlencode "username=$(admin_secret username)" --data-urlencode "password=$(admin_secret password)" | jq -r .access_token)
admin() { curl -s -H "Authorization: Bearer $root_token" "http://127.0.0.1:18080/auth/admin/realms/$1"; }
login() { # realm client redirect-uri: status of the login page a browser would open
  edge -o "$work/login" -w '%{http_code}' -G -d "client_id=$2" --data-urlencode "redirect_uri=$3" -d response_type=code -d scope=openid \
    -d code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM -d code_challenge_method=S256 "/auth/realms/$1/protocol/openid-connect/auth"
}
for realm in modulo oikos; do
  if admin "$realm" | jq -e '.webAuthnPolicyPasswordlessPasskeysEnabled and .bruteForceProtected and .sslRequired == "external" and (.registrationAllowed | not)' >/dev/null; then
    ok "realm $realm: passkeys on, brute force protection, no registration"
  else bad "settings of realm $realm"; fi
  if admin "$realm/authentication/required-actions" | jq -e '.[] | select(.alias == "webauthn-register-passwordless") | .enabled' >/dev/null; then
    ok "realm $realm: users can register a passkey"
  else bad "realm $realm: no passkey registration"; fi
done
people=$(admin modulo/users | jq length)
if [[ $people == 0 ]]; then ok "no demo user"; else bad "realm modulo has $people users"; fi
while read -r realm client uri; do
  code=$(login "$realm" "$client" "$uri")
  if [[ $code == 200 ]] && grep -qi 'passkey\|webauthn' "$work/login"; then ok "$client: login page offers passkeys"; else bad "$client: login page ($code)"; fi
  code=$(login "$realm" "$client" https://evil.example/callback)
  if [[ $code == 400 ]]; then ok "$client: foreign redirect address refused"; else bad "$client: foreign redirect address -> $code"; fi
done <<LIST
modulo modulo-frontend https://$host/auth/callback
oikos argocd https://argocd.oikos.internal/auth/callback
oikos grafana https://grafana.oikos.internal/login/generic_oauth
LIST
login modulo modulo-frontend "https://$host/auth/callback" >/dev/null
if grep -q 'css/modulo.css' "$work/login" && [[ $(edge -o /dev/null -w '%{http_code}' "$(grep -o '/auth/resources/[^"]*css/modulo.css' "$work/login" | head -1)") == 200 ]]; then
  ok "Modulo's login theme is served"
else bad "Modulo's login theme is missing"; fi
# A person registers a passkey and signs in with it alone, in a real browser.
curl -s -X POST -H "Authorization: Bearer $root_token" -H 'content-type: application/json' http://127.0.0.1:18080/auth/admin/realms/modulo/users \
  -d '{"username": "passkey-user", "email": "passkey-user@modulo.example", "emailVerified": true, "firstName": "Pass", "lastName": "Key", "enabled": true,
       "credentials": [{"type": "password", "value": "first-login-only", "temporary": false}], "requiredActions": ["webauthn-register-passwordless"]}'
start="https://$host/auth/realms/modulo/protocol/openid-connect/auth?client_id=modulo-frontend&redirect_uri=https%3A%2F%2F$host%2Fauth%2Fcallback&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
if python3 tests/edge/passkey.py "$start" "https://$host/auth/callback" "$edge_address:$edge_port" "$work/tls.crt" passkey-user first-login-only; then
  ok "passkey registered and used in a browser"
else bad "passkey in a browser"; fi
kill "$forward"

# --- Latency of the decision, as Envoy sees it ---
kubectl create configmap load --from-literal=load.js="
import http from 'k6/http';
export const options = { insecureSkipTLSVerify: true, scenarios: { edge: { executor: 'constant-arrival-rate', rate: 100, duration: '60s', preAllocatedVUs: 30 } },
  thresholds: { http_req_failed: ['rate<0.01'], http_reqs: ['count>=5000'] } };
export default () => http.get('https://$host/api/me', { headers: { Authorization: 'Bearer $access' } });" >/dev/null
gateway_ip=$(kubectl -n envoy-gateway-system get service -l gateway.envoyproxy.io/owning-gateway-name=public -o jsonpath='{.items[0].spec.clusterIP}')
k6=$(yq 'select(.kind == "AnalysisTemplate" and .metadata.name == "modulo-load") | .spec.metrics[0].provider.job.spec.template.spec.containers[0].image' apps/modulo/modulo.yaml)
kubectl apply -f - <<YAML
apiVersion: batch/v1
kind: Job
metadata: {name: load}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      hostAliases: [{ip: $gateway_ip, hostnames: [$host]}]
      containers: [{name: k6, image: '$k6', args: [run, --quiet, /load/load.js], volumeMounts: [{name: load, mountPath: /load}]}]
      volumes: [{name: load, configMap: {name: load}}]
YAML
if kubectl wait job/load --for=condition=Complete --timeout=4m >/dev/null; then ok "5000 authorized requests through the edge"; else bad "load through the edge"; fi
kubectl logs job/load --tail=25
envoy=$(kubectl -n envoy-gateway-system get pod -l gateway.envoyproxy.io/owning-gateway-name=public -o name | head -1)
kubectl -n envoy-gateway-system port-forward "$envoy" 19000:19000 >/dev/null & forward=$!
for _ in $(seq 30); do curl -s -o /dev/null http://127.0.0.1:19000/ready && break; sleep 1; done
curl -s 'http://127.0.0.1:19000/stats?usedonly&filter=modulo-authz.*(upstream_rq_time|upstream_rq_completed)' > "$work/stats"
kill "$forward"
cat "$work/stats"
# "P95(interval,total)" in milliseconds; the total since the start counts, cold start included.
if python3 - "$work/stats" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
count = sum(map(int, re.findall(r"extauth/\d+\.upstream_rq_completed: (\d+)", text)))
p95 = [float(v) for v in re.findall(r"extauth/\d+\.upstream_rq_time: .*?P95\([^,]*,([\d.]+)\)", text)]
print(f"{count} decisions, p95 {p95} ms")
sys.exit(not (count >= 5000 and p95 and max(p95) < 20))
PY
then ok "p95 of OPA's decision below 20 ms"; else bad "p95 of OPA's decision"; fi

# --- Nothing leaks, nothing opens ---
kubectl -n envoy-gateway-system logs -l app=opa-ext-authz --tail=-1 > "$work/opa.log"
if grep -qF "$(cut -d. -f2 <<<"$access")" "$work/opa.log"; then bad "a token is in OPA's log"
elif grep -q 'Decision Log' "$work/opa.log"; then ok "OPA logs decisions without tokens"; else bad "OPA logs no decisions"; fi
opa_ip=$(kubectl -n envoy-gateway-system get pod -l app=opa-ext-authz -o jsonpath='{.items[0].status.podIP}')
if docker exec edge-control-plane curl -s --max-time 5 "http://$opa_ip:8181/v1/policies" >/dev/null; then bad "OPA's API is open to the cluster"; else ok "OPA's API is closed to the cluster"; fi

kubectl -n envoy-gateway-system scale deployment/opa-ext-authz --replicas=0 >/dev/null
# Envoy Gateway answers 5xx itself once the Service has no endpoints; before, Envoy says 403.
for _ in $(seq 30); do code=$(edge -o /dev/null -w '%{http_code}' /api/health || true); [[ $code != 200 ]] && break; sleep 2; done
for _ in $(seq 20); do
  for path in /api/health /api/me /ws; do
    edge -o "$work/body" -D "$work/headers" -w '%{http_code}\n' "${bearer[@]}" "$path" >> "$work/closed" || true
    if served backend; then echo "backend answered $path" >> "$work/closed"; fi
  done
  sleep 1
done
sort "$work/closed" | uniq -c
if grep -qvE '^(403|500|503)$' "$work/closed"; then bad "without OPA something gets through"; else ok "without OPA nothing reaches the backend, not even with a valid token"; fi
expect "OPA gone, static files"    200 /
finish
