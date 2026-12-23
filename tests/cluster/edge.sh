#!/usr/bin/env bash
# Proves the public edge with the real parts: Envoy Gateway asks OPA for every request to Modulo's
# API, OPA checks tokens the real Authelia issued with our settings, everything else fails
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

# --- Authelia: its database, and the account and secrets that External Secrets would bring ---
yq 'select(.kind == "Namespace" and .metadata.name == "authelia")' "$work/identity.yaml" | kubectl apply -f - # its label opens the gateway
password=$(openssl rand -hex 16)
SIGN_IN_PASSWORD=$password infrastructure/30-identity-gateway/authelia/init.sh "$work/sign-in" passkey-user passkey-user@modulo.example 'Pass Key' --platform
kubectl -n authelia create secret generic authelia --from-file=users="$work/sign-in/users/users.yml" --from-file="$work/sign-in/secrets" >/dev/null
secret=$(<"$work/sign-in/secrets/modulo_load_test")
sign_in() { yq "select(.metadata.namespace == \"authelia\" and .kind $1)" "$work/identity.yaml" | kubectl apply -f -; }
sign_in '== "Cluster"'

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
# Authelia is not there yet, so OPA has no keys: public routes work, tokens do not.
python3 tests/edge/tokens.py "$work"
expect "no keys yet, token refused" 401 -H "Authorization: Bearer $(token admin)" /api/me

kubectl -n authelia wait cluster/authelia-db --for=condition=Ready --timeout=5m
sign_in '!= "ExternalSecret"'
if ! kubectl -n authelia rollout status deployment/authelia --timeout=4m; then
  kubectl -n authelia describe pod -l app=authelia; kubectl -n authelia logs deployment/authelia --all-containers --tail=60; exit 1
fi
# The frontend answers unknown paths with 200 too, so look at the content.
issuer() { edge "$@" /sso/.well-known/openid-configuration | jq -r .issuer 2>/dev/null || true; }
for _ in $(seq 45); do [[ $(issuer) == "https://$host/sso" ]] && break; sleep 2; done
if [[ $(issuer) == "https://$host/sso" ]]; then ok "the gateway publishes Authelia"; else kubectl get httproute -A -o yaml; bad "the gateway does not publish Authelia"; fi

# --- Tokens from Authelia, fetched as the release gate does ---
kubectl -n authelia port-forward service/authelia 18080:8080 >/dev/null & forward=$!
for _ in $(seq 30); do curl -s -o /dev/null http://127.0.0.1:18080/ && break; sleep 1; done
access=$(curl -s -d grant_type=client_credentials -d client_id=modulo-load-test -d audience=modulo-api --data-urlencode "client_secret=$secret" http://127.0.0.1:18080/sso/api/oidc/token | jq -r .access_token)
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/sso/)
if [[ $code == 404 ]]; then ok "inside the cluster only keys and tokens"; else bad "the internal port serves more than keys and tokens ($code)"; fi
kill "$forward"
claims=$(jq -rR 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + ("=" * ((4 - length % 4) % 4)) | @base64d' <<<"$access")
jq -c '{iss, aud, client_id, groups}' <<<"$claims"
if [[ $(jq -r .iss <<<"$claims") == "https://$host/sso" ]]; then ok "issuer is the public address"; else bad "issuer $(jq -r .iss <<<"$claims")"; fi
bearer=(-H "Authorization: Bearer $access")
settled 200 "${bearer[@]}" /api/me # OPA keeps a failed key lookup for a moment at most

expect "no token on the API"                    401 /api/me
expect "no token, writing"                      401 -X POST -d '{}' /api/notes
expect "no token on an unknown API path"        401 /api/whatever
expect "no token on the actuator"               401 /api/actuator/env
expect "release gate reads"                     200 "${bearer[@]}" /api/notes
expect "release gate writes"                    201 "${bearer[@]}" -X POST -d '{"title":"x"}' /api/notes
expect "release gate on an admin route"         403 "${bearer[@]}" /api/plugins
expect "editor on an admin route, with a query" 403 "${bearer[@]}" '/api/plugins?x=1'
expect "editor, encoded letter"                 403 "${bearer[@]}" /api/%70lugins
expect "editor, path parameter"                 403 "${bearer[@]}" '/api/plugins;a=b/install'
expect "editor, dot segments"                   403 "${bearer[@]}" /api/health/../plugins
expect "token signed with another key"          401 -H "Authorization: Bearer $(token wrong_key)" /api/me
expect "unsigned token"                         401 -H "Authorization: Bearer $(token forged_none)" /api/me
expect "identity headers instead of a token"    401 -H 'x-roles: admin' -H 'x-envoy-auth: admin' -H 'x-jwt-payload: {"groups":["admin"]}' /api/plugins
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

# --- Signing in ---
# A visitor cannot make Authelia believe that it has another name.
name=$(issuer -H 'X-Forwarded-Host: evil.example')
if [[ $name == "https://$host/sso" ]]; then ok "a forged X-Forwarded-Host changes nothing"; else bad "Authelia believes to be $name"; fi
login() { # client redirect-uri scope: status and target of the request that starts a sign-in
  edge -o /dev/null -w '%{http_code} %{redirect_url}' -G -d "client_id=$1" --data-urlencode "redirect_uri=$2" -d response_type=code --data-urlencode "scope=openid $3" -d state=0123456789 \
    -d code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM -d code_challenge_method=S256 /sso/api/oidc/authorization
}
while read -r client uri; do
  answer=$(login "$client" "$uri" groups)
  if [[ $answer == "303 https://$host/sso/?"*flow=* ]]; then ok "$client: leads to the login page"; else bad "$client: $answer"; fi
  answer=$(login "$client" https://evil.example/callback groups)
  # Authelia shows the error on its own page: the visitor never gets to the foreign address.
  if [[ $answer == "303 https://$host/sso/consent/completion?error=invalid_request&"*redirect_uri* ]]; then ok "$client: foreign redirect address refused"
  else bad "$client: foreign redirect address -> $answer"; fi
done <<LIST
modulo-frontend https://$host/auth/callback
argocd https://argocd.oikos.internal/auth/callback
grafana https://grafana.oikos.internal/login/generic_oauth
LIST
# The person registers a passkey and signs in with it alone, in a real browser.
start="https://$host/sso/api/oidc/authorization?client_id=modulo-frontend&redirect_uri=https%3A%2F%2F$host%2Fauth%2Fcallback&response_type=code&scope=openid&state=0123456789&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
if python3 tests/edge/passkey.py "$start" "https://$host/auth/callback" "$edge_address:$edge_port" "$work/tls.crt" passkey-user "$password" \
  kubectl -n authelia exec deploy/authelia -c authelia -- cat /tmp/one-time-code.txt; then
  ok "passkey registered and used in a browser"
else bad "passkey in a browser"; fi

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
