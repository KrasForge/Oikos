#!/usr/bin/env bash
# End-to-end check of the edge policy: plain Envoy + OPA ext_authz in front of a stub backend,
# with a stub identity provider serving a JWKS. Proves that forged, wrongly signed and
# expired tokens never reach the backend, that roles map to paths as policy.rego says, that
# nothing passes without OPA or the keys, and that tokens stay out of OPA's logs.
# tests/cluster/edge.sh proves the same policy behind Envoy Gateway with the real Authelia.
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
envoy_image=${ENVOY_IMAGE:-envoyproxy/envoy:v1.37-latest@sha256:7765ad61185fca9c9a770c9e2cad640d085d708ae9c22f3741345e88331472a4}
opa_image=${OPA_ENVOY_IMAGE:-openpolicyagent/opa:1.23.3-envoy@sha256:cd0dbfddce4186590b5e405b7ae72b736d2182322be43989f1c715334cbd7db0}
py_image=${PY_IMAGE:-python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e}
port=${EDGE_TEST_PORT:-18100}
net=oikos-edge-test-$$
work=$(mktemp -d)
cleanup() { docker rm -f "$net-idp" "$net-backend" "$net-opa" "$net-envoy" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

python3 "$root/tests/edge/tokens.py" "$work"

docker network create "$net" >/dev/null
docker run -d --name "$net-idp" --network "$net" --network-alias authelia.authelia.svc -v "$work:/tokens:ro" \
  -v "$root/tests/edge/stub:/stub:ro" "$py_image" python /stub/idp.py >/dev/null
# The stub backend answers 200 to any path.
docker run -d --name "$net-backend" --network "$net" --network-alias backend -e ROLE=frontend -e PORT=8080 \
  -v "$root/tests/edge/stub:/stub:ro" "$py_image" python /stub/backend.py >/dev/null
docker run -d --name "$net-opa" --network "$net" --network-alias opa -v "$root/policies/opa/modulo-edge:/policies:ro" "$opa_image" \
  run --server --addr=:8181 --config-file=/policies/config.yaml --ignore='*.yaml' --ignore='*_test.rego' /policies >/dev/null
docker run -d --name "$net-envoy" --network "$net" -p "127.0.0.1:$port:8080" -v "$root/infrastructure/30-identity-gateway/envoy/envoy.yaml:/etc/envoy/envoy.yaml:ro" "$envoy_image" >/dev/null

for _ in $(seq 60); do curl -fsS -o /dev/null "http://127.0.0.1:$port/api/health" 2>/dev/null && break; sleep 1; done

fail=0
check() { # name expected-status path [token-name] [method]
  local hdr=() code
  [[ -n ${4:-} ]] && hdr=(-H "Authorization: Bearer $(jq -r ".${4}" "$work/tokens.json")")
  code=$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -X "${5:-GET}" "${hdr[@]}" "http://127.0.0.1:$port$3")
  if [[ $code == "$2" ]]; then echo "ok   $1 -> $code"; else echo "FAIL $1 -> $code, expected $2"; fail=1; fi
}
check "public health, no token"            200 /api/health
check "share link, no token"               200 /api/s/some-grant
check "no token on /api/me"                401 /api/me
check "no token on the actuator"           401 /api/actuator/env
check "forged alg=none admin token"        401 /api/plugins forged_none
check "admin token signed by another key"  401 /api/plugins wrong_key
check "expired admin token"                401 /api/plugins expired
check "token for another client"           401 /api/plugins other_client
check "token of another issuer"            401 /api/plugins other_issuer
check "account without a group"            403 /api/notes nobody
check "release gate writes a note"         200 /api/notes gate POST
check "release gate on /api/plugins"       403 /api/plugins gate
check "viewer on /api/me"                  200 /api/me viewer
check "viewer with a query string"         200 "/api/notes?page=2" viewer
check "viewer may not POST a note"         403 /api/notes viewer POST
check "viewer on /api/plugins"             403 /api/plugins viewer
check "editor may DELETE a note"           200 /api/notes/7 editor DELETE
check "editor on /api/plugins"             403 /api/plugins editor
check "editor adds a query string"         403 "/api/plugins?x=1" editor
check "editor encodes a letter"            403 /api/%70lugins editor
check "editor adds a path parameter"       403 "/api/plugins;x=1/install" editor
check "editor climbs from a public path"   403 /api/health/../plugins editor
check "editor doubles a slash"             403 /api//plugins editor
check "editor encodes a slash"             307 /api%2Fplugins editor
check "admin on /api/plugins"              200 /api/plugins admin

# Headers that claim an identity change nothing.
code=$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -H 'x-jwt-payload: {"groups":["admin"]}' -H 'x-roles: admin' "http://127.0.0.1:$port/api/plugins")
if [[ $code == 401 ]]; then echo "ok   identity headers from the client -> 401"; else echo "FAIL identity headers -> $code"; fail=1; fi

# The signature part of a token must not show up in the decision log, the decisions must.
docker logs "$net-opa" > "$work/opa.log" 2>&1
if ! grep -q 'Decision Log' "$work/opa.log"; then echo "FAIL OPA logs no decisions"; fail=1
elif jq -r '.[] | split(".")[1]' "$work/tokens.json" | grep -qFf - "$work/opa.log"; then echo "FAIL a token is in OPA's log"; fail=1
elif grep -q some-grant "$work/opa.log"; then echo "FAIL a share link is in OPA's log"; fail=1
else echo "ok   decisions are logged without tokens and share links"; fi

docker stop -t 1 "$net-opa" >/dev/null
check "OPA down, admin token"              403 /api/plugins admin
check "OPA down, public path"              403 /api/health
if ((fail)); then docker logs "$net-envoy" 2>&1 | tail -10 | cut -c1-200; tail -5 "$work/opa.log" | cut -c1-300; exit 1; fi
echo "edge e2e: all checks passed"
