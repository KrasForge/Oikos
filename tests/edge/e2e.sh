#!/usr/bin/env bash
# End-to-end check of the edge: Envoy jwt_authn + OPA ext_authz in front of a stub backend,
# with a stub identity provider serving a JWKS. Proves that forged, wrongly signed and
# expired tokens never reach the backend and that roles map to paths as policy.rego says.
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
envoy_image=${ENVOY_IMAGE:-envoyproxy/envoy:v1.37-latest@sha256:7765ad61185fca9c9a770c9e2cad640d085d708ae9c22f3741345e88331472a4}
opa_image=${OPA_ENVOY_IMAGE:-openpolicyagent/opa:1.23.3-envoy@sha256:cd0dbfddce4186590b5e405b7ae72b736d2182322be43989f1c715334cbd7db0}
py_image=${PY_IMAGE:-python:3.13-alpine}
port=${EDGE_TEST_PORT:-18100}
net=oikos-edge-test-$$
work=$(mktemp -d)
cleanup() { docker rm -f "$net-idp" "$net-backend" "$net-opa" "$net-envoy" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

openssl genrsa -out "$work/key.pem" 2048 2>/dev/null
openssl genrsa -out "$work/other.pem" 2048 2>/dev/null
python3 - "$work" <<'PY'
import base64, json, subprocess, sys, time, os
w = sys.argv[1]
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
mod = subprocess.run(["openssl", "rsa", "-in", f"{w}/key.pem", "-noout", "-modulus"], capture_output=True, text=True, check=True).stdout.split("=")[1].strip()
jwks = {"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": b64(bytes.fromhex(mod)), "e": "AQAB"}]}
os.makedirs(f"{w}/idp/auth/realms/modulo/protocol/openid-connect", exist_ok=True)
json.dump(jwks, open(f"{w}/idp/auth/realms/modulo/protocol/openid-connect/certs", "w"))
def token(roles, key="key.pem", exp=3600, alg="RS256"):
    now = int(time.time())
    head = b64(json.dumps({"alg": alg, "kid": "k1", "typ": "JWT"}).encode())
    body = b64(json.dumps({"iss": "http://localhost:8080/auth/realms/modulo", "sub": "u1", "iat": now, "exp": now + exp, "realm_access": {"roles": roles}}).encode())
    if alg == "none":
        return f"{head}.{body}."
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", f"{w}/{key}"], input=f"{head}.{body}".encode(), capture_output=True, check=True).stdout
    return f"{head}.{body}.{b64(sig)}"
tokens = {"user": token(["user"]), "editor": token(["editor"]), "admin": token(["admin"]),
          "forged_none": token(["admin"], alg="none"), "wrong_key": token(["admin"], key="other.pem"),
          "expired": token(["admin"], exp=-600)}
json.dump(tokens, open(f"{w}/tokens.json", "w"))
PY

docker network create "$net" >/dev/null
docker run -d --name "$net-idp" --network "$net" --network-alias keycloak -v "$work/idp:/srv:ro" -w /srv "$py_image" python -m http.server 8080 >/dev/null
# The stub backend answers 200 to any path.
docker run -d --name "$net-backend" --network "$net" --network-alias backend "$py_image" python -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"backend")
    do_POST = do_DELETE = do_PUT = do_GET
http.server.ThreadingHTTPServer(("", 8080), H).serve_forever()' >/dev/null
docker run -d --name "$net-opa" --network "$net" --network-alias opa -v "$root/policies/opa/modulo-edge:/policies:ro" "$opa_image" \
  run --server --addr=:8181 --config-file=/policies/config.yaml --ignore='*.yaml' --ignore='*_test.rego' /policies >/dev/null
docker run -d --name "$net-envoy" --network "$net" -p "127.0.0.1:$port:8080" -v "$root/infrastructure/30-identity-gateway/envoy/envoy.yaml:/etc/envoy/envoy.yaml:ro" "$envoy_image" >/dev/null

for _ in $(seq 60); do curl -fsS -o /dev/null "http://127.0.0.1:$port/health" 2>/dev/null && break; sleep 1; done

fail=0
check() { # name expected-status path [token-name] [method]
  local hdr=() code
  [[ -n ${4:-} ]] && hdr=(-H "Authorization: Bearer $(jq -r ".${4}" "$work/tokens.json")")
  code=$(curl -s -o /dev/null -w '%{http_code}' -X "${5:-GET}" "${hdr[@]}" "http://127.0.0.1:$port$3")
  if [[ $code == "$2" ]]; then echo "ok   $1 -> $code"; else echo "FAIL $1 -> $code, expected $2"; fail=1; fi
}
check "public health, no token"           200 /health
check "no token on /api/me"                401 /api/me
check "forged alg=none admin token"        401 /api/admin/users forged_none
check "admin token signed by another key"  401 /api/admin/users wrong_key
check "expired admin token"                401 /api/admin/users expired
check "user on /api/me"                    200 /api/me user
check "user on /api/admin"                 403 /api/admin user
check "user on /api/settings"              403 /api/settings user
check "user may POST a note"               200 /api/notes/7 user POST
check "user may not DELETE a note"         403 /api/notes/7 user DELETE
check "editor on /api/admin/users"         403 /api/admin/users editor
check "admin on /api/admin/users"          200 /api/admin/users admin
if ((fail)); then docker logs "$net-envoy" 2>&1 | tail -10 | cut -c1-200; docker logs "$net-opa" 2>&1 | tail -5 | cut -c1-300; exit 1; fi
echo "edge e2e: all checks passed"
