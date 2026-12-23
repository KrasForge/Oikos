#!/usr/bin/env bash
# The single-server Caddyfile must not pass on Noesis' agent API, however the path is written,
# and must pass on the rest of Noesis.
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
caddy_image=${CADDY_IMAGE:-caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d}
py_image=${PY_IMAGE:-python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e}
port=${AGENT_TEST_PORT:-18101}
net=oikos-agent-test-$$
cleanup() { docker rm -f "$net-noesis" "$net-caddy" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker network create "$net" >/dev/null
# The stub answers 200 to any path.
docker run -d --name "$net-noesis" --network "$net" --network-alias noesis -e ROLE=frontend -e PORT=8000 \
  -v "$root/tests/edge/stub:/stub:ro" "$py_image" python /stub/backend.py >/dev/null
docker run -d --name "$net-caddy" --network "$net" -p "127.0.0.1:$port:80" \
  -e MODULO_SITE=http://modulo.test -e MODULO_HOST=modulo.test -e NOESIS_SITE=http://noesis.test -e PRAXIS_SITE=http://praxis.test \
  -v "$root/clusters/netcup-compose/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v "$root/infrastructure/30-identity-gateway/authelia/theme:/srv/sign-in-theme:ro" "$caddy_image" >/dev/null

request() { curl -s --path-as-is -o /dev/null -w '%{http_code}' -H 'Host: noesis.test' "$@" || true; }
for _ in $(seq 60); do [[ $(request "http://127.0.0.1:$port/health") == 200 ]] && break; sleep 1; done

fail=0
check() { # name expected-status path [curl options]
  local name=$1 want=$2 path=$3 code; shift 3
  code=$(request "$@" "http://127.0.0.1:$port$path")
  if [[ $code == "$want" ]]; then echo "ok   $name -> $code"; else echo "FAIL $name -> $code, expected $want"; fail=1; fi
}
check "health"                       200 /health
check "a brief"                      200 /api/v1/kb/brief
check "a path that begins alike"     200 /api/v1/agents
check "agent API"                    403 /api/v1/agent
check "agent runs"                   403 /api/v1/agent/runs
check "start of an agent run"        403 /api/v1/agent/runs -X POST
check "with a query"                 403 "/api/v1/agent/runs?x=1"
check "with a forged address"        403 /api/v1/agent/runs -H 'X-Forwarded-For: 127.0.0.1'
check "with an encoded letter"       403 /api/v1/%61gent/runs
check "with capitals"                403 /API/v1/Agent/runs
check "with a double slash"          403 /api/v1//agent/runs
check "climbing from another path"   403 /api/v1/kb/../agent/runs
[[ $fail == 0 ]]
