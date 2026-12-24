#!/usr/bin/env bash
# Modulo's look on the pages of the real Authelia, through the Caddyfiles of both Compose deployments:
# the theme comes first, brings Authelia's own stylesheet along, and sets variables that still exist there.
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
caddy_image=${CADDY_IMAGE:-caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d}
settings=$root/infrastructure/30-identity-gateway/authelia
authelia_image=${AUTHELIA_IMAGE:-$(sed -n 's/^ *image: \(authelia\/authelia:.*\)/\1/p' "$root/clusters/netcup-compose/compose.yml")}
port=${THEME_TEST_PORT:-18103}
host=modulo.test
net=oikos-theme-test-$$
work=$(mktemp -d)
cleanup() { docker rm -f "$net-authelia" "$net-caddy" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

SIGN_IN_PASSWORD=$(openssl rand -hex 12) "$settings/init.sh" "$work" tester tester@example.invalid Tester >/dev/null
docker network create "$net" >/dev/null
docker run -d --name "$net-authelia" --network "$net" --network-alias authelia -e PUID="$(id -u)" -e PGID="$(id -g)" \
  -e X_AUTHELIA_CONFIG=/settings/configuration.yml -e X_AUTHELIA_CONFIG_FILTERS=template -e SIGN_IN_HOST="$host" \
  -e AUTHELIA_STORAGE_LOCAL_PATH=/tmp/authelia.sqlite3 -v "$settings/configuration.yml:/settings/configuration.yml:ro" \
  -v "$work/secrets:/secrets:ro" -v "$work/users:/users:ro" "$authelia_image" >/dev/null

fail=0
check() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
get() { curl -sk --resolve "$host:$port:127.0.0.1" "https://$host:$port$1"; }
for deployment in netcup pi; do
  docker rm -f "$net-caddy" >/dev/null 2>&1 || true
  # The local_certs of a private name; the Caddyfile itself is the deployed one. Netcup's has a place for it.
  { [[ $deployment == netcup ]] || printf '{\n\tlocal_certs\n}\n'; cat "$root/clusters/$deployment-compose/Caddyfile"; } > "$work/Caddyfile"
  docker run -d --name "$net-caddy" --network "$net" -p "127.0.0.1:$port:443" -e CADDY_GLOBAL=local_certs -e MODULO_SITE="$host" -e MODULO_HOST="$host" \
    -e MODULO_DOMAIN="$host" -e NOESIS_SITE=http://noesis.test -e PRAXIS_SITE=http://praxis.test \
    -v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$settings/theme:/srv/sign-in-theme:ro" "$caddy_image" >/dev/null
  style=''
  for _ in $(seq 60); do
    style=$(get /sso/ | sed -n 's/.*href="\.\(\/static\/css\/index\.[^"]*\.css\)".*/\1/p') || true
    [[ -n $style ]] && break
    sleep 1
  done
  check "$deployment: Authelia answers and names a stylesheet" test -n "$style"
  get "/sso$style" > "$work/theme"; get "/sso$style?original=1" > "$work/original"
  check "$deployment: the theme imports the original" grep -qF "@import url(\"/sso$style?original=1\");" "$work/theme"
  check "$deployment: the original is Authelia's" grep -q 'tailwindcss\|@layer utilities' "$work/original"
  for name in background card primary custom-icon custom-loading-bar; do
    check "$deployment: Authelia still uses --$name" grep -qF -e "--$name:" "$work/original"
  done
  for file in mark.svg inter.woff2; do
    get "/sso/modulo-theme/$file" > "$work/file"
    check "$deployment: $file" cmp -s "$work/file" "$settings/theme/$file"
  done
  get /sso/api/health > "$work/health"
  check "$deployment: the rest still reaches Authelia" grep -q OK "$work/health"
done
[[ $fail == 0 ]]
