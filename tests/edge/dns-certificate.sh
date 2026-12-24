#!/usr/bin/env bash
# clusters/netcup-compose with a DNS token: every service uses the public name, and Caddy asks for the
# certificate through DNS without the token showing up in its configuration. Without one, nothing changes.
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
dir=$root/clusters/netcup-compose
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
check() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
lacks() { ! grep -qF -e "$1" "$2"; }

# Every variable that the files insist on, then the names.
grep -rhoE '\$\{[A-Z_]+:\?' "$dir/compose.yml" "$dir/overrides" | sed -E 's/\$\{([A-Z_]+):\?/\1=test/' | grep -v DNS_TOKEN_FILE | sort -u > "$work/modulo.env"
printf '%s\n' MODULO_SITE=https://modulo.example.com MODULO_HOST=modulo.example.com MODULO_URL=https://modulo.example.com >> "$work/modulo.env"
config() { OIKOS_ENV_DIR=$work OIKOS_SITE_FILE=$work/none "$dir/oikos-compose" config; }

config > "$work/without"
check "without a token: the stock Caddy" grep -q 'image: caddy:2' "$work/without"
check "without a token: the private name" grep -qF 'MODULO_SECURITY_OIDC_ISSUER_URI: https://modulo.localhost:8443/sso' "$work/without"

token=$(printf 'x%.0s' $(seq 40))
printf %s "$token" > "$work/dns-token"
config > "$work/with"
check "with a token: no service keeps the private name" lacks modulo.localhost "$work/with"
for line in 'SIGN_IN_HOST: modulo.example.com' 'MODULO_SITE: https://modulo.example.com' \
  'MODULO_SECURITY_OIDC_ISSUER_URI: https://modulo.example.com/sso' 'MODULO_OIDC_ISSUER: https://modulo.example.com/sso'; do
  check "with a token: $line" grep -qF -e "$line" "$work/with"
done
check "with a token: ports stay on this host" lacks '0.0.0.0' "$work/with"
check "the token is not in the Compose configuration" lacks "$token" "$work/with"

image=$(sed -n 's/^ *image: \(oikos-caddy-dns:.*\)/\1/p' "$dir/overrides/dns-certificate.yml")
docker build -q -t "$image" "$dir/caddy-dns" >/dev/null
global=$(sed -n 's/^ *CADDY_GLOBAL: "\(.*\)"/\1/p' "$dir/overrides/dns-certificate.yml")
caddy() { # command
  docker run --rm -e CADDY_GLOBAL="$global" -e MODULO_SITE=https://modulo.example.com -e MODULO_HOST=modulo.example.com \
    -e NOESIS_SITE=http://noesis.test -e PRAXIS_SITE=http://praxis.test -v "$work/dns-token:/run/secrets/dns-token:ro" \
    -v "$dir/Caddyfile:/etc/caddy/Caddyfile:ro" \
    -v "$root/infrastructure/30-identity-gateway/authelia/theme:/srv/sign-in-theme:ro" "$image" caddy "$1" --config /etc/caddy/Caddyfile
}
caddy adapt > "$work/adapted" 2>/dev/null
provider() { python3 - "$work/adapted" <<'PY'
import json, sys
policies = json.load(open(sys.argv[1]))['apps']['tls']['automation']['policies']
names = [i.get('challenges', {}).get('dns', {}).get('provider', {}).get('name') for p in policies
         if 'modulo.example.com' in p.get('subjects', ['modulo.example.com']) for i in p.get('issuers', [])]
sys.exit(not names or set(names) != {'cloudflare'})
PY
}
check "Caddy proves the name through Cloudflare" provider
check "the token is not in Caddy's configuration" lacks "$token" "$work/adapted"
valid() { caddy validate > "$work/validate" 2>&1 || { tail -2 "$work/validate"; return 1; }; }
check "Caddy accepts the configuration" valid
[[ $fail == 0 ]]
