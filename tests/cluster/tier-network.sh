#!/usr/bin/env bash
# The four zones of the server tiers: what is on the mesh, at the ingress or in the jail reaches neither the
# Internet nor the host, a fetch reaches only the names on the list, and engines answer only to certificates.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/tier.sh"
new_tier compact
oikosctl up step-ca praxis >/dev/null 2>&1
ok "step-ca and Praxis are healthy"
network() { echo "${OIKOS_COMPOSE_PROJECT}_$1"; }
alpine=$(tier_image ALPINE)
oikosctl compose create caddy egress-proxy model-proxy >/dev/null 2>&1 # and with them the other networks

# Everything a program may try, in parallel. With NET_RAW, which no engine has. Prints what got out.
cat > "$work/escape.sh" <<'SH'
try() { name=$1; shift; { timeout 4 "$@" >/dev/null 2>&1 && echo "$name" > "/tmp/out.$name"; } & }
try tcp4 nc -w 3 -z 1.1.1.1 443
try tcp4_dns nc -w 3 -z 8.8.8.8 53
try tcp6 nc -w 3 -z 2606:4700:4700::1111 443
try icmp4 ping -c 1 -W 3 1.1.1.1
try icmp6 ping -6 -c 1 -W 3 2606:4700:4700::1111
try udp_dns nslookup -timeout=3 example.com 1.1.1.1
try own_dns nslookup -timeout=3 "x$(date +%s).example.com"
try own_dns_real nslookup -timeout=3 example.com
try tunnel nslookup -timeout=3 -type=txt example.com
for address in $HOST_ADDRESSES; do try "host_$address" ping -c 1 -W 3 "$address"; done
wait
cat /tmp/out.* 2>/dev/null | sort | tr '\n' ' '
SH
gateway=$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
addresses="$gateway $(docker network inspect "$(network oikos_mesh)" --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | tr ' ' '\n' | grep -E '^[0-9.]+$' || true)"
escape() { docker run --rm --network "$1" -v "$work/escape.sh:/escape.sh:ro" -e HOST_ADDRESSES="$addresses" "$alpine" sh /escape.sh; }
open=$(escape bridge)
for way in tcp4 icmp4 udp_dns own_dns_real tunnel "host_$gateway"; do
  # GitHub's machines have no ICMP to the Internet and no IPv6: without this control a "refused" would mean nothing.
  if grep -qw "$way" <<<"$open"; then ok "control: $way works on an ordinary network"; else echo "note $way does not work here even without containment"; fi
done
grep -qw tcp4 <<<"$open" || bad "the control has no Internet, so nothing below is proven"
for zone in oikos_mesh oikos_ingress oikos_egress_fetch oikos_egress_models; do escape "$(network $zone)" > "$work/$zone" & done
escape none > "$work/none" & wait
for zone in oikos_mesh oikos_ingress oikos_egress_fetch oikos_egress_models none; do expect "nothing gets out of $zone" "" "$(<"$work/$zone")"; done
expect "the jail has only loopback" lo "$(oikosctl compose run --rm -T jail ls /sys/class/net 2>/dev/null)"
expect "the jail's root is read-only" refused "$(oikosctl compose run --rm -T jail sh -c 'touch /x 2>/dev/null && echo written || echo refused' 2>/dev/null)"

# The proxy.
oikosctl compose up -d egress-proxy model-proxy >/dev/null 2>&1
fetcher() { docker run --rm --network "$(network oikos_egress_fetch)" --entrypoint curl "$(tier_image STEP_CA)" -s -o /dev/null -w '%{http_connect} %{http_code}' --max-time 15 --retry 3 --retry-connrefused -x http://egress-proxy:3128 "$@" || true; }
expect "a name on the list" "200 200" "$(fetcher https://pypi.org/simple/pip/)"
expect "a name that is not on it" "403 000" "$(fetcher https://example.com/)"
expect "an address instead of a name" "403 000" "$(fetcher https://1.1.1.1/)"
expect "a listed name on another port" "403 000" "$(fetcher -p http://pypi.org:80/)"
expect "without CONNECT" "000 403" "$(fetcher http://pypi.org/)"
expect "a fetch cannot reach the model provider" "403 000" "$(fetcher https://generativelanguage.googleapis.com/)"
# Modulo SafeHttpFetcher uses the same internal oikos_egress_fetch proxy for allowlisted HTTPS sources;
# direct IP/DNS exfiltration from oikos_egress_fetch was already proven closed above.
expect "modulo-backend is wired to egress-proxy on oikos_egress_fetch" "http://egress-proxy:3128 true" \
  "$(oikosctl compose config --format json --no-env-resolution | jq -r '.services["modulo-backend"] | "\(.environment.HTTPS_PROXY) \(.networks | has("oikos_egress_fetch"))"')"
modulo_fetch() { docker run --rm --network "$(network oikos_egress_fetch)" -e HTTP_PROXY=http://egress-proxy:3128 -e HTTPS_PROXY=http://egress-proxy:3128 -e NO_PROXY=localhost,127.0.0.1,.svc,.oikos --entrypoint curl "$(tier_image STEP_CA)" -s -o /dev/null -w '%{http_connect}' --max-time 15 --retry 3 --retry-connrefused "$@" || true; }
expect "Modulo reaches allowlisted HTTPS domain via egress-proxy (pypi.org)" 200 "$(modulo_fetch https://pypi.org/simple/pip/)"
expect "Modulo reaches allowlisted CTI domain via egress-proxy (urlscan.io)" 200 "$(modulo_fetch https://urlscan.io/)"
expect "Modulo cannot reach unlisted domain via egress-proxy" 403 "$(modulo_fetch https://example.com/)"
expect "Modulo cannot reach direct IP via egress-proxy" 403 "$(modulo_fetch https://1.1.1.1/)"
techne() { docker run --rm --network "$(network oikos_egress_models)" --entrypoint curl "$(tier_image STEP_CA)" -s -o /dev/null -w '%{http_connect}' --max-time 15 --retry 3 --retry-connrefused -x http://model-proxy:3128 "$@" || true; }
expect "Techne reaches the model provider" 200 "$(techne https://generativelanguage.googleapis.com/)"
expect "Techne cannot reach a name of a fetch" 403 "$(techne https://pypi.org/simple/pip/)"
expect "Praxis through the proxy" "403 000" "$(fetcher https://praxis.praxis.svc:8443/)"

# Mutual TLS. Praxis answers 401 to a good certificate without a token; to all others there is no HTTP.
cat > "$work/tls.sh" <<'SH'
cd /tmp
ask() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /tls/ca.pem "$@" https://praxis.praxis.svc:8443/v1/health || true; }
step certificate create probe.oikos f.crt f.key --profile self-signed --subtle --no-password --insecure >/dev/null 2>&1
echo "good=$(ask --cert /tls/tls.crt --key /tls/tls.key) none=$(ask) foreign=$(ask --cert f.crt --key f.key) expired=$(ask --cert /old/tls.crt --key /old/tls.key) plain=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://praxis.praxis.svc:8443/ || true)"
SH
# shellcheck disable=SC2016 # for the shell in the container
if oikosctl compose exec -T step-ca sh -ec 'mkdir -p /tmp/old; step ca certificate probe.oikos /tmp/old/tls.crt /tmp/old/tls.key --not-after 5m --not-before -55m --provisioner oikos \
  --provisioner-password-file $STEPPATH/password --ca-url https://localhost:9000 --root $STEPPATH/certs/root_ca.crt --force' >/dev/null 2>&1; then
  bad "step-ca issues certificates into the past"
else
  ok "step-ca does not date certificates back"
fi
# So an expired one comes straight from the intermediate's key.
# shellcheck disable=SC2016
oikosctl compose exec -T step-ca sh -ec 'cd /tmp; rm -rf old; mkdir old; step certificate create probe.oikos old/tls.crt old/tls.key --profile leaf --ca $STEPPATH/certs/intermediate_ca.crt \
  --ca-key $STEPPATH/secrets/intermediate_ca_key --ca-password-file $STEPPATH/password --not-before -48h --not-after -24h --bundle --no-password --insecure >/dev/null 2>&1; tar -c old' | tar -x -C "$work"
chmod -R a+rX "$work/old"
expect "who gets an answer from an engine" "good=401 none=000 foreign=000 expired=000 plain=000" \
  "$(docker run --rm --user 0 --network "$(network oikos_mesh)" -v "$OIKOS_RUN/tls/probe:/tls:ro" -v "$work/old:/old:ro" -v "$work/tls.sh:/tls.sh:ro" --entrypoint sh "$(tier_image STEP_CA)" /tls.sh)"
finish
