#!/usr/bin/env bash
# The public garden behind the real gateway, on an address of its own: a site goes live in one step, a
# broken or foreign one changes nothing, and the garden's address does not lead to Modulo.
source "$(dirname "$0")/../lib/cluster.sh"
# shellcheck source=tests/lib/edge.sh
source "$root/tests/lib/edge.sh"
start_kind garden
local_nvme
install_envoy_gateway
deploy_edge
host=garden.oikos.example
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
kubectl -n envoy-gateway-system create secret tls garden-tls --cert="$work/tls.crt" --key="$work/tls.key" >/dev/null
kustomize build apps/garden | yq 'select(.kind != "CiliumNetworkPolicy")' > "$work/garden.yaml"
yq 'select(.kind == "Namespace")' "$work/garden.yaml" | kubectl apply -f - >/dev/null
kubectl apply -f "$work/garden.yaml" >/dev/null
kubectl -n garden rollout status deployment/garden --timeout=180s
find_edge

site() { # name, text: a zip as Modulo compiles it
  rm -rf "$work/${1:?}"; mkdir "$work/$1"
  echo "<h1>$2</h1>" > "$work/$1/index.html"; echo "<p>$2</p>" > "$work/$1/first-note.html"; echo 'h1 {}' > "$work/$1/style.css"
  (cd "$work/$1" && sha256sum -- *.html *.css > SHA256SUMS)
}
pack() { (cd "$work/$1" && python3 -m zipfile -c "$work/$1.zip" ./*); }
publish() { scripts/publish-garden.sh "$work/$1.zip" 2>&1; }
page() { edge "$1"; }

settled 404 /
ok "an empty garden answers 404"
site one 'First edition'; pack one; publish one
expect "the garden's first page" 200 /
if [[ $(page /) == *'First edition'* && $(page /first-note.html) == *'First edition'* ]]; then ok "the published pages are there"; else bad "the published pages"; fi
expect "a page that does not exist" 404 /private-note.html
expect "writing" 403 -X POST -d x /
edge -o /dev/null -D "$work/headers" /
if grep -qi "^content-security-policy: default-src 'none'" "$work/headers"; then ok "pages may load nothing from elsewhere"; else bad "no Content-Security-Policy"; cat "$work/headers"; fi

site changed 'Changed on the way'; echo '<p>added</p>' >> "$work/changed/first-note.html"; pack changed
site more 'One file too many'; echo secret > "$work/more/draft.html"; pack more
for wrong in changed more; do
  if publish $wrong; then bad "the site '$wrong' was accepted"; else ok "the site '$wrong' is refused"; fi
done
if [[ $(page /) == *'First edition'* ]]; then ok "and the old one stays"; else bad "a refused site changed the garden"; fi
site two 'Second edition'; rm "$work/two/first-note.html"; (cd "$work/two" && sha256sum -- *.html *.css > SHA256SUMS); pack two; publish two
if [[ $(page /) == *'Second edition'* ]]; then ok "a new edition replaces the old one"; else bad "the second edition"; fi
expect "a note that is no longer public" 404 /first-note.html

if kubectl -n garden exec deployment/garden -c web -- touch /site/x 2>/dev/null; then bad "the web server can write the site"; else ok "the web server cannot write the site"; fi
kubectl -n garden delete pod -l app=garden --wait >/dev/null; kubectl -n garden rollout status deployment/garden --timeout=120s
settled 200 /
if [[ $(page /) == *'Second edition'* ]]; then ok "the site survives a new pod"; else bad "the site is gone after a restart"; fi

# A route from the garden to Modulo's address must not be accepted.
yq 'select(.kind == "HTTPRoute") | .metadata.name = "impostor" | .spec.hostnames = ["modulo.oikos.example"] | .spec.parentRefs[0].sectionName = "https"' "$work/garden.yaml" | kubectl apply -f - >/dev/null
if kubectl -n garden wait httproute/impostor --for=jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].status}'=False --timeout=60s >/dev/null; then
  ok "the garden cannot answer under Modulo's name"
else bad "the garden's route was accepted for Modulo's name"; fi
finish
