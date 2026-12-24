#!/usr/bin/env bash
# The bridge before the cluster: compose/ with the images that apps/ pins and the limits of .env.compact.
# Metron publishes a table, Noesis reads it and cannot write it, and callers need a token.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
project=oikos-data-test
export DATA_DIR=$work/data PACKS_DIR=$work/packs NOESIS_TOKENS=$work/tokens.json METRON_ASSETS=/srv/data/metron/test-assets METRON_EVERY_MINUTES=0.05
compose() { docker compose -p "$project" --env-file compose/.env.compact -f compose/compose.yaml "$@"; }
noesis_image=$(compose config --format json 2>/dev/null | jq -r '.services."noesis-mcp".image')
as_root() { docker run --rm --user 0 --entrypoint sh -v "$work:/work" "$noesis_image" -ec "$1"; }
# shellcheck disable=SC2329 # runs from the trap
cleanup() {
  compose down --volumes >/dev/null 2>&1 || true
  as_root 'rm -rf /work/data /work/tokens.json' || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'compose logs --tail 40' ERR

for app in noesis metron; do
  expect "compose/ and apps/$app use the same image" "$(APP=ghcr.io/krasforge/$app yq '.images[] | select(.name == strenv(APP)) | .name + "@" + .digest' "apps/$app/kustomization.yaml")" \
    "$(compose config --format json | jq -r --arg app "$app" '.services[] | select(.image | test("/" + $app + "@")).image')"
done
expect "both together stay below 7 GiB" true "$(compose config --format json | jq '[.services[].mem_limit | tonumber] | add < 7 * 1073741824')"

# shellcheck disable=SC2154 # refs.sh
git -c init.defaultBranch=main init -q "$PACKS_DIR"
git -C "$PACKS_DIR" fetch -q --depth 1 https://github.com/KrasForge/noesis-packs.git "$noesis_packs_ref"
git -C "$PACKS_DIR" checkout -q FETCH_HEAD
token=$(openssl rand -hex 24)
echo "{\"$token\": {\"client_id\": \"test\", \"scopes\": [\"namespace:default:read\"]}}" > "$NOESIS_TOKENS"
mkdir -p "$DATA_DIR/noesis" "$DATA_DIR/metron/test-assets/prices"
printf 'id,amount\n1,5\n2,7\n' > "$DATA_DIR/metron/test-assets/prices/data.csv"
cat > "$DATA_DIR/metron/test-assets/prices/asset.toml" <<'TOML'
id = "prices"
title = "Test"
version = 1
key = ["id"]
source = { path = "data.csv", format = "csv" }
columns = [{ name = "id", type = "integer" }, { name = "amount", type = "number", required = true, unit = "EUR" }]
TOML
chmod 755 "$work"
as_root 'chown -R 10001:10001 /work/data/noesis /work/tokens.json; chmod 600 /work/tokens.json; chown -R 1000:1000 /work/data/metron'

compose up -d --wait --wait-timeout 300
ok "both containers are healthy"
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' "$@" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}' http://127.0.0.1:8100/mcp; }
expect "MCP without a token" 401 "$(status)"
expect "MCP with a wrong token" 401 "$(status -H "Authorization: Bearer $(openssl rand -hex 24)")"
expect "MCP with a token" 200 "$(status -H "Authorization: Bearer $token")"

# With the reader of Noesis, which compares the file with Metron's receipt.
# shellcheck disable=SC2329
twelve() { [[ $(compose exec -T noesis-mcp python -c '
from src.kb.metron import MetronMount
mount = MetronMount.from_environment()
print(mount.connect([mount.snapshot("prices")]).execute("SELECT sum(amount)::INTEGER FROM prices").fetchone()[0])' 2>/dev/null) == 12 ]]; }
eventually "Noesis reads a table that Metron published" 120 twelve
expect "Noesis cannot write Metron's tables" refused "$(compose exec -T noesis-mcp sh -c 'touch /srv/data/metron/x 2>/dev/null && echo written || echo refused')"
expect "nobody writes the packs" "refused refused" "$(for s in noesis-mcp metron-worker; do compose exec -T $s sh -c 'touch /srv/packs/x 2>/dev/null && echo written || echo refused'; done | paste -sd' ')"
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' "$project-noesis-mcp-1" "$project-metron-worker-1"
((fail == 0)) || compose logs --tail 40
finish
