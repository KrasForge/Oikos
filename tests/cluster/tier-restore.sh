#!/usr/bin/env bash
# A backup of a tier's vault, the drill that restores and checks it, and what one changed byte does.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/tier.sh"
new_tier nano
# An Alertmanager that only writes down what it gets.
python3 - "$work/alerts" "$work/port" <<'PY' &
import http.server, pathlib, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        with open(sys.argv[1], "ab") as file:
            file.write(self.path.encode() + b" " + self.rfile.read(int(self.headers["Content-Length"])) + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *_): pass
server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
pathlib.Path(sys.argv[2]).write_text(str(server.server_port))
server.serve_forever()
PY
alertmanager=$!
trap 'kill $alertmanager 2>/dev/null; cleanup' EXIT
touch "$work/alerts"

oikosctl up postgres step-ca praxis >/dev/null 2>&1
as_root() { docker run --rm -i --user 0 --network none -v "$work:/work" --entrypoint "$1" "${@:2}"; }
oikosctl compose exec -T postgres psql -q -U modulo -d modulodb -c "CREATE TABLE notes (id serial PRIMARY KEY, body text); INSERT INTO notes (body) SELECT 'note ' || i FROM generate_series(1, 5000) i"
images() { python3 -c 'import sys; sys.path.insert(0, "ops"); from lib import compose; print(compose.images()[sys.argv[1]])' "$1"; }
metron=$(images METRON_IMAGE)
# Metron publishes a real table, with its receipt.
as_root sh "$(tier_image ALPINE)" -ec 'cd /work/root/vault/metron; mkdir -p test-assets/prices; printf "id,amount\n1,5\n2,7\n" > test-assets/prices/data.csv; cat > test-assets/prices/asset.toml; chown -R 1000:1000 .' <<'TOML'
id = "prices"
title = "Test"
version = 1
key = ["id"]
source = { path = "data.csv", format = "csv" }
columns = [{ name = "id", type = "integer" }, { name = "amount", type = "number", required = true, unit = "EUR" }]
TOML
docker run --rm --network none -v "$OIKOS_ROOT/vault/metron:/state" -e METRON_ROOT=/state -e METRON_ASSETS=/state/test-assets "$metron" metron orchestrate --once > "$work/metron.log" 2>&1 || { cat "$work/metron.log"; exit 1; }
parquet=$(as_root sh "$(tier_image ALPINE)" -c 'cd /work/root/vault; find metron -name "*.parquet" | head -1')
[[ $parquet ]] && ok "Metron published $parquet"

expect "no drill without a backup" "oikosctl: there is no backup" "$(docker run --rm -v "$OIKOS_BACKUP_REPOSITORY:/r" -v "$OIKOS_RUN/secrets/restic-password:/p:ro" "$(tier_image RESTIC)" -q -r /r -p /p init >/dev/null; oikosctl dr-drill 2>&1)"
oikosctl backup
expect "a new backup is not trusted" UNVERIFIED "$(jq -r .state "$OIKOS_ROOT/vault/receipts/backup.json")"
expect "nothing stays paused" "" "$(oikosctl compose ps --services --status paused)"
oikosctl dr-drill || bad "the drill refused a good backup"
expect "after the drill" VERIFIED "$(jq -r .state "$OIKOS_ROOT/vault/receipts/backup.json")"
receipt() { find "$OIKOS_ROOT/vault/receipts" -name 'dr-*.json' -newer "${1:-$work/age.key}" -print | sort | tail -1; }
first=$(receipt)
jq -r .statement "$first" | jq -c '{verified, rto_seconds, checks}'
openssl pkey -in "$OIKOS_RUN/secrets/receipts/key.pem" -pubout -out "$work/receipts.pub"
verify() { PYTHONPATH=ops python3 -c 'import json, sys; from lib import signed; signed.opened(json.load(open(sys.argv[1])), sys.argv[2]); print("signed")' "$1" "$work/receipts.pub" 2>&1 | tail -1; }
expect "the receipt's signature" signed "$(verify "$first")"
jq '.statement |= sub("\"verified\":true"; "\"verified\":null")' "$first" > "$work/forged.json"
expect "a changed receipt" "lib.profile.Refused: the signature is not valid" "$(verify "$work/forged.json")"
expect "no alert for a good backup" 0 "$(wc -l < "$work/alerts")"

# The same backup, but one byte of the table differs.
restic() { docker run --rm --network none -v "$work:/work" -v "$work/damaged/stage:/stage" "$(tier_image RESTIC)" -q --no-cache -r /work/repository -p /work/run/secrets/restic-password "$@"; }
mkdir -p "$work/damaged/stage"
restic restore latest --tag oikos --target /work/damaged
# shellcheck disable=SC2016 # for the shell in the container
as_root sh "$(tier_image ALPINE)" -ec 'f="/work/damaged/stage/vault/$0"; n=$(($(stat -c %s "$f") / 2)); old=$(dd if="$f" bs=1 skip=$n count=1 2>/dev/null | od -An -tu1 | tr -d " ")
  printf "$(printf "\\\\%03o" $(((old + 1) % 256)))" | dd of="$f" bs=1 seek=$n conv=notrunc 2>/dev/null' "$parquet"
sleep 1 # restic orders snapshots by the second
restic backup --tag oikos --host oikos /stage
code=0; OIKOS_ALERTMANAGER_URL=http://127.0.0.1:$(<"$work/port") oikosctl dr-drill > "$work/failed.log" 2>&1 || code=$?
cat "$work/failed.log"
expect "one changed byte" "1 FAILED" "$code $(jq -r .state "$OIKOS_ROOT/vault/receipts/backup.json")"
expect "its receipt" '{"restore":"ok","files":"failed"}' "$(jq -r .statement "$(receipt "$first")" | jq -c '.checks | {restore, files}')"
expect "the alert" "/api/v2/alerts RestoreDrillFailed" "$(sed -E 's/^(\S+) .*"alertname": "(\w+)".*/\1 \2/' "$work/alerts")"
expect "nothing is left of the drills" "" "$(docker ps -aq --filter name=oikos-dr-)$(docker network ls -q --filter name=oikos-dr-)$(find "$OIKOS_ROOT/scratch" -maxdepth 1 -name "*dr_verify*")"
expect "the live system still runs" "postgres praxis step-ca" "$(oikosctl compose ps --services --status running | sort | grep -v reload | paste -sd' ')"
finish
