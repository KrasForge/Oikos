#!/usr/bin/env bash
# The compact tier with the real Modulo, while a heavy worker takes all the memory it can: only that worker
# dies, Modulo keeps answering, and the heavy slot does what it promises.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/tier.sh"
new_tier compact
oikosctl up step-ca postgres praxis authelia modulo-backend modulo-frontend caddy > "$work/up.log" 2>&1 || { tail -5 "$work/up.log"; oikosctl compose ps -a; oikosctl compose logs --tail 15; exit 1; }
ok "the control plane is healthy"
mapfile -t containers < <(oikosctl compose ps -q)
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' "${containers[@]}"
url=https://modulo.localhost:$OIKOS_HTTPS_PORT
get() { curl -sk --max-time 5 -o /dev/null -w '%{http_code}' --resolve "modulo.localhost:$OIKOS_HTTPS_PORT:127.0.0.1" --resolve "modulo.localhost:$OIKOS_BREAK_GLASS_PORT:127.0.0.1" "$@" || true; }
expect "Modulo's page, its API and the sign-in through Caddy" "200 200 200" "$(get "$url/") $(get "$url/api/health") $(get "$url/sso/api/health")"
expect "the API without a token" 401 "$(get "$url/api/notes")"

door=https://modulo.localhost:$OIKOS_BREAK_GLASS_PORT/api/health
expect "break glass: nobody, the drill, the owner" "000 403 200" "$(get "$door") $(get --cert "$OIKOS_RUN/secrets/drill/tls.crt" --key "$OIKOS_RUN/secrets/drill/tls.key" "$door") $(get --cert "$work/offline/break-glass-owner.crt" --key "$work/offline/break-glass-owner.key" "$door")"

# The slices are real.
group() { cat "/proc/$(docker inspect "$(oikosctl compose ps -q "$1")" --format '{{.State.Pid}}')/cgroup"; }
expect "Modulo's slice and score" "yes -500" "$(group modulo-backend | grep -q oikos-control.slice && echo yes) $(cat "/proc/$(docker inspect "$(oikosctl compose ps -q modulo-backend)" --format '{{.State.Pid}}')/oom_score_adj")"

restarts() { docker inspect "${containers[@]}" --format '{{.Name}} {{.RestartCount}} {{.State.StartedAt}}' | sort; }
before=$(restarts)
# 25 requests a second for 24 seconds, on the way a browser takes.
python3 - "$OIKOS_HTTPS_PORT" "$work/latency.json" <<'PY' &
import http.client, json, ssl, sys, threading, time
port, out = int(sys.argv[1]), sys.argv[2]
context = ssl._create_unverified_context()
took, failed, lock = [], [], threading.Lock()
def ask(start):
    time.sleep(max(0, start - time.monotonic()))
    begin = time.monotonic()
    try:
        c = http.client.HTTPSConnection("modulo.localhost", port, timeout=5, context=context)
        c.request("GET", "/api/health"); r = c.getresponse(); r.read(); c.close()
        error = None if r.status == 200 else r.status
    except OSError as e:
        error = repr(e)
    with lock:
        took.append((time.monotonic() - begin) * 1000)
        if error: failed.append(error)
first = time.monotonic()
threads = [threading.Thread(target=ask, args=(first + i / 25,)) for i in range(600)]
[t.start() for t in threads]; [t.join() for t in threads]
took.sort()
json.dump({"requests": len(took), "failed": len(failed), "p95": round(took[int(len(took) * .95)], 1), "max": round(took[-1], 1), "why": failed[:3]}, open(out, "w"))
PY
load=$!
sleep 4
# Docker's event has the time at which the container ended. Asked for afterwards, it leaves out the last second.
docker events --filter event=die --filter label=com.docker.compose.service=metron --filter "label=com.docker.compose.project=$OIKOS_COMPOSE_PROJECT" --format '{{.TimeNano}}' > "$work/died" & events=$!
sleep 1
code=0
oikosctl heavy run metron python -c '
import time
kept = []
for n in range(10 * 16):  # 10 GB
    print(n * 64, round(time.time() * 1000), flush=True)
    kept.append(b"x" * (64 << 20))
print("survived", flush=True)' > "$work/bomb.log" 2>"$work/bomb.err" || code=$?
expect "the bomb is killed by its own limit" "137 no" "$code $(grep -q survived "$work/bomb.log" && echo yes || echo no)"
read -r megabytes at < <(tail -1 "$work/bomb.log")
limit=$(sed -n 's/^METRON_MEM_MB=//p' profiles/.env.compact)
if ((megabytes <= limit && megabytes >= limit - 256)); then ok "it got $megabytes MB of $limit MB"; else bad "it got $megabytes MB of $limit MB"; fi
for _ in {1..20}; do [[ -s $work/died ]] && break; sleep 0.1; done
kill $events; wait $events 2>/dev/null || true
ended=$(tail -1 "$work/died")
took=$((ended / 1000000 - at))
if ((took >= 0 && took < 1000)); then ok "dead $took ms after its last allocation"; else bad "dead $took ms after its last allocation"; fi
wait $load
cat "$work/latency.json"; echo
expect "Modulo dropped nothing" "600 0" "$(jq -r '"\(.requests) \(.failed)"' "$work/latency.json")"
expect "Modulo's p95 stays below 180 ms" true "$(jq '.p95 < 180' "$work/latency.json")"
expect "nothing else restarted" "$before" "$(restarts)"

# The slot: one task at a time, free after a stop, and after a holder that was shot.
running() { docker ps -q --filter "label=oikos.slot=$OIKOS_COMPOSE_PROJECT-0" | wc -l; }
hold() { "$root/ops/oikosctl" heavy run metron sleep 300 >/dev/null 2>&1 & holder=$!; for _ in {1..100}; do (($(running) == 1)) && return; sleep 0.2; done; }
hold
expect "a second heavy task has to wait" "75 oikosctl: all 1 heavy slots are taken" "$(c=0; o=$(oikosctl heavy run metron true 2>&1) || c=$?; echo "$c $o")"
start=$(date +%s%N); kill -TERM $holder; wait $holder || true
took=$((($(date +%s%N) - start) / 1000000))
if ((took < 3500)); then ok "a stop gives the memory back in $took ms"; else bad "a stop took $took ms"; fi
expect "and the slot is free" "slot 0: free 0" "$(oikosctl heavy status) $(running)"
hold
kill -KILL $holder; wait $holder 2>/dev/null || true
expect "a dead holder leaves its container" 1 "$(running)"
oikosctl heavy run metron true >/dev/null 2>&1
expect "the next task removes it" 0 "$(running)"

oikosctl telemetry
start=$(date +%s%N); oikosctl telemetry; took=$((($(date +%s%N) - start) / 1000000))
if ((took < 5000)); then ok "a telemetry sample takes $took ms"; else bad "a telemetry sample takes $took ms"; fi
expect "it has every container" "$(oikosctl compose ps --services --status running | sort | paste -sd' ')" "$(cut -d, -f3 "$OIKOS_ROOT/scratch/telemetry/samples.csv" | grep -vE '^(service|host)$' | sort -u | paste -sd' ')"
if awk -F, 'NR > 1 && $3 != "host" && ($4 == 0 || $6 == 0) {exit 1}' "$OIKOS_ROOT/scratch/telemetry/samples.csv"; then ok "with memory and limits"; else bad "a sample has no memory or limit"; fi
code=0; oikosctl heavy run metron > "$work/metron.log" 2>&1 || code=$?
expect "Metron makes a table of the samples" "0 yes" "$code $(docker run --rm -v "$OIKOS_ROOT/vault/metron:/s:ro" "$(tier_image ALPINE)" sh -c 'ls /s/oikos_containers/snapshots/*/*.parquet >/dev/null 2>&1 && echo yes')"
((code == 0)) || tail -20 "$work/metron.log"
finish
