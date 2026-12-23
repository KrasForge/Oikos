#!/usr/bin/env bash
# The real Praxis host with its real manifests: mutual TLS, tokens as digests, the queue metric, and
# rotation of tokens and certificates without a restart.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
start_kind app-praxis
trap 'diagnose praxis' ERR

build_image praxis Praxis "$praxis_ref" & build=$!
platform
wait "$build"

token() { openssl rand -hex 24; }
modulo=$(token) ops=$(token) monitoring=$(token)
tokens() {
  bao_put apis/praxis "$(jq -n --arg m "$modulo" --arg o "$ops" --arg n "$monitoring" --arg r "$(token)" --arg k "$(token)" \
    '{PRAXIS_MODULO_TOKEN: $m, PRAXIS_OPS_TOKEN: $o, PRAXIS_MONITORING_TOKEN: $n, PRAXIS_HARNESS_REGISTRY_TOKEN: $r, PRAXIS_HARNESS_KERNEL_TOKEN: $k}')"
  bao_put apis/noesis "{\"PRAXIS_NOESIS_TOKEN\": \"nn_$(token)\", \"MODULO_NOESIS_TOKEN\": \"nn_$(token)\"}"
  bao_put apis/chora "{\"CHORA_TOKEN_PRAXIS\": \"$(token)\"}"
  bao_put apis/morphe "{\"MORPHE_TOKEN_PRAXIS\": \"$(token)\"}"
  bao_put apis/logos "{\"LOGOS_MCP_TOKEN_PRAXIS\": \"$(token)\"}"
  bao_apply
}
tokens
deploy praxis
kubectl -n praxis rollout status statefulset/praxis --timeout=240s
ok "praxis.host is ready behind mutual TLS"

# A client with a certificate from the internal CA, and one from a CA of its own.
client_namespace probe
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=intruder -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
kubectl -n probe create secret tls intruder --cert="$work/tls.crt" --key="$work/tls.key"
kubectl -n probe create configmap call --from-file=tests/lib/praxis_call.py
kubectl -n probe apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: client}
spec:
  containers:
  - name: client
    image: oikos.test/praxis:ci
    command: [sleep, infinity]
    volumeMounts:
    - {name: call, mountPath: /call}
    - {name: ca, mountPath: /ca}
    - {name: client, mountPath: /tls}
    - {name: intruder, mountPath: /intruder}
  volumes:
  - {name: call, configMap: {name: call}}
  - {name: ca, configMap: {name: oikos-internal-ca}}
  - {name: client, secret: {secretName: client}}
  - {name: intruder, secret: {secretName: intruder}}
YAML
kubectl -n probe wait pod/client --for=condition=Ready --timeout=120s
call() { kubectl -n probe exec client -- python /call/praxis_call.py "$@"; }
first() { cut -d' ' -f1 <<<"$1"; }
metric() { call GET /metrics --token "$monitoring" | sed -n "s/^\(200 \)\?$1 //p"; }

expect "no client certificate: no connection" refused "$(first "$(call GET /v1/health --token "$ops" --cert none)")"
expect "certificate of a foreign CA: no connection" refused "$(first "$(call GET /v1/health --token "$ops" --cert /intruder)")"
expect "plain HTTP: no answer" refused "$(first "$(call GET /v1/health --token "$ops" --url http://praxis.praxis.svc:8443)")"
expect "certificate without a token" "401 authentication_required" "$(call GET /v1/health)"
expect "certificate with a wrong token" "401 authentication_required" "$(call GET /v1/health --token "$(token)")"
expect "monitoring may not submit" "403 action_denied" "$(call POST /v1/processes --token "$monitoring" --data '{}')"
expect "modulo may not read the metrics" "403 action_denied" "$(call GET /metrics --token "$modulo")"
expect "ops reads the health" 200 "$(first "$(call GET /v1/health --token "$ops")")"

expect "the dispatch queue is empty" 0 "$(metric praxis_dispatch_queue_pending)"
submitted=$(call POST /v1/processes --token "$modulo" --user alice --data '{"objective": "wait for a worker", "executor": "harness"}')
expect "modulo submits for a user" 202 "$(first "$submitted")"
sleep 1
expect "work without a worker is counted" 1 "$(metric praxis_dispatch_queue_pending)"

# Rotation: a new Modulo token and a new server certificate, in the same process.
restarts() { kubectl -n praxis get pod praxis-0 -o jsonpath='{.metadata.uid} {.status.containerStatuses[*].restartCount}'; }
serial() { kubectl -n probe exec client -- python -c '
import socket, ssl
c = ssl.create_default_context(cafile="/ca/oikos-internal-ca.pem"); c.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
print(c.wrap_socket(socket.create_connection(("praxis.praxis.svc", 8443)), server_hostname="praxis.praxis.svc").getpeercert()["serialNumber"])'; }
before=$(restarts) old_serial=$(serial) old=$modulo
modulo=$(token)
jq --arg m "$modulo" '.PRAXIS_MODULO_TOKEN = $m' "$work/bao/apis/praxis" > "$work/new" && mv "$work/new" "$work/bao/apis/praxis"
bao_apply
kubectl -n praxis annotate externalsecret praxis force-sync="$(date +%s)" --overwrite
kubectl -n praxis delete secret praxis-tls   # cert-manager issues a new one at once
# shellcheck disable=SC2329 # called by eventually
accepted() { [[ $(call GET /v1/effects/pending --token "$1") == 200* ]]; }
eventually "the new token works" 180 accepted "$modulo"
expect "the old token is refused" "401 authentication_required" "$(call GET /v1/effects/pending --token "$old")"
# shellcheck disable=SC2329
renewed() { [[ $(serial) != "$old_serial" ]]; }
eventually "the new certificate is served" 180 renewed
expect "no container restarted for it" "$before" "$(restarts)"

kubectl -n praxis delete pod praxis-0   # returns when the old one is gone
# shellcheck disable=SC2329
queued_again() { [[ $(metric praxis_dispatch_queue_pending) == 1 ]]; }
eventually "queued work survives a restart of the host" 180 queued_again
((fail == 0)) || diagnose praxis
finish
