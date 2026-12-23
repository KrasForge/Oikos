#!/usr/bin/env bash
# OIKOS-013: the declared JetStream streams keep their messages across a pod restart and drive a
# KEDA scaler 0 -> 1 -> 0; the IPFS node stores content for Modulo and Noesis and has no egress.
source "$(dirname "$0")/../lib/cluster.sh"
start_kind messaging
trap 'if [[ $? != 0 ]]; then kubectl get pods,pvc,streams,consumers,scaledobject -A; kubectl get events -A --field-selector type=Warning | tail -20; fi; cleanup' EXIT
messaging=infrastructure/40-messaging-scaling
# The disk behind the class does not matter here (tests/cluster/storage.sh covers it).
kubectl get storageclass standard -o yaml | yq '.metadata = {"name": "local-nvme"}' | kubectl apply -f - >/dev/null

install nats & a=$!; install keda & b=$!
wait "$a"; wait "$b"
install nack
kustomize build "$messaging" | yq 'select(.kind != "Application")' > "$work/messaging.yaml"
kubectl apply -f "$work/messaging.yaml" >/dev/null

echo "--- streams"
kubectl create namespace noesis
# nats-box in a namespace that may talk to the broker.
box=natsio/nats-box:0.20.0@sha256:d2f04223f40e016f77922a8115d34b0cd5fad2ec10b19b39316ae92d07f3d295
kubectl -n noesis run box --image="$box" --env=NATS_URL=nats://nats.nats:4222 --command -- sleep infinity >/dev/null
kubectl -n noesis wait pod/box --for=condition=Ready --timeout=3m
nats() { kubectl -n noesis exec box -- nats "$@"; }
kubectl -n nats wait stream --all --for=condition=Ready --timeout=3m
subjects=$(for s in NOESIS_WATCHES METRON_ASSET METRON_CIRCUIT METRON_MONITOR; do nats stream info "$s" --json | jq -r '"\(.config.subjects[0]) \(.config.storage)"'; done | paste -sd,)
if [[ $subjects == "noesis.watches.* file,metron.asset.* file,metron.circuit.* file,metron.monitor.* file" ]]; then ok "the four planned streams exist, on disk"; else bad "streams: $subjects"; fi

for n in 1 2 3 4 5; do nats request "noesis.watches.ci" "message $n" >/dev/null 2>&1; done
nats request metron.asset.built a >/dev/null 2>&1; nats request metron.circuit.opened b >/dev/null 2>&1; nats request metron.monitor.alert c >/dev/null 2>&1
messages() { nats stream info "$1" --json | jq .state.messages; }
uid=$(kubectl -n nats get pod nats-0 -o jsonpath='{.metadata.uid}')
kubectl -n nats delete pod nats-0 >/dev/null
kubectl -n nats rollout status statefulset/nats --timeout=3m >/dev/null
[[ $(kubectl -n nats get pod nats-0 -o jsonpath='{.metadata.uid}') != "$uid" ]] || bad "the NATS pod was not replaced"
for _ in {1..20}; do messages NOESIS_WATCHES >/dev/null 2>&1 && break; sleep 2; done
if [[ "$(messages NOESIS_WATCHES) $(messages METRON_ASSET) $(messages METRON_CIRCUIT) $(messages METRON_MONITOR)" == "5 1 1 1" ]]; then ok "messages persist in a new NATS pod"; else bad "messages lost in the restart"; fi

if kubectl -n default run outsider --image="$box" --restart=Never --rm -i --command -- nats --server nats://nats.nats:4222 --timeout 5s stream ls >/dev/null 2>&1; then
  bad "any namespace reaches NATS"
else ok "a namespace outside the list cannot reach NATS"; fi

echo "--- scaling"
kubectl apply -f - >/dev/null <<YAML
apiVersion: jetstream.nats.io/v1beta2
kind: Consumer
metadata: {name: dummy, namespace: nats}
spec: {streamName: NOESIS_WATCHES, durableName: dummy, deliverPolicy: all, ackPolicy: explicit, ackWait: 30s, filterSubject: noesis.watches.ci}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: dummy, namespace: noesis}
spec:
  replicas: 0
  selector: {matchLabels: {app: dummy}}
  template:
    metadata: {labels: {app: dummy}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: worker
          image: $box
          env: [{name: NATS_URL, value: "nats://nats.nats:4222"}]
          command: [sh, -c, "while :; do nats consumer next NOESIS_WATCHES dummy --ack --timeout 5s; sleep 1; done"]
YAML
kubectl -n nats wait consumer/dummy --for=condition=Ready --timeout=2m
kubectl apply -f - >/dev/null <<'YAML'
apiVersion: keda.sh/v1alpha1
kind: ScaledObject
metadata: {name: dummy, namespace: noesis}
spec:
  scaleTargetRef: {name: dummy}
  minReplicaCount: 0
  maxReplicaCount: 1
  pollingInterval: 5
  cooldownPeriod: 15
  triggers:
    - type: nats-jetstream
      metadata: {natsServerMonitoringEndpoint: "nats-headless.nats:8222", account: "$G", stream: NOESIS_WATCHES, consumer: dummy, lagThreshold: "1"}
YAML
replicas() { # wanted, seconds
  for ((i = 0; i < $2; i += 2)); do
    [[ $(kubectl -n noesis get deployment dummy -o jsonpath='{.spec.replicas}') == "$1" ]] && return
    sleep 2
  done
  kubectl -n noesis describe scaledobject dummy | tail -20; return 1
}
pending() { nats consumer info NOESIS_WATCHES dummy --json | jq '.num_pending + .num_ack_pending'; }
if replicas 1 90; then ok "messages from before the restart scale the worker 0 -> 1"; else bad "KEDA did not scale up"; fi
if replicas 0 180 && [[ $(pending) == 0 ]]; then ok "worker drained the stream, 1 -> 0"; else bad "KEDA did not scale down"; fi
# The stopping worker must not take the next message; its last pull request lives 5 seconds.
kubectl -n noesis wait pod -l app=dummy --for=delete --timeout=60s >/dev/null
sleep 6
nats request noesis.watches.ci again >/dev/null 2>&1
if replicas 1 90 && replicas 0 180 && [[ $(pending) == 0 ]]; then ok "a new message does it again, 0 -> 1 -> 0"; else bad "second scale cycle failed"; fi

echo "--- ipfs"
kubectl -n ipfs rollout status statefulset/kubo --timeout=4m
cid=$(kubectl -n noesis exec box -- sh -c 'echo "a bundle" > /tmp/b && curl -fsS -F file=@/tmp/b "http://kubo.ipfs:5001/api/v0/add?pin=true"' | jq -r .Hash)
kubectl -n ipfs delete pod kubo-0 >/dev/null
kubectl -n ipfs rollout status statefulset/kubo --timeout=4m >/dev/null
if [[ $cid && $(kubectl -n noesis exec box -- curl -fsS --retry 10 --retry-connrefused --retry-delay 2 "http://kubo.ipfs:8080/ipfs/$cid") == "a bundle" ]]; then ok "bundle $cid survives a restart of the node"; else bad "bundle '$cid' lost"; fi
reach='nc -w 5 1.1.1.1 443 </dev/null'
if ! kubectl -n noesis exec box -- sh -c "$reach"; then bad "control: this runner has no internet access, egress is not testable"
elif kubectl -n ipfs exec kubo-0 -- sh -c "$reach" 2>/dev/null; then bad "the IPFS node reaches the internet"
else ok "the IPFS node has no egress"; fi
if kubectl -n default run outsider --image="$box" --restart=Never --rm -i --command -- curl -m 5 -X POST http://kubo.ipfs:5001/api/v0/id >/dev/null 2>&1; then
  bad "any namespace controls the IPFS node"
else ok "the IPFS API is closed to other namespaces"; fi
finish
