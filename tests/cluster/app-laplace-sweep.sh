#!/usr/bin/env bash
# The nightly sweep's real CronJob, under production's network policies and restricted pod security: against the
# real Garage with the committed bucket job.
source "$(dirname "$0")/../lib/cluster.sh"
source "$root/tests/lib/apps.sh"
[[ -w /dev/kvm ]] || { echo "needs /dev/kvm"; exit 1; }
# The published image's own Dockerfile. LAPLACE_SOURCE: a local checkout instead of refs.sh's commit.
# shellcheck disable=SC2154 # refs.sh
docker build --quiet --target runner -t oikos.test/laplace-sweep:ci "${LAPLACE_SOURCE:-https://github.com/KrasForge/Laplace.git#$laplace_ref}" >/dev/null
docker run --rm oikos.test/laplace-sweep:ci test -x tools/laplace-sim ||
  { echo "Laplace at ${laplace_ref:0:8} has no tools/laplace-sim: move laplace_ref in tests/images/refs.sh"; exit 1; }
seccomp_and_no_cni "$work/kind.yaml"
start_kind laplace-sweep "$work/kind.yaml" || true   # the node only becomes ready with Cilium
trap 'diagnose garage laplace' ERR
install_cilium
kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
install external-secrets
kubectl get storageclass standard -o json | jq '.metadata = {name: "local-nvme"}' | kubectl apply -f - >/dev/null
kind load docker-image oikos.test/laplace-sweep:ci --name "$cluster" >/dev/null 2>&1
docker exec "$cluster-control-plane" chmod 0666 /dev/kvm
kubectl label node --all oikos.io/kvm=true oikos.io/storage=true oikos.io/role=core >/dev/null

# KubeVirt's device plugin alone: the same resource name, from a small plugin.
kubectl apply -f - >/dev/null <<'YAML'
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: kvm, namespace: kube-system}
spec:
  selector: {matchLabels: {app: kvm}}
  template:
    metadata: {labels: {app: kvm}}
    spec:
      containers:
      - name: plugin
        image: ghcr.io/squat/generic-device-plugin:latest
        args: [--domain, devices.kubevirt.io, --device, '{"name": "kvm", "groups": [{"count": 100, "paths": [{"path": "/dev/kvm"}]}]}']
        securityContext: {privileged: true}
        volumeMounts: [{name: plugins, mountPath: /var/lib/kubelet/device-plugins}, {name: dev, mountPath: /dev}]
      volumes: [{name: plugins, hostPath: {path: /var/lib/kubelet/device-plugins}}, {name: dev, hostPath: {path: /dev}}]
YAML
# shellcheck disable=SC2329
offers_kvm() { kubectl get node -o json | jq -e '.items[0].status.allocatable["devices.kubevirt.io/kvm"] // "0" | . != "0"' >/dev/null; }
eventually "the node offers /dev/kvm to pods" 120 offers_kvm

hexes() { openssl rand -hex "$1"; }
for c in metron lakehouse-reader noesis chora laplace cnpg volsync; do bao_put infra/oikos/garage-$c "{\"access_key\": \"GK$(hexes 12)\", \"secret_key\": \"$(hexes 32)\"}"; done
bao_put apis/laplace "{\"LAPLACE_MCP_TOKEN\": \"$(hexes 24)\"}"
bao_apply

echo "--- Garage, its bucket job and its network policy, as committed (keys from the stand-in store)"
storage=infrastructure/20-storage-databases
kustomize build "$storage" | yq 'select(.metadata.name == "garage" and .kind == "Namespace")' | kubectl apply -f - >/dev/null
kubectl -n garage create secret generic garage-rpc --from-literal=rpcSecret="$(hexes 32)" >/dev/null
kustomize build "$storage" | yq 'select(.metadata.namespace == "garage" and .kind != "Job" and .kind != "PushSecret" and .metadata.name != "garage-rpc")
  | select(.kind != "ExternalSecret" or .metadata.name == "garage-keys")' | kubectl apply -f - >/dev/null
git clone -q --depth 1 -b v2.6.0 https://git.deuxfleurs.fr/Deuxfleurs/garage.git "$work/garage" 2>/dev/null
yq 'select(.metadata.name == "garage") | .spec.source.helm.valuesObject | .persistence.data.size = "10Gi" | .persistence.meta.size = "1Gi"' "$storage/applications.yaml" > "$work/garage.values.yaml"
helm template garage "$work/garage/script/helm/garage" --namespace garage -f "$work/garage.values.yaml" | yq 'select(.kind != "ServiceMonitor")' | kubectl -n garage apply --server-side -f - >/dev/null
kubectl -n garage wait externalsecret/garage-keys --for=condition=Ready --timeout=2m >/dev/null
kustomize build "$storage" | yq 'select(.kind == "Job" and .metadata.name == "garage-init")' | kubectl apply -f - >/dev/null
if kubectl -n garage wait job/garage-init --for=condition=Complete --timeout=5m >/dev/null; then ok "garage-init made the bucket: $(kubectl -n garage logs job/garage-init | grep laplace)"; else bad garage-init; diagnose garage; fi

echo "--- a stand-in for Alloy that prints what it gets"
kubectl create namespace observability >/dev/null
kubectl -n observability apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: alloy, labels: {app: alloy}}
spec:
  containers:
  - name: alloy
    image: oikos.test/laplace-sweep:ci
    command:
    - python3
    - -uc
    - |
      import http.server
      class Handler(http.server.BaseHTTPRequestHandler):
          def do_POST(self):
              print(self.path, self.rfile.read(int(self.headers["Content-Length"])).decode())
              self.send_response(200)
              self.end_headers()
      http.server.HTTPServer(("", 4318), Handler).serve_forever()
---
apiVersion: v1
kind: Service
metadata: {name: alloy}
spec:
  selector: {app: alloy}
  ports: [{port: 4318}]
YAML
kubectl -n observability wait pod/alloy --for=condition=Ready --timeout=2m >/dev/null

echo "--- the sweep"
kustomize build apps/laplace | sed -E 's#ghcr\.io/krasforge/laplace-runner@sha256:[0-9a-f]{64}#oikos.test/laplace-sweep:ci#' > "$work/laplace.yaml"
yq 'select(.kind == "Namespace" or .kind == "CiliumNetworkPolicy" or .metadata.name == "laplace-sweep")' "$work/laplace.yaml" | yq 'select(.kind == "Namespace")' | kubectl apply -f - >/dev/null
yq 'select(.kind == "CiliumNetworkPolicy" or .metadata.name == "laplace-sweep")' "$work/laplace.yaml" | kubectl apply -f - >/dev/null
kubectl -n laplace wait externalsecret/laplace-sweep --for=condition=Ready --timeout=2m >/dev/null
sleep 12                                    # Cilium brings a new policy into force with a delay
sweep() { # name, plan (JSON)
  kubectl -n laplace create configmap "plan-$1" --from-literal=plan.json="$2" >/dev/null
  kubectl -n laplace create job "$1" --from=cronjob/laplace-sweep --dry-run=client -o json | plan="plan-$1" jq '.spec.template.spec |= (
      .volumes += [{name: "plan", configMap: {name: env.plan}}]
      | .containers[0].volumeMounts += [{name: "plan", mountPath: "/plan"}]
      | .containers[0].command[4] = "/plan/plan.json")' | kubectl apply -f - >/dev/null
  kubectl -n laplace wait "job/$1" --for=condition=Complete --timeout="${3:-240}s" >/dev/null 2>&1 &
  local a=$!; kubectl -n laplace wait "job/$1" --for=condition=Failed --timeout="${3:-240}s" >/dev/null 2>&1 & local b=$!
  wait -n "$a" "$b" || true; kill "$a" "$b" 2>/dev/null || true
  kubectl -n laplace logs "job/$1" --tail=40
  kubectl -n laplace get job "$1" -o jsonpath='{.status.succeeded}/{.status.failed}{"\n"}'
}
source tests/lib/sweep_plans.sh
echo "== a planted bug"; out=$(sweep planted "$planted"); echo "$out"
if grep -q '^0*/1' <<<"$out" && grep -q uploaded <<<"$out"; then ok "a night with a finding ends as a failed job that names the files"; else bad "the planted bug"; fi
objects=$(kubectl -n garage exec -i garage-0 -- /garage bucket info laplace-failures 2>/dev/null); echo "$objects" | grep -i "objects\|size"
if grep -qiE 'objects:? +[1-9]' <<<"$objects"; then ok "its recording lies in Garage"; else bad "Garage has no object"; fi
echo "== the fixed program"; out=$(sweep clean "$clean"); echo "$out"
if grep -q '^1/' <<<"$out"; then ok "a night without findings succeeds"; else bad "the clean sweep"; fi

reported=$(kubectl -n observability logs alloy | sed -nE 's/^.v1.metrics .*"laplace_sweep_status"[^}]*"asInt": "([0-9]+)".*/\1/p' | tr '\n' ' ')
if [[ $reported == "1 0 " ]]; then ok "both nights reported their end to Alloy"; else bad "reports to Alloy: '$reported'"; fi

echo "--- nobody else gets through"
connects() { kubectl -n laplace run "$1" --image=oikos.test/laplace-sweep:ci --labels="app=$1" --restart=Never --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"'"$1"'","image":"oikos.test/laplace-sweep:ci","command":["python3","-c","import socket,sys\nfor h,p in ((\"garage.garage.svc\",3900),):\n  try: socket.create_connection((h,p),4); print(h,\"open\")\n  except OSError as e: print(h,\"closed\",e)"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' >/dev/null
  kubectl -n laplace wait "pod/$1" --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s >/dev/null; kubectl -n laplace logs "$1"; }
a=$(connects laplace-sweep) || true; b=$(connects stranger) || true; echo "$a"; echo "$b"
if [[ $(grep -c open <<<"$a") == 1 && $(grep -c closed <<<"$b") == 1 ]]; then ok "the sweep's label reaches Garage, any other pod of the namespace does not"; else bad "network policy"; fi
finish
