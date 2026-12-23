#!/usr/bin/env bash
# Runs the observability stack with our charts, versions and values: OTLP, pod logs and metrics go
# through Alloy into the three stores without their secrets; one traceparent is one trace; the
# alert rules are evaluated and fire; every dashboard query returns data. The applications are
# stubs that serve and print samples of what the real ones do (tests/observability/samples).
source "$(dirname "$0")/../lib/cluster.sh"
(cd infrastructure/60-observability-dr/monitoring/prometheus/tests && promtool test rules platform-alerts.test.yml)
start_kind observability
dir=infrastructure/60-observability-dr
python=python:3.14-alpine@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193
trap 'kubectl get pods -A; kubectl -n observability logs alloy-0 -c alloy --tail=30 || true' ERR

# kind's volumes under the name of ours.
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: local-nvme}
provisioner: rancher.io/local-path
volumeBindingMode: WaitForFirstConsumer
EOF
kustomize build "$dir" | yq 'select(.kind == "Namespace" or .kind == "ConfigMap")' | kubectl apply --server-side -f - >/dev/null

# In the cluster External Secrets and cert-manager write these.
cert() { # name, host: a certificate from the test's CA
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$2" -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
  openssl x509 -req -in "$work/$1.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -days 2 -out "$work/$1.crt" \
    -extfile <(printf 'subjectAltName=DNS:%s\nauthorityKeyIdentifier=keyid\n' "$2") 2>/dev/null
}
secret() { # namespace, secret, certificate
  kubectl -n "$1" create secret generic "$2" --from-file=tls.crt="$work/$3.crt" --from-file=tls.key="$work/$3.key" --from-file=ca.crt="$work/ca.crt" >/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=test-ca -days 2 -addext keyUsage=critical,keyCertSign -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
token=$(openssl rand -hex 16) GRAFANA_PASSWORD=$(openssl rand -hex 16); export GRAFANA_PASSWORD
for name in praxis:praxis.praxis.svc grafana:grafana.oikos.internal alloy:alloy.observability.svc; do cert "${name%%:*}" "${name##*:}"; done
secret observability alloy-client alloy
secret observability grafana-tls grafana
kubectl -n observability create secret generic praxis-monitoring --from-literal=token="$token" >/dev/null
kubectl -n observability create secret generic grafana --from-literal=admin-user=admin --from-literal=admin-password="$GRAFANA_PASSWORD" \
  --from-literal=oauth-client-secret="$(openssl rand -hex 16)" >/dev/null

pids=()
for app in victoria-metrics victoria-logs tempo alloy victoria-metrics-alert grafana; do install "$app" & pids+=($!); done
for pid in "${pids[@]}"; do wait "$pid"; done

stub() { # namespace, app label, next service, port annotations
  local files=(--from-file=tests/observability/{stub,otlp}.py) file
  for file in tests/observability/samples/"$1".*; do files+=("--from-file=$file"); done
  kubectl create namespace "$1" >/dev/null
  kubectl -n "$1" create configmap stub "${files[@]}" >/dev/null
  if [[ $1 == praxis ]]; then secret praxis tls praxis; else kubectl -n "$1" create secret generic tls >/dev/null; fi
  kubectl -n "$1" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $1
  labels: {app: $2}
  annotations: {${4:-}}
spec:
  containers:
  - name: stub
    image: $python
    command: [python, /stub/stub.py]
    env:
    - {name: NAME, value: $1}
    - {name: NEXT, value: "$3"}
$([[ $1 != praxis ]] || echo "    - {name: TOKEN, value: $token}")
    volumeMounts:
    - {name: stub, mountPath: /stub}
    - {name: tls, mountPath: /tls}
  volumes:
  - {name: stub, configMap: {name: stub}}
  - {name: tls, secret: {secretName: tls}}
---
apiVersion: v1
kind: Service
metadata: {name: $1}
spec:
  selector: {app: $2}
  ports:
  - {name: http, port: 8000}
  - {name: https, port: 8443}
EOF
}
stub modulo modulo-backend http://praxis.praxis:8000 "prometheus.io/scrape: 'true', prometheus.io/port: '8000', prometheus.io/path: /actuator/prometheus"
stub praxis praxis http://techne.techne:8000
stub techne techne-worker http://noesis.noesis:8000
stub noesis noesis '' "prometheus.io/scrape: 'true', prometheus.io/port: '8000', prometheus.io/path: /metrics, prometheus.io/param_fmt: prometheus"
stub metron metron ''
stub laplace laplace ''
leak=$(openssl rand -hex 20)
kubectl create namespace leaky >/dev/null
kubectl -n leaky run leaky --image="$python" --labels=app=leaky --restart=Never -- \
  sh -c "echo 'marker GET / Authorization: Bearer $leak'; echo '{\"marker\": 1, \"client_secret\": \"$leak\"}'; sleep 3600" >/dev/null
for name in modulo praxis techne noesis metron laplace leaky; do kubectl -n "$name" wait "pod/$name" --for=condition=Ready --timeout=2m >/dev/null; done

forward() { kubectl -n "$1" port-forward "$2" "$3" >/dev/null 2>"$work/forward-${2//\//-}" & }
forward observability svc/alloy 4318:4318
forward observability svc/victoria-metrics-victoria-metrics-single-server 8428:8428
forward observability svc/victoria-logs-victoria-logs-single-server 9428:9428
forward observability svc/tempo 3200:3200
forward observability svc/vmalert 8880:8880
forward observability svc/alertmanager 9093:9093
forward observability svc/grafana 3000:443
forward modulo svc/modulo 8000:8000
sleep 5

python3 tests/observability/scrub.py http://localhost:4318 http://localhost:9428 http://localhost:3200 || fail=1
for claim in trace metrics "podlogs=$leak" alerts login tempo dashboards; do
  python3 tests/observability/check.py "$claim" || { echo "FAIL ${claim%%=*}"; fail=1; }
done
# Least privilege: what the chart's defaults would have allowed.
for account in alloy grafana victoria-metrics-alert; do
  if kubectl auth can-i get secrets -A --as="system:serviceaccount:observability:$account" -q; then bad "$account reads every Secret"; else ok "$account cannot read Secrets"; fi
done
# The plan's budget for the whole stack, measured by the kubelet after all of the above went through it.
used=$(kubectl get --raw "/api/v1/nodes/observability-control-plane/proxy/stats/summary" |
  jq '[.pods[] | select(.podRef.namespace == "observability") | {name: .podRef.name, mib: ((.memory.workingSetBytes // 0) / 1048576 | floor)}]')
jq -r 'sort_by(-.mib)[] | "     \(.mib) MiB \(.name)"' <<<"$used"
total=$(jq 'map(.mib) | add' <<<"$used")
if ((total > 100 && total < 2560)); then ok "the observability stack uses $total MiB, below 2560"; else bad "the observability stack uses $total MiB, the budget is 2560"; fi
if ((fail)); then trap - ERR; kubectl get pods -A; kubectl -n observability logs alloy-0 -c alloy | grep -vE 'node evaluation|graph evaluation' | tail -40; fi
finish
