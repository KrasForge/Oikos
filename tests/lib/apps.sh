#!/usr/bin/env bash
# shellcheck shell=bash disable=SC2154
# Shared by tests/cluster/app-*.sh: runs the applications' real manifests in kind, with images built
# from the applications' own source. Source it after cluster.sh.
source "$root/tests/images/refs.sh"

build_image() { # name, repository, ref, [docker build arguments]: tests/images/NAME.Dockerfile over that commit
  local name=$1 repository=$2 ref=$3; shift 3
  docker build --quiet -t "oikos.test/$name:ci" "$@" -f - "https://github.com/KrasForge/$repository.git#$ref" < "tests/images/$name.Dockerfile" >/dev/null
  kind load docker-image "oikos.test/$name:ci" --name "$cluster" >/dev/null 2>&1
  echo "built $name from $repository ${ref:0:8}"
}

platform() { # certificates, trust bundle, External Secrets and the storage class, as in production
  kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
  install cert-manager
  install trust-manager & local a=$!
  install external-secrets & local b=$!
  wait "$a"; wait "$b"
  # The offline root normally comes from the bootstrap file. pki.yaml does the rest.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=oikos-root-test \
    -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$work/root.key" -out "$work/root.crt" 2>/dev/null
  kubectl -n cert-manager create secret tls oikos-root-ca --cert="$work/root.crt" --key="$work/root.key" >/dev/null
  apply_pki >/dev/null
  kubectl wait clusterissuer/oikos-internal --for=condition=Ready --timeout=120s >/dev/null
  # Same class name as production, on kind's local volumes.
  kubectl get storageclass standard -o json | jq '.metadata = {name: "local-nvme"}' | kubectl apply -f - >/dev/null
}

# OpenBao is replaced by External Secrets' fake provider under the same store name, so the
# applications' ExternalSecrets are used unchanged. $work/bao/PATH holds one JSON object per secret.
bao_put() { # path, json object
  mkdir -p "$work/bao/$(dirname "$1")"; echo "$2" > "$work/bao/$1"
}
bao_apply() {
  (cd "$work/bao" && find . -type f -printf '%P\n' | while read -r f; do jq -c --arg k "$f" '{key: $k, value: tojson}' "$f"; done) \
    | jq -s '{apiVersion: "external-secrets.io/v1", kind: "ClusterSecretStore", metadata: {name: "openbao"}, spec: {provider: {fake: {data: .}}}}' \
    | kubectl apply -f - >/dev/null
}

deploy() { # app [filter]: its kustomization with the test images, minus what other tests prove
  # Network policies stay when Cilium runs. Volume backups need storage that kind does not have.
  local keep=false; kubectl get crd ciliumnetworkpolicies.cilium.io >/dev/null 2>&1 && keep=true
  kustomize build "apps/$1" | sed -E 's#ghcr\.io/krasforge/([a-z-]+)@sha256:[0-9a-f]{64}#oikos.test/\1:ci#' \
    | keep=$keep yq 'select((.kind != "CiliumNetworkPolicy" or env(keep)) and .kind != "ReplicationSource" and (.metadata.name | test("-restic$") | not))' \
    | "${2:-cat}" > "$work/$1.yaml"
  yq 'select(.kind == "Namespace")' "$work/$1.yaml" | kubectl apply -f - >/dev/null
  kubectl apply -f "$work/$1.yaml" >/dev/null
}

start_garage() { # one Garage in memory with the bucket metron-lakehouse, and `garage` for its CLI; how it is deployed is proven elsewhere
  kubectl create namespace garage
  kubectl -n garage create configmap garage --from-literal=garage.toml="$(cat <<TOML
metadata_dir = "/data/meta"
data_dir = "/data/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "$(openssl rand -hex 32)"
[s3_api]
s3_region = "us-east-1"
api_bind_addr = "[::]:3900"
TOML
  )"
  kubectl -n garage apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: garage, labels: {app: garage}}
spec:
  containers:
  - name: garage
    image: dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013
    env: [{name: GARAGE_CONFIG_FILE, value: /etc/garage/garage.toml}]
    volumeMounts: [{name: config, mountPath: /etc/garage}, {name: data, mountPath: /data}]
  volumes: [{name: config, configMap: {name: garage}}, {name: data, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: garage}
spec: {selector: {app: garage}, ports: [{port: 3900}]}
YAML
  kubectl -n garage wait pod/garage --for=condition=Ready --timeout=120s
  # shellcheck disable=SC2329
  garage() { kubectl -n garage exec garage -- /garage "$@" 2>/dev/null; }
  sleep 3
  garage layout assign -z test -c 1G "$(garage node id -q | cut -d@ -f1)" >/dev/null
  garage layout apply --version 1 >/dev/null
  garage bucket create metron-lakehouse >/dev/null
}

scripted_model_files() { # more files...: what scripted_worker mounts at /model
  local files=(--from-file=tests/lib/scripted_model.py) file
  for file; do files+=("--from-file=$file"); done
  kubectl create namespace techne --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n techne create configmap scripted-model "${files[@]}" >/dev/null
}

scripted_worker() { # a filter for `deploy techne`: a scripted model next to the worker instead of a paid one
  yq '(select(.kind == "ConfigMap") | .data."worker.toml") |= (sub("default_model = \"[^\"]*\"", "default_model = \"scripted/test\"") + "\n[providers.scripted]\nkind = \"openai_chat\"\nbase_url = \"http://127.0.0.1:8001/v1\"\n")
    | (select(.kind == "StatefulSet") | .spec.template.spec) |= (
        .volumes += [{"name": "model", "configMap": {"name": "scripted-model"}}]
        | .containers[0].volumeMounts += [{"name": "model", "mountPath": "/model"}]
        | .initContainers = [{"name": "model", "image": "oikos.test/techne:ci", "restartPolicy": "Always",
            "command": ["python", "/model/scripted_model.py"], "volumeMounts": [{"name": "model", "mountPath": "/model"}],
            "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}])
    | (select(.kind == "StatefulSet") | .spec.template.spec.containers[0].resources) = {"requests": {"cpu": "100m", "memory": "256Mi"}}'
}

seccomp_and_no_cni() { # file: a kind configuration with the nodes' Bubblewrap profile and room for Cilium
  yq '.machine.seccompProfiles[] | select(.name | test("bwrap")) | .value' -o json clusters/prod/talos/patches/common.yaml > "$work/bwrap.json"
  cat > "$1" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true, kubeProxyMode: none}
nodes:
- role: control-plane
  extraMounts:
  - {hostPath: $work/bwrap.json, containerPath: /var/lib/kubelet/seccomp/profiles/oikos-bwrap.json, readOnly: true}
YAML
  # Ubuntu's AppArmor refuses user namespaces to unconfined processes; Talos has no such rule.
  if [[ ${CI:-} ]]; then sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null; fi
}

allow_user_namespaces() { # undoes how kind hides the machine's DMI names; a Talos node has nothing like it
  local node=$cluster-control-plane
  # The kernel refuses a fresh sysfs to a pod with its own user namespace while parts of /sys are covered,
  docker exec "$node" sh -c "awk '\$5 ~ \"/dmi/\" {print \$5}' /proc/self/mountinfo | xargs -rn1 umount"
  # and the root of such a pod may not run the hook that covers them again in every container.
  docker exec "$node" cat /etc/containerd/cri-base.json | jq 'del(.hooks)' > "$work/cri-base.json"
  docker exec -i "$node" sh -c 'cat > /etc/containerd/cri-base.json && systemctl restart containerd' < "$work/cri-base.json"
}

install_cilium() { # the chart, version and values of production; only the API server address is Talos' own
  local app
  app=$(yq 'select(.metadata.name == "cilium")' infrastructure/00-networking-pki/applications.yaml)
  yq '.spec.source.helm.valuesObject' <<<"$app" > "$work/cilium.values.yaml"
  (until kubectl apply -f infrastructure/00-networking-pki/apps-closed.yaml 2>/dev/null; do sleep 1; done) & closing=$!
  helm install cilium cilium --repo https://helm.cilium.io --version "$(yq .spec.source.targetRevision <<<"$app")" -n kube-system \
    -f "$work/cilium.values.yaml" --set k8sServiceHost="$cluster-control-plane" --set k8sServicePort=6443 --wait --timeout 6m >/dev/null
  wait "$closing"
  kubectl wait node --all --for=condition=Ready --timeout=120s >/dev/null
  echo "installed cilium"
}

call_pod() { # namespace, image name: a pod "client" with the certificate of client_namespace
  kubectl -n "$1" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: client}
spec:
  containers:
  - name: client
    image: oikos.test/$2:ci
    command: [sleep, infinity]
    volumeMounts: [{name: call, mountPath: /call}, {name: ca, mountPath: /ca}, {name: client, mountPath: /tls}]
  volumes:
  - {name: call, configMap: {name: call}}
  - {name: ca, configMap: {name: oikos-internal-ca}}
  - {name: client, secret: {secretName: client}}
YAML
  kubectl -n "$1" wait pod/client --for=condition=Ready --timeout=120s >/dev/null
}

client_namespace() { # name: a labelled namespace with a client certificate in the secret "client"
  kubectl create namespace "$1" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl label namespace "$1" oikos.io/mesh=mtls --overwrite >/dev/null
  kubectl apply -f - >/dev/null <<YAML
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: client, namespace: $1}
spec:
  secretName: client
  duration: 24h
  commonName: $1-client
  dnsNames: [client.$1.svc]
  usages: [client auth]
  privateKey: {algorithm: ECDSA, size: 256}
  issuerRef: {kind: ClusterIssuer, name: oikos-internal}
YAML
  kubectl -n "$1" wait certificate/client --for=condition=Ready --timeout=120s >/dev/null
}

expect() { # label, wanted, got
  if [[ $3 == "$2" ]]; then ok "$1"; else bad "$1: wanted '$2', got '$3'"; fi
}

eventually() { # label, seconds, command...: until it succeeds
  local label=$1 limit=$2 end=$((SECONDS + $2)); shift 2
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS >= end)); then bad "$label (not after $limit s)"; return 1; fi
    sleep 2
  done
  ok "$label"
}

diagnose() { # namespaces...: what a failed run needs to be understood
  local ns
  for ns in "$@"; do
    echo "--- $ns"
    kubectl -n "$ns" get pods,externalsecrets,certificates 2>/dev/null || true
    kubectl -n "$ns" get events --sort-by=.lastTimestamp | tail -15 || true
    kubectl -n "$ns" get pods -o name | while read -r pod; do echo "--- $pod"; kubectl -n "$ns" logs "$pod" --all-containers --tail=40 || true; done
  done
}
