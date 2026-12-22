#!/usr/bin/env bash
# OIKOS-004: clusters/prod/opentofu turns two blank machines into a healthy cluster: Secure Boot,
# TPM-sealed encrypted disks, declared labels, no SSH. Then TopoLVM serves a volume from the
# encrypted data disk, and the data is still there after the machine reboots.
source "$(dirname "$0")/../lib/cluster.sh"
source "$(dirname "$0")/../lib/talos.sh"
start_talos

if talosctl health --nodes $core --control-plane-nodes $core --worker-nodes $kvm --wait-timeout 5m 2>&1; then ok "talosctl health"; else bad "talosctl health"; fi

label() { # selector, expected node address
  local got; got=$(kubectl get nodes -l "$1" -o jsonpath='{.items[*].status.addresses[?(@.type=="InternalIP")].address}')
  if [[ $got == "$2" ]]; then ok "label $1 is on $2 only"; else bad "label $1 is on '$got', expected $2"; fi
}
label oikos.io/role=core $core
label oikos.io/kvm=true $kvm
label oikos.io/storage=true $kvm

for node in $core $kvm; do
  if timeout 5 bash -c "</dev/tcp/$node/50000" 2>/dev/null; then ok "$node answers on the Talos API port"; else bad "$node: the port probe itself does not work"; fi
  if timeout 5 bash -c "</dev/tcp/$node/22" 2>/dev/null; then bad "$node listens on port 22"; else ok "$node has no SSH port"; fi
  if talosctl -n "$node" processes | grep -qi sshd; then bad "$node runs an SSH daemon"; else ok "$node runs no SSH daemon"; fi
  secure=$(talosctl -n "$node" get securitystate -o json | jq -r .spec.secureBoot)
  if [[ $secure == true ]]; then ok "$node booted with Secure Boot"; else bad "$node: Secure Boot is '$secure'"; fi
done

encrypted() { # node, volume
  local got; got=$(talosctl -n "$1" get volumestatus "$2" -o json | jq -r '"\(.spec.phase) \(.spec.encryptionProvider)"')
  if [[ $got == "ready luks2" ]]; then ok "$1 volume $2 is encrypted"; else bad "$1 volume $2: '$got'"; fi
}
encrypted $core STATE; encrypted $core EPHEMERAL
encrypted $kvm STATE; encrypted $kvm EPHEMERAL; encrypted $kvm r-oikos

echo "--- TopoLVM on the encrypted data disk"
storage=$(node_named oikos.io/storage=true)
device=$(talosctl -n $kvm get volumestatus r-oikos -o json | jq -r .spec.mountLocation)
on_node "$storage" /sbin/lvm vgcreate oikos "$device"
on_node "$storage" /sbin/lvm lvcreate --type thin-pool --extents 90%FREE --name pool0 oikos
on_node "$storage" /sbin/lvm lvs oikos

kubectl apply --server-side -k 'https://github.com/kubernetes-sigs/gateway-api//config/crd?ref=v1.7.1' >/dev/null
kubectl apply --server-side -k 'https://github.com/kubernetes-csi/external-snapshotter//client/config/crd?ref=v8.7.1' >/dev/null
install cert-manager
kubectl create namespace topolvm-system
kubectl label namespace topolvm-system pod-security.kubernetes.io/enforce=privileged
# TopoLVM runs only where the volume group is.
mkdir "$work/patched"; cp -r infrastructure "$work/patched/"
yq -i '(select(.metadata.name == "topolvm") | .spec.source.helm.valuesObject | (.lvmd, .node)).nodeSelector = {"oikos.io/storage": "true"}' "$work/patched/infrastructure/20-storage-databases/applications.yaml"
(cd "$work/patched" && install topolvm) || { kubectl -n topolvm-system get pods; kubectl -n topolvm-system logs -l app.kubernetes.io/component=lvmd --tail=30; exit 1; }
yq 'select(.kind == "StorageClass")' infrastructure/20-storage-databases/buckets-and-storage.yaml | kubectl apply -f -

kubectl apply -f - <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: writer}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app: writer}}
  template:
    metadata: {labels: {app: writer}}
    spec:
      containers:
      - name: writer
        image: $alpine
        command: [sh, -c, "date +%s%N >> /data/starts; sync; exec sleep infinity"]
        volumeMounts: [{name: data, mountPath: /data}]
      volumes: [{name: data, persistentVolumeClaim: {claimName: data}}]
EOF
if kubectl rollout status deployment/writer --timeout=4m; then ok "a pod writes to a TopoLVM volume of the default class"; else
  bad "no TopoLVM volume"; kubectl describe pod -l app=writer | tail -20; kubectl -n topolvm-system logs -l app.kubernetes.io/component=lvmd --tail=30; finish; fi
kubectl exec deploy/writer -- grep ' /data ' /proc/mounts
first=$(kubectl exec deploy/writer -- head -1 /data/starts)

echo "--- reboot of the storage machine"
boot_id() { kubectl get node "$storage" -o jsonpath='{.status.nodeInfo.bootID}' 2>/dev/null; }
before=$(boot_id) started=$SECONDS
talosctl -n $kvm reboot --wait=false
( set +eE; last=; while sleep 3; do
  a=down; timeout 2 bash -c "</dev/tcp/$kvm/50000" 2>/dev/null && a=up; b=down; ping -c1 -W1 $kvm >/dev/null 2>&1 && b=up
  c=$(timeout 5 talosctl -e $core -n $kvm version --short 2>&1 | grep -c Tag); d=$(timeout 5 talosctl -e $kvm -n $kvm version --short 2>&1 | grep -c Tag)
  e=$(timeout 5 talosctl -e $kvm -n $kvm containers -k 2>/dev/null | grep -c RUNNING)
  now="ping=$b tcp=$a viacore=$c direct=$d containers=$e ready=$(kubectl get node "$storage" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')"
  [[ $now == "$last" ]] || echo "DIAG $((SECONDS - started))s $now"; last=$now
done ) & diag=$!
until [[ $(boot_id) != "$before" ]]; do if ((SECONDS - started > 480)); then break; fi; sleep 3; done
if [[ $(boot_id) != "$before" ]]; then ok "the machine unlocks its disks and is back after $((SECONDS - started)) s"; else bad "the machine did not come back"; fi
kubectl wait node "$storage" --for=condition=Ready --timeout=180s
kill $diag || true
set +e
sudo grep -aE 'starting swtpm|Linux version|reboot|Lockdown|watchdog|rcu|hung|stall|panic|sequence: |key handler|power' "$work/talos/oikos/oikos-worker-1.log" | cut -c1-200 | uniq -c -w 60 | tail -60
talosctl -n $kvm dmesg | cut -c1-330 | tail -70
talosctl -n $kvm logs kubelet | grep -E '^\{|^[EWF]' | cut -c1-330 | head -50
for c in $(kubectl -n kube-system get pods -l k8s-app=cilium --field-selector spec.nodeName="$storage" -o name); do kubectl -n kube-system logs "$c" -c cilium-agent | grep -vi 'level=debug' | cut -c1-260 | head -90; done
set -e
deadline=$((SECONDS + 300)) again=
until again=$(kubectl exec deploy/writer -- cat /data/starts 2>/dev/null) && (($(wc -l <<<"$again") >= 2)); do
  if ((SECONDS > deadline)); then break; fi; sleep 5
done
if [[ $(head -1 <<<"$again") == "$first" ]] && (($(wc -l <<<"$again") >= 2)); then ok "the volume group came back by itself, data intact"; else
  bad "after the reboot: '$again'"; on_node "$storage" /sbin/lvm lvs -a || true; kubectl describe pod -l app=writer | tail -15; fi
if talosctl health --nodes $core --control-plane-nodes $core --worker-nodes $kvm --wait-timeout 5m >"$work/health.log" 2>&1; then ok "talosctl health again, $((SECONDS - started)) s after the reboot"; else bad "talosctl health after the reboot"; tail -5 "$work/health.log"; fi
finish
