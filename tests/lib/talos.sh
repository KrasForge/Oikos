# shellcheck shell=bash disable=SC2154,SC2016 # work and fail come from cluster.sh; bash -c expands
# A real two-node Talos cluster in QEMU, built by clusters/prod/opentofu itself: the machines boot
# the factory's Secure Boot image into maintenance mode, then `tofu apply` installs them. Only
# the addresses and disks differ from a real run. Needs /dev/kvm and sudo; meant for CI.
#   source "$(dirname "$0")/../lib/cluster.sh"; source "$(dirname "$0")/../lib/talos.sh"; start_talos
# Afterwards KUBECONFIG and TALOSCONFIG point at the cluster, Cilium runs, both nodes are Ready.
# core_memory and kvm_memory divide the runner's 16 GB differently.
core=10.5.0.2 kvm=10.5.0.3
alpine=docker.io/library/alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412
export TALOSCONFIG=$work/talosconfig
as_root() { sudo env "PATH=$PATH" "HOME=$HOME" "$@"; }
tofu_prod() { tofu -chdir="$work/prod/opentofu" "$@"; }

talos_cleanup() {
  local status=$?
  if [[ ${watcher:-} ]]; then kill "$watcher" 2>/dev/null || true; fi
  if ((status || fail)); then
    echo "--- the end of each machine's console"
    for log in "$work"/talos/oikos/oikos-*.log; do echo "== $log"; sudo tail -n 40 "$log" | cut -c1-400; done
    kubectl get nodes,pods -A -o wide 2>/dev/null || true
  fi
  if [[ ${KEEP:-} ]]; then echo "KUBECONFIG=$KUBECONFIG TALOSCONFIG=$TALOSCONFIG"; return; fi
  as_root talosctl cluster destroy --name oikos --state "$work/talos" >/dev/null 2>&1 || true
  sudo rm -rf "$work"
}

# On a busy runner the emulated TPM sometimes answers the firmware too late. The firmware then
# stops measuring for that boot (seen in swtpm.log: the last PCR 7 event and PCR 11 are missing),
# so the TPM rightly keeps the disk key. A real machine would need the same cure: another boot.
# Usually one more boot is enough, but slow runners have had three bad ones in a row. At most six per
# machine, about five minutes, so keys that never fit still fail the test.
watch_tpm() {
  local log machine cycles
  while sleep 10; do
    for log in "$work"/talos/oikos/oikos-*-1.log; do
      machine=$(basename "$log" .log); cycles=$(cat "$work/$machine.cycles" 2>/dev/null || echo 0)
      if ((cycles < 6 && $(sudo tac "$log" | sed '/starting swtpm:/q' | grep -ac 'failed to call key handler') > 20)); then
        echo $((cycles + 1)) > "$work/$machine.cycles"
        echo "note: power-cycling $machine, its firmware lost the emulated TPM during boot"
        sudo python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.5); s.sendall(b"system_reset\n"); time.sleep(0.5)' "${log%.log}.monitor"
        sleep 20
      fi
    done
  done
}

start_talos() {
  trap talos_cleanup EXIT
  echo "machine: $(nproc) cores, $(free -g | awk '/Mem/ {print $2}') GB, nested $(cat /sys/module/kvm_*/parameters/nested 2>/dev/null || echo unknown)"
  sudo apt-get update -qq >/dev/null
  sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -qqy --no-install-recommends qemu-system-x86 qemu-utils ovmf swtpm >/dev/null

  mkdir -p "$work/prod" "$work/talos"
  cp -r clusters/prod/opentofu clusters/prod/talos "$work/prod/"
  TF_VAR_state_passphrase=$(head -c 24 /dev/urandom | base64)
  export TF_VAR_state_passphrase TF_VAR_cluster_endpoint=https://$core:6443
  TF_VAR_nodes=$(jq -nc --arg core $core --arg kvm $kvm '{
    core: {address: $core, install_disk: "/dev/vda", control_plane: true, kvm: false},
    kvm: {address: $kvm, install_disk: "/dev/vda", data_disk: "/dev/vdb", control_plane: false, kvm: true}}')
  export TF_VAR_nodes
  tofu_prod init -input=false >/dev/null
  tofu_prod apply -input=false -auto-approve -target=data.talos_image_factory_urls.this >/dev/null
  local iso; iso=$(tofu_prod output -raw iso_url)
  echo "booting $iso"
  (cd "$work/talos" && as_root talosctl cluster create dev --name oikos --state "$work/talos" \
    --skip-injecting-config --wait=false --iso-path "$iso" --vmlinuz-path= --initrd-path= --with-tpm2 \
    --controlplanes 1 --cpus 2 --memory "${core_memory:-4GiB}" --workers 1 --cpus-workers 4 --memory-workers "${kvm_memory:-8GiB}" \
    --disk 20480 --disk-preallocate=false --extra-disks 1 --extra-disks-size 20480 --extra-disks-drivers virtio --talosconfig "$work/unused-talosconfig")
  for node in $core $kvm; do
    timeout 300 bash -c "until talosctl -n $node get disks --insecure >/dev/null 2>&1; do sleep 3; done" || { echo "$node never reached maintenance mode"; return 1; }
  done
  echo "both machines wait for their configuration"
  watch_tpm & watcher=$!
  tofu_prod apply -input=false -auto-approve -concise -no-color > "$work/apply.log" || { cat "$work/apply.log"; return 1; }
  tail -3 "$work/apply.log"
  tofu_prod output -raw kubeconfig > "$KUBECONFIG"
  tofu_prod output -raw talosconfig > "$TALOSCONFIG"
  chmod 600 "$KUBECONFIG" "$TALOSCONFIG"
  timeout 600 bash -c 'until [[ $(kubectl get nodes -o name 2>/dev/null | wc -l) == 2 ]]; do sleep 5; done' || { echo "the nodes never registered"; return 1; }
  kubectl get nodes -o json > "$work/nodes-before-cilium.json"
  # As in the cold bootstrap: applications are closed before the first one is there.
  (until kubectl apply -f infrastructure/00-networking-pki/apps-closed.yaml 2>/dev/null; do sleep 1; done) & closing=$!
  install cilium
  wait "$closing"
  kubectl wait node --all --for=condition=Ready --timeout=180s
  kubectl -n kube-system rollout status daemonset/cilium --timeout=180s
}

# Runs a command in the host's namespaces, with the command from the cold-bootstrap runbook.
on_node() { # node-name command...
  local node=$1 pod; shift
  pod=$(kubectl -n kube-system debug "node/$node" --profile=sysadmin --image="$alpine" -- \
    nsenter -t 1 -m -u -i -n -p -- "$@" 2>&1 | grep -o 'node-debugger-[a-z0-9.-]*[a-z0-9]' | head -1)
  if kubectl -n kube-system wait "pod/$pod" --for=jsonpath='{.status.phase}'=Succeeded --timeout=90s >/dev/null 2>&1; then
    kubectl -n kube-system logs "$pod"; kubectl -n kube-system delete pod "$pod" --wait=false >/dev/null
  else
    kubectl -n kube-system logs "$pod" || kubectl -n kube-system describe pod "$pod"; return 1
  fi
}
node_named() { kubectl get nodes -l "$1" -o jsonpath='{.items[0].metadata.name}'; }
