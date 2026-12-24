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
    tpm_evidence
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
# Usually one more boot is enough. When six are not, more never were: start_talos then builds both
# machines again, once, so keys that never fit still fail the test.
watch_tpm() {
  local log machine cycles
  while sleep 10; do
    for log in "$work"/talos/oikos/oikos-*-1.log; do
      machine=$(basename "$log" .log); cycles=$(cat "$work/$machine.cycles" 2>/dev/null || echo 0)
      if (($(sudo tac "$log" | sed '/starting swtpm:/q' | grep -ac 'failed to call key handler') > 20)); then
        if ((cycles >= 6)); then touch "$work/tpm-lost"; return; fi
        echo $((cycles + 1)) > "$work/$machine.cycles"
        echo "note: power-cycling $machine, its firmware lost the emulated TPM during boot"
        sudo python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.5); s.sendall(b"system_reset\n"); time.sleep(0.5)' "${log%.log}.monitor"
        sleep 20
      fi
    done
  done
}

# The TPM has to answer in time, so it goes before everything else on the runner.
prefer_tpm() {
  local pid
  for pid in $(pgrep -x swtpm); do sudo renice -n -19 -p "$pid" >/dev/null || true; done
}

# Which measurements the disk key was sealed to and which ones a boot had, with their number.
tpm_evidence() {
  local log
  for log in "$work"/talos/oikos/oikos-*-1.log; do
    [[ -e $log ]] || continue
    echo "--- disk key of $(basename "$log" .log): $(sudo grep -ac 'starting swtpm:' "$log") boots"
    sudo grep -aoE 'sealing policy digest does not match, expected [0-9a-f]{16}[0-9a-f]*, got [0-9a-f]{16}' "$log" | sort | uniq -c || true
  done
}

# Both machines, installed and registered. It runs as a condition, where `set -e` does nothing.
boot_talos() {
  mkdir -p "$work/prod" "$work/talos"
  cp -r clusters/prod/opentofu clusters/prod/talos "$work/prod/" || return 1
  TF_VAR_state_passphrase=$(head -c 24 /dev/urandom | base64)
  export TF_VAR_state_passphrase TF_VAR_cluster_endpoint=https://$core:6443
  TF_VAR_nodes=$(jq -nc --arg core $core --arg kvm $kvm '{
    core: {address: $core, install_disk: "/dev/vda", control_plane: true, kvm: false},
    kvm: {address: $kvm, install_disk: "/dev/vda", data_disk: "/dev/vdb", control_plane: false, kvm: true}}')
  export TF_VAR_nodes
  tofu_prod init -input=false >/dev/null || return 1
  tofu_prod apply -input=false -auto-approve -target=data.talos_image_factory_urls.this >/dev/null || return 1
  local iso; iso=$(tofu_prod output -raw iso_url) || return 1
  echo "booting $iso"
  (cd "$work/talos" && as_root talosctl cluster create dev --name oikos --state "$work/talos" \
    --skip-injecting-config --wait=false --iso-path "$iso" --vmlinuz-path= --initrd-path= --with-tpm2 \
    --controlplanes 1 --cpus 2 --memory "${core_memory:-4GiB}" --workers 1 --cpus-workers 4 --memory-workers "${kvm_memory:-8GiB}" \
    --disk 20480 --disk-preallocate=false --extra-disks 1 --extra-disks-size 20480 --extra-disks-drivers virtio --talosconfig "$work/unused-talosconfig") || return 1
  prefer_tpm
  for node in $core $kvm; do
    timeout 300 bash -c "until talosctl -n $node get disks --insecure >/dev/null 2>&1; do sleep 3; done" || { echo "$node never reached maintenance mode"; return 1; }
  done
  echo "both machines wait for their configuration"
  watch_tpm & watcher=$!
  tofu_prod apply -input=false -auto-approve -concise -no-color > "$work/apply.log" || { cat "$work/apply.log"; return 1; }
  tail -3 "$work/apply.log"
  tofu_prod output -raw kubeconfig > "$KUBECONFIG" || return 1
  tofu_prod output -raw talosconfig > "$TALOSCONFIG" || return 1
  chmod 600 "$KUBECONFIG" "$TALOSCONFIG"
  local waited=0
  until [[ $(kubectl get nodes -o name 2>/dev/null | wc -l) == 2 ]]; do
    if [[ -e $work/tpm-lost ]]; then echo "a machine lost its disk key"; return 1; fi
    if ((++waited > 120)); then echo "the nodes never registered"; return 1; fi
    sleep 5
  done
}

start_talos() {
  trap talos_cleanup EXIT
  echo "machine: $(nproc) cores, $(free -g | awk '/Mem/ {print $2}') GB, nested $(cat /sys/module/kvm_*/parameters/nested 2>/dev/null || echo unknown)"
  sudo apt-get update -qq >/dev/null
  sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -qqy --no-install-recommends qemu-system-x86 qemu-utils ovmf swtpm >/dev/null

  if ! boot_talos; then
    [[ -e $work/tpm-lost ]] || return 1
    echo "note: a disk key did not fit in seven boots, building both machines again"
    tpm_evidence
    as_root talosctl cluster destroy --name oikos --state "$work/talos" >/dev/null
    sudo rm -rf "$work/talos" "$work/prod" "$work"/*.cycles "$work/tpm-lost"
    boot_talos
  fi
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
