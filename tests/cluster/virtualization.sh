#!/usr/bin/env bash
# OIKOS-010, third tier, on real Talos nodes: infrastructure/50-virtualization as it is, and a
# virtual machine that boots Alpine with hardware virtualisation.
source "$(dirname "$0")/../lib/cluster.sh"
source "$(dirname "$0")/../lib/talos.sh"
core_memory=6GiB kvm_memory=6GiB # KubeVirt's control pods all run on the core machine
start_talos

kustomize build infrastructure/50-virtualization > "$work/kubevirt.yaml"
yq 'select(.kind != "KubeVirt")' "$work/kubevirt.yaml" | kubectl apply --server-side -f - >/dev/null
kubectl wait crd/kubevirts.kubevirt.io --for=condition=Established --timeout=60s
yq 'select(.kind == "KubeVirt")' "$work/kubevirt.yaml" | kubectl apply --server-side -f -
if kubectl -n kubevirt wait kubevirt/kubevirt --for=condition=Available --timeout=8m; then ok "KubeVirt is available"; else
  bad "KubeVirt is not available"; kubectl -n kubevirt describe kubevirt kubevirt | tail -30; kubectl -n kubevirt get pods -o wide; finish; fi
handlers=$(kubectl -n kubevirt get pods -l kubevirt.io=virt-handler -o jsonpath='{.items[*].spec.nodeName}')
if [[ $handlers == "$(node_named oikos.io/kvm=true)" ]]; then ok "virt-handler runs only on the KVM node"; else bad "virt-handler runs on '$handlers'"; fi
kvm_devices=$(kubectl get node -l oikos.io/kvm=true -o jsonpath='{.items[0].status.allocatable.devices\.kubevirt\.io/kvm}')
if [[ ${kvm_devices:-0} != 0 ]]; then ok "the node offers /dev/kvm to pods without privileges ($kvm_devices)"; else bad "no devices.kubevirt.io/kvm"; fi

# KubeVirt's launcher pods do not meet a stricter level.
kubectl create namespace virtual-machines
kubectl label namespace virtual-machines pod-security.kubernetes.io/enforce=privileged >/dev/null
kubectl -n virtual-machines apply -f - <<'EOF'
apiVersion: kubevirt.io/v1
kind: VirtualMachineInstance
metadata: {name: alpine}
spec:
  nodeSelector: {oikos.io/kvm: "true"}
  terminationGracePeriodSeconds: 0
  domain:
    memory: {guest: 256Mi}
    devices:
      logSerialConsole: true
      disks: [{name: boot, disk: {bus: virtio}}]
      interfaces: [{name: default, masquerade: {}}]
      rng: {}
  networks: [{name: default, pod: {}}]
  volumes:
  - name: boot
    containerDisk: {image: "quay.io/kubevirt/alpine-container-disk-demo:v1.10.0@sha256:b8f0edcd49e9a7facec8b7287afa48db25bc1f00b7bd7b3576c9cfd5fca19977"}
EOF
if kubectl -n virtual-machines wait vmi/alpine --for=jsonpath='{.status.phase}'=Running --timeout=5m; then ok "the virtual machine runs"; else
  bad "the virtual machine does not run"; kubectl -n virtual-machines describe vmi alpine | tail -20; kubectl -n virtual-machines describe pods | tail -20; finish; fi
launcher=$(kubectl -n virtual-machines get pod -l kubevirt.io=virt-launcher -o name)
# getty prints this last, right before the prompt; the prompt has no newline and never reaches the log.
greeting='Kernel .* on an x86_64 (/dev/ttyS0)'
deadline=$((SECONDS + 240))
until kubectl -n virtual-machines logs "$launcher" -c guest-console-log 2>/dev/null | grep -q "$greeting"; do
  if ((SECONDS > deadline)); then break; fi; sleep 5
done
kubectl -n virtual-machines logs "$launcher" -c guest-console-log | tail -8
if kubectl -n virtual-machines logs "$launcher" -c guest-console-log | grep -q "$greeting"; then ok "Alpine booted to its login screen"; else bad "the guest never reached its login screen"; fi
domain=$(kubectl -n virtual-machines exec "$launcher" -c compute -- virsh dumpxml virtual-machines_alpine | grep -o "<domain type='[a-z]*'")
if [[ $domain == "<domain type='kvm'" ]]; then ok "with hardware virtualisation"; else bad "the guest is emulated: $domain"; fi
finish
