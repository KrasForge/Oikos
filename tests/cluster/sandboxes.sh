#!/usr/bin/env bash
# OIKOS-010, first two tiers, on real Talos nodes: Bubblewrap inside a pod with its own user
# namespace, and a Kata pod with its own kernel.
source "$(dirname "$0")/../lib/cluster.sh"
source "$(dirname "$0")/../lib/talos.sh"
start_talos

yq 'select(.kind == "Namespace")' apps/techne/techne.yaml | kubectl apply -f -
# Applications are closed from the start (apps-closed). These pods fetch a package, and only where
# the pod itself has a network does "no network inside the sandbox" say something about bwrap.
kubectl apply -f - <<'EOF'
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: test-open, namespace: techne}
spec:
  endpointSelector: {}
  egress:
  - toEntities: [all]
EOF
bwrap_pod() { # name seccompProfile [procMount]: an unprivileged pod, as Techne's worker is defined
  kubectl apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: techne, labels: {oikos.io/sandbox: bwrap}}
spec:
  hostUsers: false
  securityContext: {runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000, seccompProfile: {type: RuntimeDefault}}
  volumes: [{name: tools, emptyDir: {}}]
  initContainers:
  - name: fetch # no image with bwrap yet: unpack Alpine's signed package without root
    image: $alpine
    command: [sh, -ec, "cd /tools && apk fetch --no-cache bubblewrap libcap2 && for p in *.apk; do tar -xzf \$p 2>/dev/null; done"]
    volumeMounts: [{name: tools, mountPath: /tools}]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
  containers:
  - name: worker
    image: $alpine
    command: [sleep, infinity]
    env: [{name: LD_LIBRARY_PATH, value: /tools/usr/lib}]
    volumeMounts: [{name: tools, mountPath: /tools}]
    securityContext:
      allowPrivilegeEscalation: false
      capabilities: {drop: [ALL]}
      seccompProfile: $2
      ${3:+procMount: $3}
EOF
}
in_worker() { kubectl -n techne exec "$1" -c worker -- sh -c "$2" 2>&1; }
ours='{type: Localhost, localhostProfile: profiles/oikos-bwrap.json}'
bwrap_pod bwrap "$ours"
bwrap_pod runtime-default '{type: RuntimeDefault}'
kubectl -n techne wait pod/bwrap pod/runtime-default --for=condition=Ready --timeout=180s

in_worker bwrap 'cat /proc/self/uid_map; grep -E "CapEff|NoNewPrivs|Seccomp:" /proc/self/status'
read -r _ outside _ < <(in_worker bwrap 'cat /proc/self/uid_map')
if [[ $outside != 0 ]]; then ok "root in the pod is user $outside on the node"; else bad "the pod shares the node's users"; fi
if in_worker bwrap 'grep -q "CapEff:.0000000000000000" /proc/self/status && grep -q "NoNewPrivs:.1" /proc/self/status'; then ok "the pod has no capability and cannot gain one"; else bad "the pod holds privileges"; fi

# shellcheck disable=SC2016 # expands in the pod
namespaces='for n in user mnt pid net ipc uts; do echo $n $(readlink /proc/self/ns/$n); done'
in_worker bwrap "$namespaces" > "$work/pod.ns"
if in_worker bwrap "/tools/usr/bin/bwrap --ro-bind / / --unshare-all -- sh -c '$namespaces'" > "$work/bwrap.ns" && [[ $(wc -l < "$work/bwrap.ns") == 6 ]] \
  && ! grep -Fxqf "$work/pod.ns" "$work/bwrap.ns"; then ok "bwrap --unshare-all runs with six namespaces of its own"; else bad "bwrap --unshare-all"; cat "$work/pod.ns" "$work/bwrap.ns"; fi
if out=$(in_worker bwrap "wget -T 10 -qO /dev/null http://1.1.1.1"); then ok "the pod around the sandbox has network"; else bad "the pod has no network, so the next check proves nothing: $out"; fi
if out=$(in_worker bwrap "/tools/usr/bin/bwrap --ro-bind / / --unshare-all -- wget -T 3 -qO- http://1.1.1.1"); then bad "the sandbox has network"; else ok "no network inside the sandbox: $out"; fi
if out=$(in_worker runtime-default "/tools/usr/bin/bwrap --ro-bind / / --unshare-all -- true"); then bad "bwrap works without our profile, so the profile proves nothing"; else ok "the default seccomp profile refuses it: $out"; fi
# The flags Praxis' executor really passes. They mount a new /proc, which the kernel allows only
# where nothing masks the old one: procMount Unmasked. Pod Security takes that with
# hostUsers: false from Kubernetes 1.35 on, in `baseline` namespaces but never in `restricted`.
flags='--ro-bind / / --unshare-all --die-with-parent --cap-drop ALL --proc /proc --dev /dev --tmpfs /tmp'
if out=$(in_worker bwrap "/tools/usr/bin/bwrap $flags -- ps"); then bad "the executor's flags work with the masked /proc: drop procMount here"; else ok "the executor's flags need an unmasked /proc: $out"; fi
kubectl label namespace techne pod-security.kubernetes.io/enforce=restricted --overwrite
if out=$(bwrap_pod bwrap-proc "$ours" Unmasked 2>&1); then bad "a restricted namespace admits procMount Unmasked: Techne can stay restricted"; else ok "a restricted namespace refuses procMount Unmasked"; fi
level=$(yq 'select(.kind == "Namespace") | .metadata.labels."pod-security.kubernetes.io/enforce"' apps/techne/techne.yaml)
if [[ $level == baseline ]]; then ok "apps/techne enforces baseline"; else bad "apps/techne enforces '$level'"; fi
kubectl label namespace techne pod-security.kubernetes.io/enforce="$level" --overwrite
if out=$(bwrap_pod bwrap-proc "$ours" Unmasked 2>&1); then
  kubectl -n techne wait pod/bwrap-proc --for=condition=Ready --timeout=120s
  if out=$(in_worker bwrap-proc "/tools/usr/bin/bwrap $flags -- ps"); then ok "the executor's flags work with procMount Unmasked: $out"; else bad "the executor's flags with procMount Unmasked: $out"; fi
else bad "procMount Unmasked refused: $out"; fi

used=$(yq 'select(.kind == "StatefulSet") | .spec.template.spec.containers[0].securityContext | .seccompProfile.localhostProfile + " " + .procMount' apps/techne/techne.yaml)
if [[ $used == "profiles/oikos-bwrap.json Unmasked" ]]; then ok "the real worker uses this profile and procMount"; else bad "the real worker uses '$used'"; fi

echo "--- Kata"
yq 'select(.kind == "RuntimeClass")' infrastructure/10-security-policy/runtime-and-secrets.yaml | kubectl apply -f -
kubectl create namespace kata
kubectl -n kata apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: web, labels: {app: web}}
spec:
  nodeSelector: {oikos.io/role: core}
  containers: [{name: web, image: $alpine, command: [sh, -c, "exec nc -lk -p 8080 -e echo hello"]}]
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec: {selector: {app: web}, ports: [{port: 80, targetPort: 8080}]}
---
apiVersion: v1
kind: Pod
metadata: {name: kata}
spec:
  runtimeClassName: kata-clh
  containers: [{name: main, image: $alpine, command: [sleep, infinity]}]
EOF
node_kernel=$(kubectl get node -l oikos.io/kvm=true -o jsonpath='{.items[0].status.nodeInfo.kernelVersion}')
if kubectl -n kata wait pod/kata --for=condition=Ready --timeout=240s; then
  guest=$(kubectl -n kata exec kata -- uname -r)
  if [[ $guest && $guest != "$node_kernel" ]]; then ok "the Kata pod runs kernel $guest, the node $node_kernel"; else bad "the Kata pod runs '$guest', the node $node_kernel"; fi
  if talosctl -n $kvm processes | grep -q cloud-hypervisor; then ok "the micro-VM is Cloud Hypervisor"; else bad "no cloud-hypervisor process"; fi
  if out=$(kubectl -n kata exec kata -- nc -w 5 web.kata.svc.cluster.local 80 </dev/null 2>&1) && [[ $out == hello ]]; then ok "the Kata pod reaches a Service by name"; else bad "the Kata pod cannot reach a Service: $out"; fi
else
  bad "the Kata pod did not start"; kubectl -n kata describe pod kata | tail -20
  talosctl -n $kvm dmesg | grep -iE 'kvm|vmx|svm' | tail -10; talosctl -n $kvm ls -l /dev | grep -E 'kvm|vhost' || true
fi
finish
