---
type: runbook
title: "Build the cluster from blank machines"
description: "Ordered steps from blank machines to a running cluster, what must be kept offline, and the traps with disks and reboots."
tags: [operations, bootstrap, talos]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:02:07.785Z
sources:
  - id: openwiki-source-7ec8d73e6d88aba0ea67a340
    resource: repo://clusters/prod/opentofu/main.tf
  - id: openwiki-source-aed18cd4aa7b2f510b058119
    resource: repo://infrastructure/00-networking-pki/apps-closed.yaml
  - id: openwiki-source-6a2f319a797d17ac718e2df1
    resource: repo://tests/cluster/talos.sh
generated: { by: "claude-code", at: "2026-12-24T00:02:07.785Z" }
---

# Build the cluster from blank machines

Builds the cluster from blank machines. Steps 1 to 3 run in CI on two virtual machines with
Secure Boot and a TPM (`tests/cluster/talos.sh`), the Argo CD part on kind
(`tests/cluster/gitops.sh`). Real hardware and the later steps are **untested**.

## Kept offline

The Age key for SOPS, the OpenTofu state passphrase, the root CA key, and the DNS and Tailscale
bootstrap credentials. None of them may exist only inside the cluster they unlock.

## Steps

1. **Nodes.** The machines need UEFI with Secure Boot in setup mode and a TPM 2.0: the disk keys
   are sealed in it. `cd clusters/prod/opentofu`, copy `terraform.tfvars.example`, then
   ```sh
   tofu init
   tofu apply -target=data.talos_image_factory_urls.this   # creates nothing on a machine
   tofu output -raw iso_url                                # boot every machine from this image
   tofu apply                                              # once all wait in maintenance mode
   tofu output -raw kubeconfig > kubeconfig
   tofu output -raw talosconfig > talosconfig
   ```
   The nodes stay `NotReady` until step 2.
2. **Network and Argo CD.** Install the `cilium` chart into `kube-system` and, as soon as it has
   brought its CRDs, `kubectl apply -f infrastructure/00-networking-pki/apps-closed.yaml`. Without
   that rule an application's first pods on a new machine may connect anywhere for some seconds,
   because Cilium brings policies into force with a delay. Then install `argo-cd` as
   `argocd` into the namespace `argocd`, with the versions and values from
   `infrastructure/00-networking-pki/applications.yaml` and
   `clusters/prod/argocd-root/platform.yaml`. Then `talosctl health` must pass.
3. **Storage.** `data_disk` gave the node an encrypted partition for TopoLVM. Create the volume
   group and thin pool on it once; Talos has no shell, so a pod runs its `lvm`:
   ```sh
   talosctl -n ADDRESS get volumestatus r-oikos -o jsonpath='{.spec.mountLocation}'   # DEVICE
   host() { kubectl -n kube-system debug node/NAME -it --profile=sysadmin --image=alpine:3.22.2 -- \
     nsenter -t 1 -m -u -i -n -p -- "$@"; }
   host /sbin/lvm vgcreate oikos DEVICE
   host /sbin/lvm lvcreate --type thin-pool --extents 90%FREE --name pool0 oikos
   ```
   Afterwards Talos activates the group by itself at every boot. Before a **planned reboot** it has
   to be closed, or Talos waits five minutes for the disk and then resets the machine (the data
   survives that too):
   ```sh
   kubectl drain NAME --ignore-daemonsets --delete-emptydir-data
   host /sbin/lvm vgchange -an oikos
   talosctl -n ADDRESS reboot && kubectl uncordon NAME
   ```
   The disk keys are sealed against the Secure Boot state. A firmware update or a change of the
   Secure Boot keys makes the disks unreadable: restore the node from backup, or add a second key first.
4. **First secrets**, from `bootstrap.sops.yaml` (made from `bootstrap.example.yaml` in the same
   folder) on the machine that holds the Age key: the root CA, the Tailscale OAuth client and
   the Cloudflare token.
   ```sh
   for ns in cert-manager tailscale external-dns; do kubectl create namespace "$ns"; done
   sops decrypt infrastructure/10-security-policy/bootstrap.sops.yaml | kubectl apply -f -
   ```
5. **Everything else.** `kubectl apply -k clusters/prod/argocd-root`. The waves follow in
   order, each once the one before is healthy, so wrong Tailscale credentials stop everything after wave 0.
   Suite images start only if `publish-image.yml` of Oikos on `main` signed them (`verify-images`).
6. **OpenBao** is not part of the waves: today it runs on the netcup host. The secret store
   expects it at `openbao.oikos.internal:8200` with a certificate from the internal CA. Let the
   cluster log in, from a shell where `bao` is logged in as an administrator:
   ```sh
   kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > cluster-ca.crt
   infrastructure/10-security-policy/openbao/configure.sh https://API:6443 cluster-ca.crt
   ```
7. **Garage keys.** Nothing to do: External Secrets generates them and stores them under
   `infra/oikos`. Copy `infra/oikos/cnpg-encryption` and `infra/oikos/volsync-*` offline: without
   them no backup can be read.
8. **Sign-in.** Authelia starts once its account and secrets are in OpenBao
   (`infrastructure/30-identity-gateway/authelia/README.md`). Until then use Argo CD's local `admin` account.
9. **Data.** Restore PostgreSQL and the volumes as `dr-verify` does
   (`infrastructure/60-observability-dr/dr-verify/restore.yaml`), into the application namespaces.

Before step 5, replace `modulo.oikos.example` with the real host name, also in the Argo CD values in
`clusters/prod/argocd-root/platform.yaml` and in Authelia's manifest and `keys.Caddyfile`.

What the waves bring: [Cluster platform and sync waves](../architecture/platform-and-waves.md).
