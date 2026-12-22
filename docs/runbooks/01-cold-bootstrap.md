# Cold bootstrap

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
   The nodes stay `NotReady` until step 3.
2. **Network and Argo CD.** Install the `cilium` chart into `kube-system`, then `argo-cd` as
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
   Afterwards Talos activates the group by itself at every boot.
4. **First secrets**, from the SOPS file: `oikos-root-ca` (namespace `cert-manager`),
   `tailscale-operator-oauth` (`tailscale`), `external-dns-cloudflare` (`external-dns`).
5. **Everything else.** `kubectl apply -k clusters/prod/argocd-root`. The waves follow in order.
6. **OpenBao.** The secret store expects it at `openbao.oikos.internal:8200` with the Kubernetes
   auth role `external-secrets`. It is not part of the waves: today it runs on the netcup host.
7. **Garage keys.** The `garage-init` job creates layout and buckets. Create one key per consumer
   (`garage key create`, `garage bucket allow`) and store them under `infra/oikos/garage-*`.
8. **Keycloak.** Import Modulo's `keycloak/realm-modulo.json` as a `KeycloakRealmImport`.
9. **Data.** Restore PostgreSQL and the volumes as `dr-verify` does
   (`infrastructure/60-observability-dr/dr-verify/restore.yaml`), into the application namespaces.

Before step 5, replace `modulo.oikos.example` with the real host name.
