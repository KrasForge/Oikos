# Cold bootstrap

Builds the cluster from blank machines. **Never run end to end yet**; correct it on the first run.

## Kept offline

The Age key for SOPS, the OpenTofu state passphrase, the root CA key, and the DNS and Tailscale
bootstrap credentials. None of them may exist only inside the cluster they unlock.

## Steps

1. **Nodes.** `cd clusters/prod/opentofu`, copy `terraform.tfvars.example`, boot the machines
   from the factory image (`tofu output schematic_id`), then `tofu apply`. Get access with
   `tofu output -raw kubeconfig`.
2. **Storage.** On each node create the volume group `oikos` on the data disk and in it the thin
   pool `pool0`; TopoLVM serves the class `local-nvme` from it.
3. **Network and Argo CD.** Pods need Cilium before anything else can start:
   install the `cilium` chart, then `argo-cd` into the namespace `argocd`, with the versions and values
   from `infrastructure/00-networking-pki/applications.yaml` and
   `clusters/prod/argocd-root/platform.yaml`.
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
