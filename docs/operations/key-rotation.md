---
type: runbook
title: "Rotate keys and certificates"
description: "What renews by itself, how to replace each key by hand, what has to restart afterwards, and which keys must not be rotated as routine."
tags: [operations, security, keys]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-f849a2ad6a5e4d9f6e5a0801
    resource: repo://apps/metron/metron.yaml
  - id: openwiki-source-915fba1466c3c889c24d2b5d
    resource: repo://infrastructure/00-networking-pki/pki.yaml
  - id: openwiki-source-52878fdd4615f1ff4f62d177
    resource: repo://infrastructure/20-storage-databases/keys.yaml
  - id: openwiki-source-9f9b8cda6bd842d4f05359a4
    resource: repo://policies/kyverno/policies/verify-images.yaml
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# Rotate keys and certificates

This page is about the cluster. For the server tiers use `oikosctl edit`; step-ca renews their certificates by itself.

> **Do not rotate as routine:** Metron's receipt key, Morphe's receipt key and Chora's receipt key. Old receipts stop counting.

- **Leaf certificates** renew by themselves every two days.
- **Intermediate CA** renews 30 days before its 90 days end. Forced: `cmctl renew -n cert-manager oikos-internal-ca`.
- **Root CA.** Create the new root offline, publish old and new together in the `oikos-internal-ca`
  bundle, replace the secret `oikos-root-ca`, renew the intermediate, wait for all leaves to
  renew, then remove the old root from the bundle. Metron's MCP server reads the bundle only
  at start: restart the Deployment `metron` after each change of the bundle.
- **Age key.** Only `infrastructure/10-security-policy/bootstrap.sops.yaml` is encrypted with it.
  Add the new recipient next to the old one in `.sops.yaml` (`age: OLD,NEW`), run
  `sops updatekeys` on the file and commit. Check that the new key decrypts it, then remove the old
  recipient the same way. The old key still opens every earlier commit: if it leaked, also replace
  the secrets in the file.
- **Application secrets.** Change them in OpenBao; External Secrets follows within an hour, or at
  once with `kubectl -n NAMESPACE annotate externalsecret NAME force-sync=$(date +%s) --overwrite`.
  Pods read environment variables only at start, so restart them.
- **Metron's receipt key** (`infra/oikos/metron-receipts`) is generated once. Do not rotate it as
  routine: every receipt signed with the old key counts as forged afterwards, and a branch built
  before the change cannot be promoted. If it leaked, change it in OpenBao, restart Metron, and
  note the time: `metron audit` can confirm only the receipts written after it.
- **Morphe's receipt key** signs fabrication files and stays with the person who approves them, never in
  the cluster. OpenBao has only the public key (`apis/morphe`, `RECEIPT_PUBLIC_KEY`, PEM). After a
  change, Praxis refuses every file signed with the old key; sign those that still count again.
- **Chora's receipt key** (`apis/chora`, `RECEIPT_PRIVATE_KEY`) signs what its simulations measured. Make a
  new one with `chora keygen`, put the printed file in `TRUSTED_KEYS`, and restart Chora. Praxis then
  refuses receipts of the old key; keep the old public key in `TRUSTED_KEYS` as long as they should count.
  Receipts of version 1 (`chora.receipt-v1`, building layouts) are checked with its image, without a cluster:
  `docker run --rm --network none -v "$PWD:/work" ghcr.io/krasforge/chora@sha256:57f464cb9714a7918c02ff94b2fba156be8d3ee3da795276d392b7a70c968c1d
  verify-receipt run --trusted trusted.json --replay`.
- **Morphe's callers.** `apis/morphe` holds `MORPHE_MCP_TOKEN_TECHNE` and `MORPHE_TOKEN_PRAXIS`, each of 32
  characters or more. Morphe and Praxis read a changed token without a restart; restart the Techne workers.
- **Logos' callers.** `apis/logos` holds `LOGOS_MCP_TOKEN_PRAXIS` and `LOGOS_MCP_TOKEN_TECHNE`, each of 32
  characters or more. Both must be there before Logos and Techne's workers start. Logos reads a changed token
  without a restart; restart the Techne workers.
- **Chora's callers.** `apis/chora` holds `CHORA_MCP_TOKEN_TECHNE` and `CHORA_TOKEN_PRAXIS`. Chora and
  Praxis read a changed token without a restart; restart the Techne workers.
- **Registry token** (`infra/oikos/ghcr-pull`, `username` and `token`): a classic GitHub token with only
  `read:packages`. Without it the kubelet cannot pull the private images of Morphe and Logos and Kyverno
  cannot check their signatures. It expires: replace it in OpenBao before that.
- **OpenBao access.** The cluster holds no OpenBao credential: External Secrets logs in with a
  ten-minute service account token. After a change of the Kubernetes CA or API address run
  `infrastructure/10-security-policy/openbao/configure.sh` again. To cut the cluster off:
  `bao delete auth/kubernetes/role/external-secrets`.
- **OpenBao's certificate** must be issued by the internal CA for `openbao.oikos.internal`; it lies
  outside the cluster, so nothing renews it there.
- **Image signatures** have no key. The identity is the publish workflow on Oikos' main branch.
  Renaming `.github/workflows/publish-image.yml` changes it: republish every image first, then change
  `policies/kyverno/policies/verify-images.yaml` and all digests in one commit. With the policy
  alone, running workloads could not be recreated.
