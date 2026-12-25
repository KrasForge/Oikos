---
type: architecture
title: "What belongs here, and decisions that differ from the plan"
description: "Which files belong in Oikos and which in the application repositories, and why the platform differs from its roadmap."
tags: [architecture, decisions]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-dca9565d463b49ae82e8dbbe
    resource: repo://apps/laplace/laplace.yaml
  - id: openwiki-source-e51525d56727ccc8a32434a9
    resource: repo://clusters/prod/argocd-root/platform.yaml
  - id: openwiki-source-3278bfd271dc2fd2413d53de
    resource: repo://infrastructure/30-identity-gateway/authelia/README.md
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# What belongs here, and decisions that differ from the plan

## The boundary

Oikos holds everything that deploys or operates an environment: cluster and server definitions, network, identity,
storage, monitoring, backups and admission policy. An application repository keeps what builds its image and what its
own offline development needs. Application CI never changes a cluster: it publishes a signed image, and Oikos takes the
new digest through a pull request.

Most files here came from the other repositories on 2026-12-21. The list of every file and its origin is
`docs/migration/` in commit `d4c58a9`. The retired `legacy/` archive and superseded `compose/compose.yaml` and
`clusters/pi-compose/` stacks were removed once the v2.0 server tiers replaced them.

## Decisions that differ from the roadmap

The roadmap is outside this repository. These reasons were recorded by the owner and cannot be read from the code.

| Roadmap | Here | Why |
|---|---|---|
| K3s and FluxCD for the tier `cluster` (v2.0) | Talos and Argo CD | Built and tested here already. A second stack would need the same policies, proofs and tests again. Decided on 2026-12-24. |
| VolSync with Kopia | VolSync with restic | Upstream VolSync has no Kopia mover. Restic encrypts too, and the Compose host already uses it. |
| Kata through `kata-deploy` | Talos extension `siderolabs/kata-containers` | Talos' host is read-only, so `kata-deploy` cannot install there. |
| Zitadel | Authelia | One person signs in. Authelia needs 200 MB and a few files. Keycloak, used until 2026-12-22, needed 1.2 GB, an operator and its own database. |
| MCP and API ports 8100 and 8150 | The ports the applications use | The applications decide their ports. |
| Laplace as a KubeVirt machine | QEMU in an unprivileged pod | KubeVirt cannot boot its kernel file or offer its serial ports on TCP. |
| Policy proof in Logos | Also in `proofs/` | A change here is proven in its own CI, without another repository. |
| Chora with a GPU and access to Noesis and Metron | One pod that draws in software and has no way out | Its pictures have to be the same on every machine. |
| A stream `praxis.dispatch.*` in NATS | None. Praxis keeps its queue, and KEDA reads its length from Praxis' metrics | Praxis decides who holds a task, with leases in its ledger. A second queue could disagree with it, and nobody would read the stream. |
| Noesis on `noesis-mcp:8100` alone | One process with the API and MCP | DuckDB allows one writing process. |
| Buckets `metron-lake`, `cold-archive`, `volsync-backups` | `metron-lakehouse`, `noesis-vintages`, `chora-artifacts`, `cnpg-wal`, `volsync-restic` | One bucket and one key for each user of the storage. |
| Alertmanager calls Modulo | Modulo asks Alertmanager | No token for a receiver, and a card goes when its alert does. |
| Images from `ghcr.io/aristoteles-sys` | `ghcr.io/krasforge` | That is where the repositories are. |

## State of the environments

- **`clusters/netcup-compose`** describes the server that runs today. Retained until the live Netcup host cuts over
  to the v2.0 Compose server tiers; see [Live server](../operations/live-server.md).
- **Server tiers** are tested but not deployed; see [Server tiers](../operations/server-tiers.md).
- **`clusters/prod`** has never been deployed.
