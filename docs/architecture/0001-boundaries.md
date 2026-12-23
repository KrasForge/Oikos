# ADR 0001: What belongs in Oikos

**Status:** accepted, 2026-12-21

Oikos holds everything that deploys or operates an environment: cluster and server
definitions, network, identity, storage, monitoring, backups, admission policy. Application
repositories keep what builds their image and what their own offline development needs
(local Compose files and the config those mount). Application CI never changes a cluster; it
publishes a signed image, and Oikos takes the new digest through a pull request.

## Decisions that differ from the plan (v1.3)

| Plan | Here | Why |
|---|---|---|
| VolSync with Kopia | VolSync with restic | Upstream VolSync has no Kopia mover. Restic encrypts too and the Compose host already uses it. |
| Kata through `kata-deploy` | Talos extension `siderolabs/kata-containers` | Talos' host is read-only; `kata-deploy` cannot install there. |
| Zitadel | Authelia | One person signs in. Authelia needs 200 MB and a few files; Keycloak, used until 2026-12-22, needed 1.2 GB, an operator and a database of its own. |
| MCP and API ports 8100, 8150 | The ports the applications use (Praxis and Noesis: 8443 with mutual TLS) | The applications decide their ports. |
| Laplace as a KubeVirt machine | QEMU in an unprivileged pod | KubeVirt cannot boot its kernel file or offer its serial ports on TCP. |
| Policy proof in `Logos` | Also `proofs/` in this repository | A change here is proven in its own CI, without another repository. Logos has the same statements and more (`models/oikos`), and binds them to the digests of these files. |
| Chora with a GPU pool, `VolSync` and access to Noesis and Metron | One pod that draws in software and has no way out | Its pictures have to be the same on every machine. An operator puts evidence on its volume; scenes and runs can be made again. |
| A stream `praxis.dispatch.*` in NATS | None; Praxis keeps its queue, KEDA reads its length from Praxis' metrics | Praxis decides who holds a task, with leases in its ledger. A second queue could disagree with it, and nobody would read the stream. |
| Noesis on `noesis-mcp:8100` alone | One process with the API and MCP | DuckDB allows one writing process. `compose/` runs the MCP server alone, on 8100. |
| Buckets `metron-lake`, `cold-archive`, `volsync-backups` | `metron-lakehouse`, `noesis-vintages`, `chora-artifacts`, `cnpg-wal`, `volsync-restic` | One bucket and one key for each user of the storage. |
| Alertmanager calls Modulo | Modulo asks Alertmanager | No token for a receiver, and a card goes when its alert does. |
| Images from `ghcr.io/aristoteles-sys` | `ghcr.io/krasforge` | That is where the repositories are. |

`clusters/netcup-compose` is the environment that runs today. `clusters/prod` is the target
and has never been deployed: it needs a machine with at least 16 cores and 64 GB of memory.
