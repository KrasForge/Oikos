---
type: architecture
title: "The applications"
description: "What each application of the suite does, its port, where its state is, how it scales, and the constraint that explains its manifest."
tags: [architecture, applications]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-f4d307b43bb834fef27fcf31
    resource: repo://apps/chora/chora.yaml
  - id: openwiki-source-dca9565d463b49ae82e8dbbe
    resource: repo://apps/laplace/laplace.yaml
  - id: openwiki-source-767e26786247a062849a457a
    resource: repo://apps/logos/logos.yaml
  - id: openwiki-source-f849a2ad6a5e4d9f6e5a0801
    resource: repo://apps/metron/metron.yaml
  - id: openwiki-source-b883fc1464e585ff1d00b5bf
    resource: repo://apps/modulo/modulo.yaml
  - id: openwiki-source-3d4f9e1657550ede17786f24
    resource: repo://apps/noesis/noesis.yaml
  - id: openwiki-source-5053946647c2158a16a304dc
    resource: repo://apps/techne/techne.yaml
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# The applications

Manifests are in `apps/NAME`. All ports below ask for a client certificate and a token unless noted.

| Application | Port | State | Runs |
|---|---|---|---|
| Praxis | 8443 | SQLite on a volume | Always, one |
| Noesis | 8443, plain 8000 | DuckDB on a volume | Always, one |
| Metron | 8150 | Tables on a volume, copied to Garage | Always, one |
| Techne | 8710 | Its generation number on a volume | 0 to 4 workers, as Praxis has work |
| Chora | 8200 | Files on a volume | 0 or 1 |
| Morphe | 8250 | Files on a volume | 0 or 1 |
| Logos | 8300 | None | 0 or 1 |
| Laplace | 1236, raw debugger 1235 | A virtual machine | Always, one |
| Modulo | 8080 behind the edge | PostgreSQL (two instances), uploads on a volume | Backend as a canary |

## Constraints worth knowing

- **Praxis** decides who may work: it accepts only workers it knows by name (`apps/praxis/host.toml`). Techne is a
  StatefulSet for that reason, and its largest scale equals that list. Change both together.
- **Praxis** reads new certificates and tokens only on SIGHUP. `reload.py` sends it when the mounted files change. Everything
  else in `host.toml` needs a restart.
- **Noesis** is one process, because DuckDB allows one writing process per file. MCP cannot be a second pod.
- **Noesis** reads Metron's published tables from its own copy. The container `lakehouse` fetches them from Garage with a key that
  can only read. If Garage is away, the last copy stays. Nothing backs it up, because it can be fetched again.
- **Metron** runs its MCP server as a second container in the same pod: both use the same SQLite files, whose log needs one
  kernel. It publishes a table only if the table passes its contract, and signs a receipt for every run.
- **Logos, Chora and Morphe** have everything in the image and no way out of the cluster.
- **Chora** draws in software, without a GPU, so its pictures are the same everywhere.
- **Laplace** is QEMU, not a KubeVirt machine. Its port 1235 has no login; only the network policy guards it.
- **Laplace** also searches for faults every night (`apps/laplace/nightly-sweep.yaml`). A night that finds something ends as a failed
  job, and its recording is in the bucket `laplace-failures`.
- **Modulo**'s uploads are on a volume that one node can mount, so all backend pods share a node.

## Releasing Modulo's backend

Argo Rollouts gives a new version part of the traffic, runs the checks in `apps/modulo/release-gates` (k6 for load, ZAP for
security) and takes the traffic back if they fail. `tests/cluster/modulo.sh` and `slo.sh` prove that.

A finding in the **frontend** turns the sync red but does not stop it.
