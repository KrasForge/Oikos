---
type: guide
title: "Oikos: start here"
description: "What this repository deploys, in which three forms, the rules that hold everywhere, and which page to read next."
tags: [overview, navigation]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# Oikos: start here

Oikos deploys and operates the KrasForge suite: Modulo (the workspace), Praxis (runs tasks), Noesis (knowledge),
Metron (data tables), Techne (agent workers), and the engines Logos, Chora, Morphe and Laplace.

## Three forms

| Form | Where | State |
|---|---|---|
| Live server | `clusters/netcup-compose`, Raspberry Pi variant in `clusters/pi-compose` | Runs today |
| Server tiers | `compose/docker-compose.*.yml`, `profiles/`, `ops/oikosctl` | Tested, not deployed |
| Cluster | `clusters/prod`, `infrastructure/`, `apps/`, `policies/` | Tested in CI, never deployed; needs 16 cores and 64 GB |

## Where to look

| Question | Page |
|---|---|
| Why is it built this way? | [Boundaries and decisions](architecture/boundaries-and-decisions.md) |
| How does the cluster come up? | [Platform and waves](architecture/platform-and-waves.md) |
| Who may talk to whom? | [Network and trust](architecture/network-and-trust.md) |
| Why was my pod refused? | [Admission and sandboxes](architecture/admission-and-sandboxes.md) |
| What does an application need? | [Applications](architecture/applications.md) |
| Is there a usable backup? | [Backups](architecture/backups.md) |
| Run it on one machine | [Server tiers](operations/server-tiers.md) |
| Operate today's server | [Live server](operations/live-server.md) |
| Build the cluster | [Cold bootstrap](operations/cold-bootstrap.md) |
| Replace a key | [Key rotation](operations/key-rotation.md) |
| Everything is down | [Break glass](operations/break-glass.md) |
| Run the tests | [Tests and proofs](testing/tests-and-proofs.md) |

## Rules that hold everywhere

- Images are pinned by digest, never by tag.
- One writer for each embedded database. A second replica of such a workload is refused.
- No secret in Git unless SOPS encrypted it.
- A backup counts only after it has been restored.
- Application containers are never privileged.

## First commands

```sh
mise install
make -j check                  # no cluster needed
make test-cluster-admission    # one script from tests/cluster/, in a throwaway cluster
```
