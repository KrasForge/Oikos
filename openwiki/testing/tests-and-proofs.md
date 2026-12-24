---
type: testing
title: "Tests, CI and proofs"
description: "Which checks run where, how to run one, what the formal proof covers, and what no test has shown yet."
tags: [testing, ci]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:02:07.785Z
sources:
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-464d23550cf1c941896bde7e
    resource: repo://proofs/README.md
generated: { by: "claude-code", at: "2026-12-24T00:02:07.785Z" }
---

# Tests, CI and proofs

## On your machine

| Command | Needs | Covers |
|---|---|---|
| `make -j check` | Nothing | Lint, policies, schemas, nodes, charts, Compose files, server tiers |
| `make test-edge` | Docker | Envoy and OPA with forged and valid tokens |
| `make test-cluster-NAME` | Docker, about 4 GB; more for some | One script from `tests/cluster/` |

## In CI

Every script in `tests/cluster/` is a job by itself: a new file there needs no other change. These jobs run for pull requests into
`main` only. `[only: name name]` in the last commit message limits a run to those scripts, and the job "Complete run" then
fails, so such a run never counts as green.

| Scripts | Prove |
|---|---|
| `talos`, `gitops`, `pki`, `secrets`, `storage`, `messaging` | The platform comes up and heals |
| `network`, `edge`, `edge-proof`, `admission`, `sandboxes`, `virtualization` | What must be refused is refused |
| `app-*`, `modulo`, `opsmcp` | Each application with its real manifests |
| `restore`, `slo`, `dast`, `observability`, `supply-trivy` | Backups, release gates, alerts, scans |
| `tier-network`, `tier-restore`, `tier-survival` | The [server tiers](../operations/server-tiers.md) |
| `compose` | Noesis and Metron on one host |

A test that something is refused also needs a control, an attempt that succeeds where it is allowed; `tier-network.sh` shows how.

## The formal proof

`proofs/prove.py` turns the edge policy, the network policies and Modulo's manifests into formulas and searches for a request that
gets through against the rules. If it fails after a change you intended, change the statement as well. `test_prove.py` breaks
one rule at a time and expects the proof to notice.

It assumes that OPA's token check, Envoy and Cilium work as documented, and looks at paths of up to eight segments.

## Not shown by any test

- A real server or real hardware for the cluster. CI uses virtual machines.
- The full order of all waves on one cluster.
- Tailscale, public certificates and an off-site backup: they need the owner's accounts.
- Morphe's real image in a cluster: a stand-in answers for it (`tests/lib/morphe_stub.py`).
