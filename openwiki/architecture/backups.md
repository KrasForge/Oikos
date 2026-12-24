---
type: architecture
title: "Backups and restore proof"
description: "What the cluster backs up, how the weekly restore proves it, which keys are needed to read a backup, and what is not covered."
tags: [architecture, backup, disaster-recovery]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:02:07.785Z
sources:
  - id: openwiki-source-52878fdd4615f1ff4f62d177
    resource: repo://infrastructure/20-storage-databases/keys.yaml
  - id: openwiki-source-237030b9368b1860b31f9c99
    resource: repo://infrastructure/60-observability-dr/dr-verify/alerts.yml
  - id: openwiki-source-da72cd26b7460365e661610f
    resource: repo://infrastructure/60-observability-dr/dr-verify/resources.yaml
  - id: openwiki-source-ce241c5bfc9abac88411fc66
    resource: repo://infrastructure/60-observability-dr/dr-verify/verify.sh
generated: { by: "claude-code", at: "2026-12-24T00:02:07.785Z" }
---

# Backups and restore proof

This page is about the cluster. The other environments: [Server tiers](../operations/server-tiers.md),
[Live server](../operations/live-server.md).

**A backup counts only after a restore.**

## What is saved

| Data | How | Protected by |
|---|---|---|
| Modulo's PostgreSQL | WAL continuously and a nightly base backup, to Garage | A customer key (SSE-C) |
| Volumes of Praxis, Noesis, Metron, Modulo's uploads | Hourly restic snapshot through VolSync, to Garage | Restic's own encryption |

VolSync copies a TopoLVM snapshot, never a volume that is changing. The snapshot has the whole volume as of one instant, so
a SQLite database, its `-wal` file and the files they name belong together.

> **Without `infra/oikos/cnpg-encryption` and `infra/oikos/volsync-*` no backup can be read.** Keep offline copies of these
> OpenBao entries.

## The weekly proof

`dr-verify` runs every Sunday at 03:17. It restores the newest backups into the namespace `dr-verify`, checks them, publishes the time of the
success and deletes the namespace.

- Volumes: each embedded database passes its own integrity check, in the image that owns it.
- Metron: `metron doctor` compares every Parquet file with the digest in its receipt.
- PostgreSQL: a new cluster is recovered, must have migrations, and is dumped in full, which reads every row.
- A repository without a snapshot is a failure. VolSync itself would call that a success.

Two critical alerts: `OikosDrVerificationFailed` as soon as a run fails, and `OikosDrVerificationStale` when the last
success is older than eight days.

## What is not covered

- Rows that Metron rejected (`_quarantine/`) are restored but not compared.
- The volumes of Chora and Morphe are not backed up; an operator can put their files there again.
- Garage runs on the same machine as the data. That protects against a bad release, not against losing the machine. The off-site copy
  (`infrastructure/20-storage-databases/offsite`) is ready but switched off until it has a target. **Do not put real data
  into this cluster before that.**

To switch the off-site copy on, follow the steps at the top of `offsite.yaml`: a bucket with versioning, a key that cannot
delete versions, the entry `infra/oikos/offsite` in OpenBao, and `- offsite` in the folder's kustomization. Then keep
`infra/oikos/offsite-encryption` offline as well: after losing the machine it is the only way back in.
