---
type: runbook
title: "Run Oikos on one server"
description: "Install and operate the nano, compact and expanded tiers with oikosctl: profiles, heavy tasks, backup and restore, capacity changes, and known gaps."
tags: [operations, compose, oikosctl]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-7a8a6109e4b017efa85e2233
    resource: repo://compose/docker-compose.base.yml
  - id: openwiki-source-b64167be0ac62d4f5c5ea9d0
    resource: repo://ops/lib/drill.py
  - id: openwiki-source-e0cd581a3aa445ee30e7c841
    resource: repo://ops/lib/heavy.py
  - id: openwiki-source-8c55dad3f0c8b3384fd8a7d0
    resource: repo://profiles/.env.compact
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# Run Oikos on one server

One machine, one profile. `ops/oikosctl` needs Python, Docker 28 or newer, `sops` and `age`.

| Profile | Machine | Always up | Heavy tasks |
|---|---|---|---|
| `nano` | 2 cores, 8 GB | Modulo, Praxis, sign-in, PostgreSQL | one small one |
| `compact` | 6 cores, 16 GB | and Noesis, Techne | one at a time |
| `expanded` | 16 cores, 64 GB | and the engines | three at a time |
| `cluster` | 3 nodes or more | [the cluster](cold-bootstrap.md), not Compose | Kubernetes decides |

All limits are in `profiles/.env.*`. `oikosctl profile-check` says what fits this machine;
`oikosctl profile-check --lint` refuses a profile whose peak is more than the machine has.

## How it fits together

- `compose/docker-compose.base.yml` defines every service once; one small file per tier changes what differs. The engines
  keep the names, ports, certificates and configuration they have in the cluster.
- Control-plane containers are in `oikos-control.slice` and are the last the kernel kills. Engines are in `oikos-workers.slice`.
  Every container has a hard memory limit without swap, so a runaway task dies alone.
- `oikos_mesh`, `oikos_ingress`, `oikos_egress_fetch` and `oikos_egress_models` have no way out, not even to the host. A fetch
  reaches only the names in `security/egress_proxy/allowlist.txt`, through a proxy. Techne reaches only its model provider
  (`security/egress_proxy/models.txt`), through a second proxy. The jail and Laplace have no network at all.
- step-ca issues certificates for 72 hours and renews them when a third of the time is left (`security/pki/agent.sh`).
- All secrets are in one SOPS file, `vault/pki/secrets.sops.json`. `oikosctl unseal` opens it into memory.

## Install

```sh
sudo ops/oikosctl --profile compact host-setup --write /   # slices, ZRAM, timers; without --write it only prints them
sudo systemd-tmpfiles --create oikos.conf; sudo sysctl --system; sudo systemctl daemon-reload
export SOPS_AGE_KEY_FILE=/root/age.key OIKOS_HOST=modulo.example.org
ops/oikosctl init --user NAME --email ADDRESS --name 'Full Name' --offline /mnt/usb/oikos --recipient age1...
ops/oikosctl up
sudo systemctl enable --now oikos-telemetry.timer oikos-backup.timer oikos-dr-drill.timer
```

Settings for the timers (`OIKOS_BACKUP_REPOSITORY`, `SOPS_AGE_KEY_FILE`, `OIKOS_ALERTMANAGER_URL`) go into
`/etc/oikos/local.env`. The directory given to `--offline` holds the root key of the internal CA and the
break-glass certificate: it does not stay on the server.

After a reboot run `oikosctl up` again. The opened secrets are only in `/run/oikos`, which is memory.

## Heavy tasks

```sh
ops/oikosctl heavy status
ops/oikosctl heavy run --wait 600 metron            # exit status 75: no slot was free
```

A slot is a lock on `/run/oikos/locks/heavy_solver.flock`. The kernel frees it when its holder dies, and the
next task removes the container that was left. `praxis` mounts `/run/oikos/locks` and loads
`apps/praxis/heavy_lock.py` via `sitecustomize.py` so heavy validator dispatches (`chora`, `morphe`, `logos`,
`laplace`) coordinate on the same `heavy_solver.flock` semaphore bounded by `OIKOS_HEAVY_SLOTS`.

## Work on another machine

Tier S (`nano`) enables `OIKOS_REMOTE_BURST=true`, publishes Praxis's `[worker_server]` port (`:9444`, bound to
`OIKOS_TAILSCALE_BIND`, default `127.0.0.1`), and renders `praxis/host-remote-burst.toml` (`remote.leased_executors` +
mTLS `[worker_server]`) alongside `techne/remote-worker.toml` (`lease = true`). Set `OIKOS_REMOTE_BURST_HOST_TOML=true`
once a Praxis image with leased executors is pinned, and use `oikosctl heavy wake --mac <MAC>` to send Wake-on-LAN
magic packets to a sleeping `compact`/`expanded` workstation.

## Break glass

Port 8444 opens Modulo without a public certificate or DNS, only for the owner's certificate. Import
`break-glass-owner.crt` and its key from the offline medium. After verifying `CN=oikos-owner` at TLS, Caddy
bypasses Authelia forward-auth and authenticates directly to Modulo with the sealed break-glass API key, so
break-glass remains usable when Authelia is stopped.

## Backup and restore

`oikosctl backup` writes a restic snapshot marked `UNVERIFIED` (supporting `--pg-wal` for PostgreSQL WAL
archiving + `pg_basebackup`, and `--snapshot-mode auto|zfs|btrfs|reflink` for native ZFS/Btrfs snapshots).
`oikosctl dr-drill` restores the newest one next to the live system, checks every digest, PostgreSQL, SQLite,
DuckDB, the keys and the break-glass door, signs a `ReceiptEnvelope` (`receipt.v1.json`) in
`/srv/oikos/vault/receipts`, and posts it to Modulo when `OIKOS_MODULO_URL` is configured. A failure marks the
backup `FAILED`, raises a blocking Modulo Inbox `operational_alert` card (when `OIKOS_MODULO_URL` is set) and
`RestoreDrillFailed` in Alertmanager, and ends with status 1.

Restoring for real is manual. The restic password is in the sealed secrets, so keep a copy of
`vault/pki/secrets.sops.json` and the age key away from the server, or the backup cannot be opened.

1. `restic restore latest --tag oikos --target /restore`, then in `/restore/stage/vault` run
   `sha256sum -c ../MANIFEST.sha256`.
2. With the stack down, copy `/restore/stage/vault` to `/srv/oikos/vault` with `cp -a`.
3. `oikosctl up postgres`, then `pg_restore --clean --if-exists` for `modulodb.dump` and `authelia.dump` in `vault/dumps`.
4. `oikosctl up`.

## Limits that follow the load

`oikosctl telemetry` samples memory, pressure and OOM kills. `oikosctl capacity-tune` simulates candidate
concurrency limits in Chora's queueing twin (`ops/lib/praxis_queue.py`, or an external `--praxis-queue` script /
`OIKOS_CHORA_URL`), proposes a change as a diff and changes nothing. `--apply DIFF --approval SIGNOFF.json`
applies it only with a `modulo.signoff-v1` receipt signed by Modulo (`OIKOS_APPROVAL_KEY` is its public key;
legacy `modulo.approval.decision.v1` receipts also remain accepted) for exactly that diff, once.

## Known gaps

- The image of audit-core is not published, so its service cannot start.
- Modulo has no way to the Internet on these tiers: plugins that fetch something do not work.
