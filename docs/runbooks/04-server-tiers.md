# Server tiers

One machine, one profile. `ops/oikosctl` needs Python, Docker 28 or newer, `sops` and `age`.

| Profile | Machine | Always up | Heavy tasks |
|---|---|---|---|
| `nano` | 2 cores, 8 GB | Modulo, Praxis, sign-in, PostgreSQL | one small one |
| `compact` | 6 cores, 16 GB | and Noesis, Techne | one at a time |
| `expanded` | 16 cores, 64 GB | and the engines | three at a time |
| `cluster` | 3 nodes or more | [the cluster](01-cold-bootstrap.md), not Compose | Kubernetes decides |

All limits are in `profiles/.env.*`. `oikosctl profile-check` says what fits this machine;
`oikosctl profile-check --lint` refuses a profile whose peak is more than the machine has.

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
next task removes the container that was left. **Praxis does not take this lock yet**: work it sends to an
engine that is already up is bounded by that engine's own limit, not by the slot.

## Work on another machine

Praxis has leases for this (`remote.leased_executors` and `[worker_server]` in `host.toml`, `lease = true` in the
worker): the worker asks for work, so the server needs no way in to it. The Praxis image pinned in
`compose/images.env` is older than that feature, and nothing here sets it up or tests it.

## Break glass

Port 8444 opens Modulo without a public certificate or DNS, only for the owner's certificate. Import
`break-glass-owner.crt` and its key from the offline medium. It does not replace Authelia: with Authelia down,
Modulo still wants a session.

## Backup and restore

`oikosctl backup` writes a restic snapshot marked `UNVERIFIED`. `oikosctl dr-drill` restores the newest one next to
the live system, checks every digest, PostgreSQL, SQLite, DuckDB, the keys and the break-glass door, and signs a
receipt in `/srv/oikos/vault/receipts`. A failure marks the backup `FAILED`, raises `RestoreDrillFailed` in
Alertmanager and ends with status 1.

Restoring for real is manual. The restic password is in the sealed secrets, so keep a copy of
`vault/pki/secrets.sops.json` and the age key away from the server, or the backup cannot be opened.

1. `restic restore latest --tag oikos --target /restore`, then in `/restore/stage/vault` run
   `sha256sum -c ../MANIFEST.sha256`.
2. With the stack down, copy `/restore/stage/vault` to `/srv/oikos/vault` with `cp -a`.
3. `oikosctl up postgres`, then `pg_restore --clean --if-exists` for `modulodb.dump` and `authelia.dump` in `vault/dumps`.
4. `oikosctl up`.

## Limits that follow the load

`oikosctl telemetry` samples memory, pressure and OOM kills. `oikosctl capacity-tune` proposes a change as a diff and
changes nothing. `--apply DIFF --approval DECISION` applies it only with a decision signed by Modulo
(`OIKOS_APPROVAL_KEY` is its public key) for exactly that diff, once.

## Known gaps

- Modulo reads Noesis over plain HTTP on the internal network. The other engines answer only to a certificate.
- The image of audit-core is not published, so its service cannot start.
- Modulo has no way to the Internet on these tiers: plugins that fetch something do not work.
