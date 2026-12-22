# ADR 0004: A backup counts only after a restore

**Status:** accepted; runs on the Compose host as a drill, not yet deployed on a cluster

PostgreSQL archives its WAL continuously to object storage; volumes get hourly restic
snapshots. Each week `dr-verify` restores the newest ones into a scratch namespace, opens
every database, and publishes `oikos_dr_verified_timestamp_seconds`. An alert fires when that
is older than eight days. The job's account cannot touch any other namespace (Kyverno policy
`confine-dr-verify`).

Garage runs on the same machine as the data. That protects against a bad release, not against
losing the machine: the buckets `cnpg-wal` and `volsync-restic` need an off-site copy before
this cluster carries real data.
