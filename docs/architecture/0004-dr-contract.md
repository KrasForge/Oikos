# ADR 0004: A backup counts only after a restore

**Status:** accepted; runs on the Compose host as a drill, not yet deployed on a cluster

PostgreSQL archives its WAL continuously to object storage; volumes get hourly restic
snapshots. Both are encrypted: restic does it itself, the database objects with a customer key
(SSE-C) in Garage. **Without `infra/oikos/cnpg-encryption` and `infra/oikos/volsync-*` no backup can
be read**, so copies of these keys belong offline. Each week `dr-verify` restores the newest ones into a scratch namespace, opens
every database, and publishes `oikos_dr_verified_timestamp_seconds`. An alert fires when that
is older than eight days, and another one as soon as a run fails. The job's account cannot touch any other namespace (Kyverno policy
`confine-dr-verify`).

Garage runs on the same machine as the data. That protects against a bad release, not against
losing the machine. The off-site copy (`infrastructure/20-storage-databases/offsite`) is ready and
switched off until it has a target; this cluster must not carry real data before that.
