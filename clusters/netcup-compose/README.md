# Single-server deployment (Docker Compose)

The live stack: Caddy, Modulo (frontend, backend), Authelia (sign-in), PostgreSQL with pgvector,
Noesis, Praxis, plus on the netcup host the Noesis intake MCP and the embeddings sidecar.
It moved here from `Modulo/deploy/oci` (and the files that existed only on the server)
on 2026-12-21; `docs/migration/inventory.md` in commit d4c58a9 lists every file.

## Checkouts

The Compose files build from source checkouts next to this repository:

| Variable | Default | What |
|---|---|---|
| `MODULO_CONTEXT` | `../../../Modulo` | Frontend, backend, database init |
| `NOESIS_CONTEXT` | `../../../Noesis` | Noesis image (`deploy/oci/Dockerfile`) |
| `PRAXIS_CONTEXT` | `../../../Praxis` | Praxis image (`deploy/oci/Dockerfile`) |
| `OIKOS_STATE_DIR` | `/srv/knowledge/stack` | Media cache, WAL archive, embeddings model server |
| `SIGN_IN_DIR` | `./generated/sign-in` | Authelia's account and secrets, from `init.sh` |
| `NOESIS_MCP_DIR`, `MODULO_SECRETS_DIR` | current netcup paths | Intake MCP runtime and its token files (netcup layer only) |

## Layers

`./oikos-compose` runs `compose.yml` + `overrides/local.yml` + `overrides/no-static-resources.yml`
+ `overrides/netcup.yml` + the host's site file (`OIKOS_SITE_FILE`, default
`/srv/knowledge/stack/env/compose.site-zt.yml`), with the env files from `OIKOS_ENV_DIR`.
That is exactly the set the netcup host runs today through `modulo-compose`. The site file
stays on the host: it holds private names and addresses (extra site names, `extra_hosts`).

## Switching the netcup host to this checkout

Not done yet; the host still runs from `/srv/knowledge/stack/modulo/deploy/oci`.

1. Clone Oikos, Modulo, Noesis and Praxis side by side under `/srv/oikos-src/` (or set the
   context variables), at the revisions currently deployed.
2. Add the CalDAV host entry, which used to sit in the server's `compose.dev.yml`, to the
   site file: `services: backend: extra_hosts: ["<caldav-name>:<private address>"]`.
3. `./oikos-compose config --quiet`, then compare `./oikos-compose config` with
   `modulo-compose config`: the only differences should be build contexts and labels.
   (Checked on 2026-12-21 with a value-free summary: same services, images, memory limits,
   ports, volumes and variable names; only the newer `MODULO_GMAIL_*` settings are added.)
4. `./oikos-compose up -d --no-build` with the existing images; the project name stays
   `modulo-oci`, so volumes and containers are reused.
5. Point the systemd units (`systemd/`, installed copies in `/etc/systemd/system/`) at the
   new directory and replace `modulo-compose` with a link to `oikos-compose`.


## A new host

First written for an ARM64 Oracle A1 VM (gone since November 2026); the steps hold for any host.
Only Caddy publishes Internet-facing ports. Noesis is bound to
`127.0.0.1:8012` and is intended to be reached through an SSH tunnel.

## First deployment

From `/srv/oikos/clusters/netcup-compose`:

```sh
./init-env.sh https://modulo.example.com
../../infrastructure/30-identity-gateway/authelia/init.sh generated/sign-in USER EMAIL "FULL NAME"
docker compose -f compose.yml config --quiet
docker compose -f compose.yml up -d --build
MODULO_URL=https://modulo.example.com ./status.sh
```

The address has to be HTTPS. Caddy gets a public certificate for a DNS name that points here; for a
private name see [Certificate for a private name](#certificate-for-a-private-name).

Reach Noesis from a trusted workstation:

```sh
ssh -L 8012:127.0.0.1:8012 ubuntu@SERVER_IP
curl http://127.0.0.1:8012/health
```

Run `./backup.sh --local-only` for a local snapshot. Local snapshots are not a substitute
for an encrypted off-host backup.

Install the included nightly timer with:

```sh
sudo install -m 0644 systemd/modulo-backup.service /etc/systemd/system/
sudo install -m 0644 systemd/modulo-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now modulo-backup.timer
```

## Sign-in

[Authelia](https://www.authelia.com) signs in one person, under `/sso` on Modulo's address, with the
settings in [`infrastructure/30-identity-gateway/authelia`](../../infrastructure/30-identity-gateway/authelia).
Account and secrets are files in `SIGN_IN_DIR`; passkeys and sign-ins that last are in the database
`authelia`. The nightly backup covers both, as long as `SIGN_IN_DIR` is below this directory.

- **New password:** run `init.sh` again with the same values. It applies at once and keeps the secrets.
- **Passkey:** open `/sso/settings`, *Two-Factor Authentication*, *WebAuthn Credentials*. The one-time code it asks for:
  `docker compose exec authelia cat /tmp/one-time-code.txt`. Passkeys belong to one host name.
- **Lost password and passkey:** `init.sh`, from a shell on this host.
- **Close an account at once:** add `disabled: true` to it in `users.yml`. Tokens already issued last 15 minutes.
- Restarting Authelia ends its sessions, so open tabs ask for the password within 15 minutes. Android and
  the MCP client stay signed in.

### Certificate for a private name

For names like `modulo.localhost` Caddy signs the certificate with its own authority. Browsers must
trust that authority once, or sign-in and passkeys do not work:

```sh
docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > modulo-ca.crt
sudo cp modulo-ca.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust   # Fedora
```

Firefox and Chrome have their own store (Settings, Certificates, Authorities). Python tools such as the
MCP client read `SSL_CERT_FILE`.

### A private address with a public certificate

Android apps do not trust Caddy's own authority. For a server that only a private network (VPN) reaches, use a
public DNS name that points to the private address: Caddy proves through Cloudflare's DNS that the name is
yours, and nothing has to be open to the Internet. The name becomes public in the certificate logs.

1. In Cloudflare, add an `A` record with the private address, *DNS only*, and create an API token with
   *Zone / DNS / Edit* and *Zone / Zone / Read* for this one zone.
2. Write the token to the file `dns-token` in the env directory (mode 0600). With it `./oikos-compose` loads
   `overrides/dns-certificate.yml`, which builds Caddy with the DNS module and replaces `modulo.localhost` everywhere.
3. Set `MODULO_SITE=https://NAME`, `MODULO_HOST=NAME` and `MODULO_URL=https://NAME` in the env file. A site file
   with its own `MODULO_SITE` needs the new name too.
4. Open port 443 on the private address: copy `systemd/modulo-https@.*` to `/etc/systemd/system/` and run
   `systemctl enable --now modulo-https@ADDRESS.socket`.
5. `./oikos-compose build caddy`, then `./oikos-compose up -d --no-build caddy authelia frontend backend`.

The address is part of every sign-in: let all devices synchronise first, then sign in again on each. Accounts and
notes stay, because Modulo knows an account by its subject. Passkeys belong to the old name; add them again.

### From Keycloak to Authelia

The Modulo version that supports Authelia ignores the old Keycloak settings, so both change together.
Everything until step 5 leaves the running system alone.

1. Let every device synchronise. What a device keeps offline belongs to the old sign-in, and the
   address in the browser changes too.
2. `./backup.sh`, and an extra copy of Keycloak: `docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" keycloak' | gzip > keycloak.sql.gz`.
3. Note the account's subject, the value that ties your data to you:
   `docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" "$POSTGRES_DB" -Atc "SELECT username, email, keycloak_sub FROM users WHERE keycloak_sub IS NOT NULL"'`.
4. Add `MODULO_HOST` and `AUTHELIA_DB_PASSWORD` (`openssl rand -hex 32`) to the env file, set `MODULO_URL` to the
   HTTPS address, and run `init.sh`. On the netcup host the site file's `MODULO_SITE` becomes
   `https://modulo.localhost, http://modulo.zt`, and the SSH tunnel forwards port 8443 as well.
5. Create the database and start Authelia. The container of the database has to know the new password,
   so it restarts:
   ```sh
   ./oikos-compose up -d db
   ./oikos-compose exec -T db sh /docker-entrypoint-initdb.d/10-authelia.sh
   ./oikos-compose up -d authelia
   ./oikos-compose exec authelia authelia storage user identifiers add USER --identifier SUBJECT
   ```
   Do this before the first sign-in: afterwards the account has a subject of its own.
6. Bring up the new Modulo images and Caddy: `./oikos-compose up -d frontend backend caddy`.
7. Trust the certificate (above), sign in, and check that your notes are there and that the number
   of users did not grow.
8. Sign in again wherever a session was stored: Android (new app version), the MCP client
   (`login.py start`), and scripts with a token of their own.
9. Keep Keycloak's container and database until you are sure. Then stop the container
   (`docker stop modulo-oci-keycloak-1`), and remove container, database and role by hand.

Going back before step 9: undo Modulo's migration V37 as its runbook "Changing the sign-in provider"
says, then start the previous images with the previous files.

## Validated releases and rollback

Existing Hibernate-managed installations must complete the explicit adoption in
[the migration runbook](../../docs/operations/database.md) before starting
this backend version. Fresh databases are migrated automatically.

CI publishes AMD64/ARM64 images only after the main-branch CI succeeds. Download
the `image-frontend` and `image-backend` artifacts from that commit's Docker build.
Their contents are immutable `ghcr.io/...@sha256:...` references. Preserve these
references with the deployment record; do not substitute `latest` tags.

Export `MODULO_URL` and `MODULO_SMOKE_TOKEN_FILE`. The latter points to a mode-0600
file containing a short-lived bearer token for a dedicated test user permitted
to create/read/delete notes. Obtain it through your normal login;
no password grant or permanent admin credential is required. Verification creates
one uniquely named temporary note and deletes it, including on read-back failure.

Load the backup credentials into the release process environment as well. Then:

```sh
./release.sh deploy FRONTEND_IMAGE@sha256:DIGEST BACKEND_IMAGE@sha256:DIGEST
./release.sh rollback
```

`deploy` pulls the candidate images, creates and uploads a verified backup, and
runs the candidate backend's migration and schema validation against a restored,
isolated copy. Only then does it replace the frontend/backend containers. It
waits for container health and verifies OIDC, anonymous access rejection, and
real authenticated note persistence before recording the release in `.releases`.
Failed verification attempts to restore the currently recorded image pair and
returns nonzero. If no verified release is recorded yet, there is no automatic
rollback target. Backing services must already be provisioned; this command
updates only frontend/backend.

Rollback swaps application images only; it does not reverse migrations. Keep
migrations backward compatible with the previous application version. The
explicit initial database adoption remains a maintenance-window operation.

`./status.sh` now fails if an endpoint check fails. For the full gate, run:

```sh
python3 verify-deployment.py --url https://modulo.example.com --token-file /secure/token
```

The frontend image reads its login issuer at startup from Compose's
`MODULO_OIDC_ISSUER`, so the same tested image can be promoted between hosts.
Authelia follows `MODULO_HOST` at its next start.

## Encrypted backups and restore drills

Install restic on the host. Create an off-host repository, initialize it once with
`restic init`, and keep the repository password separately from the server. Use
`backup.env.example` as the template for `/etc/modulo/backup.env` (root-owned,
mode 0600); systemd reads it into the backup service environment. The password
file itself must be readable by the service user, for example root:ubuntu 0640
inside a restricted directory. Provision `/srv/backups/modulo` writable by ubuntu.

`./backup.sh` now requires an off-host restic repository by default. For an
explicit device-only snapshot use `./backup.sh --local-only`. It detects failed
dumps even when gzip succeeds, verifies archive integrity and SHA-256 checksums,
restarts only services it stopped, and never prunes previous backups after a
failed upload. Noesis is briefly stopped while its data is archived.
A lock prevents overlapping backup runs.

Successful uploads retain seven daily, four weekly, and twelve monthly restic
snapshots per host. Local completed snapshots are retained for seven days. Set
`RESTIC_BACKUP_HOST` consistently when moving backup/drill jobs to another host.
For a nondefault application database, export `POSTGRES_DB` for restore drills.

Install the backup timer and the monthly drill timer:

```sh
sudo install -m 0644 systemd/modulo-*.service systemd/modulo-*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now modulo-backup.timer modulo-restore-drill.timer
```

`./offsite-drill.sh` checks the encrypted repository, restores its latest snapshot,
and runs `restore-drill.sh` against an isolated PostgreSQL container. No production
database or volume is overwritten. PostgreSQL SQL import and application table
queries must succeed; the Noesis archive receives checksum and archive-integrity
checks. These archive checks do not prove Noesis can boot after a restore. Alerts can use the nonzero systemd service result; inspect runs with
`journalctl -u modulo-backup -u modulo-restore-drill`.

Backups cover PostgreSQL (including Authelia's database), Noesis data and this directory. Keep deployment secrets kept elsewhere, external attachment stores,
and device-local workspace exports backed up separately. Nightly dumps provide
roughly a one-day recovery point, not continuous point-in-time recovery.
