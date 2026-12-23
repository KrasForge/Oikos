# Sign-in with Authelia

One person, one account, for Modulo and, in the cluster, for Argo CD and Grafana. Authelia replaced Keycloak on
2026-12-22: it needs about 200 MB instead of 1.2 GB, no operator, and is configured by files alone.

| File | What |
|---|---|
| `configuration.yml` | Settings for all three environments (a template) |
| `init.sh` | Makes the account, its password and the secrets |
| `keys.Caddyfile` | Cluster only: signing keys and tokens for clients inside the cluster |
| `theme/` | Compose hosts only: Modulo's look for the sign-in pages |

**Clients.** `modulo-frontend` (web, Android, desktop, MCP). In the cluster also `modulo-load-test` (the release
gate), `argocd` and `grafana`; the last two admit only the groups `platform-admin` and `platform-viewer`.
Only tokens with the audience `modulo-api` open Modulo's API, so a token of Grafana is worth nothing there.

**Look.** On the Compose hosts Caddy answers for Authelia's stylesheet with `theme/theme.css`, which imports the
original and lays Modulo's colours, card and mark over it. Authelia itself is unchanged, and if an update renames
something, its own look shows through. `tests/edge/sign-in-theme.sh` checks the parts; look at the page after an
update all the same. The cluster has no Caddy in front of Authelia and shows Authelia's own look. The font is Inter,
under the SIL Open Font License (`theme/inter-LICENSE.txt`).

**In the cluster.** Make the secrets on a trusted machine and put them into OpenBao:

```sh
./init.sh sign-in USER EMAIL "FULL NAME" --platform
cd sign-in
bao kv put secret/infra/oikos/authelia users=@users/users.yml session=@secrets/session storage=@secrets/storage \
  hmac=@secrets/hmac jwks=@secrets/jwks argocd_hash=@secrets/argocd_hash grafana_hash=@secrets/grafana_hash \
  modulo_load_test_hash=@secrets/modulo_load_test_hash
bao kv put secret/infra/oikos/sign-in-clients argocd=@secrets/argocd grafana=@secrets/grafana \
  modulo_load_test=@secrets/modulo_load_test
```

If the account already owns data in Modulo, give it the same subject before the first sign-in:
`kubectl -n authelia exec deploy/authelia -c authelia -- authelia storage user identifiers add USER --identifier SUBJECT`.

**Passkey.** Sign in, open `/sso/settings`, *Two-Factor Authentication*, add a WebAuthn credential. The
one-time code it asks for: `kubectl -n authelia exec deploy/authelia -c authelia -- cat /tmp/one-time-code.txt`.

**Single-server deployment:** [`clusters/netcup-compose/README.md`](../../../clusters/netcup-compose/README.md#sign-in).

`secrets/storage` encrypts the database: without it the passkeys are lost. Keep a copy offline.
