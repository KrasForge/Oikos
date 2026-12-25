# Oikos Server Tiers (Docker Compose v2.0)

One Compose definition (`docker-compose.base.yml`) parameterized by three single-host hardware profiles
(`profiles/.env.nano`, `profiles/.env.compact`, `profiles/.env.expanded`) and tier overlays
(`docker-compose.{nano,compact,expanded}.yml`).

Operate this stack exclusively through `ops/oikosctl` so profile limits, pinned image digests, and
SOPS-sealed secrets stay consistent:

```sh
ops/oikosctl profile-check
ops/oikosctl init --user NAME --email ADDRESS --name 'Full Name' --offline /mnt/usb/oikos --recipient age1...
ops/oikosctl up
```

See [docs/operations/server-tiers.md](../docs/operations/server-tiers.md) for the full runbook.
The earlier two-service `compose/compose.yaml` (`OIKOS-002`) has been retired.
