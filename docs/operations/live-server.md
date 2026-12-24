---
type: runbook
title: "The live Compose servers"
description: "What runs on the netcup host and the Raspberry Pi variant, the commands used most, and the traps."
tags: [operations, compose, netcup]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-11e4fde9398619433d23dd9e
    resource: repo://clusters/netcup-compose/README.md
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# The live Compose servers

Full instructions stay next to the files: [netcup](../../clusters/netcup-compose/README.md) and
[Raspberry Pi](../../clusters/pi-compose/README.md). This page is the overview.

## netcup

Caddy, Modulo, Authelia, PostgreSQL, Noesis and Praxis, plus the Noesis intake MCP and an embeddings service. Images are built from
checkouts next to this repository. Only Caddy publishes Internet-facing ports.

> **The host does not use this checkout yet.** It still runs from `/srv/knowledge/stack/modulo/deploy/oci`. The README has the
> steps to switch. A change here reaches the server only after that.

`./oikos-compose` puts the layers together: the base, three overrides and a site file. The site file stays on the host,
because it has private names and addresses.

| Task | Command |
|---|---|
| Check the server | `./status.sh`, which fails if one endpoint fails |
| Release | `./release.sh deploy FRONTEND@sha256:… BACKEND@sha256:…` |
| Go back | `./release.sh rollback` |
| Backup | `./backup.sh`; `--local-only` for one that stays on the device |
| Prove the backup | `./offsite-drill.sh` |
| New sign-in password | `init.sh` in `infrastructure/30-identity-gateway/authelia`, with the same values |

A release first makes a verified backup and tries the new version's migration on an isolated copy. A rollback changes images
only: **it does not undo migrations**, so each migration has to work with the version before.

Limits of the backup: nightly dumps mean losing up to a day, and the drill checks the Noesis archive but does not start
Noesis from it. Attachments and secrets kept elsewhere are not included.

## Raspberry Pi

Modulo, PostgreSQL and Authelia behind Caddy, for a Pi 5 with 8 GB. Boot it from an SSD; an SD card wears out. The first
build takes 20 to 40 minutes.

## Noesis and Metron on one host

`compose/compose.yaml` runs only these two, as a step before the cluster ([its README](../../compose/README.md)). It is separate from the
[server tiers](server-tiers.md) in the same folder.

## Home network and workstations

`hosts/homelab` has monitors and backup captures as systemd user timers. `hosts/personal` has Ansible for workstations and servers.
