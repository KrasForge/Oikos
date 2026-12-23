# Infrastructure inventory and where it went (2026-12-21)

Rule (ADR 0001): Oikos holds everything that deploys or operates an environment.
An application repository keeps what builds its image (Dockerfile, Containerfile)
and what its own offline inner loop needs (local `docker-compose.yml` and the
config it mounts), so `mise run check` / `uv run pytest` / `mvn verify` keep
working without Oikos (OIKOS-INV-06).

## Modulo

| From | To | Note |
|---|---|---|
| `deploy/oci/` | `clusters/netcup-compose/` | The live single-server deployment. Merged with the newer operational files that exist only on the server (WAL archiving, PITR drill, rollback, release manifest, Praxis service). |
| `deploy/oci/systemd/` | `clusters/netcup-compose/systemd/` | Backup, WAL backup and restore-drill timers. |
| `deploy/oci/tests/` | `clusters/netcup-compose/tests/` | Run by Oikos CI. |
| `deploy/pi/` | `clusters/pi-compose/` | Raspberry Pi variant. |
| `deploy/finance-alerts/` | `clusters/netcup-compose/finance-alerts/` | Host timer calling the Modulo API. |
| `helm/plugin/` | `apps/modulo/plugin-chart/` | Reusable chart for external Modulo plugins. |
| `argocd/` | `apps/modulo/argocd-legacy/` (legacy App-of-Apps) | Superseded by `clusters/prod/argocd-root/`. |
| `k8s/nats/` | `legacy/modulo-nats/` | Core NATS for the plugin event bridge. |
| `infra/envoy/`, `infra/opa/`, `docker-compose.envoy-opa.yml` | `policies/opa/`, `infrastructure/30-identity-gateway/envoy/` | Edge ext_authz policy and its tests. |
| `infra/keycloak/` | removed on 2026-12-22 | Dev chart and realm. Authelia replaced Keycloak. |
| `infra/otel/` | `legacy/modulo-monitoring/` | Collector config, replaced by Alloy (Modulo keeps a dev copy in `dev/`). |
| `infra/personal/` | `hosts/personal/` | Ansible for the owner's workstations and servers. |
| `monitoring/` | `infrastructure/60-observability-dr/monitoring/` | Alert rules (with promtool tests), dashboards; Modulo keeps the dev Prometheus/Grafana/Loki config in `dev/monitoring/`. |
| `tools/docker_mcp/` | `legacy/docker-mcp/` | Replaced by `tools/ops-mcp` (OIKOS-022). |
| `scripts/*-monitor*`, `scripts/*-backup-capture*`, `scripts/*-drill*`, `scripts/homelab.env.example` | `hosts/homelab/` | Home-network monitors and backup captures (systemd user timers). |
| `scripts/verify-{personal-infra,netcup-development,workstation-bootstrap}.py` | `hosts/personal/` | Host checks. |
| `scripts/verify-noesis-lifecycle.py` | `clusters/netcup-compose/tests/` | Backup contract. |
| `scripts/{deploy,test}-marketplace-*.mjs` | `apps/modulo/marketplace/` | Installs an approved plugin release with the plugin chart. |
| `scripts/backup-manager.sh`, `scripts/state-backup.sh`, `database/backups/` | stay | Exercised by Modulo's own database tests. |
| `Dockerfile`s, `docker-compose.yml`, `docker-compose.dev.yml`, `docker-compose.backup.yml` | stay | Build and local inner loop. |

## Noesis

| From | To | Note |
|---|---|---|
| `deploy/systemd/`, `deploy/bulk/` | `apps/noesis/host/` | Host units for maintenance and bulk releases (non-container installs). |
| Kubernetes, Ansible, Terraform, Docker, monitoring (earlier move) | `legacy/noesis-neuronews/` | NeuroNews-era files no deployment uses (formerly `imported/`); kept for reuse, retired by OIKOS-015. |
| `scripts/deployment/`, `scripts/smoke-tests.sh`, `deploy/docker/`, the Marquez override of the lineage tool, the cluster troubleshooting guide | `legacy/noesis-neuronews/` | NeuroNews-era Kubernetes scripts and development stack; unused. |
| `deploy/oci/Dockerfile`, `deploy/analysis/Containerfile`, `docker/vector/` | stay | Image builds and the optional local PostgreSQL search. |

## Praxis

`deploy/oci/Dockerfile` stays (image build). The server builds Praxis with
the same Dockerfile (an older copy on the server was not taken over).

## Metron

| From | To | Note |
|---|---|---|
| `imported/compose/`, `imported/variants/docker/`, the Compose files of `dbt`, `spark` and `services/metrics-api`, the CDC and nginx stack scripts | `legacy/metron-pipelines/` | Old pipeline stacks (Airflow, Marquez, MLflow, Spark, CDC, Qdrant). Unused. The pipeline code stays in Metron. |

## Techne, Laplace, Charta, Chora

Nothing to move. Techne and Laplace only have CI and release workflows, which build the
repository itself. Charta's `backend/wrangler.toml` is application config that its local
`wrangler dev` needs. The environments of Techne, Laplace and Chora are defined here in `apps/`.

Chora has its own repository, split from Charta. Logos has no repository yet. Morphe has one, and
nothing to move.

## Not moved

- `homelab` (private): personal host configuration with private details; it does
  not belong in a public repository.
- Files that exist only on the live server and hold secrets (`.env`, `secrets/`,
  `/usr/local/sbin/knowledge-*`): never copied. The server-only scripts that were
  copied hold no secrets; private addresses became variables.
- The server itself: untouched. It keeps running from `/srv/knowledge/stack/modulo/deploy/oci`
  until it is switched to an Oikos checkout (see `clusters/netcup-compose/README.md`).
