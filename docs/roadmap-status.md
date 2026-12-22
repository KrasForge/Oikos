# Roadmap status (2026-12-22)

Tracked in the [milestones](https://github.com/KrasForge/Oikos/milestones).

Against the platform roadmap v1.2. "Written" means: in the repository, schema-checked and
rendered with the pinned charts, but never run, because there is no cluster.

| Issue | State | Open |
|---|---|---|
| [001](https://github.com/KrasForge/Oikos/issues/3) layout, toolchain, ADRs | **done on Linux** | macOS is untested |
| [002](https://github.com/KrasForge/Oikos/issues/4) policy CI, sabotage tests | **done** | |
| [003](https://github.com/KrasForge/Oikos/issues/5) Renovate, kind harness | **done** | Renovate must be enabled for the repository |
| [004](https://github.com/KrasForge/Oikos/issues/6) Talos nodes | written | hardware |
| [005](https://github.com/KrasForge/Oikos/issues/7) Cilium, default deny | written | cluster |
| [006](https://github.com/KrasForge/Oikos/issues/8) cert-manager, trust-manager, Tailscale | written | cluster, tailnet credentials |
| [007](https://github.com/KrasForge/Oikos/issues/9) Argo CD root | written | cluster |
| [008](https://github.com/KrasForge/Oikos/issues/10) External Secrets | written | OpenBao reachable from the cluster; SOPS bootstrap file |
| [009](https://github.com/KrasForge/Oikos/issues/11) Kyverno, Trivy | **policies proven in kind**, Trivy written | applications must sign and publish images |
| [010](https://github.com/KrasForge/Oikos/issues/12) sandboxes | written | hardware |
| [011](https://github.com/KrasForge/Oikos/issues/13) Garage, CNPG, VolSync | CNPG proven in kind, rest written | off-site copy of the backup buckets |
| [012](https://github.com/KrasForge/Oikos/issues/14) Keycloak, Envoy, OPA | edge policy **proven with real Envoy and OPA** | not attached to the cluster gateway: Envoy Gateway does not pass the verified token to OPA |
| [013](https://github.com/KrasForge/Oikos/issues/15) NATS, KEDA, Kubo | written | streams are created by the applications |
| [014](https://github.com/KrasForge/Oikos/issues/16) Praxis | written | TLS listener (PRAXIS-209), queue metric |
| [015](https://github.com/KrasForge/Oikos/issues/17) Noesis | written | noesis-packs in the image, NATS outbox (NOESIS-201/202) |
| [016](https://github.com/KrasForge/Oikos/issues/18) Metron | written, suspended | image; `serve`, orchestrator, S3 (METRON-010) |
| [017](https://github.com/KrasForge/Oikos/issues/19) Techne | written, 0 replicas | image; KEDA needs the Praxis queue metric |
| [018](https://github.com/KrasForge/Oikos/issues/20), [019](https://github.com/KrasForge/Oikos/issues/21) Chora, Morphe, Logos | not started | the repositories do not exist |
| [020](https://github.com/KrasForge/Oikos/issues/22) Laplace | written, suspended | runner and disk images |
| [021](https://github.com/KrasForge/Oikos/issues/23) Modulo | written; infrastructure removed from the Modulo repository | signed images, cluster |
| [022](https://github.com/KrasForge/Oikos/issues/24) ops-mcp | not started | the old Docker MCP is in `tools/ops-mcp/legacy-docker-mcp` |
| [023](https://github.com/KrasForge/Oikos/issues/25) observability | written | dashboards for the new metrics |
| [024](https://github.com/KrasForge/Oikos/issues/26) restore proof | written; data check and alert tested | cluster |
| [025](https://github.com/KrasForge/Oikos/issues/27) k6, ZAP, formal policy proof | not started | needs a staging route, and Logos |
