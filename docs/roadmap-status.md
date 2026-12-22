# Roadmap status (2026-12-22)

Against the platform roadmap v1.2. "Written" means: in the repository, schema-checked and
rendered with the pinned charts, but never run, because there is no cluster.

| Issue | State | Open |
|---|---|---|
| 001 layout, toolchain, ADRs | **done** | |
| 002 policy CI, sabotage tests | **done** | |
| 003 Renovate, kind harness | **done** | Renovate must be enabled for the repository |
| 004 Talos nodes | written | hardware |
| 005 Cilium, default deny | written | cluster |
| 006 cert-manager, trust-manager, Tailscale | written | cluster, tailnet credentials |
| 007 Argo CD root | written | cluster |
| 008 External Secrets | written | OpenBao reachable from the cluster; SOPS bootstrap file |
| 009 Kyverno, Trivy | **policies proven in kind**, Trivy written | applications must sign and publish images |
| 010 sandboxes | written | hardware |
| 011 Garage, CNPG, VolSync | CNPG proven in kind, rest written | off-site copy of the backup buckets |
| 012 Keycloak, Envoy, OPA | edge policy **proven with real Envoy and OPA** | not attached to the cluster gateway: Envoy Gateway does not pass the verified token to OPA |
| 013 NATS, KEDA, Kubo | written | streams are created by the applications |
| 014 Praxis | written | TLS listener (PRAXIS-209), queue metric |
| 015 Noesis | written | noesis-packs in the image, NATS outbox (NOESIS-201/202) |
| 016 Metron | written, suspended | image; `serve`, orchestrator, S3 (METRON-010) |
| 017 Techne | written, 0 replicas | image; KEDA needs the Praxis queue metric |
| 018, 019 Chora, Morphe, Logos | not started | the repositories do not exist |
| 020 Laplace | written, suspended | runner and disk images |
| 021 Modulo | written; infrastructure removed from the Modulo repository | signed images, cluster |
| 022 ops-mcp | not started | the old Docker MCP is in `tools/ops-mcp/legacy-docker-mcp` |
| 023 observability | written | dashboards for the new metrics |
| 024 restore proof | written; data check and alert tested | cluster |
| 025 k6, ZAP, formal policy proof | not started | needs a staging route, and Logos |
