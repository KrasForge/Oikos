# Roadmap status (2026-12-23)

Against the platform plan v1.3; the numbers are its OIKOS numbers. Up to 017 they are also those of the
first [milestones](https://github.com/KrasForge/Oikos/milestones), which followed v1.2. **There is no
production cluster.** "Proven" means: the acceptance criteria hold in automated tests on GitHub's machines,
with the pinned versions and the settings in this repository. The last column names the CI job.

| Plan v1.3 | Issue | State | Open | CI job |
|---|---|---|---|---|
| 001 toolchain, offline checks | [#3](https://github.com/KrasForge/Oikos/issues/3) | **proven** on Linux and macOS |  | `check` jobs, `make check on macOS` |
| 002 Compose bridge | [#87](https://github.com/KrasForge/Oikos/issues/87) | in review | the server that runs today still uses `clusters/netcup-compose` | `compose` |
| 003 Renovate, admission | [#4](https://github.com/KrasForge/Oikos/issues/4), [#5](https://github.com/KrasForge/Oikos/issues/5) | **proven** | Renovate must be enabled ([#97](https://github.com/KrasForge/Oikos/issues/97)) | `admission` |
| 004 Talos nodes | [#6](https://github.com/KrasForge/Oikos/issues/6) | **proven** on virtual machines with Secure Boot and TPM | real hardware | `talos` |
| 005 Cilium, default deny | [#7](https://github.com/KrasForge/Oikos/issues/7) | **proven** |  | `network` |
| 006 internal CA, Tailscale | [#8](https://github.com/KrasForge/Oikos/issues/8) | certificates **proven** | Tailscale needs credentials of the tailnet ([#97](https://github.com/KrasForge/Oikos/issues/97)) | `pki` |
| 007 Argo CD root | [#9](https://github.com/KrasForge/Oikos/issues/9) | **proven** for waves 0 and 1 | the full wave order on a real cluster | `gitops` |
| 008 External Secrets, SOPS | [#10](https://github.com/KrasForge/Oikos/issues/10) | **proven** against a real OpenBao | the owner's Age key ([#97](https://github.com/KrasForge/Oikos/issues/97)); OpenBao reachable from the cluster | `secrets` |
| 009 signatures, SBOM | [#11](https://github.com/KrasForge/Oikos/issues/11) | **proven**; images of Noesis, Metron, Laplace, Modulo and ops-mcp are published and signed | their digests here ([#85](https://github.com/KrasForge/Oikos/issues/85)) | `Admission of signed images`, `supply-trivy` |
| 010 sandboxes | [#12](https://github.com/KrasForge/Oikos/issues/12) | **proven** on Talos virtual machines | real hardware | `sandboxes`, `virtualization` |
| 011 Garage, CNPG, VolSync | [#13](https://github.com/KrasForge/Oikos/issues/13) | **proven**, encrypted at rest | failover below 10 s ([#88](https://github.com/KrasForge/Oikos/issues/88)); a target for the off-site copy ([#97](https://github.com/KrasForge/Oikos/issues/97)) | `storage` |
| 012 Authelia, Envoy, OPA | [#14](https://github.com/KrasForge/Oikos/issues/14) | **proven**, passkey login included | sign-in to Argo CD and Grafana; public certificate | `edge`, `test-edge` |
| 013 NATS, KEDA, Kubo | [#15](https://github.com/KrasForge/Oikos/issues/15), [#93](https://github.com/KrasForge/Oikos/issues/93) | **proven**; no stream for Praxis' dispatches, see [ADR 0001](architecture/0001-boundaries.md) |  | `messaging` |
| 014 Praxis | [#16](https://github.com/KrasForge/Oikos/issues/16) | **proven** | trigger endpoint for NATS events | `app-praxis` |
| 015 Noesis | [#17](https://github.com/KrasForge/Oikos/issues/17) | **proven** | Metron's tables ([#86](https://github.com/KrasForge/Oikos/issues/86)) | `app-noesis` |
| 016 Metron | [#18](https://github.com/KrasForge/Oikos/issues/18) | orchestrator, sensors, circuits, S3 copy, events, signed receipts and MCP **proven** | a Praxis host that runs Metron's waves | `app-metron`, `network` |
| 017 Techne | [#19](https://github.com/KrasForge/Oikos/issues/19) | **proven** |  | `app-techne` |
| 018 Chora | [#20](https://github.com/KrasForge/Oikos/issues/20) | **proven** with the real server | a run in the production cluster | `app-chora`, `network` |
| 018 Morphe | [#21](https://github.com/KrasForge/Oikos/issues/21) | manifests with the published image; tested with a stand-in, because the image is private | a test with the real image ([#95](https://github.com/KrasForge/Oikos/issues/95)) | `network`, `app-techne` |
| 019 Logos | [#21](https://github.com/KrasForge/Oikos/issues/21) | manifests with the published image; network rules **proven** by Z3 | a test with the real image ([#95](https://github.com/KrasForge/Oikos/issues/95)) | `edge-proof`, `network` |
| 019 audit-core | [#84](https://github.com/KrasForge/Oikos/issues/84) | in review | the first published image | `edge-proof`, `network` |
| 020 Laplace | [#22](https://github.com/KrasForge/Oikos/issues/22) | **proven** | nightly fault schedules ([#94](https://github.com/KrasForge/Oikos/issues/94)) | `app-laplace` |
| 021 Modulo | [#23](https://github.com/KrasForge/Oikos/issues/23) | **proven** with stub images | the real images; Kata plugins; rollback within 60 s ([#89](https://github.com/KrasForge/Oikos/issues/89)) | `modulo` |
| 022 public garden | [#91](https://github.com/KrasForge/Oikos/issues/91) | in review | Modulo's compiler; a DNS name | `garden`, `edge-proof`, `network` |
| 023 observability | [#25](https://github.com/KrasForge/Oikos/issues/25) | proven for Modulo, Praxis, Techne and Noesis | Chora and Morphe; below 2.5 GiB ([#90](https://github.com/KrasForge/Oikos/issues/90)) | `observability`, `app-tracing` |
| 024 restore proof | [#26](https://github.com/KrasForge/Oikos/issues/26) | **proven**: Metron with its real image, the others with sample data | alerts in the reviewer inbox ([#92](https://github.com/KrasForge/Oikos/issues/92)); Chora's volume | `restore` |
| 025 ops-mcp | [#24](https://github.com/KrasForge/Oikos/issues/24) | **proven** |  | `opsmcp` |
| 025 formal policy proof, k6, ZAP | [#27](https://github.com/KrasForge/Oikos/issues/27) | **proven** for the backend canary | a finding in the frontend turns the sync red but does not stop it; required checks on `main` ([#96](https://github.com/KrasForge/Oikos/issues/96)) | `edge-proof`, `slo`, `dast` |
