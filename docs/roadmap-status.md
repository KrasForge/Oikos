# Roadmap status (2026-12-22)

Tracked in the [milestones](https://github.com/KrasForge/Oikos/milestones), against the platform
roadmap v1.2. **There is no production cluster.** "Proven" means: the acceptance criteria hold in
automated tests on GitHub's machines, with the pinned versions and the settings in this
repository. The last column names the CI job.

| Issue | State | Open | CI job |
|---|---|---|---|
| [001](https://github.com/KrasForge/Oikos/issues/3) layout, toolchain, ADRs | **proven** on Linux and macOS |  | `check` jobs, `make check on macOS` |
| [002](https://github.com/KrasForge/Oikos/issues/4) policy CI, sabotage tests | **proven** |  | `test-policy`, `admission` |
| [003](https://github.com/KrasForge/Oikos/issues/5) Renovate, cluster tests | **proven** | Renovate must be enabled for the repository | `admission` |
| [004](https://github.com/KrasForge/Oikos/issues/6) Talos nodes | **proven** on virtual machines with Secure Boot and TPM | real hardware | `talos` |
| [005](https://github.com/KrasForge/Oikos/issues/7) Cilium, default deny | **proven** |  | `network` |
| [006](https://github.com/KrasForge/Oikos/issues/8) cert-manager, trust-manager, Tailscale | certificates **proven** | Tailscale needs credentials of the tailnet | `pki` |
| [007](https://github.com/KrasForge/Oikos/issues/9) Argo CD root | **proven** for waves 0 and 1 | the full wave order on a real cluster | `gitops` |
| [008](https://github.com/KrasForge/Oikos/issues/10) External Secrets, SOPS | **proven** against a real OpenBao | the owner's Age key; OpenBao reachable from the cluster | `secrets` |
| [009](https://github.com/KrasForge/Oikos/issues/11) signatures, SBOM, Trivy | **proven** with a test identity | the first real publish from `main` | `Admission of signed images`, `supply-trivy` |
| [010](https://github.com/KrasForge/Oikos/issues/12) sandboxes | **proven** on Talos virtual machines | real hardware | `sandboxes`, `virtualization` |
| [011](https://github.com/KrasForge/Oikos/issues/13) Garage, CNPG, VolSync | **proven**, encrypted at rest | a target for the off-site copy | `storage` |
| [012](https://github.com/KrasForge/Oikos/issues/14) Authelia, Envoy, OPA | **proven**, passkey login included | sign-in to Argo CD and Grafana; public certificate | `edge`, `test-edge` |
| [013](https://github.com/KrasForge/Oikos/issues/15) NATS, KEDA, Kubo | **proven** |  | `messaging` |
| [014](https://github.com/KrasForge/Oikos/issues/16) Praxis | **proven** | trigger endpoint for NATS events | `app-praxis` |
| [015](https://github.com/KrasForge/Oikos/issues/17) Noesis | **proven** |  | `app-noesis` |
| [016](https://github.com/KrasForge/Oikos/issues/18) Metron | orchestrator, sensors, circuits, S3 copy, events, signed receipts and MCP **proven** | a Praxis host that runs Metron's waves; the first real image | `app-metron`, `network`, `Admission of signed images` |
| [017](https://github.com/KrasForge/Oikos/issues/19) Techne | **proven** |  | `app-techne` |
| [018](https://github.com/KrasForge/Oikos/issues/20) Chora | manifests; its network policy is tested with a stand-in | Chora's image, which its CI publishes from main; the golden digests from a run in a cluster; its entries in the configurations of Praxis and Techne | `network` |
| [019](https://github.com/KrasForge/Oikos/issues/21) Morphe | manifests of Morphe with its published image; Praxis asks it for verdicts and Techne's workers use its tools, tested with a stand-in because the image is private | a run of the real server in a cluster | `network`, `app-techne` |
| [019](https://github.com/KrasForge/Oikos/issues/21) Logos | manifests with the published image; network rules **proven** by Z3 | `[logos]` in `apps/praxis/host.toml`; a cluster test with the real image | `edge-proof`, `network` |
| [020](https://github.com/KrasForge/Oikos/issues/22) Laplace | **proven** | nightly fuzz and DST sweeps | `app-laplace` |
| [021](https://github.com/KrasForge/Oikos/issues/23) Modulo | **proven** with stub images | the real images; Kata plugins | `modulo` |
| [022](https://github.com/KrasForge/Oikos/issues/24) ops-mcp | **proven** | the image is not published yet | `opsmcp` |
| [023](https://github.com/KrasForge/Oikos/issues/25) observability | proven for Modulo, Praxis, Techne and Noesis | Chora and Morphe | `observability`, `app-tracing` |
| [024](https://github.com/KrasForge/Oikos/issues/26) restore proof | **proven**: Metron with its real image, the others with sample data | Chora's volume, whose layouts and evidence an operator can put there again | `restore` |
| [025](https://github.com/KrasForge/Oikos/issues/27) k6, ZAP, formal policy proof | **proven** for the backend canary | a finding in the frontend turns the sync red but does not stop it; required checks on `main` | `slo`, `dast`, `edge-proof` |
