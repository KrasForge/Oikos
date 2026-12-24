# Oikos

Infrastructure for the KrasForge suite: [Modulo](https://github.com/KrasForge/Modulo),
[Noesis](https://github.com/KrasForge/Noesis), [Praxis](https://github.com/KrasForge/Praxis),
[Techne](https://github.com/KrasForge/Techne), [Metron](https://github.com/KrasForge/Metron) and
[Laplace](https://github.com/KrasForge/Laplace).

| | State |
|---|---|
| [`clusters/netcup-compose`](clusters/netcup-compose/README.md) | Docker Compose on one server. The live deployment, moved here from Modulo; the server itself has not been switched to this checkout yet. |
| [`clusters/pi-compose`](clusters/pi-compose/README.md) | The Raspberry Pi variant. |
| [`compose`](docs/runbooks/04-server-tiers.md) with `profiles` and `ops/oikosctl` | One server in three sizes: `nano`, `compact`, `expanded`. Tested, not deployed. |
| `clusters/prod`, `infrastructure`, `apps` | The Kubernetes platform: Talos, Cilium, Argo CD. **Proven in CI, never deployed.** Needs at least 16 cores and 64 GB of memory. |

Needs [mise](https://mise.jdx.dev), Python 3 with PyYAML, and Node.

```sh
mise install
make -j check    # no cluster needed
make test-edge   # Docker: Envoy and OPA against forged and valid tokens
make test-cluster-admission   # any script from tests/cluster/, in a throwaway cluster (4 GB)
```

- `policies/` admission (Kyverno), edge authorization (OPA), network (Cilium)
- `infrastructure/` platform in sync waves 0–6, one pinned chart per component
- `apps/` the applications, waves 10–12. Image digests are placeholders until their CI publishes signed images; admission refuses the placeholder.
- `hosts/personal/` Ansible for workstations and servers
- `docs/` [decisions](docs/architecture/0001-boundaries.md), [runbooks](docs/runbooks/01-cold-bootstrap.md), [roadmap status](docs/roadmap-status.md), [where every file came from](docs/migration/inventory.md)
- `legacy/` older files kept for reuse; nothing uses or tests them
