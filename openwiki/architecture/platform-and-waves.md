---
type: architecture
title: "Cluster platform and sync waves"
description: "How Argo CD brings up the Talos cluster in ordered waves, which component is in which wave, and what stops the order."
tags: [architecture, argocd, kubernetes]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:02:07.785Z
sources:
  - id: openwiki-source-fcd06a44f93f83d6747a2eda
    resource: repo://clusters/prod/argocd-root/apps.yaml
  - id: openwiki-source-e51525d56727ccc8a32434a9
    resource: repo://clusters/prod/argocd-root/platform.yaml
generated: { by: "claude-code", at: "2026-12-24T00:02:07.785Z" }
---

# Cluster platform and sync waves

Talos Linux nodes are installed by OpenTofu (`clusters/prod/opentofu`). Argo CD then installs everything else from
this repository. `oikos-root` is an application that contains the other applications, Argo CD itself included.

## Waves

Wave numbers order the applications. Each folder under `infrastructure/` is one application, and has waves of its own inside.

| Folder or application | Brings |
|---|---|
| `00-networking-pki` | Cilium, cert-manager, trust-manager, Tailscale, external-dns |
| `10-security-policy` | External Secrets, Kyverno and its policies, Trivy, the Kata runtime class |
| `20-storage-databases` | Garage (S3), CloudNativePG, VolSync, TopoLVM and volume snapshots |
| `30-identity-gateway` | Envoy Gateway, OPA, Authelia, Argo Rollouts |
| `40-messaging-scaling` | NATS, KEDA, an IPFS node |
| `50-virtualization` | KubeVirt, for its KVM device plugin |
| `60-observability-dr` | VictoriaMetrics, VictoriaLogs, Tempo, Alloy, Grafana, k6, ops-mcp and the restore proof |
| `apps/`: Praxis, Noesis, Metron | Wave 10 |
| `apps/`: Techne, Morphe, Chora, Laplace, Logos | Wave 11 |
| `apps/`: Modulo | Wave 12 |

## How the order holds

- A wave starts when the one before is healthy. Argo CD does not judge the health of an `Application` by itself, so
  `platform.yaml` adds a check for it. Without that check all waves would start together.
- A component that stays unhealthy stops everything after it. Wrong Tailscale credentials stop the cluster after wave 0.
- Every application prunes and heals itself: a manual change disappears. To repair by hand, pause it first
  ([Break glass](../operations/break-glass.md)).
- Argo Rollouts changes the weights of Modulo's route during a canary, so Argo CD ignores exactly those weights.

## Changing something

Every chart has one pinned version, in the `applications.yaml` of its folder. `make validate-charts` renders all of them with our values and
`make validate-schemas` checks every kustomization. `tests/cluster/gitops.sh` proves the order and the healing with
a real Argo CD, for as much of the platform as a test cluster can run.
