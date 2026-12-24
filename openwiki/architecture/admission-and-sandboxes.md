---
type: architecture
title: "Admission rules and sandboxes"
description: "What Kyverno refuses and how to fix it, how images are signed, and the three ways untrusted code is contained."
tags: [architecture, security, kyverno, sandbox]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:02:07.785Z
sources:
  - id: openwiki-source-7af571000b364f89bdb1ce14
    resource: repo://.github/workflows/publish-image.yml
  - id: openwiki-source-6c88733a0f0ddbcde39d07d0
    resource: repo://infrastructure/10-security-policy/runtime-and-secrets.yaml
  - id: openwiki-source-8bbbc7e62c50464f050ff144
    resource: repo://policies/kyverno/policies/enforce-rwo-single-writer.yaml
  - id: openwiki-source-1d00ef9ca990c49813473278
    resource: repo://policies/kyverno/policies/require-user-namespaces.yaml
  - id: openwiki-source-9f9b8cda6bd842d4f05359a4
    resource: repo://policies/kyverno/policies/verify-images.yaml
generated: { by: "claude-code", at: "2026-12-24T00:02:07.785Z" }
---

# Admission rules and sandboxes

## What Kyverno refuses

All rules deny, and refuse as well when Kyverno itself fails. They are in `policies/kyverno/policies`.

| Policy | Refuses | Do this |
|---|---|---|
| `require-image-digest` | An image with a tag only | Pin it with `@sha256:` |
| `restrict-image-registries` | Images from elsewhere than `ghcr.io/krasforge/`, CloudNativePG and VolSync | Publish it there, or review and add the operator |
| `verify-images` | Suite images without our signature and signed SBOM | Publish with Oikos' workflow from `main` |
| `disallow-privileged` | Privileged containers, privilege escalation, host network, PID and IPC | Set `allowPrivilegeEscalation: false` |
| `require-user-namespaces` | A Bubblewrap pod in the host's user namespace | Set `hostUsers: false` |
| `enforce-rwo-single-writer` | A second replica, or a rolling update, of a workload labelled `oikos.io/single-writer` | One replica, strategy `Recreate` |
| `confine-dr-verify` | Writes of the restore job outside its own namespace | Nothing; this is intended |

## Signed images

There is no signing key. The identity is the workflow `.github/workflows/publish-image.yml` on Oikos' branch `main`, which
other repositories call. The certificate names that file and not its caller, so the conditions in its `publish`
job are part of the trust. Renaming the file changes the identity: see [Key rotation](../operations/key-rotation.md).

## Three sandboxes

| Tier | For | How |
|---|---|---|
| User namespace | Techne workers and Logos, which run commands in Bubblewrap | `hostUsers: false` and the seccomp profile `oikos-bwrap.json` |
| Micro-VM | Third-party Modulo plugins | `runtimeClassName: kata-clh`, Cloud Hypervisor |
| KVM device | Laplace | QEMU in an unprivileged pod with `devices.kubevirt.io/kvm` |

KubeVirt is installed only for its device plugin. CI proves all three on Talos virtual machines (`sandboxes.sh`,
`virtualization.sh`); real hardware is untested. The server tiers use the same seccomp profile, and a unit test
compares the two copies.
