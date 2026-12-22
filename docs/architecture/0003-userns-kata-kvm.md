# ADR 0003: Three sandbox tiers

**Status:** accepted, not yet deployed

| Tier | For | How |
|---|---|---|
| User namespace | Techne workers running Bubblewrap | `hostUsers: false` and the seccomp profile `oikos/bwrap.json` |
| Micro-VM | Third-party Modulo plugins | `runtimeClassName: kata-clh` (Cloud Hypervisor) |
| KVM device | Laplace | QEMU in an unprivileged pod with `devices.kubevirt.io/kvm` |

Application pods are never privileged; Kyverno enforces it.

To prove on real hardware (OIKOS-010): `bwrap --unshare-all` inside the worker pod, and a Kata pod
with its own kernel. Laplace is not a KubeVirt machine: KubeVirt cannot boot a kernel file directly or
offer its serial ports on TCP.
