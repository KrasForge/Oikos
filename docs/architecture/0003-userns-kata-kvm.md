# ADR 0003: Three sandbox tiers

**Status:** accepted, not yet deployed

| Tier | For | How |
|---|---|---|
| User namespace | Techne workers and Logos running Bubblewrap | `hostUsers: false` and the seccomp profile `profiles/oikos-bwrap.json` |
| Micro-VM | Third-party Modulo plugins | `runtimeClassName: kata-clh` (Cloud Hypervisor) |
| KVM device | Laplace | QEMU in an unprivileged pod with `devices.kubevirt.io/kvm` |

Application pods are never privileged; Kyverno enforces it.

Proven in CI: `bwrap --unshare-all` in an unprivileged worker pod, a Kata pod with its own kernel,
and both on Talos virtual machines. Real hardware is untested. Laplace is not a KubeVirt machine,
because KubeVirt cannot boot a kernel file directly or offer its serial ports on TCP; KubeVirt stays
for its KVM device plugin.
