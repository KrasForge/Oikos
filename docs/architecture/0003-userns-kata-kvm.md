# ADR 0003: Three sandbox tiers

**Status:** accepted, not yet deployed

| Tier | For | How |
|---|---|---|
| User namespace | Techne workers running Bubblewrap | `hostUsers: false` and the seccomp profile `oikos/bwrap.json` |
| Micro-VM | Third-party Modulo plugins | `runtimeClassName: kata-clh` (Cloud Hypervisor) |
| Virtual machine | Laplace | KubeVirt on nodes labelled `oikos.io/kvm=true` |

Application pods are never privileged; Kyverno enforces it. The one exception is KubeVirt's
own launcher pod in the `laplace` namespace, named in `exception-virt-launcher.yaml`.

To prove on real hardware (OIKOS-010): `bwrap --unshare-all` inside the worker pod, a Kata pod
with its own kernel, and a Laplace guest booting under KubeVirt.
