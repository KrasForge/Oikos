# Files

- [Admission rules and sandboxes](admission-and-sandboxes.md) - What Kyverno refuses and how to fix it, how images are signed, and the three ways untrusted code is contained.
- [The applications](applications.md) - What each application of the suite does, its port, where its state is, how it scales, and the constraint that explains its manifest.
- [Backups and restore proof](backups.md) - What the cluster backs up, how the weekly restore proves it, which keys are needed to read a backup, and what is not covered.
- [What belongs here, and decisions that differ from the plan](boundaries-and-decisions.md) - Which files belong in Oikos and which in the application repositories, and why the platform differs from its roadmap.
- [Network, certificates and sign-in](network-and-trust.md) - The internal certificate authority, the closed-by-default network, and how the public edge decides about a request.
- [Cluster platform and sync waves](platform-and-waves.md) - How Argo CD brings up the Talos cluster in ordered waves, which component is in which wave, and what stops the order.
