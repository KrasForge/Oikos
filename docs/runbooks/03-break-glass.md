# Break glass

For when Git, Argo CD or the identity provider is unavailable.

1. The kubeconfig from the encrypted OpenTofu state works without Authelia.
2. Argo CD undoes manual changes. Pause one application first:
   `kubectl -n argocd patch application NAME --type merge -p '{"spec":{"syncPolicy":{"automated":null}}}'`.
3. If Kyverno blocks the repair, add a `PolicyException` for that workload. Do not remove the policies.
4. Afterwards bring every manual change into Git and restore the sync policy.
   `argocd app diff` must be empty.

**Replacing a node.** Local volumes do not move. Restore them from backup on the new node, start
the application, and only then retire the old one.
