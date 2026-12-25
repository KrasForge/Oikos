---
type: runbook
title: "Break glass"
description: "How to get in and repair when Git, Argo CD, Kyverno or sign-in is down, in the cluster and on a single server."
tags: [operations, incident]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-e51525d56727ccc8a32434a9
    resource: repo://clusters/prod/argocd-root/platform.yaml
  - id: openwiki-source-9ff485eedd34787f74cd15ec
    resource: repo://compose/Caddyfile
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# Break glass

## The cluster

For when Git, Argo CD or the identity provider is unavailable.

1. The kubeconfig from the encrypted OpenTofu state works without Authelia.
2. Argo CD undoes manual changes. Pause one application first:
   `kubectl -n argocd patch application NAME --type merge -p '{"spec":{"syncPolicy":{"automated":null}}}'`.
3. If Kyverno blocks the repair, add a `PolicyException` for that workload. Do not remove the policies.
4. Afterwards bring every manual change into Git and restore the sync policy.
   `argocd app diff` must be empty.

## Replacing a node

Local volumes do not move. Restore them from backup on the new node, start
the application, and only then retire the old one.

## A server with `oikosctl`

Port 8444 opens Modulo without a public certificate or DNS, and only for the owner's certificate, which `oikosctl init` wrote to the
offline medium. Import it into the browser. The certificate of the restore drill is refused there with status 403.

**This door is independent of Authelia.** Once Caddy verifies the offline `CN=oikos-owner` X.509 client certificate, it bypasses Authelia forward-auth and authenticates requests directly to Modulo using the sealed break-glass API key, so break-glass login continues to work even when Authelia is stopped.

If the server restarted, run `oikosctl up`: the opened secrets were in memory and are gone.

## The netcup host

Password and passkey both lost: run Authelia's `init.sh` from a shell on the host
([its README](../../clusters/netcup-compose/README.md#sign-in)).
