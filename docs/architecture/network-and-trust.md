---
type: architecture
title: "Network, certificates and sign-in"
description: "The internal certificate authority, the closed-by-default network, and how the public edge decides about a request."
tags: [architecture, security, network, identity]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:01.567Z
sources:
  - id: openwiki-source-aed18cd4aa7b2f510b058119
    resource: repo://infrastructure/00-networking-pki/apps-closed.yaml
  - id: openwiki-source-915fba1466c3c889c24d2b5d
    resource: repo://infrastructure/00-networking-pki/pki.yaml
  - id: openwiki-source-6c88733a0f0ddbcde39d07d0
    resource: repo://infrastructure/10-security-policy/runtime-and-secrets.yaml
  - id: openwiki-source-d60992c26175d521e7b2ed7b
    resource: repo://policies/cilium/noesis/policy.yaml
  - id: openwiki-source-558728cfcad39b62f303e330
    resource: repo://policies/opa/modulo-edge/log_mask.rego
  - id: openwiki-source-2e9fb7fd22c3703ffaea59dc
    resource: repo://policies/opa/modulo-edge/policy.rego
generated: { by: "claude-code", at: "2026-12-24T00:06:01.567Z" }
---

# Network, certificates and sign-in

This page is about the cluster. The server tiers have the same names, ports and certificates, but other networks:
[Server tiers](../operations/server-tiers.md).

## Certificates between services

```mermaid
flowchart LR
  Root["Root CA, key offline"] --> Inter["Intermediate, 90 days"]
  Inter --> Leaf["Certificates of the services, 72 hours"]
  Inter --> Bundle["CA bundle in every namespace labelled oikos.io/mesh=mtls"]
```

cert-manager issues and renews; trust-manager publishes the bundle. Praxis, Noesis, Metron, Logos, Chora, Morphe, the
Techne workers and Laplace's MCP gateway ask for a client certificate **and** a bearer token.

Exceptions that only the network policy protects:

- Noesis on port 8000, plain HTTP, for Modulo's daily brief and for metrics. Modulo has no client certificate for it yet.
- Laplace's debugger on port 1235, which has no login at all.

## Closed from the start

`apps-closed` denies all traffic of every namespace labelled `oikos.io/tier: apps`. `policies/cilium/NAME` then opens the few
flows an application needs. The general rule must be there before the first application, because Cilium brings a
new policy into force with a delay, and a pod without a policy in force may connect anywhere.

Logos, Chora and Morphe can open no connection to the outside at all.

## The public edge

Envoy Gateway asks OPA about every request to Modulo's API (`policies/opa/modulo-edge/policy.rego`):

1. The path must be clean: no `;`, no dot segments, no empty segments. The backend could read such a path differently.
2. Public routes and browser preflights pass.
3. For everything else OPA verifies the token itself: signature against Authelia's keys, issuer, audience and expiry.
   No other header is a source of identity.
4. The groups in the token decide: `admin` may do all, `editor` all but the admin routes, `viewer` only read.

If Authelia does not answer, there are no keys and no token is accepted.

**Never use a token that was only decoded.** The first version of this policy did, and would have accepted a forged
admin token. `tests/edge/e2e.sh` guards against that, and `proofs/` proves that the rules cannot be bypassed.

OPA's decision log goes to the log store, so `log_mask.rego` removes headers, paths, queries and bodies from it.

## Sign-in

Authelia signs in one person under `/sso` on Modulo's address, in all environments, from one configuration template
(`infrastructure/30-identity-gateway/authelia/configuration.yml`). In the cluster Argo CD and Grafana use it too, and admit
only the groups `platform-admin` and `platform-viewer`. Only a token with the audience `modulo-api` opens Modulo's API.

`SIGN_IN_POLICY=passkey` makes Modulo ask for a passkey instead of the password alone. The server tiers set it; the other
environments do not.

## Secrets

OpenBao holds them, outside the cluster. External Secrets logs in with its service account, so the cluster keeps no
OpenBao credential, and copies each secret into the namespace that needs it.
