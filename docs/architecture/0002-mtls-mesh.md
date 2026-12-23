# ADR 0002: Internal PKI and network trust

**Status:** accepted, not yet deployed

An offline root signs a 90-day intermediate; cert-manager issues 72-hour leaf certificates and
trust-manager publishes the CA bundle to namespaces labelled `oikos.io/mesh=mtls`. Every
application namespace denies traffic both ways by default (`policies/cilium`) and lists its
few allowed flows. Admin and MCP services are reachable only over the tailnet.

Praxis (8443), Noesis (8443), Metron's MCP servers (8150), Logos (8300), the Techne workers (8710)
and Laplace's MCP gateway (1236) require client certificates from this CA, and a bearer token as well. Plain HTTP remains for Noesis on
8000 (Modulo's brief, metrics); only the network policy protects it.

At the public edge OPA verifies the token's signature, issuer, audience and expiry against the
realm's keys. A policy must never use a token it has only decoded: the first version, from
Modulo, did, and would have accepted a forged admin token. `tests/edge/e2e.sh` guards against that.
