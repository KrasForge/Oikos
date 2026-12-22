# ADR 0002: Internal PKI and network trust

**Status:** accepted, not yet deployed

An offline root signs a 90-day intermediate; cert-manager issues 72-hour leaf certificates and
trust-manager publishes the CA bundle to namespaces labelled `oikos.io/mesh=mtls`. Every
application namespace denies traffic both ways by default (`policies/cilium`) and lists its
few allowed flows. Admin and MCP services are reachable only over the tailnet.

Certificates are issued and mounted now, but no application serves TLS on them yet. Until
Praxis and Noesis do, the network policies are what separates the services, and traffic
inside the cluster is plain HTTP.

At the public edge the gateway verifies token signatures. A policy must never decode a token
itself: the OPA policy that came from Modulo did, without checking the signature, and would
have accepted a forged admin token. `tests/edge/e2e.sh` guards against that.
