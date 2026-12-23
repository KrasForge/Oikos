# Proof that the policies cannot be bypassed

`prove.py` reads the edge policy (`policies/opa/modulo-edge`), the network policies
(`policies/cilium`) and Modulo's manifests, turns them into Z3 formulas and searches for a request
or connection that violates one of the statements in `prove.py`. CI runs it for every change
(`tests/cluster/edge-proof.sh`) and logs the result with the SHA-256 of every file it covers.

- Changed a policy and the proof fails: the output shows a request that gets through. If that is
  what you want, change the statement in `prove.py` as well.
- `test_prove.py` breaks one rule at a time and expects the matching statement to fail. It also
  compares the model with OPA on several thousand requests.
- Assumed, not proven: OPA's token check, Envoy, Envoy Gateway and Cilium work as documented.
  Paths have at most eight segments. The NetworkPolicy of the plugin chart is not covered; it
  adds connections between a plugin, the backend and NATS.

Logos keeps the same statements and more in `models/oikos`, bound to the digests of these files, so
Praxis can ask whether they still hold. This copy stays: a change here needs no other repository.
