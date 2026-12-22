# Plain Envoy with the edge policy

`envoy.yaml` is the smallest Envoy that asks OPA before every request, with the path
normalisation Envoy Gateway uses. `tests/edge/e2e.sh` runs it with `policies/opa/modulo-edge`
in Docker, which takes seconds. The cluster does not use this file: there Envoy Gateway
builds the filter from the SecurityPolicy in `apps/modulo`, proven by `tests/cluster/edge.sh`.
