#!/usr/bin/env python3
"""Proves that the edge policy (OPA) and the network policies (Cilium) cannot be bypassed.

    python3 proofs/prove.py            # prove the repository's policies
    python3 proofs/prove.py --root DIR # or another checkout

The policies are read from their real files, turned into Z3 formulas (rego.py, network.py) and
compared with the statements below, which are written down here a second time and on purpose:
whoever opens a path has to change both. For each statement Z3 looks for a request or a connection
that violates it; "proven" means none exists. The output names the SHA-256 of every file the
result is about.

What is assumed, not proven: OPA's io.jwt.decode_verify, Envoy, Envoy Gateway and Cilium do what they
document, and request paths have at most eight segments.
"""
import argparse
import hashlib
import json
import pathlib
import sys

import yaml
import z3

import network
import rego

# --- The statements about the edge -------------------------------------------------------------

# SecurityConfig.PUBLIC_ROUTES in Modulo, without its actuator and API documentation.
PUBLIC = [("api", "health"), ("api", "simple-health"), ("api", "s"), ("api", "plugin-state", "callback"), ("api", "public"), ("api", "taxii2"), ("ws",)]
# Controllers with @PreAuthorize("hasRole('ADMIN')") there, and paths reserved for administration.
ADMIN = [("api", "plugins"), ("api", "marketplace", "trust", "publishers"), ("api", "security"), ("api", "admin"), ("api", "actuator")]
SHARED = [("api", "plugins", "submissions"), ("api", "plugins", "calendar-task-manager")]
READING = ("GET", "HEAD")
GATE = "client-modulo-load-test"  # The release gate signs in as itself and counts as an editor.


def edge_statements(r, allow):
    def under(prefixes):
        return z3.Or(*[r.starts_with(*p) for p in prefixes])

    def granted(role):
        holds = z3.Or(r.role(role), r.role(GATE)) if role == "editor" else r.role(role)
        return z3.And(r.genuine, r.expires, holds)

    preflight = z3.And(r.method == "OPTIONS", r.header("origin")[0], r.header("access-control-request-method")[0])
    needs_token = z3.Not(z3.Or(under(PUBLIC), preflight))
    odd = z3.Union(*[z3.Re(c) for c in (";", "\\", "\n", "\r", "\0")])
    anything = z3.Star(z3.AllChar(z3.ReSort(z3.StringSort())))
    ambiguous = z3.Or(*[z3.And(i < r.length, z3.Or(s == ".", s == "..", z3.And(s == "", i < r.length - 1), z3.InRe(s, z3.Concat(anything, odd, anything))))
                        for i, s in enumerate(r.path)])
    admin_only = z3.And(under(ADMIN), z3.Not(under(SHARED)))
    writing = z3.And(*[r.method != m for m in READING])
    plugin_role = z3.And(z3.Or(granted("plugin-developer"), granted("plugin-reviewer")), r.starts_with("api", "plugins", "submissions"))
    roles = [granted(name) for name in ("admin", "editor", "viewer", "plugin-developer", "plugin-reviewer")]
    # (name, condition under which it would be violated)
    never = [
        ("no request passes without a genuine token, except to public routes", z3.And(allow, needs_token, z3.Not(z3.And(r.genuine, r.expires)))),
        ("a genuine token passes only with a role in Modulo", z3.And(allow, needs_token, z3.Not(z3.Or(*roles)))),
        ("administration needs the admin role", z3.And(allow, needs_token, admin_only, z3.Not(granted("admin")))),
        ("public routes and administration do not overlap", z3.And(under(PUBLIC), admin_only)),
        ("viewers cannot write", z3.And(allow, needs_token, writing, z3.Not(z3.Or(granted("admin"), granted("editor"), plugin_role)))),
        ("no path passes that Tomcat could read differently", z3.And(allow, ambiguous)),
    ]

    def only_role(name):
        return z3.And(r.genuine, r.expires, r.role(name), *[z3.Not(says) for other, says in r.says.items() if other != name])

    # A policy that refuses everything would satisfy all of the above.
    possible = [
        ("an admin can administer", z3.And(allow, needs_token, admin_only, only_role("admin"))),
        ("the release gate can write", z3.And(allow, needs_token, r.method == "POST", only_role(GATE))),
        ("an editor can write", z3.And(allow, needs_token, r.method == "POST", only_role("editor"))),
        ("a viewer can read", z3.And(allow, needs_token, only_role("viewer"))),
        ("a share link works without a token", z3.And(allow, r.starts_with("api", "s"), r.method == "GET", z3.Not(r.genuine))),
    ]
    return never, possible


# --- The statements about the network ----------------------------------------------------------

# Who may open a connection to a pod of the application, on any port (plan, section 3.2).
MAY_CONNECT = {
    "modulo": {"modulo", "envoy-gateway-system", "observability", "cnpg-system", "release-gates"},
    "praxis": {"praxis", "techne", "modulo", "tailscale", "keda", "observability"},  # the last two read /metrics
    "noesis": {"noesis", "praxis", "techne", "modulo", "tailscale", "observability"},
    "metron": {"metron", "techne"},
    "techne": {"praxis"},
    "laplace": {"techne", "praxis", "tailscale"},
    "logos": {"praxis", "techne", "modulo"},
    "audit-core": {"techne", "modulo"},
    "garden": {"envoy-gateway-system"},
}
# Who may reach Modulo's web port: only through the gateway, where OPA decides; the release gate
# calls the canary directly and Modulo checks its token like any other.
MODULO_WEB = {"modulo", "envoy-gateway-system", "release-gates"}
# Who may use Noesis without TLS (port 8000): metrics and the tailnet proxy (OIKOS-204 closed Modulo's exception).
NOESIS_PLAIN = {"noesis", "observability", "tailscale"}
# Applications that may open connections to the internet, and to which ports.
INTERNET = {"modulo": {80, 443}, "noesis": {80, 443}, "metron": {80, 443}}
TECHNE_INTERNET = "generativelanguage.googleapis.com"


def network_statements(f, open_):
    source, destination = f.source, f.destination
    world = z3.And(z3.Not(source.is_pod), source.entity == "world")
    to_world = z3.And(z3.Not(destination.is_pod), destination.entity == "world")

    def pod(endpoint, namespaces):
        return z3.And(endpoint.is_pod, z3.Or(*[endpoint.namespace == n for n in sorted(namespaces)]))

    never = [
        ("nothing outside the cluster connects to an application", z3.And(open_, world, pod(destination, MAY_CONNECT))),
        ("Modulo's API is reached only through the gateway", z3.And(open_, pod(destination, {"modulo"}), f.port == 8080, z3.Not(pod(source, MODULO_WEB)))),
        ("Noesis without TLS is reached only as listed", z3.And(open_, pod(destination, {"noesis"}), f.port == 8000, z3.Not(pod(source, NOESIS_PLAIN)))),
        ("monitoring reaches only Noesis' plain port", z3.And(open_, pod(destination, {"noesis"}), pod(source, {"observability"}), f.port != 8000)),
        ("Techne reaches nothing of Metron but MCP", z3.And(open_, pod(destination, {"metron"}), pod(source, {"techne"}), f.port != 8150)),
        ("Logos answers on nothing but MCP", z3.And(open_, pod(destination, {"logos"}), f.port != 8300)),
        ("Logos opens no connection, not even inside the cluster", z3.And(open_, pod(source, {"logos"}))),
        ("audit-core answers on nothing but MCP", z3.And(open_, pod(destination, {"audit-core"}), f.port != 8350, f.port != 8600)),
        ("audit-core opens no connection, not even inside the cluster", z3.And(open_, pod(source, {"audit-core"}))),
        ("the public garden answers on nothing but its web port", z3.And(open_, pod(destination, {"garden"}), f.port != 8080)),
        ("the public garden opens no connection, not even inside the cluster", z3.And(open_, pod(source, {"garden"}))),
    ]
    for app, peers in MAY_CONNECT.items():
        never.append((f"only {', '.join(sorted(peers))} connect to {app}", z3.And(open_, pod(destination, {app}), z3.Not(pod(source, peers)))))
        allowed = z3.Or(*[f.port == p for p in sorted(INTERNET.get(app, ()))], z3.And(app == "techne", f.port == 443, destination.dns_name == TECHNE_INTERNET))
        never.append((f"{app} reaches the internet only as listed", z3.And(open_, pod(source, {app}), to_world, z3.Not(allowed))))
    possible = [
        ("the gateway reaches Modulo", z3.And(open_, pod(source, {"envoy-gateway-system"}), pod(destination, {"modulo"}), f.port == 8080)),
        ("the gateway reaches the public garden", z3.And(open_, pod(source, {"envoy-gateway-system"}), pod(destination, {"garden"}), f.port == 8080)),
        ("Modulo reads the alerts", z3.And(open_, pod(source, {"modulo"}), pod(destination, {"observability"}), f.port == 9093)),
        ("Modulo reaches Noesis over mTLS", z3.And(open_, pod(source, {"modulo"}), pod(destination, {"noesis"}), f.port == 8443)),
        ("Techne reaches Praxis", z3.And(open_, pod(source, {"techne"}), pod(destination, {"praxis"}))),
        ("Techne reaches Metron over MCP", z3.And(open_, pod(source, {"techne"}), pod(destination, {"metron"}), f.port == 8150)),
        *[(f"{who} reaches Logos", z3.And(open_, pod(source, {who}), pod(destination, {"logos"}), f.port == 8300)) for who in ("praxis", "techne", "modulo")],
        *[(f"{who} reaches audit-core", z3.And(open_, pod(source, {who}), pod(destination, {"audit-core"}), f.port == 8350)) for who in ("techne", "modulo")],
        *[(f"{who} reaches basanos-mcp", z3.And(open_, pod(source, {who}), pod(destination, {"audit-core"}), f.port == 8600)) for who in ("techne", "modulo")],
        ("Techne reaches its model provider", z3.And(open_, pod(source, {"techne"}), to_world)),
    ]
    return never, possible


# --- Reading the repository --------------------------------------------------------------------

class Sources:
    def __init__(self, root):
        self.root, self.hashes = root, {}

    def read(self, path):
        data = path.read_bytes()
        self.hashes[str(path.relative_to(self.root))] = hashlib.sha256(data).hexdigest()
        return data.decode()

    def objects(self, path):
        return [o for o in yaml.safe_load_all(self.read(path)) if isinstance(o, dict) and "kind" in o]


def problem_list(root, sources):
    """The parts that are plain facts about the manifests: the policy is asked, for every way in."""
    objects = sources.objects(root / "apps/modulo/modulo.yaml")
    named = {(o["kind"], o["metadata"]["name"]): o for o in objects}
    backend = {name for (kind, name), o in named.items() if kind == "Service" and (o["spec"].get("selector") or {}).get("app") == "modulo-backend"}
    guarded = {t["name"] for (kind, _), o in named.items() if kind == "SecurityPolicy"
               and o["spec"].get("extAuth", {}).get("failOpen") is False
               and [b["name"] for b in o["spec"]["extAuth"]["grpc"]["backendRefs"]] == ["opa-ext-authz"]
               for t in o["spec"]["targetRefs"] if t["kind"] == "HTTPRoute" and "sectionName" not in t}
    problems = []
    for (kind, name), o in named.items():
        if kind == "HTTPRoute" and backend & {b["name"] for rule in o["spec"]["rules"] for b in rule.get("backendRefs", [])} and name not in guarded:
            problems.append(f"route {name} reaches the backend without asking OPA")
        if kind in ("GRPCRoute", "TCPRoute", "TLSRoute", "Ingress") or (kind == "Service" and o["spec"].get("type", "ClusterIP") != "ClusterIP"):
            problems.append(f"{kind} {name} is a way in that this proof does not cover")
    if "backend" in backend:
        problems.append("the frontend's nginx can forward requests to the backend behind OPA's back")
    env = {e["name"]: e.get("value") for e in named["Rollout", "modulo-backend"]["spec"]["template"]["spec"]["containers"][0]["env"]}
    return problems, {"issuer": env["MODULO_SECURITY_OIDC_ISSUER_URI"], "jwks_url": env["MODULO_SECURITY_OIDC_JWK_SET_URI"], "audience": "modulo-api"}


def check(statements, assumptions):
    never, possible = statements
    results = []
    for name, violation in never:
        solver = z3.Solver()
        solver.set("timeout", 120_000)
        solver.add(*assumptions, violation)
        answer = solver.check()
        counterexample = None if answer == z3.unsat else str(solver.model()) if answer == z3.sat else "undecided"
        results.append((name, answer == z3.unsat, counterexample))
    for name, condition in possible:
        solver = z3.Solver()
        solver.set("timeout", 120_000)
        solver.add(*assumptions, condition)
        results.append((name, solver.check() == z3.sat, "the policy does not allow it"))
    return results


def closes_only(policy):
    """True for a policy that closes both ways and has no rule that admits something."""
    spec = policy.get("spec", {})
    return (
        "specs" not in policy
        and set(spec) == {"endpointSelector", "enableDefaultDeny", "ingress", "egress"}
        and spec["enableDefaultDeny"] == {"ingress": True, "egress": True}
        and not any(spec["ingress"] + spec["egress"])
    )


def stray_policies(root):
    """Policies outside policies/cilium that could open a connection of an application. A policy
    only adds rights to pods of its own namespace, so those of other namespaces cannot."""
    stray = []
    for path in sorted(p for area in ("apps", "clusters/prod", "infrastructure") for p in (root / area).rglob("*.yaml")):
        text = path.read_text()
        if "NetworkPolicy" not in text or "templates" in path.parts:  # the plugin chart, see README.md
            continue
        for o in yaml.safe_load_all(text):
            kind = o.get("kind", "") if isinstance(o, dict) else ""
            if not kind.endswith("NetworkPolicy"):
                continue
            namespace = o["metadata"].get("namespace")
            if kind == "CiliumClusterwideNetworkPolicy" and closes_only(o):
                continue
            if namespace is None or namespace in MAY_CONNECT:  # without one it applies to the whole cluster
                stray.append(f"{kind} {o['metadata']['name']} in {path.relative_to(root)}")
    return stray


def prove(root):
    sources = Sources(root)
    problems, trust = problem_list(root, sources)
    results = [("every way to Modulo's backend asks OPA", not problems, "; ".join(problems))]

    policy = root / "policies/opa/modulo-edge"
    shipped = {name for g in yaml.safe_load(sources.read(policy / "kustomization.yaml"))["configMapGenerator"] for name in g["files"]}
    for name in sorted(shipped):
        sources.read(policy / name)
    unknown = {p.name for p in policy.glob("*.rego") if not p.name.endswith("_test.rego")} - shipped
    results.append(("OPA gets every file of the policy", not unknown, str(unknown)))
    config = yaml.safe_load((policy / "config.yaml").read_text())
    results.append(("Envoy gets the decision that is proven here", config["plugins"]["envoy_ext_authz_grpc"]["path"] == "envoy/authz/decision", "other path"))
    request = rego.Request()
    try:
        allow = rego.Interpreter(rego.residual(policy, "data.envoy.authz.decision.allowed = true"), request, trust).allowed()
        results += check(edge_statements(request, allow), [request.wellformed])
    except rego.Unsupported as reason:
        results.append(("the edge policy can be modelled", False, str(reason)))

    policies, flow = [], network.Flow()
    for path in sorted((root / "policies/cilium").rglob("*.yaml")):
        policies += [o for o in sources.objects(path) if o["kind"].startswith("Cilium")]
    elsewhere = stray_policies(root)
    results.append(("every network policy for an application lives in policies/cilium", not elsewhere, ", ".join(elsewhere)))
    try:
        results += check(network_statements(flow, network.reachable(policies, flow)), [flow.wellformed])
    except network.Unsupported as reason:
        results.append(("the network policies can be modelled", False, str(reason)))
    return results, sources.hashes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    parser.add_argument("--certificate", type=pathlib.Path, help="write the result and the file hashes as JSON")
    options = parser.parse_args()
    results, hashes = prove(options.root)
    for name, holds, why in results:
        print(f"proven  {name}" if holds else f"FAILED  {name}\n        {why}")
    for path, digest in sorted(hashes.items()):
        print(f"{digest}  {path}")
    if options.certificate:
        options.certificate.write_text(json.dumps({"z3": z3.get_version_string(), "files": hashes, "statements": {n: h for n, h, _ in results}}, indent=2) + "\n")
    sys.exit(not all(holds for _, holds, _ in results))


if __name__ == "__main__":
    main()
