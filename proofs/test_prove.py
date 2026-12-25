"""Shows that the proof can fail, and that its model of the policy agrees with OPA itself."""
import itertools
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import yaml
import z3

import prove
import rego

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY = "policies/opa/modulo-edge/policy.rego"
MODULO = "policies/cilium/modulo/policy.yaml"
LOGOS = "policies/cilium/logos/policy.yaml"
AUDIT = "policies/cilium/audit-core/policy.yaml"
GARDEN = "policies/cilium/garden/policy.yaml"
APP = "apps/modulo/modulo.yaml"


class Sabotage(unittest.TestCase):
    """One broken rule per test: the statement about it must not be proven any more."""

    def broken(self, file, old, new, statement):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for part in ("apps/modulo", "policies/opa", "policies/cilium"):
                shutil.copytree(ROOT / part, root / part)
            text = (root / file).read_text()
            self.assertIn(old, text, "the sabotage no longer matches the file")
            (root / file).write_text(text.replace(old, new, 1))
            results, hashes = prove.prove(root)
            self.assertNotEqual(hashes.get(file), prove.prove(ROOT)[1].get(file))
            failed = [name for name, holds, _ in results if not holds]
            self.assertTrue(any(statement in name for name in failed), f"expected '{statement}' among {failed}")

    def test_editor_administers(self):
        self.broken(POLICY, '"editor" in granted\n\tnot admin_route', '"editor" in granted', "administration needs the admin role")

    def test_admin_prefix_removed(self):
        self.broken(POLICY, '\t["api", "security"],\n', "", "administration needs the admin role")

    def test_unverified_token(self):
        self.broken(POLICY, "\tvalid\n", "", "genuine token")

    def test_decoded_token(self):
        text = (ROOT / POLICY).read_text()
        start = text.index("\t[valid, _, payload] :=")
        end = text.index("}\n", text.index("is_number(payload.exp)"))
        self.broken(POLICY, text[start:end], "\t[_, payload, _] := io.jwt.decode(token)\n\tis_number(payload.exp)\n", "genuine token")

    def test_solvers_may_resolve_names(self):
        rule = "egress:\n  - toEndpoints:\n    - matchLabels:\n        k8s:io.kubernetes.pod.namespace: kube-system\n    toPorts:\n    - ports:\n      - port: '53'\n        protocol: ANY\n"
        self.broken(LOGOS, "egress: []\n", rule, "Logos opens no connection")
        self.broken(AUDIT, "egress: []\n", rule, "audit-core opens no connection")
        self.broken(GARDEN, "egress: []\n", rule, "the public garden opens no connection")

    def test_audit_core_unexpected_port(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for part in ("apps/modulo", "policies/opa", "policies/cilium"):
                shutil.copytree(ROOT / part, root / part)
            for rel in (AUDIT, "policies/cilium/techne/policy.yaml"):
                path = root / rel
                path.write_text(path.read_text().replace(
                    "      - port: '8600'\n        protocol: TCP\n",
                    "      - port: '8600'\n        protocol: TCP\n      - port: '8351'\n        protocol: TCP\n",
                    1,
                ))
            results, _ = prove.prove(root)
            failed = [name for name, holds, _ in results if not holds]
            self.assertTrue(any("audit-core answers on nothing but MCP" in name for name in failed), failed)

    # The callers' own policies would still close what Logos alone opened to them; the internet has none.
    def test_logos_from_the_internet(self):
        for statement in ("connect to logos", "Logos answers on nothing but MCP", "nothing outside the cluster"):
            self.broken(LOGOS, "  ingress:\n", "  ingress:\n  - fromEntities:\n    - world\n", statement)

    def test_audience_not_checked(self):
        self.broken(POLICY, '\t\t"aud": data.edge.audience,\n', "", "genuine token")

    def test_keys_from_elsewhere(self):
        self.broken("policies/opa/modulo-edge/data.json", "http://authelia.authelia.svc:8080", "http://authelia.example", "genuine token")

    def test_token_without_expiry(self):
        self.broken(POLICY, "is_number(payload.exp)", "true", "genuine token")

    def test_identity_from_a_header(self):
        self.broken(POLICY, 'roles contains role if some role in claims.groups',
                    'roles contains role if some role in claims.groups\n\nroles contains "admin" if http_request.headers["x-role"] == "admin"', "genuine token")

    def test_identity_from_metadata(self):
        self.broken(POLICY, 'roles contains role if some role in claims.groups',
                    'roles contains role if some role in input.attributes.metadataContext.filterMetadata.jwt.roles', "can be modelled")

    def test_any_client_is_an_editor(self):
        self.broken(POLICY, "claims.client_id == data.edge.release_gate", 'claims.client_id == "modulo-frontend"', "with a role in Modulo")

    def test_new_public_route(self):
        self.broken(POLICY, '\t["ws"],\n', '\t["ws"],\n\t["api", "notes"],\n', "genuine token")

    def test_viewer_writes(self):
        self.broken(POLICY, 'method in {"GET", "HEAD"}', 'method in {"GET", "HEAD", "POST"}', "viewers cannot write")

    def test_ambiguous_paths(self):
        self.broken(POLICY, "|^\\.{1,2}$", "", "Tomcat")

    def test_allow_by_default(self):
        self.broken(POLICY, "default allow := false", "default allow := true", "genuine token")

    def test_deny_everything(self):
        self.broken(POLICY, '"admin" in granted', '"nobody" in granted', "an admin can administer")

    def test_route_without_policy(self):
        self.broken(APP, "failOpen: false", "failOpen: true", "asks OPA")

    def test_way_around_through_nginx(self):
        self.broken(APP, "  name: backend\n  namespace: modulo\nspec:\n", "  name: backend\n  namespace: modulo\nspec:\n  selector:\n    app: modulo-backend\n", "asks OPA")

    def test_other_namespace_reaches_modulo(self):
        self.broken(MODULO, "k8s:io.kubernetes.pod.namespace: envoy-gateway-system", "k8s:io.kubernetes.pod.namespace: default", "only through the gateway")

    def test_world_reaches_modulo(self):
        self.broken(MODULO, "  ingress:\n", "  ingress:\n  - fromEntities:\n    - world\n", "nothing outside the cluster")

    def test_no_default_deny(self):
        self.broken(MODULO, "    ingress: true\n", "    ingress: false\n", "nothing outside the cluster")

    def test_policy_for_some_pods_only(self):
        self.broken(MODULO, "endpointSelector: {}", "endpointSelector:\n    matchLabels:\n      app: modulo-backend", "connect to modulo")

    def test_techne_reaches_the_internet(self):
        self.broken("policies/cilium/techne/policy.yaml", "matchName: generativelanguage.googleapis.com", "matchName: example.com", "techne reaches the internet")

    def test_noesis_without_tls(self):
        # Opening it for Praxis or Techne would not do: their own egress rules still refuse 8000.
        self.broken("policies/cilium/noesis/policy.yaml", "pod.namespace: tailscale", "pod.namespace: garage", "Noesis without TLS")

    def test_modulo_noesis_plain_http_refused(self):
        self.assertNotIn("modulo", prove.NOESIS_PLAIN)
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for part in ("apps/modulo", "policies/opa", "policies/cilium"):
                shutil.copytree(ROOT / part, root / part)
            noesis_pol = root / "policies/cilium/noesis/policy.yaml"
            modulo_pol = root / "policies/cilium/modulo/policy.yaml"
            noesis_pol.write_text(noesis_pol.read_text().replace(
                "        k8s:io.kubernetes.pod.namespace: observability\n",
                "        k8s:io.kubernetes.pod.namespace: modulo\n    - matchLabels:\n        k8s:io.kubernetes.pod.namespace: observability\n",
                1,
            ))
            modulo_pol.write_text(modulo_pol.read_text().replace(
                "      - port: '8443'\n        protocol: TCP\n",
                "      - port: '8000'\n        protocol: TCP\n      - port: '8443'\n        protocol: TCP\n",
                2,
            ))
            results, _ = prove.prove(root)
            failed = [name for name, holds, _ in results if not holds]
            self.assertTrue(any("Noesis without TLS" in name for name in failed), f"expected 'Noesis without TLS' among {failed}")

    def test_metron_closed_to_techne(self):
        self.broken("policies/cilium/metron/policy.yaml", "port: '8150'", "port: '8151'", "Techne reaches Metron over MCP")

    def test_policies_in_other_places(self):
        def stray(kind, namespace):
            with tempfile.TemporaryDirectory() as directory:
                folder = pathlib.Path(directory) / "infrastructure/x"
                folder.mkdir(parents=True)
                (folder / "policy.yaml").write_text(json.dumps({"kind": kind, "metadata": {"name": "p", **({"namespace": namespace} if namespace else {})}}))
                return prove.stray_policies(pathlib.Path(directory))
        for kind in ("CiliumNetworkPolicy", "NetworkPolicy"):
            self.assertTrue(stray(kind, "modulo"), kind)
            self.assertFalse(stray(kind, "ops-mcp"), kind)
        self.assertTrue(stray("CiliumClusterwideNetworkPolicy", None))
        self.assertEqual(prove.stray_policies(ROOT), [])

    def test_a_cluster_policy_may_only_close(self):
        closed = {"spec": {"endpointSelector": {}, "enableDefaultDeny": {"ingress": True, "egress": True}, "ingress": [{}], "egress": [{}]}}
        self.assertTrue(prove.closes_only(closed))
        for change in ({"egress": [{}, {"toEntities": ["world"]}]}, {"ingress": [{"fromEntities": ["all"]}]}, {"nodeSelector": {}}):
            self.assertFalse(prove.closes_only({"spec": closed["spec"] | change}), change)
        self.assertFalse(prove.closes_only({"specs": [closed["spec"]], "spec": {"egress": [{"toEntities": ["all"]}]}}))

    def test_every_application_is_closed_from_the_start(self):
        rule = yaml.safe_load((ROOT / "infrastructure/00-networking-pki/apps-closed.yaml").read_text())
        self.assertEqual(rule["spec"]["endpointSelector"], {"matchLabels": {"k8s:io.cilium.k8s.namespace.labels.oikos.io/tier": "apps"}})
        self.assertEqual(rule["spec"]["enableDefaultDeny"], {"ingress": True, "egress": True})
        for folder in sorted((ROOT / "policies/cilium").iterdir()):
            objects = yaml.safe_load_all((ROOT / f"apps/{folder.name}/{folder.name}.yaml").read_text())
            labels = [o["metadata"].get("labels", {}) for o in objects if o and o["kind"] == "Namespace" and o["metadata"]["name"] == folder.name]
            self.assertEqual([found.get("oikos.io/tier") for found in labels], ["apps"], folder.name)

    def test_unknown_policy_field(self):
        self.broken(MODULO, "  ingress:\n", "  ingressDeny: []\n  ingress:\n", "can be modelled")


class Agreement(unittest.TestCase):
    """The model must answer like OPA: a wrong translation could prove anything."""

    paths = ["/api/me", "/api/notes/7", "/api/plugins", "/api/plugins/install", "/api/plugins/submissions/3", "/api/plugins/calendar-task-manager",
             "/api/marketplace/trust", "/api/marketplace/trust/publishers/1", "/api/security/testing", "/api/admin", "/api/actuator", "/api/health", "/api/s/x",
             "/api/public/", "/api/taxii2", "/api/plugin-state/callback/a/b", "/api/plugin-state/grants", "/ws/info", "/wsx", "/", "/api", "/api/", "/api//plugins",
             "/api/./plugins", "/api/s/../plugins", "/api/s/..x", "/api/plugins;a=b", "/api/health\\x", "/api/a\nb"]
    methods = ["GET", "HEAD", "POST", "OPTIONS"]
    tokens = [None, *[{"valid": v, "exp": e, "roles": r} for v, e in ((True, True), (True, False), (False, True))
                      for r in ([], ["admin"], ["editor"], ["viewer"], ["plugin-reviewer"], ["viewer", "plugin-developer"], ["other"], ["client-modulo-load-test"], ["client-modulo-frontend", "viewer"])]]

    def test_model_matches_opa(self):
        cases = [{"path": p, "method": m, "token": t, "preflight": f} for p, m, t, f in itertools.product(self.paths, self.methods, self.tokens, (False, True))]
        for case in cases:
            headers = {"origin": "https://localhost", "access-control-request-method": "GET"} if case["preflight"] else {}
            if case["token"]:
                headers["authorization"] = f"Bearer {'g' if case['token']['valid'] else 'b'}.{'e' if case['token']['exp'] else 'n'}.{'_'.join(case['token']['roles']) or '0'}"
            case["input"] = {"parsed_path": case["path"].lstrip("/").split("/"), "attributes": {"request": {"http": {"method": case["method"], "headers": headers}}}}
        with tempfile.TemporaryDirectory() as directory:
            (pathlib.Path(directory) / "input.json").write_text(json.dumps([c["input"] for c in cases]))
            (pathlib.Path(directory) / "mock.rego").write_text("""package mock
import rego.v1
send(_) := {"status_code": 200, "body": {"keys": [{"kty": "RSA", "use": "sig"}]}}
verify(token, _) := [p[0] == "g", {}, object.union(expiry(p[1]), said(split(p[2], "_")))] if p := split(token, ".")
expiry("e") := {"exp": 1}
expiry("n") := {}
said(all) := {"groups": [g | some g in all; not startswith(g, "client-")], "client_id": concat("", [trim_prefix(g, "client-") | some g in all; startswith(g, "client-")])}
answers := [a | some one in input
	a := data.envoy.authz.allow with input as one with http.send as send with io.jwt.decode_verify as verify]
""")
            output = subprocess.run(["opa", "eval", "--format=json", f"--data={ROOT / POLICY}", f"--data={ROOT / 'policies/opa/modulo-edge/data.json'}",
                                     f"--data={directory}/mock.rego", f"--input={directory}/input.json", "data.mock.answers"], capture_output=True, text=True, check=True).stdout
        answers = json.loads(output)["result"][0]["expressions"][0]["value"]
        self.assertEqual(len(answers), len(cases))
        self.assertIn(True, answers)

        request = rego.Request()
        _, trust = prove.problem_list(ROOT, prove.Sources(ROOT))
        allow = rego.Interpreter(rego.residual(ROOT / "policies/opa/modulo-edge", "data.envoy.authz.decision.allowed = true"), request, trust).allowed()
        for case, answer in zip(cases, answers):
            segments, token = case["input"]["parsed_path"], case["token"]
            values = [(request.length, z3.IntVal(len(segments))), (request.method, z3.StringVal(case["method"]))]
            values += [(p, z3.StringVal(segments[i] if i < len(segments) else "")) for i, p in enumerate(request.path)]
            values += [(present, z3.BoolVal(case["preflight"] if name != "authorization" else bool(token))) for name, (present, _) in request.headers.items()]
            values += [(request.genuine, z3.BoolVal(bool(token and token["valid"]))), (request.expires, z3.BoolVal(bool(token and token["exp"])))]
            values += [(says, z3.BoolVal(bool(token and role in token["roles"]))) for role, says in request.says.items()]
            values += [(fact, z3.BoolVal(True)) for fact in request.facts.values()]  # Authelia's keys are available
            result = z3.simplify(z3.substitute(allow, *values))
            self.assertTrue(z3.is_true(result) or z3.is_false(result), f"undecided for {case}: {result}")
            self.assertEqual(z3.is_true(result), answer, case)


if __name__ == "__main__":
    unittest.main()
