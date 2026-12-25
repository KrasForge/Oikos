"""ADR-0014 / OIKOS-140 tests: optional observability-traces profile, Cilium ingest policy, and custody sabotage gate."""
import http.server
import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))

from lib import compose, otlp_router, profile  # noqa: E402


class Loader(yaml.SafeLoader):
    pass


Loader.add_multi_constructor("!", lambda loader, tag, node: loader.construct_sequence(node))


EXPECTED_ENGINE_NAMESPACES = frozenset({
    "praxis",
    "techne",
    "noesis",
    "chora",
    "logos",
    "metron",
    "morphe",
    "audit-core",
    "modulo",
})


class VictoriaTracesComposeProfile(unittest.TestCase):
    base = yaml.load((ROOT / "compose/docker-compose.base.yml").read_text(), Loader)
    services = base["services"]

    def test_victoriatraces_image_is_digest_pinned(self):
        imgs = compose.images()
        self.assertIn("VICTORIATRACES_IMAGE", imgs)
        self.assertRegex(
            imgs["VICTORIATRACES_IMAGE"],
            r"^docker\.io/victoriametrics/victoria-traces:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$",
        )

    def test_victoriatraces_base_hardening_and_profile_definition(self):
        svc = self.services["victoriatraces"]
        self.assertEqual(svc["profiles"], ["observability-traces"])
        self.assertEqual(svc["user"], "65534:65534")
        self.assertTrue(svc["read_only"])
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", svc["security_opt"])
        self.assertEqual(svc["cgroup_parent"], "oikos-workers.slice")
        self.assertGreater(svc["oom_score_adj"], 0)
        self.assertGreater(svc["pids_limit"], 0)
        self.assertIn("VICTORIATRACES_MEM_MB", svc["mem_limit"])
        self.assertIn("VICTORIATRACES_MEM_MB", svc["memswap_limit"])
        self.assertNotIn("ports", svc)
        self.assertEqual(list(svc["networks"].keys()), ["oikos_mesh"])
        self.assertIn("victoriatraces.oikos.internal", svc["networks"]["oikos_mesh"]["aliases"])

        cmd = svc["command"]
        self.assertIn("-retentionPeriod=30d", cmd)
        self.assertTrue(any(":4318" in arg and ":10428" in arg for arg in cmd), cmd)
        self.assertIn("-otlpGRPCListenAddr=:4317", cmd)

        for tier in profile.NAMES:
            values = profile.load(tier)
            self.assertEqual(values["VICTORIATRACES_MEM_MB"], "512", tier)

    @unittest.skipUnless(
        shutil.which("docker") and not subprocess.run(["docker", "compose", "version"], capture_output=True).returncode,
        "needs docker compose",
    )
    def test_victoriatraces_absent_by_default_and_enabled_under_observability_traces_profile(self):
        env = {**os.environ, "OIKOS_ROOT": "/srv/oikos", "OIKOS_RUN": "/run/oikos"}

        # Off by default on nano, compact, and expanded.
        for tier in ("nano", "compact", "expanded"):
            out = subprocess.run(
                [str(ROOT / "ops/oikosctl"), "--profile", tier, "compose", "config", "--format", "json", "--no-env-resolution"],
                check=True, capture_output=True, text=True, env=env,
            ).stdout
            active = json.loads(out)["services"]
            self.assertNotIn("victoriatraces", active, f"victoriatraces must be off by default on {tier}")

        # Opt-in on expanded via --profile observability-traces.
        out = subprocess.run(
            [
                str(ROOT / "ops/oikosctl"), "--profile", "expanded",
                "compose", "--profile", "observability-traces", "config", "--format", "json", "--no-env-resolution",
            ],
            check=True, capture_output=True, text=True, env=env,
        ).stdout
        cfg = json.loads(out)
        self.assertIn("victoriatraces", cfg["services"])
        vt = cfg["services"]["victoriatraces"]
        self.assertEqual(int(vt["mem_limit"]), 512 << 20)
        self.assertEqual(int(vt["memswap_limit"]), 512 << 20)
        self.assertRegex(vt["image"], r"@sha256:[0-9a-f]{64}$")
        self.assertIn("-retentionPeriod=30d", vt["command"])
        self.assertTrue(vt["read_only"])
        self.assertEqual(vt["cap_drop"], ["ALL"])
        self.assertEqual(vt["user"], "65534:65534")
        self.assertNotIn("ports", vt)
        self.assertEqual(set(vt["networks"].keys()), {"oikos_mesh"})
        self.assertIn("victoriatraces.oikos.internal", vt["networks"]["oikos_mesh"]["aliases"])
        self.assertTrue(cfg["networks"]["oikos_mesh"]["internal"])


class VictoriaTracesCiliumPolicy(unittest.TestCase):
    policy_path = ROOT / "infrastructure/60-observability-dr/victoriatraces-policy.yaml"
    kustomization_path = ROOT / "infrastructure/60-observability-dr/kustomization.yaml"

    def test_cilium_policy_wired_into_kustomization_and_not_stray(self):
        kust = yaml.safe_load(self.kustomization_path.read_text())
        self.assertIn("victoriatraces-policy.yaml", kust["resources"])
        policy = yaml.safe_load(self.policy_path.read_text())
        ns = policy["metadata"].get("namespace")
        self.assertEqual(ns, "observability")
        app_namespaces = {p.name for p in (ROOT / "policies/cilium").iterdir() if p.is_dir()}
        self.assertNotIn(ns, app_namespaces)
        if importlib.util.find_spec("z3") is not None:
            sys.path.insert(0, str(ROOT / "proofs"))
            import prove
            self.assertEqual(prove.stray_policies(ROOT), [])

    def test_cilium_policy_allows_engine_namespaces_to_otlp_and_denies_arbitrary_and_egress(self):
        policy = yaml.safe_load(self.policy_path.read_text())
        self.assertEqual(policy["apiVersion"], "cilium.io/v2")
        self.assertEqual(policy["kind"], "CiliumNetworkPolicy")
        self.assertEqual(policy["metadata"]["name"], "victoriatraces")
        self.assertEqual(policy["metadata"]["namespace"], "observability")

        spec = policy["spec"]
        self.assertEqual(spec["enableDefaultDeny"], {"ingress": True, "egress": True})
        self.assertEqual(spec["egress"], [], "VictoriaTraces must have zero egress rules")

        # Verify no ingress rule opens world, all, CIDR, or empty wildcard endpoints.
        otlp_namespaces = set()
        query_namespaces = set()
        for rule in spec["ingress"]:
            self.assertNotIn("fromEntities", rule)
            self.assertNotIn("fromCIDR", rule)
            self.assertNotIn("fromCIDRSet", rule)
            ports = {(str(p["port"]), p["protocol"]) for tp in rule.get("toPorts", []) for p in tp.get("ports", [])}
            self.assertTrue(ports, "every ingress rule must restrict explicit TCP ports")
            for ep in rule.get("fromEndpoints", []):
                labels = ep.get("matchLabels", {})
                self.assertIn("k8s:io.kubernetes.pod.namespace", labels, "ingress endpoint must match an explicit namespace")
                ns = labels["k8s:io.kubernetes.pod.namespace"]
                if ("4318", "TCP") in ports or ("4317", "TCP") in ports:
                    self.assertEqual(ports, {("4317", "TCP"), ("4318", "TCP")})
                    otlp_namespaces.add(ns)
                elif ("10428", "TCP") in ports:
                    self.assertEqual(ports, {("10428", "TCP")})
                    query_namespaces.add(ns)
                else:
                    self.fail(f"unexpected port rule in VictoriaTraces policy: {ports}")

        self.assertEqual(otlp_namespaces, EXPECTED_ENGINE_NAMESPACES)
        self.assertEqual(query_namespaces, {"observability", "modulo"})
        # Arbitrary / external namespaces are strictly denied from OTLP ingest.
        for forbidden_ns in ("default", "garden", "tailscale", "envoy-gateway-system", "kube-system", "untrusted"):
            self.assertNotIn(forbidden_ns, otlp_namespaces)


class CustodyOtlpSabotageGate(unittest.TestCase):
    def _start_collector_stub(self):
        received = []

        class CollectorHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                received.append({
                    "path": self.path,
                    "body": json.loads(raw),
                    "raw": raw,
                })
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *_):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), CollectorHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}", received

    def test_sabotage_restricted_custody_spans_never_forward_remotely_and_write_local_0600(self):
        """Mandatory ADR-0014 / OIKOS-140 Custody Sabotage Gate (OBS-INV-02)."""
        endpoint, received = self._start_collector_stub()
        with tempfile.TemporaryDirectory() as work:
            local_file = pathlib.Path(work) / "runs" / "proc_sabotage_01" / "traces.jsonl"
            router = otlp_router.CustodyOtlpRouter(
                local_path=local_file,
                endpoint=endpoint,
                remote_enabled=True,
            )

            sabotage_spans = [
                {
                    "trace_id": "11111111111111111111111111111111",
                    "span_id": "aaaa000000000001",
                    "name": "tools/call noesis/verify",
                    "attributes": {
                        "aristoteles.custody.class": "engagement_airgap",
                        "aristoteles.praxis.process_id": "proc_sabotage_01",
                        "aristoteles.artifact.sha256": "a" * 64,
                    },
                },
                {
                    "trace_id": "11111111111111111111111111111111",
                    "span_id": "aaaa000000000002",
                    "name": "tools/call praxis/checkpoint",
                    "attributes": {
                        "aristoteles.custody.class": "owner_private",
                        "aristoteles.praxis.process_id": "proc_sabotage_01",
                    },
                },
                {
                    "trace_id": "11111111111111111111111111111111",
                    "span_id": "aaaa000000000003",
                    "name": "tools/call logos/check",
                    "attributes": {
                        "aristoteles.custody.class": "tlp_restricted",
                        "aristoteles.praxis.process_id": "proc_sabotage_01",
                    },
                },
                {
                    "trace_id": "11111111111111111111111111111111",
                    "span_id": "aaaa000000000004",
                    "name": "tools/call untagged/fail_closed",
                    "attributes": {
                        "aristoteles.praxis.process_id": "proc_sabotage_01",
                    },
                },
            ]

            report = router.route(sabotage_spans)

            # ZERO remote OTLP requests and ZERO remote spans sent.
            self.assertEqual(len(received), 0, "restricted custody spans MUST NEVER hit remote OTLP endpoint")
            self.assertEqual(report["remote_forwarded"], 0)
            self.assertEqual(report["remote_dropped"], 4)
            self.assertIsNone(report["endpoint"])
            self.assertEqual(
                report["remote_dropped_by_custody"],
                {"engagement_airgap": 1, "owner_private": 1, "tlp_restricted": 1, "unspecified": 1},
            )

            # Written strictly locally with 0600 permissions.
            self.assertTrue(local_file.is_file())
            self.assertEqual(stat.S_IMODE(local_file.stat().st_mode), 0o600)
            local_records = [json.loads(line) for line in local_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(local_records), 4)
            self.assertEqual(
                [r["span_id"] for r in local_records],
                ["aaaa000000000001", "aaaa000000000002", "aaaa000000000003", "aaaa000000000004"],
            )

    def test_mixed_batch_forwards_only_public_and_topical_and_strips_obs_inv_01_plaintext(self):
        """Mixed batch forwards only public_reference/topical_corpus and strips gen_ai.prompt/completion everywhere."""
        endpoint, received = self._start_collector_stub()
        with tempfile.TemporaryDirectory() as work:
            local_file = pathlib.Path(work) / "runs" / "proc_mixed_02" / "traces.jsonl"
            router = otlp_router.CustodyOtlpRouter(
                local_path=local_file,
                endpoint=endpoint,
                remote_enabled=True,
            )

            prompt_marker = "synthetic-plaintext-prompt-body-must-never-persist"
            completion_marker = "synthetic-plaintext-completion-body-must-never-persist"

            mixed_spans = [
                {
                    "trace_id": "22222222222222222222222222222222",
                    "span_id": "bbbb000000000001",
                    "name": "techne.llm.turn",
                    "attributes": {
                        "aristoteles.custody.class": "engagement_airgap",
                        "gen_ai.prompt": prompt_marker,
                        "gen_ai.completion": completion_marker,
                        "gen_ai.usage.input_tokens": 512,
                    },
                },
                {
                    "trace_id": "22222222222222222222222222222222",
                    "span_id": "bbbb000000000002",
                    "name": "techne.llm.turn",
                    "attributes": {
                        "aristoteles.custody.class": "public_reference",
                        "gen_ai.system": "techne.model",
                        "gen_ai.usage.input_tokens": 1024,
                        "gen_ai.usage.output_tokens": 256,
                        "gen_ai.prompt": prompt_marker,
                        "gen_ai.completion.0.content": completion_marker,
                        "aristoteles.artifact.sha256": "b" * 64,
                    },
                    "events": [
                        {
                            "name": "gen_ai.choice",
                            "attributes": {
                                "gen_ai.completion": completion_marker,
                                "aristoteles.techne.prefix_cache_hit": True,
                            },
                        }
                    ],
                },
                {
                    "trace_id": "22222222222222222222222222222222",
                    "span_id": "bbbb000000000003",
                    "name": "tools/call noesis/search",
                    "attributes": [
                        {"key": "aristoteles.custody.class", "value": {"stringValue": "topical_corpus"}},
                        {"key": "gen_ai.prompt.0.content", "value": {"stringValue": prompt_marker}},
                        {"key": "mcp.tool.outcome", "value": {"stringValue": "ok"}},
                    ],
                },
            ]

            report = router.route(mixed_spans)

            # Exactly 1 remote OTLP POST with only the 2 permitted spans.
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["path"], "/insert/opentelemetry/v1/traces")
            self.assertEqual(report["remote_forwarded"], 2)
            self.assertEqual(report["remote_dropped"], 1)
            self.assertEqual(report["remote_dropped_by_custody"], {"engagement_airgap": 1})

            forwarded_spans = received[0]["body"]["resourceSpans"][0]["scopeSpans"][0]["spans"]
            self.assertEqual([s["span_id"] for s in forwarded_spans], ["bbbb000000000002", "bbbb000000000003"])
            self.assertNotIn("engagement_airgap", received[0]["raw"])

            # OBS-INV-01: Zero plaintext prompt/completion in remote payload OR local storage.
            local_text = local_file.read_text(encoding="utf-8")
            self.assertEqual(stat.S_IMODE(local_file.stat().st_mode), 0o600)
            for payload_text in (received[0]["raw"], local_text):
                self.assertNotIn(prompt_marker, payload_text)
                self.assertNotIn(completion_marker, payload_text)
                self.assertNotIn("gen_ai.prompt", payload_text)
                self.assertNotIn("gen_ai.completion", payload_text)

            # Valid telemetry metadata preserved.
            self.assertEqual(forwarded_spans[0]["attributes"]["gen_ai.usage.input_tokens"], 1024)
            self.assertEqual(forwarded_spans[0]["attributes"]["gen_ai.usage.output_tokens"], 256)
            self.assertEqual(forwarded_spans[0]["attributes"]["aristoteles.artifact.sha256"], "b" * 64)
            self.assertTrue(forwarded_spans[0]["events"][0]["attributes"]["aristoteles.techne.prefix_cache_hit"])

    def test_remote_disabled_keeps_even_public_spans_local_only(self):
        endpoint, received = self._start_collector_stub()
        with tempfile.TemporaryDirectory() as work:
            local_file = pathlib.Path(work) / "runs" / "proc_local_03" / "traces.jsonl"
            router = otlp_router.CustodyOtlpRouter(
                local_path=local_file,
                endpoint=endpoint,
                remote_enabled=False,
            )
            report = router.route([
                {
                    "trace_id": "33333333333333333333333333333333",
                    "span_id": "cccc000000000001",
                    "name": "tools/call metron/query",
                    "attributes": {"aristoteles.custody.class": "public_reference"},
                }
            ])
            self.assertEqual(len(received), 0)
            self.assertEqual(report["remote_forwarded"], 0)
            self.assertEqual(report["local_written"], 1)
            self.assertEqual(stat.S_IMODE(local_file.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
