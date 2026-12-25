"""ADR-0017 (CHORA-235 Oikos side & OIKOS-148) pure-Python + pyyaml tier & sabotage tests.

Strictly pure Python + pyyaml (NO top-level `import z3` or `import prove` so GitHub Actions
`test-tiers` and `macos` installing `pyyaml==6.0.3` ONLY stay green).
"""

from __future__ import annotations

import hashlib
import pathlib
import sys
import tempfile
import threading
import time
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))

from lib import (
    chora_admission,
    otlp_scrubber,
    profile,
    solver_governor,
)

PUBLISH_WORKFLOW_PATH = ROOT / ".github/workflows/publish-image.yml"
CHORA_MANIFEST_PATH = ROOT / "apps/chora/chora.yaml"
CHORA_KUSTOMIZATION_PATH = ROOT / "apps/chora/kustomization.yaml"
CHORA_CILIUM_PATH = ROOT / "policies/cilium/chora/policy.yaml"
VERIFY_IMAGES_POLICY_PATH = ROOT / "policies/kyverno/policies/verify-images.yaml"
COMPOSE_BASE_PATH = ROOT / "compose/docker-compose.base.yml"
TETRAGON_DIR = ROOT / "policies/tetragon"

SAMPLE_TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
SAMPLE_METRON_DIGEST = "sha256:" + hashlib.sha256(b"metron:phylax:ebpf:snapshot-v1").hexdigest()


class ComposeLoader(yaml.SafeLoader):
    pass


ComposeLoader.add_multi_constructor("!", lambda loader, tag, node: loader.construct_sequence(node))


class TestChoraTwoLaneAdmissionAndRssBudget(unittest.TestCase):
    """CHORA-235 (Oikos side) & ADR-0017 §4.9: Two-lane `:8200` admission & `< 1,152 MiB` RSS cap."""

    def test_default_compact_16gb_budget_is_strictly_below_1152_mib(self):
        budget = chora_admission.ChoraTwoLaneBudget()
        proof = chora_admission.validate_two_lane_budget(budget)
        self.assertTrue(proof["valid"])
        self.assertTrue(proof["strictly_below_cap"])
        self.assertFalse(proof["swap_enabled"])
        self.assertEqual(proof["sustained_rss_cap_mib"], 1152)
        self.assertEqual(budget.fast_arena_mib, 64)
        self.assertEqual(budget.fast_wall_cap_ms, 250)
        self.assertEqual(budget.fast_max_threads, 2)
        self.assertEqual(budget.heavy_arena_mib, 1024)
        self.assertLessEqual(budget.shell_overhead_mib, 64)
        self.assertLess(budget.sustained_peak_rss_mib, chora_admission.CHORA_SUSTAINED_RSS_CAP_MIB)
        self.assertGreater(budget.headroom_mib, 0)

    def test_budget_fails_closed_when_sustained_rss_reaches_or_breaches_1152_mib(self):
        # 64 (fast) + 1024 (heavy) + 64 (shell) == 1152 MiB (not strictly below 1152 MiB -> fail closed)
        with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
            chora_admission.ChoraTwoLaneBudget(
                fast_arena_mib=64,
                heavy_arena_mib=1024,
                shell_overhead_mib=64,
            )

        # Two concurrent fast arenas (2 * 64) + 1024 + 48 == 1200 MiB -> fail closed
        with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
            chora_admission.ChoraTwoLaneBudget(
                fast_arena_mib=64,
                fast_max_concurrent=2,
                heavy_arena_mib=1024,
                shell_overhead_mib=48,
            )

        # Exceeding fast lane arena (> 64 MiB), wall cap (> 250 ms), or threads (> 2) -> fail closed
        with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
            chora_admission.ChoraTwoLaneBudget(fast_arena_mib=65, heavy_arena_mib=900, shell_overhead_mib=32)
        with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
            chora_admission.ChoraTwoLaneBudget(fast_wall_cap_ms=251)
        with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
            chora_admission.ChoraTwoLaneBudget(fast_max_threads=3)

        # Exceeding heavy arena (> 1024 MiB) or enabling swap on compact_16gb -> fail closed
        with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
            chora_admission.ChoraTwoLaneBudget(heavy_arena_mib=1025, fast_arena_mib=32, shell_overhead_mib=32)
        with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
            chora_admission.ChoraTwoLaneBudget(swap_enabled=True)

    def test_fast_lane_bypasses_flock_while_heavy_lane_waits_and_emits_flock_wait_ms(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "heavy_solver.flock"
            emitted_spans: list[dict] = []
            controller = chora_admission.ChoraAdmissionController(
                lock_path=lock_path,
                telemetry_sink=emitted_spans.append,
                flock_timeout_ms=5000,
                poll_interval_ms=2.0,
            )

            heavy1_entered = threading.Event()
            release_heavy1 = threading.Event()
            results: dict[str, chora_admission.ChoraAdmissionResult] = {}
            errors: list[BaseException] = []

            def run_heavy(key: str, *, hold_until_event: bool = False) -> None:
                try:
                    req = chora_admission.ChoraRequest(
                        operation="chora/run_sweep",
                        arena_mib=1024,
                        threads=3,
                        wall_cap_ms=30_000,
                        traceparent=SAMPLE_TRACEPARENT,
                    )

                    def work() -> str:
                        if hold_until_event:
                            heavy1_entered.set()
                            release_heavy1.wait(timeout=5.0)
                        else:
                            time.sleep(0.01)
                        return f"done:{key}"

                    results[key] = controller.execute(req, work)
                except BaseException as exc:  # noqa: BLE001  # pragma: no cover
                    errors.append(exc)

            t_heavy1 = threading.Thread(target=run_heavy, args=("heavy1",), kwargs={"hold_until_event": True})
            t_heavy1.start()
            self.assertTrue(heavy1_entered.wait(timeout=5.0), "heavy1 failed to acquire heavy_solver.flock")

            # Launch second heavy sweep that MUST block on heavy_solver.flock while heavy1 holds it.
            t_heavy2 = threading.Thread(target=run_heavy, args=("heavy2",))
            t_heavy2.start()
            time.sleep(0.04)

            # While heavy1 holds heavy_solver.flock and heavy2 is waiting, execute Fast Interactive Lane
            # requests (CHORAVP1 frame, validate_model, small p1 CPG centrality). All must bypass flock
            # immediately and stay strictly below 1,152 MiB sustained parallel RSS!
            for op, arena in (
                ("render_choravp1", 64),
                ("chora/validate_model", 32),
                ("p1_cpg_centrality", 48),
            ):
                fast_req = chora_admission.ChoraRequest(
                    operation=op,
                    arena_mib=arena,
                    threads=2,
                    wall_cap_ms=250,
                    traceparent=SAMPLE_TRACEPARENT,
                )
                fast_res = controller.execute(fast_req, lambda o=op: f"ok:{o}")
                self.assertEqual(fast_res.lane, "fast")
                self.assertTrue(fast_res.flock_bypassed)
                self.assertEqual(fast_res.flock_wait_ms, 0.0)
                self.assertLess(fast_res.wall_ms, 150.0)
                self.assertLess(fast_res.rss_mib_during_exec, chora_admission.CHORA_SUSTAINED_RSS_CAP_MIB)
                self.assertEqual(fast_res.span["attributes"]["aristoteles.oikos.flock_wait_ms"], 0.0)

            # Confirm parallel Fast (64 MiB) + Heavy (1024 MiB) + shell (48 MiB) == 1136 MiB < 1152 MiB!
            self.assertEqual(controller.peak_rss_mib, 1136)
            self.assertLess(controller.peak_rss_mib, chora_admission.CHORA_SUSTAINED_RSS_CAP_MIB)

            # Release heavy1 so heavy2 acquires heavy_solver.flock and records non-trivial flock_wait_ms.
            release_heavy1.set()
            t_heavy1.join(timeout=5.0)
            t_heavy2.join(timeout=5.0)

            self.assertEqual(errors, [])
            self.assertEqual(results["heavy1"].lane, "heavy")
            self.assertFalse(results["heavy1"].flock_bypassed)
            self.assertEqual(results["heavy2"].lane, "heavy")
            self.assertFalse(results["heavy2"].flock_bypassed)
            self.assertGreater(
                results["heavy2"].flock_wait_ms,
                25.0,
                f"heavy2 must observe flock wait while heavy1 held heavy_solver.flock: {results['heavy2']}",
            )
            self.assertEqual(
                results["heavy2"].span["attributes"]["aristoteles.oikos.flock_wait_ms"],
                results["heavy2"].flock_wait_ms,
            )

            # Every emitted span must be zero-content ADR-0014 compliant (0 scrubber violations).
            self.assertEqual(len(emitted_spans), 5)
            self.assertEqual(controller.otlp_scorecard.get("otlp_schema_violation_count", 0), 0)
            for span in emitted_spans:
                scrubbed = otlp_scrubber.scrub_otlp_span(span)
                self.assertEqual(scrubbed["violation_count"], 0, scrubbed)
                self.assertEqual(span["attributes"]["traceparent"], SAMPLE_TRACEPARENT)

    def test_heavy_lane_integrates_with_local_model_governor_on_compact_16gb(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "heavy_solver.flock"
            gov = solver_governor.LocalModelGovernor(host_profile="compact_16gb")
            gov.register_runtime("local-llm-q4", backend="llama.cpp", memory_mib=2048)

            controller = chora_admission.ChoraAdmissionController(lock_path=lock_path, governor=gov)

            # Fast lane does NOT disturb local model runtimes (bypasses heavy_solver.flock).
            fast_req = chora_admission.ChoraRequest(operation="chora/validate_model", arena_mib=32, threads=1)
            controller.execute(fast_req, lambda: self.assertEqual(gov.active_model_memory_mib(), 2048))

            # Heavy lane yields local model RAM while holding heavy_solver.flock and restores after release.
            heavy_req = chora_admission.ChoraRequest(operation="chora/run_sweep", arena_mib=1024, threads=3)
            controller.execute(heavy_req, lambda: self.assertEqual(gov.active_model_memory_mib(), 0))
            self.assertEqual(gov.active_model_memory_mib(), 2048)

    def test_fast_lane_wall_cap_and_oversized_request_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            budget = chora_admission.ChoraTwoLaneBudget(fast_wall_cap_ms=40)
            controller = chora_admission.ChoraAdmissionController(
                budget=budget,
                lock_path=pathlib.Path(tmp) / "heavy_solver.flock",
            )

            # Fast lane request explicitly exceeding 64 MiB fails closed
            with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
                controller.execute(
                    chora_admission.ChoraRequest(operation="render_choravp1", arena_mib=80, threads=2, lane="fast"),
                    lambda: None,
                )

            # Heavy lane request exceeding 1024 MiB fails closed
            with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
                controller.execute(
                    chora_admission.ChoraRequest(operation="chora/run_sweep", arena_mib=1280, threads=2),
                    lambda: None,
                )

            # Fast lane execution exceeding its wall cap fails closed
            with self.assertRaises(chora_admission.ChoraAdmissionBudgetError):
                controller.execute(
                    chora_admission.ChoraRequest(operation="render_choravp1", arena_mib=32, threads=1, wall_cap_ms=40),
                    lambda: time.sleep(0.06),
                )


class TestPhylaxTetragonProbeBudgetModel(unittest.TestCase):
    """OIKOS-148 & ADR-0017 §4.9: Phylax Tetragon probe-budget `chora.model-v1` lowering & zero-guess gate."""

    def test_real_oikos_tetragon_policies_lower_to_chora_model_v1_within_compact_budget(self):
        extracted = chora_admission.load_phylax_tetragon_probes(TETRAGON_DIR)
        self.assertGreaterEqual(len(extracted), 4, "expected real Phylax TracingPolicy kprobes in policies/tetragon/")

        # Hydrate realistic Metron-attested syscall rates & eBPF handler costs (ns/event).
        rates_by_call = {
            "security_file_open": (8000.0, 420.0),
            "security_bprm_check": (400.0, 650.0),
            "sys_io_uring_setup": (50.0, 300.0),
            "sys_ptrace": (20.0, 300.0),
            "sys_connect": (2500.0, 480.0),
            "sys_sendto": (3000.0, 450.0),
        }
        probes = []
        for entry in extracted:
            eps, cost_ns = rates_by_call.get(entry["call"], (1000.0, 400.0))
            probes.append(
                {
                    **entry,
                    "events_per_sec": eps,
                    "cost_ns_per_event": cost_ns,
                    "metron_digest": SAMPLE_METRON_DIGEST,
                }
            )

        compact_env = profile.load("compact")
        model = chora_admission.build_phylax_probe_budget_model(
            probes,
            host_cpus=int(compact_env["OIKOS_HOST_CPUS"]),
            max_cpu_overhead_pct=2.0,
        )

        self.assertEqual(model["schema"], "chora.model-v1")
        self.assertEqual(model["$schema"], "https://krasforge.local/schemas/chora.model-v1.json")
        self.assertFalse(model["provenance_policy"]["allow_caller_assumed"])
        self.assertTrue(model["provenance_policy"]["halt_on_unbound"])
        self.assertEqual(model["determinism"]["fp_contract"], "off")
        self.assertEqual(model["determinism"]["reduction"], "fixed_tree_4")

        # Verify every parameter is strictly `ast_extracted` or `metron_attested` (zero `unbound` or guesses).
        for key, param in model["parameters"].items():
            self.assertIn(param["source_kind"], ("ast_extracted", "metron_attested"), key)
            self.assertNotEqual(param.get("status"), "unbound", key)

        receipt = chora_admission.evaluate_phylax_probe_budget(model)
        self.assertEqual(receipt["schema"], "chora.receipt-v1")
        self.assertEqual(receipt["status"], "verified_envelope")
        self.assertTrue(receipt["passed"])
        self.assertEqual(receipt["trajectories_executed"], 1)
        self.assertLessEqual(receipt["cpu_overhead_pct"], 2.0)
        self.assertGreaterEqual(receipt["margin_pct"], 0.0)
        self.assertIsNone(receipt["witness"])
        self.assertRegex(receipt["model_sha256"], r"^sha256:[0-9a-f]{64}$")
        self.assertRegex(receipt["input_provenance_merkle_root"], r"^sha256:[0-9a-f]{64}$")
        self.assertRegex(receipt["output_sha256"], r"^sha256:[0-9a-f]{64}$")

        # Determinism check: identical model produces bit-identical output_sha256.
        receipt2 = chora_admission.evaluate_phylax_probe_budget(model)
        self.assertEqual(receipt["output_sha256"], receipt2["output_sha256"])

    def test_unbound_probe_metric_halts_before_trajectory_zero_needs_parameters(self):
        probes = [
            {
                "policy": "custody-path-guard",
                "call": "security_file_open",
                "events_per_sec": None,  # Missing empirical rate -> MUST become unbound
                "cost_ns_per_event": 420.0,
                "metron_digest": SAMPLE_METRON_DIGEST,
            },
            {
                "policy": "techne-worker-exec",
                "call": "security_bprm_check",
                "events_per_sec": 300.0,
                "cost_ns_per_event": None,  # Missing eBPF cost -> MUST become unbound
                "metron_digest": SAMPLE_METRON_DIGEST,
            },
        ]
        model = chora_admission.build_phylax_probe_budget_model(probes, host_cpus=8, max_cpu_overhead_pct=2.0)
        receipt = chora_admission.evaluate_phylax_probe_budget(model)

        self.assertEqual(receipt["schema"], "chora.receipt-v1")
        self.assertEqual(receipt["status"], "needs_parameters")
        self.assertFalse(receipt["passed"])
        self.assertEqual(receipt["trajectories_executed"], 0)
        self.assertEqual(
            receipt["missing_parameters"],
            [
                "custody_path_guard__security_file_open__events_per_sec",
                "techne_worker_exec__security_bprm_check__cost_ns_per_event",
            ],
        )

    def test_caller_assumed_or_unattested_probe_metric_rejected_fail_closed(self):
        # Sabotage 1: caller_assumed parameter when allow_caller_assumed == False
        assumed_model = chora_admission.build_phylax_probe_budget_model(
            [
                {
                    "policy": "custody-path-guard",
                    "call": "security_file_open",
                    "events_per_sec": 1000.0,
                    "cost_ns_per_event": 400.0,
                    "source_kind": "caller_assumed",
                }
            ],
            host_cpus=8,
            allow_caller_assumed=False,
        )
        res_assumed = chora_admission.evaluate_phylax_probe_budget(assumed_model)
        self.assertEqual(res_assumed["status"], "provenance_rejected")
        self.assertFalse(res_assumed["passed"])
        self.assertEqual(res_assumed["trajectories_executed"], 0)

        # Sabotage 2: metron_attested without a valid sha256 digest
        bad_digest_model = chora_admission.build_phylax_probe_budget_model(
            [
                {
                    "policy": "custody-path-guard",
                    "call": "security_file_open",
                    "events_per_sec": 1000.0,
                    "cost_ns_per_event": 400.0,
                    "source_kind": "metron_attested",
                    "metron_digest": "not-a-sha256",
                }
            ],
            host_cpus=8,
        )
        res_digest = chora_admission.evaluate_phylax_probe_budget(bad_digest_model)
        self.assertEqual(res_digest["status"], "provenance_rejected")
        self.assertFalse(res_digest["passed"])
        self.assertEqual(res_digest["trajectories_executed"], 0)

    def test_excessive_ebpf_event_rate_breaches_cpu_budget_and_emits_witness(self):
        # 500k events/s * 500 ns/event on 8 CPUs = 250M ns/s / 8B ns/s = 3.125% > 2.0% budget
        heavy_probes = [
            {
                "policy": "custody-path-guard",
                "call": "security_file_open",
                "events_per_sec": 500_000.0,
                "cost_ns_per_event": 500.0,
                "metron_digest": SAMPLE_METRON_DIGEST,
            }
        ]
        model = chora_admission.build_phylax_probe_budget_model(heavy_probes, host_cpus=8, max_cpu_overhead_pct=2.0)
        receipt = chora_admission.evaluate_phylax_probe_budget(model)
        self.assertEqual(receipt["status"], "invariant_violated")
        self.assertFalse(receipt["passed"])
        self.assertAlmostEqual(receipt["cpu_overhead_pct"], 3.125, places=4)
        self.assertLess(receipt["margin_pct"], 0.0)
        self.assertIsNotNone(receipt["witness"])
        self.assertEqual(receipt["witness"]["schema"], "chora.witness-v1")
        self.assertEqual(receipt["witness"]["violated_invariant"], "inv_phylax_cpu_overhead_within_budget")
        self.assertEqual(receipt["witness"]["top_offending_probes"][0]["policy"], "custody-path-guard")


class TestOikos148ChoraV2PackagingAndManifests(unittest.TestCase):
    """OIKOS-148: Rootless `chora:v2` OCI packaging in `publish-image.yml` + K8s/Compose/Kyverno alignment."""

    @classmethod
    def setUpClass(cls):
        cls.publish_workflow = yaml.safe_load(PUBLISH_WORKFLOW_PATH.read_text(encoding="utf-8"))
        cls.chora_docs = [d for d in yaml.safe_load_all(CHORA_MANIFEST_PATH.read_text(encoding="utf-8")) if d]
        cls.chora_by_kind = {(d["kind"], d["metadata"]["name"]): d for d in cls.chora_docs}
        cls.chora_kust = yaml.safe_load(CHORA_KUSTOMIZATION_PATH.read_text(encoding="utf-8"))
        cls.chora_cilium = yaml.safe_load(CHORA_CILIUM_PATH.read_text(encoding="utf-8"))
        cls.verify_policy = yaml.safe_load(VERIFY_IMAGES_POLICY_PATH.read_text(encoding="utf-8"))
        cls.compose_base = yaml.load(COMPOSE_BASE_PATH.read_text(encoding="utf-8"), ComposeLoader)

    def test_publish_image_workflow_wires_rootless_chora_v2_with_trivy_and_kyverno_checks(self):
        # PyYAML parses bare `on:` as boolean True unless quoted.
        on_section = self.publish_workflow.get("on") or self.publish_workflow.get(True)
        inputs = on_section["workflow_call"]["inputs"]
        self.assertIn("image", inputs)
        self.assertIn("tag", inputs)
        self.assertIn("target", inputs)
        self.assertIn("require_nonroot", inputs)
        self.assertTrue(inputs["require_nonroot"]["default"])
        self.assertIn("trivy_scan", inputs)
        self.assertTrue(inputs["trivy_scan"]["default"])
        self.assertIn("trivy_severity", inputs)

        jobs = self.publish_workflow["jobs"]
        self.assertEqual(set(jobs.keys()), {"build", "publish", "sign"})

        # Both build and publish jobs verify rootless non-root OCI user, run Trivy, and tag chora:v2 metadata.
        for job_name in ("build", "publish"):
            steps = jobs[job_name]["steps"]
            step_names = [s.get("name", "") for s in steps]
            self.assertIn("Verify rootless non-root OCI user", step_names, job_name)
            self.assertIn("Trivy vulnerability scan", step_names, job_name)

            build_step = next(s for s in steps if s.get("name") == "Build")
            self.assertIn('"$IMAGE_NAME" = "chora"', build_step["run"])
            self.assertIn('"$RELEASE_TAG" = "v2"', build_step["run"])
            self.assertIn("io.oikos.chora.kernel=cpp17-v2", build_step["run"])
            self.assertIn("io.oikos.chora.rss_cap_mib=1152", build_step["run"])

            nonroot_step = next(s for s in steps if s.get("name") == "Verify rootless non-root OCI user")
            self.assertIn("{{.Config.User}}", nonroot_step["run"])
            self.assertIn("exit 1", nonroot_step["run"])

            trivy_step = next(s for s in steps if s.get("name") == "Trivy vulnerability scan")
            self.assertIn("ghcr.io/aquasecurity/trivy:", trivy_step["run"])
            self.assertIn("--exit-code 1", trivy_step["run"])
            self.assertIn("--ignore-unfixed", trivy_step["run"])

            # All GitHub Actions references stay pinned to full 40-char commit SHAs.
            for step in steps:
                uses = step.get("uses")
                if uses:
                    self.assertRegex(uses, r"@[0-9a-f]{40}$", f"{job_name}: unpinned action {uses}")

        # Sign job preserves Cosign keyless signing, CycloneDX SBOM, Kyverno verify-images policy check, and v2 tag.
        sign_steps = jobs["sign"]["steps"]
        sign_runs = "\n".join(s.get("run", "") for s in sign_steps)
        self.assertIn('scripts/sign-image.sh "$NAME@$DIGEST"', sign_runs)
        self.assertIn('scripts/verify-image.sh "$NAME@$DIGEST" policies/kyverno/policies/verify-images.yaml', sign_runs)
        self.assertIn('skopeo copy --preserve-digests "docker://$NAME@$DIGEST" "docker://$NAME:main"', sign_runs)
        self.assertIn('skopeo copy --preserve-digests "docker://$NAME@$DIGEST" "docker://$NAME:$RELEASE_TAG"', sign_runs)
        for step in sign_steps:
            uses = step.get("uses")
            if uses:
                self.assertRegex(uses, r"@[0-9a-f]{40}$", f"sign: unpinned action {uses}")

        # Kyverno verify-images policy covers chora namespace and pins publish-image.yml@refs/heads/main.
        ns_values = self.verify_policy["spec"]["matchConstraints"]["namespaceSelector"]["matchExpressions"][0]["values"]
        self.assertIn("chora", ns_values)
        subject = self.verify_policy["spec"]["attestors"][0]["cosign"]["keyless"]["identities"][0]["subject"]
        self.assertEqual(
            subject,
            "https://github.com/KrasForge/Oikos/.github/workflows/publish-image.yml@refs/heads/main",
        )

    def test_chora_k8s_and_compose_align_with_1152_mib_cap_and_rootless_security_context(self):
        deploy = self.chora_by_kind["Deployment", "chora"]
        pod_spec = deploy["spec"]["template"]["spec"]
        pod_sc = pod_spec["securityContext"]
        self.assertTrue(pod_sc["runAsNonRoot"])
        self.assertEqual(pod_sc["runAsUser"], 10001)
        self.assertEqual(pod_sc["runAsGroup"], 10001)

        container = pod_spec["containers"][0]
        sc = container["securityContext"]
        self.assertTrue(sc["runAsNonRoot"])
        self.assertTrue(sc["readOnlyRootFilesystem"])
        self.assertFalse(sc["allowPrivilegeEscalation"])
        self.assertEqual(sc["capabilities"]["drop"], ["ALL"])
        self.assertEqual(sc["seccompProfile"]["type"], "RuntimeDefault")

        # Memory limit aligned to 1152Mi and two-lane env vars match ADR-0017 §4.9.
        self.assertEqual(container["resources"]["limits"]["memory"], "1152Mi")
        env = {item["name"]: item["value"] for item in container["env"]}
        self.assertEqual(env["CHORA_FAST_ARENA_MB"], "64")
        self.assertEqual(env["CHORA_FAST_WALL_MS"], "250")
        self.assertEqual(env["CHORA_FAST_THREADS"], "2")
        self.assertEqual(env["CHORA_MEMORY_MB"], "1024")
        self.assertEqual(env["CHORA_RSS_CAP_MB"], "1152")

        # Image pinned by digest in apps/chora/kustomization.yaml and zero egress in Cilium policy.
        imgs = {i["name"]: i for i in self.chora_kust["images"]}
        self.assertRegex(imgs["ghcr.io/krasforge/chora"]["digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(self.chora_cilium["spec"]["enableDefaultDeny"], {"ingress": True, "egress": True})
        self.assertEqual(self.chora_cilium["spec"]["egress"], [])

        # Compact profile & Compose service match 1152 MiB cap and rootless non-root execution.
        compact = profile.load("compact")
        self.assertEqual(int(compact["CHORA_MEM_MB"]), 1152)
        self.assertEqual(int(compact["CHORA_SWEEP_MB"]), 1024)
        self.assertEqual(profile.lint(), [])

        svc = self.compose_base["services"]["chora"]
        self.assertEqual(svc["user"], "10001:10001")
        self.assertTrue(svc["read_only"])
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(svc["environment"]["CHORA_FAST_ARENA_MB"], "64")
        self.assertEqual(svc["environment"]["CHORA_FAST_WALL_MS"], "250")
        self.assertEqual(svc["environment"]["CHORA_FAST_THREADS"], "2")


if __name__ == "__main__":
    unittest.main()
