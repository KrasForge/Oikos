"""ADR-0021 (LOGOS-221, 222, 225, SAB-LOGOS-04) & ADR-0022 (LAPLACE-304, 314, SAB-LAPLACE-05)
pure-Python + pyyaml tier & sabotage regression tests.

Strictly pure Python + pyyaml (NO top-level `import z3` or `import prove` so GitHub Actions
`test-tiers` and `macos` installing `pyyaml==6.0.3` ONLY stay green).
"""

from __future__ import annotations

import copy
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
    host_slices,
    laplace_admission,
    logos_admission,
    otlp_scrubber,
    solver_governor,
)

PUBLISH_WORKFLOW_PATH = ROOT / ".github/workflows/publish-image.yml"
LOGOS_MANIFEST_PATH = ROOT / "apps/logos/logos.yaml"
LOGOS_CILIUM_PATH = ROOT / "policies/cilium/logos/policy.yaml"
LAPLACE_MANIFEST_PATH = ROOT / "apps/laplace/laplace.yaml"
LAPLACE_SWEEP_PATH = ROOT / "apps/laplace/nightly-sweep.yaml"
TETRAGON_SYSCALL_POLICY_PATH = ROOT / "policies/tetragon/io-uring-and-ptrace-deny.yaml"
VERIFY_IMAGES_POLICY_PATH = ROOT / "policies/kyverno/policies/verify-images.yaml"

SAMPLE_TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


class TestAdr0021LogosTwoLaneAdmission(unittest.TestCase):
    """ADR-0021 (LOGOS-221, SAB-LOGOS-04): Two-lane `:8300` Logos solver admission & flock isolation."""

    def test_compact_and_workstation_budgets_validate_and_fail_closed_on_breach(self):
        compact = logos_admission.LogosTwoLaneBudget(host_profile="compact_16gb")
        summary_c = logos_admission.validate_logos_budget(compact)
        self.assertTrue(summary_c["valid"])
        self.assertEqual(summary_c["port"], 8300)
        self.assertEqual(summary_c["fast_lane"]["memory_mib"], 256)
        self.assertEqual(summary_c["fast_lane"]["timeout_ms"], 1500)
        self.assertEqual(summary_c["fast_lane"]["max_concurrent"], 2)
        self.assertEqual(summary_c["heavy_lane"]["slice_name"], "oikos-solvers.slice")
        self.assertEqual(summary_c["heavy_lane"]["memory_max_mib"], 5120)
        self.assertEqual(summary_c["heavy_lane"]["max_concurrent_holders"], 1)

        workstation = logos_admission.LogosTwoLaneBudget(host_profile="workstation_64gb")
        summary_w = logos_admission.validate_logos_budget(workstation)
        self.assertTrue(summary_w["valid"])
        self.assertEqual(summary_w["heavy_lane"]["memory_max_mib"], 20480)
        self.assertIn(summary_w["heavy_lane"]["max_concurrent_holders"], (2, 3))

        # Fail-closed rejections: swap on compact, fast caps breached, heavy caps breached
        with self.assertRaises(logos_admission.LogosAdmissionError):
            logos_admission.LogosTwoLaneBudget(host_profile="compact_16gb", swap_enabled=True)
        with self.assertRaises(logos_admission.LogosAdmissionError):
            logos_admission.LogosTwoLaneBudget(fast_memory_mib=257)
        with self.assertRaises(logos_admission.LogosAdmissionError):
            logos_admission.LogosTwoLaneBudget(fast_timeout_ms=1501)
        with self.assertRaises(logos_admission.LogosAdmissionError):
            logos_admission.LogosTwoLaneBudget(fast_max_concurrent=3)
        with self.assertRaises(logos_admission.LogosAdmissionError):
            logos_admission.LogosTwoLaneBudget(host_profile="compact_16gb", heavy_memory_max_mib=5121)
        with self.assertRaises(logos_admission.LogosAdmissionError):
            logos_admission.LogosTwoLaneBudget(host_profile="compact_16gb", heavy_max_concurrent=2)
        with self.assertRaises(logos_admission.LogosAdmissionError):
            logos_admission.LogosTwoLaneBudget(host_profile="workstation_64gb", heavy_memory_max_mib=20481)

    def test_sab_logos_04_heavy_symbiyosys_and_apalache_serialize_while_fast_check_arch_returns_under_200ms(self):
        """SAB-LOGOS-04: Concurrent Heavy SymbiYosys + Apalache serialize via flock while Fast check-arch < 200 ms."""
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "heavy_solver.flock"
            emitted_spans: list[dict] = []
            controller = logos_admission.LogosAdmissionController(
                budget=logos_admission.LogosTwoLaneBudget(host_profile="compact_16gb"),
                lock_path=lock_path,
                telemetry_sink=emitted_spans.append,
                flock_timeout_ms=5000,
                poll_interval_ms=2.0,
            )

            sby_entered = threading.Event()
            release_sby = threading.Event()
            timeline: list[tuple[str, str, float]] = []
            tl_lock = threading.Lock()
            results: dict[str, logos_admission.LogosAdmissionResult] = {}
            errors: list[BaseException] = []

            def run_heavy(key: str, operation: str, solver: str, mem_mib: int, hold: bool = False) -> None:
                try:
                    req = logos_admission.LogosRequest(
                        operation=operation,
                        solver=solver,
                        memory_mib=mem_mib,
                        timeout_ms=60_000,
                        verdict="PROVEN_UNBOUNDED",
                        traceparent=SAMPLE_TRACEPARENT,
                    )

                    def work() -> str:
                        with tl_lock:
                            timeline.append((key, "enter", time.monotonic()))
                        if hold:
                            sby_entered.set()
                            release_sby.wait(timeout=5.0)
                        else:
                            time.sleep(0.015)
                        with tl_lock:
                            timeline.append((key, "exit", time.monotonic()))
                        return f"ok:{key}"

                    results[key] = controller.execute(req, work)
                except BaseException as exc:  # noqa: BLE001  # pragma: no cover
                    errors.append(exc)

            t_sby = threading.Thread(
                target=run_heavy,
                args=("symbiyosys", "symbiyosys", "bitwuzla", 3072, True),
            )
            t_sby.start()
            self.assertTrue(sby_entered.wait(timeout=5.0), "SymbiYosys failed to acquire heavy_solver.flock")

            t_apalache = threading.Thread(
                target=run_heavy,
                args=("apalache", "apalache", "z3", 2560, False),
            )
            t_apalache.start()
            time.sleep(0.04)

            # While SymbiYosys holds heavy_solver.flock and Apalache waits, fire two concurrent
            # Fast Lane `check-arch` requests. Both MUST bypass flock and finish in < 200 ms!
            fast_results: dict[str, logos_admission.LogosAdmissionResult] = {}

            def run_fast(idx: int) -> None:
                try:
                    req = logos_admission.LogosRequest(
                        operation="check-arch",
                        solver="souffle",
                        memory_mib=128,
                        timeout_ms=1500,
                        var_count=500,
                        verdict="VERIFIED_BOUNDED",
                        traceparent=SAMPLE_TRACEPARENT,
                    )
                    fast_results[f"fast{idx}"] = controller.execute(req, lambda: f"arch-clean-{idx}")
                except BaseException as exc:  # noqa: BLE001  # pragma: no cover
                    errors.append(exc)

            t_fast1 = threading.Thread(target=run_fast, args=(1,))
            t_fast2 = threading.Thread(target=run_fast, args=(2,))
            t_fast1.start()
            t_fast2.start()
            t_fast1.join(timeout=2.0)
            t_fast2.join(timeout=2.0)

            for key in ("fast1", "fast2"):
                res = fast_results[key]
                self.assertEqual(res.lane, "fast")
                self.assertTrue(res.flock_bypassed)
                self.assertEqual(res.heavy_flock_wait_ms, 0.0)
                self.assertLess(res.wall_ms, 200.0)

            # Now release SymbiYosys so Apalache acquires the flock cleanly.
            release_sby.set()
            t_sby.join(timeout=5.0)
            t_apalache.join(timeout=5.0)

            self.assertEqual(errors, [])
            # Verify strict serialization: SymbiYosys exited BEFORE Apalache entered.
            events_map = {(k, ev): ts for k, ev, ts in timeline}
            self.assertLessEqual(events_map[("symbiyosys", "exit")], events_map[("apalache", "enter")])

            self.assertEqual(results["symbiyosys"].slice_name, "oikos-solvers.slice")
            self.assertFalse(results["symbiyosys"].flock_bypassed)
            self.assertEqual(results["apalache"].slice_name, "oikos-solvers.slice")
            self.assertFalse(results["apalache"].flock_bypassed)
            self.assertGreater(results["apalache"].heavy_flock_wait_ms, 25.0)
            self.assertEqual(
                results["apalache"].span["attributes"]["aristoteles.oikos.heavy_solver_flock_wait_ms"],
                results["apalache"].heavy_flock_wait_ms,
            )
            self.assertLessEqual(controller.peak_heavy_slice_mib, 5120)

            # All emitted spans pass ADR-0014 zero-content scrubbing with 0 violations.
            self.assertEqual(len(emitted_spans), 4)
            self.assertEqual(controller.otlp_scorecard.get("otlp_schema_violation_count", 0), 0)
            for span in emitted_spans:
                scrubbed = otlp_scrubber.scrub_otlp_span(span)
                self.assertEqual(scrubbed["violation_count"], 0, scrubbed)
                self.assertEqual(span["attributes"]["traceparent"], SAMPLE_TRACEPARENT)

    def test_logos_fast_lane_rejects_heavy_only_op_or_oversized_vars_and_integrates_model_governor(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "heavy_solver.flock"
            gov = solver_governor.LocalModelGovernor(host_profile="compact_16gb")
            gov.register_runtime("local-llm-q4", backend="llama.cpp", memory_mib=2048)

            controller = logos_admission.LogosAdmissionController(
                lock_path=lock_path,
                governor=gov,
            )

            # Heavy-only op forced into fast lane fails closed.
            with self.assertRaises(logos_admission.LogosAdmissionError):
                controller.execute(
                    logos_admission.LogosRequest(
                        operation="symbiyosys",
                        solver="bitwuzla",
                        memory_mib=128,
                        timeout_ms=500,
                        lane="fast",
                    ),
                    lambda: None,
                )

            # Clingo/HiGHS > 5,000 vars forced into fast lane fails closed.
            with self.assertRaises(logos_admission.LogosAdmissionError):
                controller.execute(
                    logos_admission.LogosRequest(
                        operation="highs_small",
                        solver="highs",
                        memory_mib=128,
                        timeout_ms=500,
                        var_count=5001,
                        lane="fast",
                    ),
                    lambda: None,
                )

            # Fast lane does NOT yield local model RAM.
            controller.execute(
                logos_admission.LogosRequest(operation="check-arch", solver="souffle", memory_mib=64),
                lambda: self.assertEqual(gov.active_model_memory_mib(), 2048),
            )
            # Heavy lane yields local model RAM during execution and restores cleanly afterward.
            controller.execute(
                logos_admission.LogosRequest(operation="apalache", solver="z3", memory_mib=2048, timeout_ms=30_000),
                lambda: self.assertEqual(gov.active_model_memory_mib(), 0),
            )
            self.assertEqual(gov.active_model_memory_mib(), 2048)


class TestAdr0021ToolchainAndPolicyReachabilityDiff(unittest.TestCase):
    """ADR-0021 (`LOGOS-222`, `LOGOS-225`, `OIKOS-104`): Hermetic toolchain & `policy_reachability_diff`."""

    def test_logos_222_hermetic_toolchain_contract_passes_and_rejects_sabotage(self):
        manifest = logos_admission.build_reference_toolchain_manifest()
        logos_docs = [d for d in yaml.safe_load_all(LOGOS_MANIFEST_PATH.read_text(encoding="utf-8")) if d]
        logos_cilium = yaml.safe_load(LOGOS_CILIUM_PATH.read_text(encoding="utf-8"))

        report = logos_admission.verify_logos_toolchain_contract(
            manifest,
            k8s_docs=logos_docs,
            cilium_policy=logos_cilium,
            strict=True,
        )
        self.assertTrue(report["passed"], report)
        self.assertEqual(set(report["verified_solvers"].keys()), set(logos_admission.PINNED_LOGOS_TOOLCHAIN.keys()))

        # Sabotage 1: solver version drift (Z3 4.12.0 instead of pinned 5.5.0) -> fail closed
        drifted = copy.deepcopy(manifest)
        drifted["solvers"]["z3"]["version"] = "4.12.0"
        res_drift = logos_admission.verify_logos_toolchain_contract(drifted)
        self.assertFalse(res_drift["passed"])
        self.assertTrue(any(v["rule"] == "LOGOS-TC-VERSION-MISMATCH" for v in res_drift["violations"]))

        # Sabotage 2: Bubblewrap omits --unshare-net or adds --share-net -> fail closed
        net_open = copy.deepcopy(manifest)
        net_open["sandbox"]["bwrap_flags"] = ["--share-net", "--die-with-parent", "--new-session"]
        res_net = logos_admission.verify_logos_toolchain_contract(net_open)
        self.assertFalse(res_net["passed"])
        rules = {v["rule"] for v in res_net["violations"]}
        self.assertIn("LOGOS-TC-MISSING-BWRAP-FLAG", rules)
        self.assertIn("LOGOS-TC-FORBIDDEN-BWRAP-FLAG", rules)

        # Sabotage 3: non-empty Cilium egress on Logos -> fail closed
        open_cilium = copy.deepcopy(logos_cilium)
        open_cilium["spec"]["egress"] = [{"toEntities": ["world"]}]
        with self.assertRaises(logos_admission.LogosToolchainError):
            logos_admission.verify_logos_toolchain_contract(manifest, cilium_policy=open_cilium, strict=True)

    def test_logos_225_policy_reachability_diff_passes_real_oikos_snapshot(self):
        snapshot = logos_admission.extract_oikos_policy_snapshot(ROOT, host_profile="compact_16gb")
        report = logos_admission.policy_reachability_diff(snapshot, baseline_policy=snapshot, strict=True)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["verdict"], "ALLOW")
        self.assertEqual(report["violations"], [])
        self.assertEqual(report["diff"]["added_egress_edges"], [])
        self.assertEqual(report["diff"]["new_kvm_grants"], [])
        self.assertLessEqual(
            report["slice_summary"]["slice_sum_mib"],
            report["slice_summary"]["physical_ram_mib"],
        )

    def test_logos_225_policy_reachability_diff_rejects_net_none_breach_unauthorized_kvm_and_slice_overflow(self):
        baseline = logos_admission.extract_oikos_policy_snapshot(ROOT, host_profile="compact_16gb")

        # Sabotage 1: net_none breach across Bubblewrap, systemd, nftables, and Cilium
        net_breach = copy.deepcopy(baseline)
        net_breach["bubblewrap_profiles"]["logos"]["flags"] = ["--share-net"]
        net_breach["systemd_units"]["logos"]["private_network"] = False
        net_breach["nftables_rules"].append(
            {"zone": "engagement_airgap", "direction": "egress", "action": "accept", "destination": "0.0.0.0/0"}
        )
        for pol in net_breach["cilium_policies"]:
            if (pol.get("metadata") or {}).get("name") == "logos":
                pol["spec"]["egress"] = [{"toEntities": ["world"]}]

        res_net = logos_admission.policy_reachability_diff(net_breach, baseline_policy=baseline)
        self.assertFalse(res_net["passed"])
        self.assertEqual(res_net["verdict"], "DENY")
        net_surfaces = {v["surface"] for v in res_net["violations"] if v["rule"] == "POLICY-NET-NONE-BREACH"}
        self.assertEqual(net_surfaces, {"bubblewrap", "systemd", "nftables", "cilium"})
        self.assertTrue(res_net["diff"]["added_egress_edges"])

        # Sabotage 2: unauthorized `/dev/kvm` access on `logos` and `hostPath` `/dev/kvm` on `laplace`
        kvm_breach = copy.deepcopy(baseline)
        kvm_breach["bubblewrap_profiles"]["logos"]["dev_binds"] = ["/dev/kvm"]
        kvm_breach["k8s_workloads"].append(
            {
                "kind": "Pod",
                "metadata": {"name": "rogue-worker", "labels": {"app": "techne-worker"}},
                "spec": {
                    "containers": [
                        {
                            "name": "worker",
                            "resources": {"limits": {"devices.kubevirt.io/kvm": "1"}},
                        }
                    ],
                },
            }
        )
        res_kvm = logos_admission.policy_reachability_diff(kvm_breach, baseline_policy=baseline)
        self.assertFalse(res_kvm["passed"])
        unauth_subjects = {
            v["subject"] for v in res_kvm["violations"] if v["rule"] == "POLICY-UNAUTHORIZED-KVM"
        }
        self.assertEqual(unauth_subjects, {"logos", "techne-worker"})
        self.assertTrue(res_kvm["diff"]["new_kvm_grants"])

        # Sabotage 3: cgroup slice sum > physical_ram_mib -> fail closed
        slice_overflow = copy.deepcopy(baseline)
        slice_overflow["host_manifest"]["cgroup_slices"]["oikos-solvers.slice"]["memory_max_mib"] = 12288
        with self.assertRaises(logos_admission.PolicyReachabilityError):
            logos_admission.policy_reachability_diff(slice_overflow, strict=True)

        # Sabotage 4: PostgreSQL RLS disabled on custody table -> fail closed
        rls_breach = copy.deepcopy(baseline)
        rls_breach["postgresql_rls"]["custody_ledger"]["force_row_level_security"] = False
        res_rls = logos_admission.policy_reachability_diff(rls_breach)
        self.assertFalse(res_rls["passed"])
        self.assertTrue(any(v["rule"] == "POLICY-PG-RLS-DISABLED" for v in res_rls["violations"]))


class TestAdr0022LaplaceTwoLaneAndSabLaplace05(unittest.TestCase):
    """ADR-0022 (`LAPLACE-304`, `SAB-LAPLACE-05`): Two-lane `:8350` Laplace slice governance & cross-engine flock."""

    def test_laplace_compact_and_workstation_budgets_and_fail_closed_checks(self):
        compact = laplace_admission.LaplaceTwoLaneBudget(host_profile="compact_16gb")
        summary_c = laplace_admission.validate_laplace_budget(compact)
        self.assertTrue(summary_c["valid"])
        self.assertEqual(summary_c["fast_lane"]["slice_name"], "praxis-cells.slice")
        self.assertEqual(summary_c["fast_lane"]["cow_max_mib"], 512)
        self.assertEqual(summary_c["fast_lane"]["wall_cap_s"], 30.0)
        self.assertTrue(summary_c["fast_lane"]["unshare_net"])
        self.assertEqual(summary_c["heavy_lane"]["slice_name"], "oikos-solvers.slice")
        self.assertEqual(summary_c["heavy_lane"]["memory_max_mib"], 5120)
        self.assertEqual(summary_c["heavy_lane"]["max_concurrent_holders"], 1)

        workstation = laplace_admission.LaplaceTwoLaneBudget(host_profile="workstation_64gb")
        summary_w = laplace_admission.validate_laplace_budget(workstation)
        self.assertTrue(summary_w["valid"])
        self.assertEqual(summary_w["heavy_lane"]["memory_max_mib"], 20480)

        with self.assertRaises(laplace_admission.LaplaceAdmissionError):
            laplace_admission.LaplaceTwoLaneBudget(fast_unshare_net=False)
        with self.assertRaises(laplace_admission.LaplaceAdmissionError):
            laplace_admission.LaplaceTwoLaneBudget(fast_cow_max_mib=513)
        with self.assertRaises(laplace_admission.LaplaceAdmissionError):
            laplace_admission.LaplaceTwoLaneBudget(fast_wall_cap_s=31.0)
        with self.assertRaises(laplace_admission.LaplaceAdmissionError):
            laplace_admission.LaplaceTwoLaneBudget(host_profile="compact_16gb", swap_enabled=True)
        with self.assertRaises(laplace_admission.LaplaceAdmissionError):
            laplace_admission.LaplaceTwoLaneBudget(host_profile="compact_16gb", heavy_memory_max_mib=5121)

    def test_sab_laplace_05_verilator_hw_cosim_and_logos_symbiyosys_serialize_while_fast_trace_inspect_bypasses_flock(self):
        """SAB-LAPLACE-05: 50k-cycle Verilator /hw-cosim + Logos SymbiYosys serialize in oikos-solvers.slice (<= 5120 MiB)
        while Fast laplace_trace_inspect runs concurrently in praxis-cells.slice (<= 512 MiB) bypassing flock.
        """
        with tempfile.TemporaryDirectory() as tmp:
            shared_flock = pathlib.Path(tmp) / "heavy_solver.flock"
            emitted_spans: list[dict] = []

            laplace_ctrl = laplace_admission.LaplaceAdmissionController(
                budget=laplace_admission.LaplaceTwoLaneBudget(host_profile="compact_16gb"),
                lock_path=shared_flock,
                telemetry_sink=emitted_spans.append,
                flock_timeout_ms=5000,
                poll_interval_ms=2.0,
            )
            logos_ctrl = logos_admission.LogosAdmissionController(
                budget=logos_admission.LogosTwoLaneBudget(host_profile="compact_16gb"),
                lock_path=shared_flock,
                telemetry_sink=emitted_spans.append,
                flock_timeout_ms=5000,
                poll_interval_ms=2.0,
            )

            cosim_entered = threading.Event()
            release_cosim = threading.Event()
            timeline: list[tuple[str, str, float]] = []
            tl_lock = threading.Lock()
            cosim_res_box: list[laplace_admission.LaplaceAdmissionResult] = []
            sby_res_box: list[logos_admission.LogosAdmissionResult] = []
            errors: list[BaseException] = []

            def run_verilator_cosim() -> None:
                try:
                    req = laplace_admission.LaplaceRequest(
                        operation="verilator_cosim_sweep",
                        cow_working_set_mib=3584,
                        wall_cap_s=300.0,
                        unshare_net=True,
                        cycles=50_000,
                        epochs_diverged=0,
                        outcome="REPRODUCED",
                        traceparent=SAMPLE_TRACEPARENT,
                    )

                    def work() -> dict:
                        with tl_lock:
                            timeline.append(("verilator_cosim", "enter", time.monotonic()))
                        cosim_entered.set()
                        release_cosim.wait(timeout=5.0)
                        with tl_lock:
                            timeline.append(("verilator_cosim", "exit", time.monotonic()))
                        return {"cycles": 50_000, "oom_kills": 0}

                    cosim_res_box.append(laplace_ctrl.execute(req, work))
                except BaseException as exc:  # noqa: BLE001  # pragma: no cover
                    errors.append(exc)

            def run_logos_symbiyosys() -> None:
                try:
                    req = logos_admission.LogosRequest(
                        operation="symbiyosys",
                        solver="bitwuzla",
                        memory_mib=3072,
                        timeout_ms=120_000,
                        verdict="PROVEN_UNBOUNDED",
                        traceparent=SAMPLE_TRACEPARENT,
                    )

                    def work() -> str:
                        with tl_lock:
                            timeline.append(("logos_symbiyosys", "enter", time.monotonic()))
                        time.sleep(0.015)
                        with tl_lock:
                            timeline.append(("logos_symbiyosys", "exit", time.monotonic()))
                        return "PROVEN_UNBOUNDED"

                    sby_res_box.append(logos_ctrl.execute(req, work))
                except BaseException as exc:  # noqa: BLE001  # pragma: no cover
                    errors.append(exc)

            t_cosim = threading.Thread(target=run_verilator_cosim)
            t_cosim.start()
            self.assertTrue(cosim_entered.wait(timeout=5.0), "Verilator /hw-cosim failed to acquire shared flock")

            # Launch Logos SymbiYosys concurrently — MUST block behind shared heavy_solver.flock.
            t_sby = threading.Thread(target=run_logos_symbiyosys)
            t_sby.start()
            time.sleep(0.04)

            # While Verilator /hw-cosim holds heavy_solver.flock and Logos SymbiYosys is waiting,
            # Fast Lane `laplace_trace_inspect` runs in `praxis-cells.slice` (<= 512 MiB) bypassing flock!
            fast_req = laplace_admission.LaplaceRequest(
                operation="laplace_trace_inspect",
                cow_working_set_mib=256,
                wall_cap_s=30.0,
                unshare_net=True,
                epochs_diverged=0,
                outcome="VERIFIED",
                traceparent=SAMPLE_TRACEPARENT,
            )
            fast_res = laplace_ctrl.execute(fast_req, lambda: {"causal_hops": 3})
            self.assertEqual(fast_res.lane, "fast")
            self.assertEqual(fast_res.slice_name, "praxis-cells.slice")
            self.assertTrue(fast_res.flock_bypassed)
            self.assertEqual(fast_res.heavy_flock_wait_ms, 0.0)
            self.assertLessEqual(fast_res.cow_working_set_mib, 512)
            self.assertLess(fast_res.wall_ms, 200.0)
            self.assertEqual(fast_res.oom_kills, 0)

            # Release Verilator /hw-cosim so Logos SymbiYosys proceeds sequentially.
            release_cosim.set()
            t_cosim.join(timeout=5.0)
            t_sby.join(timeout=5.0)

            self.assertEqual(errors, [])
            events_map = {(k, ev): ts for k, ev, ts in timeline}
            self.assertLessEqual(
                events_map[("verilator_cosim", "exit")],
                events_map[("logos_symbiyosys", "enter")],
                "Verilator /hw-cosim and Logos SymbiYosys must NEVER overlap in oikos-solvers.slice!",
            )

            cosim_res = cosim_res_box[0]
            sby_res = sby_res_box[0]
            self.assertEqual(cosim_res.lane, "heavy")
            self.assertEqual(cosim_res.slice_name, "oikos-solvers.slice")
            self.assertFalse(cosim_res.flock_bypassed)
            self.assertEqual(cosim_res.oom_kills, 0)
            self.assertLessEqual(laplace_ctrl.peak_heavy_slice_mib, 5120)

            self.assertEqual(sby_res.lane, "heavy")
            self.assertEqual(sby_res.slice_name, "oikos-solvers.slice")
            self.assertGreater(sby_res.heavy_flock_wait_ms, 25.0)
            self.assertLessEqual(logos_ctrl.peak_heavy_slice_mib, 5120)

            # Confirm zero OTLP scrubber violations and presence of ADR-0014 attributes.
            self.assertEqual(len(emitted_spans), 3)
            self.assertEqual(laplace_ctrl.otlp_scorecard.get("otlp_schema_violation_count", 0), 0)
            self.assertEqual(logos_ctrl.otlp_scorecard.get("otlp_schema_violation_count", 0), 0)
            cosim_attrs = cosim_res.span["attributes"]
            self.assertEqual(cosim_attrs["aristoteles.laplace.lane"], "heavy")
            self.assertEqual(cosim_attrs["aristoteles.laplace.slice_name"], "oikos-solvers.slice")
            self.assertEqual(cosim_attrs["aristoteles.laplace.outcome"], "REPRODUCED")
            self.assertEqual(cosim_attrs["aristoteles.laplace.epochs_diverged"], 0)
            self.assertEqual(cosim_attrs["aristoteles.laplace.cycles"], 50_000)
            self.assertIn("aristoteles.oikos.heavy_solver_flock_wait_ms", cosim_attrs)

    def test_laplace_rejects_network_access_and_flags_nondeterminism_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctrl = laplace_admission.LaplaceAdmissionController(
                lock_path=pathlib.Path(tmp) / "heavy_solver.flock",
            )
            with self.assertRaises(laplace_admission.LaplaceAdmissionError):
                ctrl.execute(
                    laplace_admission.LaplaceRequest(
                        operation="laplace_trace_inspect",
                        cow_working_set_mib=128,
                        unshare_net=False,
                    ),
                    lambda: None,
                )

            # Canary Double-Run divergence (`epochs_diverged > 0`) flags NONDETERMINISM_LEAK_FAULT.
            div_res = ctrl.execute(
                laplace_admission.LaplaceRequest(
                    operation="laplace_trace_inspect",
                    cow_working_set_mib=128,
                    epochs_diverged=2,
                    outcome="REPRODUCED",
                ),
                lambda: {"diverged": True},
            )
            self.assertEqual(div_res.outcome, "NONDETERMINISM_LEAK_FAULT")
            self.assertEqual(div_res.span["attributes"]["aristoteles.laplace.epochs_diverged"], 2)
            self.assertEqual(div_res.span["attributes"]["aristoteles.laplace.outcome"], "NONDETERMINISM_LEAK_FAULT")


class TestAdr00210022RuntimeGuardsPublishWorkflowAndOtlpScrubber(unittest.TestCase):
    """LAPLACE-314, publish-image.yml, Tetragon `io-uring-and-ptrace-deny`, & OTLP scrubber allowlist."""

    @classmethod
    def setUpClass(cls):
        cls.laplace_docs = [
            d
            for path in (LAPLACE_MANIFEST_PATH, LAPLACE_SWEEP_PATH)
            for d in yaml.safe_load_all(path.read_text(encoding="utf-8"))
            if d
        ]
        cls.logos_docs = [d for d in yaml.safe_load_all(LOGOS_MANIFEST_PATH.read_text(encoding="utf-8")) if d]
        cls.tetragon_policy = yaml.safe_load(TETRAGON_SYSCALL_POLICY_PATH.read_text(encoding="utf-8"))
        cls.publish_workflow = yaml.safe_load(PUBLISH_WORKFLOW_PATH.read_text(encoding="utf-8"))
        cls.verify_policy = yaml.safe_load(VERIFY_IMAGES_POLICY_PATH.read_text(encoding="utf-8"))

    def test_laplace_314_runtime_guards_pass_on_real_manifests_and_fail_closed_on_sabotage(self):
        report = laplace_admission.verify_laplace_runtime_guards(
            self.laplace_docs,
            self.tetragon_policy,
            all_workload_docs=self.logos_docs,
            strict=True,
        )
        self.assertTrue(report["passed"], report)
        self.assertEqual(set(report["kvm_workloads"]), {"laplace", "laplace-selftest", "laplace-sweep"})
        self.assertTrue({"audit-core", "basanos", "techne-worker"}.issubset(set(report["outer_shells_covered"])))

        # Sabotage 1: remove --no-net and flip runAsNonRoot -> fail closed
        bad_laplace = copy.deepcopy(self.laplace_docs)
        for doc in bad_laplace:
            if doc.get("kind") == "StatefulSet":
                spec = doc["spec"]["template"]["spec"]
                spec["securityContext"]["runAsNonRoot"] = False
                spec["containers"][0]["command"] = ["/opt/laplace/tools/laplace-run", "--kvm"]
        res_bad_sc = laplace_admission.verify_laplace_runtime_guards(bad_laplace, self.tetragon_policy)
        self.assertFalse(res_bad_sc["passed"])
        rules = {v["rule"] for v in res_bad_sc["violations"]}
        self.assertIn("LAPLACE-SC-NONROOT", rules)
        self.assertIn("LAPLACE-NO-NET-MISSING", rules)

        # Sabotage 2: unauthorized `/dev/kvm` granted to `logos` -> fail closed
        bad_logos = copy.deepcopy(self.logos_docs)
        for doc in bad_logos:
            if doc.get("kind") == "Deployment":
                doc["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["devices.kubevirt.io/kvm"] = "1"
        res_unauth_kvm = laplace_admission.verify_laplace_runtime_guards(
            self.laplace_docs,
            self.tetragon_policy,
            all_workload_docs=bad_logos,
        )
        self.assertFalse(res_unauth_kvm["passed"])
        self.assertTrue(any(v["rule"] == "LAPLACE-KVM-UNAUTHORIZED-WORKLOAD" for v in res_unauth_kvm["violations"]))

        # Sabotage 3: weaken Tetragon io-uring-and-ptrace-deny (downgrade Sigkill to Post) -> fail closed
        weak_tet = copy.deepcopy(self.tetragon_policy)
        weak_tet["spec"]["kprobes"][1]["selectors"][0]["matchActions"] = [{"action": "Post"}]
        with self.assertRaises(laplace_admission.LaplaceRuntimeGuardError):
            laplace_admission.verify_laplace_runtime_guards(self.laplace_docs, weak_tet, strict=True)

    def test_publish_image_workflow_preserves_trivy_critical_default_and_labels_logos_and_laplace(self):
        on_section = self.publish_workflow.get("on") or self.publish_workflow.get(True)
        inputs = on_section["workflow_call"]["inputs"]
        self.assertEqual(inputs["trivy_severity"]["default"], "CRITICAL")
        self.assertTrue(inputs["require_nonroot"]["default"])
        self.assertTrue(inputs["trivy_scan"]["default"])

        jobs = self.publish_workflow["jobs"]
        self.assertEqual(set(jobs.keys()), {"build", "publish", "sign"})
        for job_name in ("build", "publish"):
            steps = jobs[job_name]["steps"]
            build_step = next(s for s in steps if s.get("name") == "Build")
            self.assertIn("io.oikos.logos.adr=ADR-0021", build_step["run"])
            self.assertIn("io.oikos.logos.sandbox=bwrap-unshare-net", build_step["run"])
            self.assertIn("io.oikos.laplace.adr=ADR-0022", build_step["run"])
            self.assertIn("io.oikos.laplace.kvm_scoped=true", build_step["run"])
            for step in steps:
                uses = step.get("uses")
                if uses:
                    self.assertRegex(uses, r"@[0-9a-f]{40}$")
        for step in jobs["sign"]["steps"]:
            uses = step.get("uses")
            if uses:
                self.assertRegex(uses, r"@[0-9a-f]{40}$")

        # Kyverno verify-images covers both `logos` and `laplace`.
        ns_values = self.verify_policy["spec"]["matchConstraints"]["namespaceSelector"]["matchExpressions"][0]["values"]
        self.assertIn("logos", ns_values)
        self.assertIn("laplace", ns_values)

    def test_otlp_scrubber_allows_zero_content_logos_and_laplace_attrs_and_drops_raw_content(self):
        clean_span = {
            "name": "laplace.cosim.verilator",
            "attributes": {
                "service.name": "laplace",
                "traceparent": SAMPLE_TRACEPARENT,
                "aristoteles.oikos.slice": "oikos-solvers.slice",
                "aristoteles.oikos.heavy_solver_flock_wait_ms": 42.5,
                "aristoteles.logos.lane": "heavy",
                "aristoteles.logos.slice_name": "oikos-solvers.slice",
                "aristoteles.logos.verdict": "PROVEN_UNBOUNDED",
                "aristoteles.logos.outcome": "PROVEN_UNBOUNDED",
                "aristoteles.logos.heavy_flock_wait_ms": 18.2,
                "aristoteles.laplace.lane": "heavy",
                "aristoteles.laplace.slice_name": "oikos-solvers.slice",
                "aristoteles.laplace.verdict": "REPRODUCED",
                "aristoteles.laplace.outcome": "REPRODUCED",
                "aristoteles.laplace.epochs_diverged": 0,
                "aristoteles.laplace.heavy_flock_wait_ms": 42.5,
            },
        }
        res_clean = otlp_scrubber.scrub_otlp_span(clean_span)
        self.assertEqual(res_clean["violation_count"], 0, res_clean)
        self.assertEqual(res_clean["dropped_attributes"], [])
        self.assertEqual(res_clean["scorecard"]["otlp_schema_violation_count"], 0)

        # Raw content attributes + path smuggling in allowlisted key MUST be dropped.
        dirty_span = {
            "name": "logos.prove.dirty",
            "attributes": {
                "aristoteles.logos.lane": "heavy",
                "aristoteles.logos.verdict": "/home/ik/secret_nda_pdk/top.sv",  # smuggled raw path -> dropped!
                "aristoteles.laplace.raw_memory_dump": "DEADBEEF",
                "prompt": "proprietary rtl source",
                "file.path": "/var/lib/oikos/vault/secret.tla",
            },
        }
        res_dirty = otlp_scrubber.scrub_otlp_span(dirty_span)
        self.assertEqual(res_dirty["violation_count"], 4)
        self.assertEqual(
            res_dirty["dropped_attributes"],
            [
                "aristoteles.laplace.raw_memory_dump",
                "aristoteles.logos.verdict",
                "file.path",
                "prompt",
            ],
        )
        self.assertEqual(res_dirty["span"]["attributes"], {"aristoteles.logos.lane": "heavy"})
        self.assertEqual(res_dirty["scorecard"]["otlp_schema_violation_count"], 4)
        # Ensure host_slices compact profile stays valid.
        self.assertEqual(host_slices.build_host_manifest("compact_16gb")["physical_ram_mib"], 16384)


if __name__ == "__main__":
    unittest.main()
