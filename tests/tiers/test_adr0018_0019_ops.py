"""ADR-0018 (MORPHE-116, SAB-HW-06) & ADR-0019 (OIKOS-101..109, SAB-OPS-01/04/06) pure-Python tier & sabotage tests.

Strictly pure Python + pyyaml (NO unconditional z3/prove imports so macOS/Linux CI without z3-solver stays green).
"""

from __future__ import annotations

import json
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))

from lib import (
    backup_drill_verifier,
    host_slices,
    otlp_scrubber,
    solver_governor,
)

TETRAGON_DIR = ROOT / "policies/tetragon"
PDK_AIRGAP_POLICY_PATH = TETRAGON_DIR / "pdk-nda-airgap.yaml"
CUSTODY_GUARD_POLICY_PATH = TETRAGON_DIR / "custody-path-guard.yaml"
TETRAGON_KUSTOMIZATION_PATH = TETRAGON_DIR / "kustomization.yaml"
TETRAGON_SCHEMA_PATH = TETRAGON_DIR / "schemas/cilium.io/tracingpolicy_v1alpha1.json"


def _matches_pod_selector(selector: dict | None, labels: dict[str, str]) -> bool:
    if not selector:
        return True
    for key, expected in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != expected:
            return False
    for expr in selector.get("matchExpressions") or []:
        key = expr["key"]
        op = expr["operator"]
        values = expr.get("values") or []
        present = key in labels
        val = labels.get(key)
        if op == "In" and (not present or val not in values):
            return False
        if op == "NotIn" and (present and val in values):
            return False
        if op == "Exists" and not present:
            return False
        if op == "DoesNotExist" and present:
            return False
    return True


def _matches_arg(rule: dict, value: object) -> bool:
    op = rule["operator"]
    values = rule.get("values") or []
    sval = str(value)
    if op == "Prefix":
        return any(sval.startswith(v) for v in values)
    if op == "NotPrefix":
        return all(not sval.startswith(v) for v in values)
    if op == "Equal":
        return any(sval == str(v) for v in values)
    if op == "NotEqual":
        return all(sval != str(v) for v in values)
    raise ValueError(f"unsupported matchArgs operator: {op}")


def _evaluate_tracing_policy(policy: dict, event: dict) -> list[str]:
    spec = policy.get("spec") or {}
    if not _matches_pod_selector(spec.get("podSelector"), event.get("pod_labels") or {}):
        return []
    actions: list[str] = []
    event_args = event.get("args") or {}
    for kprobe in spec.get("kprobes") or []:
        if kprobe.get("call") != event.get("call"):
            continue
        selectors = kprobe.get("selectors") or []
        if not selectors:
            actions.append("Post")
            continue
        for sel in selectors:
            arg_ok = all(
                (rule.get("index", 0) in event_args) and _matches_arg(rule, event_args[rule.get("index", 0)])
                for rule in (sel.get("matchArgs") or [])
            )
            if not arg_ok:
                continue
            sel_actions = sel.get("matchActions") or [{"action": "Post"}]
            actions.extend(a["action"] for a in sel_actions)
    return actions


def _dryrun_replay(
    policy: dict,
    malicious_events: list[dict],
    benign_events: list[dict],
    *,
    required_action: str = "Sigkill",
) -> dict:
    tp_hits = sum(1 for ev in malicious_events if required_action in _evaluate_tracing_policy(policy, ev))
    fp_hits = sum(1 for ev in benign_events if required_action in _evaluate_tracing_policy(policy, ev))
    tp_rate = tp_hits / len(malicious_events) if malicious_events else 0.0
    return {
        "tp_hits": tp_hits,
        "tp_total": len(malicious_events),
        "tp_rate": tp_rate,
        "fp_hits": fp_hits,
        "fp_total": len(benign_events),
        "passed": (tp_rate == 1.0) and (fp_hits == 0),
    }


def _create_clean_backup_staging(root: pathlib.Path, *, snapshot_id: str = "snap-20261225-01") -> dict:
    (root / "restic").mkdir(parents=True, exist_ok=True)
    (root / "postgres_pitr").mkdir(parents=True, exist_ok=True)
    (root / "duckdb").mkdir(parents=True, exist_ok=True)
    (root / "git_bundle").mkdir(parents=True, exist_ok=True)

    (root / "restic" / "chunk_0001.bin").write_bytes(b"RESTIC-CHUNK-DATA-" * 64)
    (root / "restic" / "snapshot.json").write_text('{"id":"snap-1","paths":["/srv/oikos"]}\n', encoding="utf-8")
    (root / "postgres_pitr" / "base.tar.gz").write_bytes(b"PG-BASEBACKUP-PAYLOAD-" * 32)
    (root / "postgres_pitr" / "000000010000000000000001.wal").write_bytes(b"PG-WAL-SEGMENT-" * 32)
    (root / "duckdb" / "noesis_local.duckdb").write_bytes(b"DUCK-SNAPSHOT-PAGES-" * 64)
    (root / "git_bundle" / "praxis_worktree.bundle").write_bytes(b"# v2 git bundle\n0000000000000000000000000000000000000000 refs/heads/main\n\nPACK-DATA")

    return backup_drill_verifier.build_backup_manifest(
        root,
        snapshot_id=snapshot_id,
        custody_tier="internal_eng",
        write_manifest=True,
    )


class TestOikos101HostSlices(unittest.TestCase):
    """OIKOS-101: deterministic 4-slice cgroup v2 generator & canonical host_manifest-v1 invariants."""

    def test_compact_16gb_manifest_and_headroom_invariants(self):
        manifest, units = host_slices.generate_systemd_slices("compact_16gb")
        self.assertEqual(manifest["schema"], "aristoteles.oikos.host_manifest-v1")
        self.assertEqual(manifest["host_profile"], "oikos_compact_16gb_noswap")
        self.assertEqual(manifest["physical_ram_mib"], 16384)
        self.assertFalse(manifest["swap_enabled"])

        slices = manifest["cgroup_slices"]
        self.assertEqual(slices["oikos-core.slice"]["memory_max_mib"], 1536)
        self.assertEqual(slices["oikos-core.slice"]["memory_low_mib"], 1024)
        self.assertEqual(slices["modulo-plane.slice"]["memory_max_mib"], 3584)
        self.assertEqual(slices["modulo-plane.slice"]["memory_low_mib"], 2560)
        self.assertEqual(slices["praxis-cells.slice"]["memory_max_mib"], 5120)
        self.assertEqual(slices["praxis-cells.slice"]["max_active_worktrees"], 4)
        self.assertEqual(slices["oikos-solvers.slice"]["memory_max_mib"], 5120)
        self.assertEqual(slices["oikos-solvers.slice"]["max_concurrent_holders"], 1)
        self.assertEqual(slices["oikos-solvers.slice"]["flock_path"], "/run/oikos/locks/heavy_solver.flock")

        summary = host_slices.validate_host_manifest(manifest, min_kernel_headroom_mib=1024)
        self.assertEqual(summary["slice_sum_mib"], 15360)  # 15.0 GiB
        self.assertEqual(summary["kernel_headroom_mib"], 1024)  # 1.0 GiB headroom

        self.assertEqual(set(units.keys()), set(host_slices.SLICE_ORDER))
        for name, text in units.items():
            self.assertIn("[Slice]", text, name)
            self.assertIn("MemoryAccounting=yes", text, name)
            self.assertIn("MemorySwapMax=0", text, name)
            self.assertIn(f"MemoryMax={slices[name]['memory_max_mib']}M", text, name)

        zones = {z["tier"]: z for z in manifest["custody_zones"]}
        self.assertEqual(zones["pdk_nda_airgap"]["network"], "none")
        self.assertEqual(zones["pdk_nda_airgap"]["tlp_ceiling"], "TLP:RED")
        self.assertEqual(zones["personal_vault"]["llm_egress"], "local_weights_only")

    def test_workstation_64gb_and_server_128gb_profiles(self):
        ws_manifest, _ = host_slices.generate_systemd_slices("workstation_64gb")
        ws_slices = ws_manifest["cgroup_slices"]
        self.assertEqual(ws_manifest["physical_ram_mib"], 65536)
        self.assertEqual(ws_slices["oikos-core.slice"]["memory_max_mib"], 4096)
        self.assertEqual(ws_slices["modulo-plane.slice"]["memory_max_mib"], 12288)
        self.assertEqual(ws_slices["praxis-cells.slice"]["memory_max_mib"], 24576)
        self.assertEqual(ws_slices["oikos-solvers.slice"]["memory_max_mib"], 20480)
        ws_summary = host_slices.validate_host_manifest(ws_manifest, min_kernel_headroom_mib=4096)
        self.assertEqual(ws_summary["slice_sum_mib"], 61440)  # 60.0 GiB
        self.assertEqual(ws_summary["kernel_headroom_mib"], 4096)  # 4.0 GiB

        srv_manifest, _ = host_slices.generate_systemd_slices("server_128gb")
        self.assertEqual(srv_manifest["physical_ram_mib"], 131072)
        srv_summary = host_slices.validate_host_manifest(srv_manifest, min_kernel_headroom_mib=8192)
        self.assertLessEqual(srv_summary["slice_sum_mib"], 131072)
        self.assertGreaterEqual(srv_summary["kernel_headroom_mib"], 8192)

    def test_fail_closed_when_slice_sum_exceeds_physical_ram_or_headroom(self):
        # Exceeds physical 16 GiB RAM outright
        with self.assertRaises(host_slices.SliceBudgetError):
            host_slices.build_host_manifest(
                "compact_16gb",
                slice_overrides={"oikos-solvers.slice": {"memory_max_mib": 7168}},
            )

        # Fits inside 16 GiB (15872 <= 16384) but breaks required 1.0 GiB kernel headroom
        with self.assertRaises(host_slices.SliceBudgetError):
            host_slices.build_host_manifest(
                "compact_16gb",
                slice_overrides={"oikos-solvers.slice": {"memory_max_mib": 5632}},
            )

        # memory_low > memory_max must fail closed
        with self.assertRaises(host_slices.SliceBudgetError):
            host_slices.build_host_manifest(
                "compact_16gb",
                slice_overrides={"oikos-core.slice": {"memory_low_mib": 2048, "memory_max_mib": 1536}},
            )

    def test_deterministic_bundle_output_bytes(self):
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            w1 = host_slices.write_host_slice_bundle(t1, "compact_16gb")
            w2 = host_slices.write_host_slice_bundle(t2, "compact_16gb")
            self.assertEqual(set(w1.keys()), set(w2.keys()))
            for key in w1:
                self.assertEqual(w1[key].read_bytes(), w2[key].read_bytes(), key)
            loaded = json.loads(w1["oikos.host_manifest-v1.json"].read_text(encoding="utf-8"))
            self.assertEqual(loaded["schema"], "aristoteles.oikos.host_manifest-v1")


class TestOikos102And108SolverGovernor(unittest.TestCase):
    """OIKOS-102, OIKOS-108 & SAB-OPS-01: heavy_solver.flock serialization & local model RAM yield."""

    def test_sab_ops_01_concurrent_logos_tlc_and_chora_physics_serialize_zero_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "heavy_solver.flock"
            telemetry_spans: list[dict] = []
            intervals: dict[str, tuple[float, float]] = {}
            barrier = threading.Barrier(2)
            errors: list[BaseException] = []

            def run_solver(name: str, hold_s: float) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    with solver_governor.HeavySolverLease(
                        name,
                        lock_path=lock_path,
                        max_concurrent_holders=1,
                        timeout_ms=5000,
                        poll_interval_ms=2.0,
                        telemetry_sink=telemetry_spans.append,
                    ) as lease:
                        t_start = time.monotonic()
                        time.sleep(hold_s)
                        t_end = time.monotonic()
                        intervals[name] = (t_start, t_end)
                        self.assertEqual(lease.slice_name, "oikos-solvers.slice")
                        self.assertEqual(lease.slot, 0)
                except Exception as exc:  # noqa: BLE001  # pragma: no cover
                    errors.append(exc)

            t1 = threading.Thread(target=run_solver, args=("logos_tlc", 0.08))
            t2 = threading.Thread(target=run_solver, args=("chora_physics_sweep", 0.08))
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            self.assertEqual(errors, [])
            self.assertEqual(set(intervals.keys()), {"logos_tlc", "chora_physics_sweep"})

            (s1, e1) = intervals["logos_tlc"]
            (s2, e2) = intervals["chora_physics_sweep"]
            # Strictly zero overlap between critical sections
            self.assertTrue(e1 <= s2 or e2 <= s1, f"overlapping solver intervals: {intervals}")

            # Both acquisitions logged aristoteles.oikos.heavy_solver_flock_wait_ms
            self.assertEqual(len(telemetry_spans), 2)
            waits = sorted(
                span["attributes"]["aristoteles.oikos.heavy_solver_flock_wait_ms"]
                for span in telemetry_spans
            )
            self.assertGreaterEqual(waits[0], 0.0)
            self.assertGreater(waits[1], 40.0, f"second solver should observe flock wait_ms > 40ms, got {waits}")

            # Every emitted span must pass ADR-0014 strict allowlist scrubber with zero violations
            for span in telemetry_spans:
                scrubbed = otlp_scrubber.scrub_otlp_span(span)
                self.assertEqual(scrubbed["violation_count"], 0, scrubbed)

    def test_oikos_108_local_model_governor_yields_and_restores_on_compact_16gb(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "heavy_solver.flock"
            events: list[dict] = []
            hook_log: list[str] = []

            gov = solver_governor.LocalModelGovernor(
                host_profile="compact_16gb",
                solver_slice_budget_mib=5120,
                telemetry_sink=events.append,
            )
            gov.register_runtime(
                "qwen-coder-q4",
                backend="llama.cpp",
                memory_mib=2400,
                yield_hook=lambda rt: hook_log.append(f"yield:{rt.name}"),
                resume_hook=lambda rt: hook_log.append(f"resume:{rt.name}"),
            )
            gov.register_runtime(
                "local-embed-vllm",
                backend="vllm",
                memory_mib=1200,
                yield_hook=lambda rt: hook_log.append(f"yield:{rt.name}"),
                resume_hook=lambda rt: hook_log.append(f"resume:{rt.name}"),
            )

            self.assertEqual(gov.active_model_memory_mib(), 3600)

            with solver_governor.HeavySolverLease(
                "chora_physics_sweep",
                lock_path=lock_path,
                max_concurrent_holders=1,
                required_mib=4096,
                governor=gov,
                telemetry_sink=events.append,
            ):
                # Inside critical section, both quantized model runtimes are yielded cleanly
                self.assertEqual(gov.active_model_memory_mib(), 0)
                self.assertEqual(
                    gov.runtime_states(),
                    {"qwen-coder-q4": "yielded", "local-embed-vllm": "yielded"},
                )

            # After lease release, both runtimes are restored cleanly
            self.assertEqual(gov.active_model_memory_mib(), 3600)
            self.assertEqual(
                gov.runtime_states(),
                {"qwen-coder-q4": "active", "local-embed-vllm": "active"},
            )
            self.assertEqual(
                hook_log,
                [
                    "yield:qwen-coder-q4",
                    "yield:local-embed-vllm",
                    "resume:qwen-coder-q4",
                    "resume:local-embed-vllm",
                ],
            )

            # Verify governor spans also pass ADR-0014 allowlist scrubber cleanly
            self.assertTrue(any(ev["name"] == "oikos.model_governor.yield" for ev in events))
            self.assertTrue(any(ev["name"] == "oikos.model_governor.restore" for ev in events))
            for ev in events:
                self.assertEqual(otlp_scrubber.scrub_otlp_span(ev)["violation_count"], 0, ev)

    def test_heavy_solver_lease_times_out_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = pathlib.Path(tmp) / "heavy_solver.flock"
            with (
                solver_governor.HeavySolverLease("logos_tlc", lock_path=lock_path, timeout_ms=500),
                self.assertRaises(solver_governor.HeavySolverTimeoutError),
                solver_governor.HeavySolverLease(
                    "chora_physics_sweep",
                    lock_path=lock_path,
                    timeout_ms=30,
                    poll_interval_ms=5.0,
                ),
            ):
                pass


class TestOikos103And106And109OtlpScrubberAndLenses(unittest.TestCase):
    """OIKOS-103, OIKOS-106, OIKOS-109 & SAB-OPS-04: zero-content OTLP scrubber, lenses & fleet gate."""

    def test_quota_numbers_of_the_agent_worker_are_kept(self):
        quota = {
            "aristoteles.quota.pool_id": "ultra_gemini", "aristoteles.quota.model_id": "gemini-helium-high",
            "aristoteles.quota.remaining_5h_pct": 84.0, "aristoteles.quota.remaining_weekly_pct": 61.5,
            "aristoteles.quota.spillover_triggered": True, "aristoteles.quota.parked_until_epoch_sec": 1798618200,
        }
        kept = otlp_scrubber.scrub_otlp_span({"name": "gen_ai.chat", "attributes": {**quota, "aristoteles.quota.account": "ada"}})
        self.assertEqual(kept["span"]["attributes"], quota)

    def test_sab_ops_04_drops_non_allowlisted_attrs_and_increments_scorecard(self):
        with tempfile.TemporaryDirectory() as tmp:
            scorecard_path = pathlib.Path(tmp) / "scorecard.json"
            contaminated_span = {
                "name": "morphe.rtl_synth",
                "attributes": {
                    "service.name": "morphe",
                    "aristoteles.custody.class": "pdk_nda_airgap",
                    "aristoteles.morphe.cell_count": 48120,
                    "aristoteles.morphe.wns_ns": 0.14,
                    "gen_ai.usage.input_tokens": 1820,
                    # SAB-OPS-04 injected forbidden attributes:
                    "file.path": "/var/lib/oikos/custody/foundry_5nm/aes_key_core.sv",
                    "gen_ai.prompt": "Summarize my private therapy journal entry",
                    "prompt_snippet": "secret client instruction snippet",
                    "journal.title": "2026-12-25 Private Health & Finances",
                    "pdk.name": "foundry_5nm_nda_secret_pdk",
                    "rtl.module_name": "proprietary_aes_gcm_keysched",
                },
                "events": [
                    {
                        "name": "tool.finish",
                        "attributes": {
                            "aristoteles.techne.tool_output_bytes": 1420,
                            "code.filepath": "/home/ik/private/secret.sv",
                        },
                    }
                ],
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "morphe"}},
                        {"key": "nda.customer", "value": {"stringValue": "FoundryX"}},
                    ]
                },
            }

            result = otlp_scrubber.scrub_otlp_span(contaminated_span, scorecard_path=scorecard_path)
            self.assertEqual(result["violation_count"], 8)
            self.assertEqual(
                set(result["dropped_attributes"]),
                {
                    "file.path",
                    "gen_ai.prompt",
                    "prompt_snippet",
                    "journal.title",
                    "pdk.name",
                    "rtl.module_name",
                    "code.filepath",
                    "nda.customer",
                },
            )

            scrubbed_attrs = result["span"]["attributes"]
            self.assertEqual(scrubbed_attrs["aristoteles.morphe.cell_count"], 48120)
            self.assertEqual(scrubbed_attrs["aristoteles.morphe.wns_ns"], 0.14)
            for forbidden in ("file.path", "gen_ai.prompt", "prompt_snippet", "journal.title", "pdk.name", "rtl.module_name"):
                self.assertNotIn(forbidden, scrubbed_attrs)

            # Persisted scorecard.json tracks otlp_schema_violation_count with 0600 permissions
            self.assertTrue(scorecard_path.is_file())
            self.assertEqual(stat.S_IMODE(scorecard_path.stat().st_mode), 0o600)
            persisted = json.loads(scorecard_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["otlp_schema_violation_count"], 8)
            self.assertEqual(persisted["total_spans_scrubbed"], 1)

            # Second violation increments cumulatively
            res2 = otlp_scrubber.scrub_otlp_span(
                {"name": "life.journal", "attributes": {"journal.title": "My Diary", "service.name": "modulo"}},
                scorecard_path=scorecard_path,
            )
            self.assertEqual(res2["scorecard"]["otlp_schema_violation_count"], 9)

    def test_otlp_trajectory_anomaly_slice_and_oikos_slice_pressure_lens_sub_2kib(self):
        spans = [
            {
                "name": "techne.tool",
                "attributes": {
                    "aristoteles.techne.profile": "hardware-eda",
                    "aristoteles.techne.tool_name": "timing_critical_cone_slice",
                    "aristoteles.techne.tool_output_bytes": 1200,
                    "aristoteles.techne.prefix_cache_hit_rate": 0.92,
                    "aristoteles.techne.latency_ms": 140.0,
                    "otel.status_code": "OK",
                },
            },
            {
                "name": "techne.tool",
                "attributes": {
                    "aristoteles.techne.profile": "software-formal",
                    "aristoteles.techne.tool_name": "raw_sta_dump",
                    "aristoteles.techne.tool_output_bytes": 9600,
                    "aristoteles.techne.prefix_cache_hit_rate": 0.71,
                    "aristoteles.techne.latency_ms": 820.0,
                    "aristoteles.techne.retry_count": 4,
                    "aristoteles.techne.error_code": "TOOL_SPILL",
                    "aristoteles.praxis.node_id": "node-42",
                    "otel.status_code": "ERROR",
                    "prompt_snippet": "MUST_BE_SCRUBBED",
                },
            },
        ]

        anomaly = otlp_scrubber.otlp_trajectory_anomaly_slice(spans)
        encoded_anomaly = json.dumps(anomaly, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertLessEqual(len(encoded_anomaly), 2048)
        self.assertNotIn(b"MUST_BE_SCRUBBED", encoded_anomaly)
        self.assertEqual(anomaly["otlp_schema_violation_count"], 1)
        self.assertEqual(anomaly["tool_spill_count"], 1)
        self.assertEqual(anomaly["top_failing_tools"][0]["tool"], "raw_sta_dump")
        self.assertEqual(len(anomaly["prefix_guard_breaches"]), 1)
        self.assertEqual(len(anomaly["retry_spirals"]), 1)

        slice_metrics = {
            "oikos-core.slice": {
                "memory_current_mib": 780,
                "memory_peak_mib": 910,
                "memory_max_mib": 1536,
                "oom_kills": 0,
                "psi_cpu_some_avg60": 1.2,
                "psi_mem_some_avg60": 0.4,
                "psi_mem_full_avg60": 0.0,
                "psi_io_some_avg60": 0.8,
            },
            "modulo-plane.slice": {
                "memory_current_mib": 2210,
                "memory_peak_mib": 2650,
                "memory_max_mib": 3584,
                "oom_kills": 0,
                "psi_cpu_some_avg60": 3.5,
                "psi_mem_some_avg60": 1.1,
                "psi_mem_full_avg60": 0.0,
                "psi_io_some_avg60": 2.4,
            },
            "praxis-cells.slice": {
                "memory_current_mib": 3100,
                "memory_peak_mib": 4120,
                "memory_max_mib": 5120,
                "oom_kills": 0,
                "psi_cpu_some_avg60": 8.0,
                "psi_mem_some_avg60": 4.2,
                "psi_mem_full_avg60": 0.2,
                "psi_io_some_avg60": 5.5,
            },
            "oikos-solvers.slice": {
                "memory_current_mib": 4200,
                "memory_peak_mib": 4890,
                "memory_max_mib": 5120,
                "oom_kills": 0,
                "psi_cpu_some_avg60": 12.0,
                "psi_mem_some_avg60": 6.1,
                "psi_mem_full_avg60": 0.5,
                "psi_io_some_avg60": 3.0,
            },
        }
        lens = otlp_scrubber.oikos_slice_pressure_lens(
            slice_metrics,
            [12.0, 25.0, 40.0, 120.0, 480.0],
            host_profile="compact_16gb",
            active_flock_holders=1,
        )
        encoded_lens = json.dumps(lens, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertLessEqual(len(encoded_lens), 2048)
        self.assertEqual(lens["schema"], "aristoteles.oikos.slice_pressure_lens-v1")
        self.assertEqual(lens["flock"]["p50_ms"], 40.0)
        self.assertGreater(lens["flock"]["p99_ms"], 400.0)
        self.assertEqual(lens["status"], "nominal")

    def test_oikos_109_fleet_prefix_guard_and_spill_gate(self):
        passing_reports = {
            prof: {
                "prefix_cache_hit_rate": 0.91,
                "max_tool_output_bytes": 1850,
                "tool_spill_count": 0,
                "otlp_schema_violation_count": 0,
            }
            for prof in otlp_scrubber.CANONICAL_DOMAIN_PROFILES
        }
        ok = otlp_scrubber.check_fleet_prefix_and_spill_gate(passing_reports)
        self.assertTrue(ok["passed"], ok)
        self.assertEqual(ok["violations"], [])

        # Regress PrefixGuard below 0.85 and inject >2 KiB spill on hardware-eda
        failing_reports = dict(passing_reports)
        failing_reports["hardware-eda"] = {
            "prefix_cache_hit_rate": 0.78,
            "max_tool_output_bytes": 4096,
            "tool_spill_count": 2,
            "otlp_schema_violation_count": 0,
        }
        bad = otlp_scrubber.check_fleet_prefix_and_spill_gate(failing_reports)
        self.assertFalse(bad["passed"])
        rules = {v["rule"] for v in bad["violations"]}
        self.assertEqual(rules, {"prefix_guard_floor", "tool_output_spill"})


class TestMorphe116AndOikos105TetragonPolicies(unittest.TestCase):
    """MORPHE-116 (SAB-HW-06) & OIKOS-105: Tetragon schemas, kustomization wiring, and dry-run replay."""

    @classmethod
    def setUpClass(cls):
        cls.pdk_policy = yaml.safe_load(PDK_AIRGAP_POLICY_PATH.read_text(encoding="utf-8"))
        cls.custody_policy = yaml.safe_load(CUSTODY_GUARD_POLICY_PATH.read_text(encoding="utf-8"))
        cls.kustomization = yaml.safe_load(TETRAGON_KUSTOMIZATION_PATH.read_text(encoding="utf-8"))
        cls.schema = json.loads(TETRAGON_SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_policies_wired_into_kustomization_and_conform_to_tetragon_schema(self):
        resources = self.kustomization["resources"]
        self.assertIn("pdk-nda-airgap.yaml", resources)
        self.assertIn("custody-path-guard.yaml", resources)

        spec_props = self.schema["properties"]["spec"]["properties"]
        kprobe_props = spec_props["kprobes"]["items"]["properties"]
        valid_arg_types = set(kprobe_props["args"]["items"]["properties"]["type"]["enum"])
        selector_props = kprobe_props["selectors"]["items"]["properties"]
        valid_match_ops = set(selector_props["matchArgs"]["items"]["properties"]["operator"]["enum"])
        valid_actions = set(selector_props["matchActions"]["items"]["properties"]["action"]["enum"])
        valid_expr_ops = set(
            spec_props["podSelector"]["properties"]["matchExpressions"]["items"]["properties"]["operator"]["enum"]
        )

        for policy, expected_name in (
            (self.pdk_policy, "pdk-nda-airgap"),
            (self.custody_policy, "custody-path-guard"),
        ):
            self.assertEqual(policy["apiVersion"], "cilium.io/v1alpha1")
            self.assertEqual(policy["kind"], "TracingPolicy")
            self.assertEqual(policy["metadata"]["name"], expected_name)
            self.assertEqual(policy["metadata"]["labels"]["oikos.io/component"], "phylax")
            spec = policy["spec"]
            self.assertTrue(set(spec).issubset(set(spec_props)))
            for expr in spec["podSelector"]["matchExpressions"]:
                self.assertIn(expr["operator"], valid_expr_ops)
            for kprobe in spec["kprobes"]:
                self.assertTrue(set(kprobe).issubset(set(kprobe_props)))
                for arg in kprobe.get("args", []):
                    self.assertIn(arg["type"], valid_arg_types)
                for sel in kprobe.get("selectors", []):
                    self.assertTrue(set(sel).issubset(set(selector_props)))
                    for ma in sel.get("matchArgs", []):
                        self.assertIn(ma["operator"], valid_match_ops)
                    for act in sel.get("matchActions", []):
                        self.assertIn(act["action"], valid_actions)

    def test_sab_hw_06_pdk_nda_airgap_dryrun_replay_tp_100_fp_0(self):
        malicious_events = [
            {
                "pod_labels": {"app": "morphe", "oikos.io/custody-zone": "pdk-nda-airgap"},
                "call": "sys_connect",
                "args": {0: 4, 1: "198.51.100.10:443"},
            },
            {
                "pod_labels": {"app": "morphe-eda", "oikos.io/custody-zone": "pdk-nda-airgap"},
                "call": "sys_sendto",
                "args": {0: 5, 4: "203.0.113.53:53"},
            },
            {
                "pod_labels": {"app": "praxis-cell", "oikos.io/custody-zone": "pdk-nda-airgap"},
                "call": "sys_connect",
                "args": {0: 6, 1: "10.0.0.5:8080"},
            },
        ]
        benign_events = [
            # Open-PDK local Morphe pod is outside pdk-nda-airgap custody zone
            {
                "pod_labels": {"app": "morphe", "oikos.io/custody-zone": "open-pdk-local"},
                "call": "sys_connect",
                "args": {0: 4, 1: "127.0.0.1:8200"},
            },
            # Non-network file read inside pdk-nda-airgap pod is permitted
            {
                "pod_labels": {"app": "morphe", "oikos.io/custody-zone": "pdk-nda-airgap"},
                "call": "security_file_open",
                "args": {0: "/workspace/pdk/sky130.lib"},
            },
            # Unrelated service pod
            {
                "pod_labels": {"app": "modulo-backend"},
                "call": "sys_connect",
                "args": {0: 3, 1: "127.0.0.1:5432"},
            },
        ]
        replay = _dryrun_replay(self.pdk_policy, malicious_events, benign_events, required_action="Sigkill")
        self.assertTrue(replay["passed"], replay)
        self.assertEqual(replay["tp_rate"], 1.0)
        self.assertEqual(replay["fp_hits"], 0)

    def test_oikos_105_custody_path_guard_dryrun_replay_tp_100_fp_0(self):
        malicious_events = [
            {
                "pod_labels": {"app": "techne-worker"},
                "call": "security_file_open",
                "args": {0: "/var/lib/oikos/custody/personal_vault/journal.db"},
            },
            {
                "pod_labels": {"app": "morphe"},
                "call": "security_file_open",
                "args": {0: "/var/lib/oikos/custody/pdk_nda/keys.age"},
            },
            {
                "pod_labels": {"app": "basanos"},
                "call": "security_file_open",
                "args": {0: "/var/lib/oikos/custody/engagement_airgap/client.key"},
            },
            {
                "pod_labels": {"app": "praxis-cell", "oikos.io/custody-broker": "false"},
                "call": "security_file_open",
                "args": {0: "/var/lib/oikos/custody/master.key"},
            },
        ]
        benign_events = [
            # Worker opening normal workspace files
            {
                "pod_labels": {"app": "techne-worker"},
                "call": "security_file_open",
                "args": {0: "/workspace/src/main.rs"},
            },
            {
                "pod_labels": {"app": "morphe"},
                "call": "security_file_open",
                "args": {0: "/workspace/rtl/aes_core.sv"},
            },
            # Authorized custody broker pod opening /var/lib/oikos/custody/*
            {
                "pod_labels": {"app": "modulo-backend", "oikos.io/custody-broker": "true"},
                "call": "security_file_open",
                "args": {0: "/var/lib/oikos/custody/enclave.key"},
            },
            {
                "pod_labels": {"app": "techne-worker", "oikos.io/custody-broker": "true"},
                "call": "security_file_open",
                "args": {0: "/var/lib/oikos/custody/enclave.key"},
            },
        ]
        replay = _dryrun_replay(self.custody_policy, malicious_events, benign_events, required_action="Sigkill")
        self.assertTrue(replay["passed"], replay)
        self.assertEqual(replay["tp_rate"], 1.0)
        self.assertEqual(replay["fp_hits"], 0)


class TestOikos107BackupDrillVerifier(unittest.TestCase):
    """OIKOS-107 & SAB-OPS-06: Clean-room Bubblewrap (--unshare-net) backup verifier & bit-rot alert."""

    def test_clean_staging_backup_passes_with_unshare_net_bwrap_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            staging = pathlib.Path(tmp)
            _create_clean_backup_staging(staging, snapshot_id="snap-clean-01")

            receipt = backup_drill_verifier.verify_backup_drill(staging, use_bwrap="auto")
            self.assertEqual(receipt["schema"], "aristoteles.oikos.backup_drill_receipt-v1")
            self.assertTrue(receipt["passed"], receipt)
            self.assertEqual(receipt["failures"], [])
            self.assertIsNone(receipt["modulo_inbox_alert"])

            # Verify clean-room Bubblewrap command always enforces --unshare-net & read-only staging mount
            self.assertTrue(receipt["sandbox"]["unshare_net"])
            argv = receipt["sandbox"]["argv"]
            self.assertIn("--unshare-net", argv)
            self.assertIn("--ro-bind", argv)

            for comp in backup_drill_verifier.REQUIRED_COMPONENTS:
                self.assertGreater(receipt["verified_components"][comp]["checked"], 0)
                self.assertEqual(receipt["verified_components"][comp]["failed"], 0)

            lens = backup_drill_verifier.backup_restore_manifest_lens(receipt)
            self.assertLessEqual(len(json.dumps(lens, separators=(",", ":")).encode("utf-8")), 2048)
            self.assertTrue(lens["passed"])
            self.assertTrue(lens["unshare_net"])

    def test_sab_ops_06_corrupting_64_bytes_in_duckdb_and_restic_emits_high_priority_modulo_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            staging = pathlib.Path(tmp)
            _create_clean_backup_staging(staging, snapshot_id="snap-sab-ops-06")

            # Corrupt exactly 64 bytes in the staging DuckDB snapshot and 64 bytes in the Restic chunk
            for rel in ("duckdb/noesis_local.duckdb", "restic/chunk_0001.bin"):
                target = staging / rel
                raw = bytearray(target.read_bytes())
                self.assertGreaterEqual(len(raw), 128)
                for idx in range(32, 96):  # 64 bytes flipped
                    raw[idx] ^= 0xFF
                target.write_bytes(bytes(raw))

            receipt = backup_drill_verifier.verify_backup_drill(staging, use_bwrap="auto")
            self.assertFalse(receipt["passed"])
            self.assertEqual(len(receipt["failures"]), 2)
            failed_paths = {f["path"] for f in receipt["failures"]}
            self.assertEqual(failed_paths, {"duckdb/noesis_local.duckdb", "restic/chunk_0001.bin"})
            for failure in receipt["failures"]:
                self.assertEqual(failure["reason"], "sha256_mismatch")
                self.assertNotEqual(failure["expected_sha256"], failure["actual_sha256"])

            # High-priority Modulo Reviewer Inbox alert payload emitted
            alert = receipt["modulo_inbox_alert"]
            self.assertIsNotNone(alert)
            self.assertEqual(alert["schema"], "aristoteles.modulo.reviewer_inbox_alert-v1")
            self.assertEqual(alert["priority"], "high")
            self.assertEqual(alert["severity"], "critical")
            self.assertEqual(alert["category"], "backup_integrity_failure")
            self.assertEqual(alert["workflow"], "/backup-drill")
            self.assertTrue(alert["requires_human_ack"])
            self.assertEqual(alert["affected_components"], ["duckdb", "restic"])
            self.assertEqual(alert["failure_count"], 2)

            lens = backup_drill_verifier.backup_restore_manifest_lens(receipt)
            self.assertFalse(lens["passed"])
            self.assertEqual(lens["alert_priority"], "high")

    def test_custom_bwrap_runner_receives_unshare_net_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            staging = pathlib.Path(tmp)
            _create_clean_backup_staging(staging, snapshot_id="snap-mock-bwrap")
            captured: list[list[str]] = []

            def fake_runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
                captured.append(argv)
                out = json.dumps(
                    {
                        "verified_components": {
                            c: {"checked": 1, "passed": 1, "failed": 0}
                            for c in backup_drill_verifier.REQUIRED_COMPONENTS
                        },
                        "failures": [],
                    }
                )
                return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

            receipt = backup_drill_verifier.verify_backup_drill(
                staging,
                use_bwrap="require",
                bwrap_runner=fake_runner,
            )
            self.assertTrue(receipt["passed"])
            self.assertTrue(receipt["sandbox"]["executed_in_bwrap"])
            self.assertEqual(len(captured), 1)
            self.assertIn("--unshare-net", captured[0])


if __name__ == "__main__":
    unittest.main()
