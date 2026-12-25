"""Autarkeia (OIKOS-207) unit tests: CPU thermal sampling, PSI/thermal shedding, and heavy_solver.flock serialization."""
import asyncio
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(ROOT / "apps/praxis"))

import heavy_lock  # noqa: E402
from lib import heavy, profile, telemetry  # noqa: E402


class AutarkeiaThermalAndShedding(unittest.TestCase):
    def test_cpu_thermal_sampling_prefers_pkg_zone_and_handles_missing(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            # Missing directory -> graceful None
            self.assertIsNone(telemetry.cpu_temp_celsius(root / "missing"))

            # Empty directory -> graceful None
            thermal = root / "thermal"
            thermal.mkdir()
            self.assertIsNone(telemetry.cpu_temp_celsius(thermal))

            # Fallback zone only
            z0 = thermal / "thermal_zone0"
            z0.mkdir()
            (z0 / "type").write_text("iwlwifi_1\n")
            (z0 / "temp").write_text("48500\n")
            self.assertEqual(telemetry.cpu_temp_celsius(thermal), 48.5)

            # CPU package zone takes precedence over peripheral sensor
            z1 = thermal / "thermal_zone1"
            z1.mkdir()
            (z1 / "type").write_text("x86_pkg_temp\n")
            (z1 / "temp").write_text("72300\n")
            self.assertEqual(telemetry.cpu_temp_celsius(thermal), 72.3)

            # Measured host row includes cpu_temp_c alongside PSI
            proc_p = root / "pressure"
            proc_p.mkdir()
            (proc_p / "memory").write_text("some avg10=1.00 avg60=12.50 avg300=5.00 total=100\nfull avg10=0.00 avg60=1.25 avg300=0.50 total=10\n")
            (proc_p / "io").write_text("some avg10=2.00 avg60=8.00 avg300=3.00 total=200\nfull avg10=0.50 avg60=2.00 avg300=1.00 total=20\n")
            row = telemetry.measured(root, "2026-12-25T00:00:00.000Z", "compact", "host", proc_p, thermal_root=thermal)
            self.assertEqual(row["cpu_temp_c"], 72.3)
            self.assertEqual(row["memory_some_avg60"], 12.5)
            self.assertEqual(row["io_full_avg60"], 2.0)

            # Missing thermal in container/VM -> None in row, 0 in CSV
            row_no_temp = telemetry.measured(root, "2026-12-25T00:00:00.000Z", "compact", "host", proc_p, thermal_root=root / "none")
            self.assertIsNone(row_no_temp["cpu_temp_c"])
            self.assertEqual(telemetry._csv_row(row_no_temp)["cpu_temp_c"], 0)

    def test_psi_and_thermal_shedding_trips_at_threshold_and_spares_control_plane(self):
        # Below thresholds -> clear
        clear = telemetry.evaluate_shedding((5.0, 1.0), (10.0, 2.0), 65.0)
        self.assertFalse(clear["shed"])
        self.assertEqual(clear["reasons"], [])
        self.assertEqual(clear["protected_slice"], "oikos-control.slice")

        # Memory PSI breach trips shedding
        mem_trip = telemetry.evaluate_shedding((26.0, 2.0), (5.0, 0.5), 60.0)
        self.assertTrue(mem_trip["shed"])
        self.assertTrue(any("memory.pressure some" in r for r in mem_trip["reasons"]))

        # IO PSI full breach trips shedding
        io_trip = telemetry.evaluate_shedding((2.0, 0.0), (20.0, 16.0), 60.0)
        self.assertTrue(io_trip["shed"])
        self.assertTrue(any("io.pressure full" in r for r in io_trip["reasons"]))

        # Thermal threshold breach trips shedding
        hot_trip = telemetry.evaluate_shedding((2.0, 0.0), (5.0, 0.0), 87.5)
        self.assertTrue(hot_trip["shed"])
        self.assertTrue(any("cpu_temp_c=87.5C" in r for r in hot_trip["reasons"]))

        # Enforce shedding: writes sentinel, pauses only batch workers, NEVER touches oikos-control.slice
        with tempfile.TemporaryDirectory() as work:
            run_dir = pathlib.Path(work)
            attempted = ["caddy", "authelia", "postgres", "modulo-backend", "praxis", "laplace", "metron"]
            with mock.patch.object(telemetry.compose, "call") as comp_call:
                comp_call.side_effect = [
                    mock.Mock(stdout="caddy\npostgres\nmodulo-backend\npraxis\nlaplace\nmetron\n"),
                    mock.Mock(returncode=0),
                ]
                enforced = telemetry.enforce_shedding(
                    hot_trip, run_dir, pause_containers=True, profile_name="compact", services=attempted,
                )
            self.assertEqual(enforced["state"], "paused")
            self.assertEqual(set(enforced["paused_services"]), {"laplace", "metron"})
            self.assertEqual(set(enforced["skipped_control_plane"]), {"caddy", "authelia", "postgres", "modulo-backend", "praxis"})
            # Verify docker compose pause command NEVER includes any control-plane service
            pause_cmd = comp_call.call_args_list[1].args
            self.assertEqual(pause_cmd[1], "pause")
            self.assertFalse(set(pause_cmd[2:]) & telemetry.CONTROL_PLANE_SERVICES)
            # Sentinel file is present and readable via is_batch_paused()
            paused_state = telemetry.is_batch_paused(run_dir)
            self.assertIsNotNone(paused_state)
            self.assertTrue(paused_state["paused"])
            self.assertIn("techne-train", paused_state["targets"])
            self.assertIn("laplace-sim", paused_state["targets"])

            # Recovery clears sentinel and unpauses batch containers
            with mock.patch.object(telemetry.compose, "call") as comp_call:
                comp_call.side_effect = [
                    mock.Mock(stdout="laplace\nmetron\n"),
                    mock.Mock(returncode=0),
                ]
                recovered = telemetry.enforce_shedding(
                    clear, run_dir, pause_containers=True, profile_name="compact", services=attempted,
                )
            self.assertEqual(recovered["state"], "clear")
            self.assertIsNone(telemetry.is_batch_paused(run_dir))
            self.assertEqual(set(recovered["unpaused_services"]), {"laplace", "metron"})

    def test_oikosctl_shed_cli_runs_cleanly(self):
        with tempfile.TemporaryDirectory() as work:
            env = {**os.environ, "OIKOS_RUN": work}
            proc = subprocess.run(
                [str(ROOT / "ops/oikosctl"), "shed", "--dry-run", "--json"],
                capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema"], telemetry.SHED_SCHEMA)
            self.assertEqual(data["protected_slice"], "oikos-control.slice")
            self.assertIn("modulo-backend", data["protected_services"])


class AutarkeiaConcurrentHeavyLockSerialization(unittest.TestCase):
    def test_simultaneous_praxis_logos_and_metron_serialize_on_compact(self):
        compact = profile.load("compact")
        slots = int(compact["OIKOS_HEAVY_SLOTS"])
        self.assertEqual(slots, 1, "compact profile must enforce OIKOS_HEAVY_SLOTS=1")
        heavy_services = compact["OIKOS_HEAVY"].split()

        with tempfile.TemporaryDirectory() as work:
            lock_dir = pathlib.Path(work)
            active = 0
            max_concurrent = 0
            intervals = {}
            observed_tasks = []

            class LogosValidator:
                async def validate(self, source, check):
                    nonlocal active, max_concurrent
                    active += 1
                    max_concurrent = max(max_concurrent, active)
                    start = time.monotonic()
                    observed_tasks.append(heavy.holders(lock_dir, slots)[0]["task"])
                    # While Logos holds the only compact slot, another acquisition must see busy
                    if heavy.acquire(lock_dir, slots) is not None:
                        raise AssertionError("slot 0 should be exclusively locked by logos")
                    await asyncio.sleep(0.18)
                    intervals["logos"] = (start, time.monotonic())
                    active -= 1
                    return "logos-ok"

            class MetronValidator:
                transport = SimpleNamespace(base_url="https://metron.metron.svc:8150")

                async def validate(self, source, check):
                    nonlocal active, max_concurrent
                    active += 1
                    max_concurrent = max(max_concurrent, active)
                    start = time.monotonic()
                    observed_tasks.append(heavy.holders(lock_dir, slots)[0]["task"])
                    if heavy.acquire(lock_dir, slots) is not None:
                        raise AssertionError("slot 0 should be exclusively locked by metron")
                    await asyncio.sleep(0.18)
                    intervals["metron"] = (start, time.monotonic())
                    active -= 1
                    return "metron-ok"

            self.assertTrue(heavy_lock.wrap_async_validator(LogosValidator, lock_dir, slots, wait=5.0, heavy_services=heavy_services))
            self.assertTrue(heavy_lock.wrap_async_validator(MetronValidator, lock_dir, slots, wait=5.0, heavy_services=heavy_services))

            async def dispatch_both():
                return await asyncio.gather(
                    LogosValidator().validate(None, SimpleNamespace(check_id="prove")),
                    MetronValidator().validate(None, SimpleNamespace(check_id="refine")),
                )

            results = asyncio.run(dispatch_both())
            self.assertEqual(results, ["logos-ok", "metron-ok"])
            self.assertEqual(max_concurrent, 1, "logos and metron overlapped despite OIKOS_HEAVY_SLOTS=1")
            self.assertEqual(set(observed_tasks), {"praxis:logos", "praxis:metron"})
            (l_start, l_end), (m_start, m_end) = intervals["logos"], intervals["metron"]
            self.assertTrue(l_end <= m_start or m_end <= l_start, f"overlapping intervals: {intervals}")
            # Slot released cleanly after both complete
            self.assertEqual(heavy.holders(lock_dir, slots), [None])


if __name__ == "__main__":
    unittest.main()
