"""ADR-0022 (LAPLACE-304, LAPLACE-314, SAB-LAPLACE-05): Two-lane `:8350` Laplace slice
governance, scoped `/dev/kvm` admission verification, and Tetragon runtime guard audit.

Implements ADR-0022 §4 #7, §5, and §6 on Oikos hosts:

- **Fast Single-Trace & Slicer Lane** (`LAPLACE-304`): executes inside `praxis-cells.slice`
  (`<= 512 MiB` CoW working set, `<= 30s` wall cap, per-cell `--unshare-net`), **never blocks on
  `/run/oikos/locks/heavy_solver.flock`**.
- **Heavy Fault-Tree & HW/SW Co-Sim Lane** (`LAPLACE-304`, `SAB-LAPLACE-05`): executes inside
  `oikos-solvers.slice` (`MemoryMax = 5120 MiB` on `compact`, `20480 MiB` on `workstation`),
  **must acquire `/run/oikos/locks/heavy_solver.flock`** via `ops/lib/solver_governor.py` so a
  50,000-cycle `Verilator` `/hw-cosim` sweep and a `Logos` `SymbiYosys` run serialize cleanly on
  `compact_16gb` with `0` OOM kills, recording `aristoteles.laplace.*` +
  `aristoteles.oikos.heavy_solver_flock_wait_ms` in zero-content ADR-0014 OTLP spans scrubbed by
  `ops/lib/otlp_scrubber.py`.
- **Scoped `/dev/kvm` & Tetragon Runtime Guard Verification (`LAPLACE-314`)**: validates rootless
  non-root `laplace` securityContext, scoped `/dev/kvm` device-plugin admission policy, and
  existing Cilium Tetragon `io-uring-and-ptrace-deny` policy coverage on outer worker shells.
"""

from __future__ import annotations

import dataclasses
import pathlib
import re
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar

from . import host_slices, otlp_scrubber, solver_governor

T = TypeVar("T")

LAPLACE_PORT = 8350

FAST_SLICE_NAME = "praxis-cells.slice"
FAST_LANE_MAX_COW_MIB = 512
FAST_LANE_MAX_WALL_S = 30.0
FAST_LANE_DEFAULT_MAX_CONCURRENT = 2

HEAVY_SLICE_NAME = solver_governor.SOLVER_SLICE_NAME
HEAVY_MEMORY_MAX_COMPACT_MIB = 5120
HEAVY_MEMORY_MAX_WORKSTATION_MIB = 20480
HEAVY_MEMORY_MAX_SERVER_MIB = 40960
HEAVY_SLOTS_COMPACT = 1

LAPLACE_FLOCK_PATH = solver_governor.DEFAULT_FLOCK_PATH
LAPLACE_FLOCK_WAIT_ATTR = solver_governor.FLOCK_WAIT_ATTR

LAPLACE_RECEIPT_SCHEMA = "laplace.receipt-v1"
LAPLACE_GUARD_SCHEMA = "laplace.runtime_guard_audit-v1"

FAST_LANE_OPERATIONS: frozenset[str] = frozenset({
    "laplace_trace_inspect",
    "laplace/inspect_slice",
    "watch_last_write",
    "single_trace_replay",
    "laplace/replay_bundle",
    "bugfix_reproducer_check",
    "ops_triage_slice",
})

HEAVY_LANE_OPERATIONS: frozenset[str] = frozenset({
    "fault_schedule_probe",
    "laplace/probe_fault_schedule",
    "ddmin_minimize",
    "witness_minimize",
    "unk_deaddrop",
    "supply_chain_detonate",
    "hw_cosim",
    "laplace/run_hw_cosim",
    "verilator_cosim_sweep",
})

VALID_LAPLACE_OUTCOMES: frozenset[str] = frozenset({
    "REPRODUCED",
    "NOT_REPRODUCED",
    "NONDETERMINISM_LEAK_FAULT",
    "UNINITIALIZED_HW_STATE_LEAK",
    "VERIFIED",
    "ERROR",
})

DEFAULT_AUTHORIZED_KVM_APPS: frozenset[str] = frozenset({
    "laplace",
    "laplace-selftest",
    "laplace-sweep",
})

DEFAULT_REQUIRED_OUTER_SHELLS: frozenset[str] = frozenset({
    "audit-core",
    "basanos",
    "techne-worker",
})

_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


class LaplaceAdmissionError(ValueError):
    """Fail-closed error raised when `:8350` Laplace admission violates ADR-0022 budgets."""


class LaplaceRuntimeGuardError(ValueError):
    """Fail-closed error raised when `LAPLACE-314` runtime guard verification fails."""


def _normalize_profile(host_profile: str) -> str:
    lower = host_profile.strip().lower()
    if lower in ("compact", "compact_16gb", "oikos_compact_16gb_noswap"):
        return "compact_16gb"
    if lower in ("workstation", "workstation_64gb", "oikos_workstation_64gb_noswap"):
        return "workstation_64gb"
    if lower in ("server", "server_128gb", "oikos_server_128gb_noswap"):
        return "server_128gb"
    raise LaplaceAdmissionError(
        f"unsupported host_profile {host_profile!r}; expected compact_16gb, workstation_64gb, or server_128gb"
    )


def _check_positive_int(name: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise LaplaceAdmissionError(f"{name} must be a positive integer, got {value!r}")
    return value


def _check_non_negative_int(name: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise LaplaceAdmissionError(f"{name} must be a non-negative integer, got {value!r}")
    return value


@dataclasses.dataclass(frozen=True)
class LaplaceTwoLaneBudget:
    """Validated ADR-0022 §5 two-lane `:8350` Laplace slice budget."""

    host_profile: str = "compact_16gb"
    swap_enabled: bool = False
    fast_slice_name: str = FAST_SLICE_NAME
    fast_cow_max_mib: int = FAST_LANE_MAX_COW_MIB
    fast_wall_cap_s: float = FAST_LANE_MAX_WALL_S
    fast_unshare_net: bool = True
    fast_max_concurrent: int = FAST_LANE_DEFAULT_MAX_CONCURRENT
    heavy_slice_name: str = HEAVY_SLICE_NAME
    heavy_memory_max_mib: int | None = None
    heavy_max_concurrent: int | None = None
    flock_path: pathlib.Path = LAPLACE_FLOCK_PATH

    def __post_init__(self) -> None:
        canonical = _normalize_profile(self.host_profile)
        manifest = host_slices.build_host_manifest(canonical)
        solvers_cfg = manifest["cgroup_slices"][HEAVY_SLICE_NAME]
        if self.heavy_memory_max_mib is None:
            object.__setattr__(self, "heavy_memory_max_mib", int(solvers_cfg["memory_max_mib"]))
        if self.heavy_max_concurrent is None:
            object.__setattr__(self, "heavy_max_concurrent", int(solvers_cfg["max_concurrent_holders"]))
        object.__setattr__(self, "flock_path", pathlib.Path(self.flock_path))
        validate_laplace_budget(self)


def validate_laplace_budget(budget: LaplaceTwoLaneBudget) -> dict[str, Any]:
    """Validate ADR-0022 §5 two-lane slice budgets and network isolation (fail-closed)."""
    if not isinstance(budget, LaplaceTwoLaneBudget):
        raise LaplaceAdmissionError("budget must be a LaplaceTwoLaneBudget instance")
    if not isinstance(budget.swap_enabled, bool):
        raise LaplaceAdmissionError("swap_enabled must be a boolean")

    canonical = _normalize_profile(budget.host_profile)
    if canonical == "compact_16gb" and budget.swap_enabled:
        raise LaplaceAdmissionError(
            f"host profile {budget.host_profile!r} requires swap_enabled=False (ADR-0022 §5)"
        )

    if budget.fast_slice_name != FAST_SLICE_NAME:
        raise LaplaceAdmissionError(
            f"fast_slice_name must be {FAST_SLICE_NAME!r}, got {budget.fast_slice_name!r}"
        )
    if budget.heavy_slice_name != HEAVY_SLICE_NAME:
        raise LaplaceAdmissionError(
            f"heavy_slice_name must be {HEAVY_SLICE_NAME!r}, got {budget.heavy_slice_name!r}"
        )
    if budget.fast_unshare_net is not True:
        raise LaplaceAdmissionError("Laplace Fast Lane requires per-cell --unshare-net (LAPLACE-INV-04)")

    fast_cow = _check_positive_int("fast_cow_max_mib", budget.fast_cow_max_mib)
    fast_conc = _check_positive_int("fast_max_concurrent", budget.fast_max_concurrent)
    heavy_mem = _check_positive_int("heavy_memory_max_mib", budget.heavy_memory_max_mib)
    heavy_slots = _check_positive_int("heavy_max_concurrent", budget.heavy_max_concurrent)

    if (
        not isinstance(budget.fast_wall_cap_s, (int, float))
        or isinstance(budget.fast_wall_cap_s, bool)
        or budget.fast_wall_cap_s <= 0
    ):
        raise LaplaceAdmissionError(f"fast_wall_cap_s must be positive, got {budget.fast_wall_cap_s!r}")

    if fast_cow > FAST_LANE_MAX_COW_MIB:
        raise LaplaceAdmissionError(
            f"fast_cow_max_mib ({fast_cow} MiB) exceeds Fast Lane cap ({FAST_LANE_MAX_COW_MIB} MiB)"
        )
    if float(budget.fast_wall_cap_s) > FAST_LANE_MAX_WALL_S:
        raise LaplaceAdmissionError(
            f"fast_wall_cap_s ({budget.fast_wall_cap_s}s) exceeds Fast Lane cap ({FAST_LANE_MAX_WALL_S}s)"
        )

    if canonical == "compact_16gb":
        if heavy_mem > HEAVY_MEMORY_MAX_COMPACT_MIB:
            raise LaplaceAdmissionError(
                f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds compact oikos-solvers.slice cap "
                f"({HEAVY_MEMORY_MAX_COMPACT_MIB} MiB)"
            )
        if heavy_slots != HEAVY_SLOTS_COMPACT:
            raise LaplaceAdmissionError(
                f"compact_16gb requires heavy_max_concurrent == {HEAVY_SLOTS_COMPACT}, got {heavy_slots}"
            )
    elif canonical == "workstation_64gb":
        if heavy_mem > HEAVY_MEMORY_MAX_WORKSTATION_MIB:
            raise LaplaceAdmissionError(
                f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds workstation oikos-solvers.slice cap "
                f"({HEAVY_MEMORY_MAX_WORKSTATION_MIB} MiB)"
            )
    else:
        if heavy_mem > HEAVY_MEMORY_MAX_SERVER_MIB:
            raise LaplaceAdmissionError(
                f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds server oikos-solvers.slice cap "
                f"({HEAVY_MEMORY_MAX_SERVER_MIB} MiB)"
            )

    if not str(budget.flock_path).strip():
        raise LaplaceAdmissionError("flock_path must be non-empty")

    manifest = host_slices.build_host_manifest(canonical)
    praxis_max = manifest["cgroup_slices"][FAST_SLICE_NAME]["memory_max_mib"]
    solvers_max = manifest["cgroup_slices"][HEAVY_SLICE_NAME]["memory_max_mib"]
    if (fast_cow * fast_conc) > praxis_max:
        raise LaplaceAdmissionError(
            f"fast lane CoW sum ({fast_cow}x{fast_conc} MiB) exceeds {FAST_SLICE_NAME} ({praxis_max} MiB)"
        )
    if heavy_mem > solvers_max:
        raise LaplaceAdmissionError(
            f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds {HEAVY_SLICE_NAME} ({solvers_max} MiB)"
        )

    return {
        "valid": True,
        "port": LAPLACE_PORT,
        "host_profile": canonical,
        "swap_enabled": budget.swap_enabled,
        "fast_lane": {
            "slice_name": budget.fast_slice_name,
            "cow_max_mib": fast_cow,
            "wall_cap_s": float(budget.fast_wall_cap_s),
            "unshare_net": budget.fast_unshare_net,
            "max_concurrent": fast_conc,
            "requires_flock": False,
        },
        "heavy_lane": {
            "slice_name": budget.heavy_slice_name,
            "memory_max_mib": heavy_mem,
            "max_concurrent_holders": heavy_slots,
            "flock_path": str(budget.flock_path),
            "requires_flock": True,
        },
    }


@dataclasses.dataclass(frozen=True)
class LaplaceRequest:
    """Incoming `:8350` Laplace execution/replay/co-sim admission request."""

    operation: str
    cow_working_set_mib: int
    wall_cap_s: float = FAST_LANE_MAX_WALL_S
    unshare_net: bool = True
    cycles: int = 0
    epochs_diverged: int = 0
    outcome: str = "REPRODUCED"
    lane: str | None = None
    traceparent: str | None = None


@dataclasses.dataclass(frozen=True)
class LaplaceAdmissionResult:
    """Outcome of executing a `:8350` Laplace request under two-lane slice governance."""

    lane: str
    slice_name: str
    operation: str
    outcome: str
    epochs_diverged: int
    value: Any
    flock_bypassed: bool
    heavy_flock_wait_ms: float
    wall_ms: float
    cow_working_set_mib: int
    peak_heavy_slice_mib: int
    oom_kills: int
    span: dict[str, Any]


def classify_laplace_lane(request: LaplaceRequest, budget: LaplaceTwoLaneBudget) -> str:
    """Classify and validate a `:8350` Laplace request into `'fast'` or `'heavy'` (fail-closed)."""
    if not isinstance(request.operation, str) or not request.operation.strip():
        raise LaplaceAdmissionError("request.operation must be a non-empty string")
    if request.unshare_net is not True:
        raise LaplaceAdmissionError(
            "Laplace refuses live network access (LAPLACE-INV-04 requires --unshare-net / -nic none)"
        )
    if request.outcome not in VALID_LAPLACE_OUTCOMES:
        raise LaplaceAdmissionError(
            f"invalid Laplace outcome {request.outcome!r}; expected one of {sorted(VALID_LAPLACE_OUTCOMES)}"
        )

    cow_mib = _check_positive_int("request.cow_working_set_mib", request.cow_working_set_mib)
    _check_non_negative_int("request.cycles", request.cycles)
    _check_non_negative_int("request.epochs_diverged", request.epochs_diverged)
    if (
        not isinstance(request.wall_cap_s, (int, float))
        or isinstance(request.wall_cap_s, bool)
        or request.wall_cap_s <= 0
    ):
        raise LaplaceAdmissionError(f"request.wall_cap_s must be positive, got {request.wall_cap_s!r}")

    if request.traceparent is not None and not _TRACEPARENT_RE.fullmatch(request.traceparent):
        raise LaplaceAdmissionError(f"invalid W3C traceparent format: {request.traceparent!r}")

    heavy_cap = int(budget.heavy_memory_max_mib or HEAVY_MEMORY_MAX_COMPACT_MIB)
    op = request.operation.strip().lower()

    if request.lane is not None:
        lane = request.lane.strip().lower()
        if lane not in ("fast", "heavy"):
            raise LaplaceAdmissionError(f"unsupported lane {request.lane!r}; expected 'fast' or 'heavy'")
        if lane == "fast":
            if op in HEAVY_LANE_OPERATIONS:
                raise LaplaceAdmissionError(
                    f"operation {request.operation!r} requires Heavy Co-Sim/Fault-Tree Lane in {HEAVY_SLICE_NAME}"
                )
            if cow_mib > budget.fast_cow_max_mib:
                raise LaplaceAdmissionError(
                    f"fast lane CoW working set ({cow_mib} MiB) exceeds {budget.fast_cow_max_mib} MiB cap"
                )
            if float(request.wall_cap_s) > float(budget.fast_wall_cap_s):
                raise LaplaceAdmissionError(
                    f"fast lane wall cap ({request.wall_cap_s}s) exceeds {budget.fast_wall_cap_s}s cap"
                )
            return "fast"
        if cow_mib > heavy_cap:
            raise LaplaceAdmissionError(
                f"heavy lane memory ({cow_mib} MiB) exceeds {HEAVY_SLICE_NAME} cap ({heavy_cap} MiB)"
            )
        return "heavy"

    if (
        op in FAST_LANE_OPERATIONS
        and cow_mib <= budget.fast_cow_max_mib
        and float(request.wall_cap_s) <= float(budget.fast_wall_cap_s)
    ):
        return "fast"

    if cow_mib > heavy_cap:
        raise LaplaceAdmissionError(
            f"request memory ({cow_mib} MiB) exceeds {HEAVY_SLICE_NAME} cap ({heavy_cap} MiB)"
        )
    return "heavy"


class LaplaceAdmissionController:
    """Two-lane `:8350` Laplace slice governance controller (`LAPLACE-304`, `SAB-LAPLACE-05`).

    - Fast Single-Trace & Slicer Lane (`praxis-cells.slice`, `<= 512 MiB`, `<= 30s`,
      `--unshare-net`): **never blocks on `heavy_solver.flock`**.
    - Heavy Fault-Tree & HW/SW Co-Sim Lane (`oikos-solvers.slice`, `<= 5120 MiB` compact /
      `<= 20480 MiB` workstation): **acquires `/run/oikos/locks/heavy_solver.flock`** via
      `solver_governor.HeavySolverLease` so Verilator `/hw-cosim` sweeps and Logos `SymbiYosys`
      proofs serialize cleanly with `0` OOM kills (`SAB-LAPLACE-05`).
    """

    def __init__(
        self,
        budget: LaplaceTwoLaneBudget | None = None,
        *,
        lock_path: pathlib.Path | str | None = None,
        governor: solver_governor.LocalModelGovernor | None = None,
        telemetry_sink: Callable[[dict[str, Any]], None] | None = None,
        flock_timeout_ms: int = 600_000,
        poll_interval_ms: float = 2.0,
        enforce_fast_wall_cap: bool = True,
    ) -> None:
        self.budget = budget if budget is not None else LaplaceTwoLaneBudget()
        validate_laplace_budget(self.budget)
        self.lock_path = pathlib.Path(lock_path) if lock_path is not None else self.budget.flock_path
        self.governor = governor
        self.telemetry_sink = telemetry_sink
        self.flock_timeout_ms = int(flock_timeout_ms)
        self.poll_interval_ms = float(poll_interval_ms)
        self.enforce_fast_wall_cap = bool(enforce_fast_wall_cap)

        self._fast_sem = threading.BoundedSemaphore(self.budget.fast_max_concurrent)
        self._state_lock = threading.Lock()
        self._active_heavy_mib = 0
        self._peak_heavy_slice_mib = 0
        self.spans: list[dict[str, Any]] = []
        self.otlp_scorecard: dict[str, Any] = {}

    @property
    def peak_heavy_slice_mib(self) -> int:
        with self._state_lock:
            return self._peak_heavy_slice_mib

    def _reserve_heavy_slice(self, mem_mib: int) -> int:
        heavy_cap = int(self.budget.heavy_memory_max_mib or HEAVY_MEMORY_MAX_COMPACT_MIB)
        with self._state_lock:
            projected = self._active_heavy_mib + mem_mib
            if projected > heavy_cap:
                raise LaplaceAdmissionError(
                    f"admitting heavy Laplace task ({mem_mib} MiB) would reach {projected} MiB in "
                    f"{HEAVY_SLICE_NAME}, exceeding MemoryMax={heavy_cap} MiB"
                )
            self._active_heavy_mib = projected
            self._peak_heavy_slice_mib = max(self._peak_heavy_slice_mib, projected)
            return projected

    def _release_heavy_slice(self, mem_mib: int) -> None:
        with self._state_lock:
            self._active_heavy_mib = max(0, self._active_heavy_mib - mem_mib)

    def _emit_span(self, raw_span: dict[str, Any]) -> dict[str, Any]:
        with self._state_lock:
            scrubbed = otlp_scrubber.scrub_otlp_span(raw_span, scorecard=self.otlp_scorecard)
            clean_span = scrubbed["span"]
            self.spans.append(clean_span)
        if self.telemetry_sink is not None:
            self.telemetry_sink(clean_span)
        return clean_span

    def _build_span(
        self,
        *,
        lane: str,
        slice_name: str,
        request: LaplaceRequest,
        flock_bypassed: bool,
        heavy_flock_wait_ms: float,
        wall_ms: float,
        status_code: str = "OK",
        outcome: str | None = None,
    ) -> dict[str, Any]:
        resolved_outcome = outcome or (
            "NONDETERMINISM_LEAK_FAULT" if request.epochs_diverged > 0 else request.outcome
        )
        canonical_profile = _normalize_profile(self.budget.host_profile)
        attrs: dict[str, Any] = {
            "service.name": "laplace",
            "otel.status_code": status_code,
            "aristoteles.oikos.host_profile": canonical_profile,
            "aristoteles.oikos.slice": slice_name,
            "aristoteles.oikos.solver_kind": f"laplace_{lane}",
            "aristoteles.oikos.oom_kills": 0,
            LAPLACE_FLOCK_WAIT_ATTR: round(heavy_flock_wait_ms, 3),
            "aristoteles.laplace.lane": lane,
            "aristoteles.laplace.slice_name": slice_name,
            "aristoteles.laplace.operation": request.operation,
            "aristoteles.laplace.verdict": resolved_outcome,
            "aristoteles.laplace.outcome": resolved_outcome,
            "aristoteles.laplace.epochs_diverged": request.epochs_diverged,
            "aristoteles.laplace.heavy_flock_wait_ms": round(heavy_flock_wait_ms, 3),
            "aristoteles.laplace.flock_bypassed": flock_bypassed,
            "aristoteles.laplace.cow_working_set_mib": request.cow_working_set_mib,
            "aristoteles.laplace.wall_ms": round(wall_ms, 3),
            "aristoteles.laplace.cycles": request.cycles,
        }
        if request.traceparent is not None:
            attrs["traceparent"] = request.traceparent
        return {
            "name": f"laplace.admission.{lane}",
            "attributes": attrs,
        }

    def execute(self, request: LaplaceRequest, fn: Callable[[], T]) -> LaplaceAdmissionResult:
        """Admit and execute a `:8350` Laplace task in `praxis-cells.slice` or `oikos-solvers.slice`."""
        lane = classify_laplace_lane(request, self.budget)
        if lane == "fast":
            return self._execute_fast(request, fn)
        return self._execute_heavy(request, fn)

    def _execute_fast(self, request: LaplaceRequest, fn: Callable[[], T]) -> LaplaceAdmissionResult:
        self._fast_sem.acquire()
        t0 = time.monotonic()
        try:
            value = fn()
            wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
        except Exception:
            wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
            self._emit_span(
                self._build_span(
                    lane="fast",
                    slice_name=self.budget.fast_slice_name,
                    request=request,
                    flock_bypassed=True,
                    heavy_flock_wait_ms=0.0,
                    wall_ms=wall_ms,
                    status_code="ERROR",
                    outcome="ERROR",
                )
            )
            raise
        finally:
            self._fast_sem.release()

        wall_limit_ms = min(float(request.wall_cap_s), float(self.budget.fast_wall_cap_s)) * 1000.0
        if self.enforce_fast_wall_cap and wall_ms > wall_limit_ms:
            self._emit_span(
                self._build_span(
                    lane="fast",
                    slice_name=self.budget.fast_slice_name,
                    request=request,
                    flock_bypassed=True,
                    heavy_flock_wait_ms=0.0,
                    wall_ms=wall_ms,
                    status_code="ERROR",
                    outcome="ERROR",
                )
            )
            raise LaplaceAdmissionError(
                f"fast lane operation {request.operation!r} exceeded wall cap: "
                f"{wall_ms:.3f} ms > {wall_limit_ms:.1f} ms"
            )

        resolved_outcome = (
            "NONDETERMINISM_LEAK_FAULT" if request.epochs_diverged > 0 else request.outcome
        )
        clean_span = self._emit_span(
            self._build_span(
                lane="fast",
                slice_name=self.budget.fast_slice_name,
                request=request,
                flock_bypassed=True,
                heavy_flock_wait_ms=0.0,
                wall_ms=wall_ms,
                status_code="ERROR" if request.epochs_diverged > 0 else "OK",
                outcome=resolved_outcome,
            )
        )
        return LaplaceAdmissionResult(
            lane="fast",
            slice_name=self.budget.fast_slice_name,
            operation=request.operation,
            outcome=resolved_outcome,
            epochs_diverged=request.epochs_diverged,
            value=value,
            flock_bypassed=True,
            heavy_flock_wait_ms=0.0,
            wall_ms=wall_ms,
            cow_working_set_mib=request.cow_working_set_mib,
            peak_heavy_slice_mib=self.peak_heavy_slice_mib,
            oom_kills=0,
            span=clean_span,
        )

    def _execute_heavy(self, request: LaplaceRequest, fn: Callable[[], T]) -> LaplaceAdmissionResult:
        slots = int(self.budget.heavy_max_concurrent or HEAVY_SLOTS_COMPACT)
        with solver_governor.HeavySolverLease(
            f"laplace:{request.operation}",
            lock_path=self.lock_path,
            max_concurrent_holders=slots,
            timeout_ms=self.flock_timeout_ms,
            poll_interval_ms=self.poll_interval_ms,
            slice_name=self.budget.heavy_slice_name,
            required_mib=request.cow_working_set_mib,
            governor=self.governor,
        ) as lease:
            wait_ms = lease.wait_ms
            reserved = False
            t0 = time.monotonic()
            try:
                self._reserve_heavy_slice(request.cow_working_set_mib)
                reserved = True
                value = fn()
                wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
            except Exception:
                wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
                self._emit_span(
                    self._build_span(
                        lane="heavy",
                        slice_name=self.budget.heavy_slice_name,
                        request=request,
                        flock_bypassed=False,
                        heavy_flock_wait_ms=wait_ms,
                        wall_ms=wall_ms,
                        status_code="ERROR",
                        outcome="ERROR",
                    )
                )
                raise
            finally:
                if reserved:
                    self._release_heavy_slice(request.cow_working_set_mib)

        resolved_outcome = (
            "NONDETERMINISM_LEAK_FAULT" if request.epochs_diverged > 0 else request.outcome
        )
        clean_span = self._emit_span(
            self._build_span(
                lane="heavy",
                slice_name=self.budget.heavy_slice_name,
                request=request,
                flock_bypassed=False,
                heavy_flock_wait_ms=wait_ms,
                wall_ms=wall_ms,
                status_code="ERROR" if request.epochs_diverged > 0 else "OK",
                outcome=resolved_outcome,
            )
        )
        return LaplaceAdmissionResult(
            lane="heavy",
            slice_name=self.budget.heavy_slice_name,
            operation=request.operation,
            outcome=resolved_outcome,
            epochs_diverged=request.epochs_diverged,
            value=value,
            flock_bypassed=False,
            heavy_flock_wait_ms=wait_ms,
            wall_ms=wall_ms,
            cow_working_set_mib=request.cow_working_set_mib,
            peak_heavy_slice_mib=self.peak_heavy_slice_mib,
            oom_kills=0,
            span=clean_span,
        )


# ---------------------------------------------------------------------------
# LAPLACE-314: Scoped `/dev/kvm` & Tetragon Runtime Guard Verification
# ---------------------------------------------------------------------------


def _extract_pod_template(doc: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    kind = doc.get("kind")
    meta = doc.get("metadata") or {}
    name = str(meta.get("name") or "")
    if kind in ("StatefulSet", "Deployment", "DaemonSet"):
        tpl = (doc.get("spec") or {}).get("template") or {}
        app = str(((tpl.get("metadata") or {}).get("labels") or {}).get("app") or name)
        return app, (tpl.get("spec") or {})
    if kind == "CronJob":
        tpl = (((doc.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
        app = str(((tpl.get("metadata") or {}).get("labels") or {}).get("app") or name)
        return app, (tpl.get("spec") or {})
    if kind == "Pod":
        app = str((meta.get("labels") or {}).get("app") or name)
        return app, (doc.get("spec") or {})
    return None


def verify_laplace_runtime_guards(
    laplace_docs: list[dict[str, Any]],
    tetragon_policy: dict[str, Any],
    *,
    all_workload_docs: list[dict[str, Any]] | None = None,
    authorized_kvm_apps: frozenset[str] = DEFAULT_AUTHORIZED_KVM_APPS,
    required_outer_shells: frozenset[str] = DEFAULT_REQUIRED_OUTER_SHELLS,
    strict: bool = False,
) -> dict[str, Any]:
    """Verify `LAPLACE-314` rootless non-root securityContext, scoped `/dev/kvm`, & Tetragon guard.

    Checks:
    1. All Laplace workloads run rootless non-root with `readOnlyRootFilesystem: true`,
       `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile`,
       and `--no-net` on `laplace-run` invocations.
    2. Scoped `/dev/kvm` access uses `devices.kubevirt.io/kvm: '1'` with `nodeSelector["oikos.io/kvm"] == "true"`,
       never raw privileged `hostPath: /dev/kvm`, and no unauthorized workload in `all_workload_docs`
       requests `/dev/kvm`.
    3. Existing Cilium Tetragon `io-uring-and-ptrace-deny` `TracingPolicy` covers outer worker shells
       (`audit-core`, `basanos`, `techne-worker`) and enforces `Sigkill` on `sys_io_uring_setup`
       and `sys_ptrace`.
    """
    violations: list[dict[str, Any]] = []
    checked_workloads: list[str] = []
    kvm_workloads: list[str] = []

    if not isinstance(laplace_docs, list) or not laplace_docs:
        violations.append({"rule": "LAPLACE-GUARD-NO-DOCS", "detail": "laplace_docs must be non-empty"})
    else:
        for doc in laplace_docs:
            if not isinstance(doc, dict):
                continue
            extracted = _extract_pod_template(doc)
            if extracted is None:
                continue
            app_name, pod_spec = extracted
            checked_workloads.append(app_name)

            if pod_spec.get("enableServiceLinks") is not False:
                violations.append(
                    {"rule": "LAPLACE-SC-SERVICE-LINKS", "workload": app_name, "detail": "enableServiceLinks must be False"}
                )
            if pod_spec.get("automountServiceAccountToken") is not False:
                violations.append(
                    {"rule": "LAPLACE-SC-SA-TOKEN", "workload": app_name, "detail": "automountServiceAccountToken must be False"}
                )

            pod_sc = pod_spec.get("securityContext") or {}
            if pod_sc.get("runAsNonRoot") is not True:
                violations.append(
                    {"rule": "LAPLACE-SC-NONROOT", "workload": app_name, "detail": "pod runAsNonRoot must be True"}
                )
            uid = pod_sc.get("runAsUser")
            if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
                violations.append(
                    {"rule": "LAPLACE-SC-UID", "workload": app_name, "detail": f"pod runAsUser must be > 0, got {uid!r}"}
                )

            for vol in pod_spec.get("volumes") or []:
                if isinstance(vol, dict) and ((vol.get("hostPath") or {}).get("path") == "/dev/kvm"):
                    violations.append(
                        {
                            "rule": "LAPLACE-KVM-HOSTPATH",
                            "workload": app_name,
                            "detail": "must use devices.kubevirt.io/kvm device plugin, not hostPath /dev/kvm",
                        }
                    )

            uses_kvm = False
            for container in (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or []):
                if not isinstance(container, dict):
                    continue
                cname = str(container.get("name") or "container")
                sc = container.get("securityContext") or {}
                if sc.get("runAsNonRoot") is not True:
                    violations.append(
                        {"rule": "LAPLACE-SC-NONROOT", "workload": f"{app_name}/{cname}", "detail": "runAsNonRoot must be True"}
                    )
                if sc.get("readOnlyRootFilesystem") is not True:
                    violations.append(
                        {"rule": "LAPLACE-SC-RO-ROOTFS", "workload": f"{app_name}/{cname}", "detail": "readOnlyRootFilesystem must be True"}
                    )
                if sc.get("allowPrivilegeEscalation") is not False:
                    violations.append(
                        {"rule": "LAPLACE-SC-PRIV-ESC", "workload": f"{app_name}/{cname}", "detail": "allowPrivilegeEscalation must be False"}
                    )
                if sc.get("privileged") is True:
                    violations.append(
                        {"rule": "LAPLACE-SC-PRIVILEGED", "workload": f"{app_name}/{cname}", "detail": "privileged containers are forbidden"}
                    )
                if ((sc.get("capabilities") or {}).get("drop")) != ["ALL"]:
                    violations.append(
                        {"rule": "LAPLACE-SC-CAP-DROP", "workload": f"{app_name}/{cname}", "detail": "must drop ALL capabilities"}
                    )
                seccomp_type = (sc.get("seccompProfile") or {}).get("type")
                if seccomp_type not in ("RuntimeDefault", "Localhost"):
                    violations.append(
                        {"rule": "LAPLACE-SC-SECCOMP", "workload": f"{app_name}/{cname}", "detail": f"invalid seccompProfile type {seccomp_type!r}"}
                    )

                cmd = [str(part) for part in (container.get("command") or [])]
                if any("laplace-run" in part for part in cmd) and "--no-net" not in cmd:
                    violations.append(
                        {
                            "rule": "LAPLACE-NO-NET-MISSING",
                            "workload": f"{app_name}/{cname}",
                            "detail": "laplace-run invocation must pass --no-net",
                        }
                    )

                res = container.get("resources") or {}
                req_kvm = (res.get("requests") or {}).get("devices.kubevirt.io/kvm")
                lim_kvm = (res.get("limits") or {}).get("devices.kubevirt.io/kvm")
                if req_kvm is not None or lim_kvm is not None:
                    uses_kvm = True
                    if str(req_kvm) != "1" or str(lim_kvm) != "1":
                        violations.append(
                            {
                                "rule": "LAPLACE-KVM-SCOPED-COUNT",
                                "workload": f"{app_name}/{cname}",
                                "detail": f"devices.kubevirt.io/kvm must be scoped to '1' (req={req_kvm!r}, lim={lim_kvm!r})",
                            }
                        )

            if uses_kvm:
                kvm_workloads.append(app_name)
                if (pod_spec.get("nodeSelector") or {}).get("oikos.io/kvm") != "true":
                    violations.append(
                        {
                            "rule": "LAPLACE-KVM-NODE-SELECTOR",
                            "workload": app_name,
                            "detail": "KVM workload must pin nodeSelector oikos.io/kvm='true'",
                        }
                    )
                if app_name not in authorized_kvm_apps:
                    violations.append(
                        {
                            "rule": "LAPLACE-KVM-UNAUTHORIZED",
                            "workload": app_name,
                            "detail": f"workload {app_name!r} is not in authorized_kvm_apps",
                        }
                    )

    if not checked_workloads:
        violations.append({"rule": "LAPLACE-GUARD-NO-WORKLOADS", "detail": "no Laplace workloads found in laplace_docs"})

    # Check additional cluster workloads do NOT request /dev/kvm unless authorized.
    if all_workload_docs is not None:
        for doc in all_workload_docs:
            if not isinstance(doc, dict):
                continue
            extracted = _extract_pod_template(doc)
            if extracted is None:
                continue
            app_name, pod_spec = extracted
            if app_name in authorized_kvm_apps:
                continue
            has_kvm = any(
                isinstance(vol, dict) and (vol.get("hostPath") or {}).get("path") == "/dev/kvm"
                for vol in (pod_spec.get("volumes") or [])
            ) or any(
                "devices.kubevirt.io/kvm" in ((c.get("resources") or {}).get(sec) or {})
                for c in (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or [])
                if isinstance(c, dict)
                for sec in ("requests", "limits")
            )
            if has_kvm:
                violations.append(
                    {
                        "rule": "LAPLACE-KVM-UNAUTHORIZED-WORKLOAD",
                        "workload": app_name,
                        "detail": f"unauthorized workload {app_name!r} requests /dev/kvm",
                    }
                )

    # Verify Tetragon `io-uring-and-ptrace-deny` policy coverage on outer shells.
    outer_shells_covered: set[str] = set()
    if not isinstance(tetragon_policy, dict):
        violations.append({"rule": "LAPLACE-TETRAGON-INVALID", "detail": "tetragon_policy must be a dict"})
    else:
        if tetragon_policy.get("apiVersion") != "cilium.io/v1alpha1" or tetragon_policy.get("kind") != "TracingPolicy":
            violations.append(
                {"rule": "LAPLACE-TETRAGON-KIND", "detail": "expected cilium.io/v1alpha1 TracingPolicy"}
            )
        if ((tetragon_policy.get("metadata") or {}).get("name")) != "io-uring-and-ptrace-deny":
            violations.append(
                {
                    "rule": "LAPLACE-TETRAGON-NAME",
                    "detail": f"expected TracingPolicy 'io-uring-and-ptrace-deny', got {(tetragon_policy.get('metadata') or {}).get('name')!r}",
                }
            )
        spec = tetragon_policy.get("spec") or {}
        for expr in (spec.get("podSelector") or {}).get("matchExpressions") or []:
            if isinstance(expr, dict) and expr.get("key") == "app" and expr.get("operator") == "In":
                outer_shells_covered.update(str(v) for v in (expr.get("values") or []))
        missing_shells = sorted(required_outer_shells - outer_shells_covered)
        if missing_shells:
            violations.append(
                {
                    "rule": "LAPLACE-TETRAGON-SHELLS-MISSING",
                    "detail": f"io-uring-and-ptrace-deny missing outer shells: {missing_shells}",
                }
            )

        kprobes = {
            str(k.get("call")): k
            for k in (spec.get("kprobes") or [])
            if isinstance(k, dict) and k.get("call")
        }
        for required_call in ("sys_io_uring_setup", "sys_ptrace"):
            kp = kprobes.get(required_call)
            if kp is None:
                violations.append(
                    {
                        "rule": "LAPLACE-TETRAGON-KPROBE-MISSING",
                        "detail": f"io-uring-and-ptrace-deny missing kprobe {required_call!r}",
                    }
                )
                continue
            if kp.get("syscall") is not True:
                violations.append(
                    {
                        "rule": "LAPLACE-TETRAGON-SYSCALL-FLAG",
                        "detail": f"kprobe {required_call!r} must set syscall: true",
                    }
                )
            actions = [
                a.get("action")
                for sel in (kp.get("selectors") or [])
                if isinstance(sel, dict)
                for a in (sel.get("matchActions") or [])
                if isinstance(a, dict)
            ]
            if "Sigkill" not in actions:
                violations.append(
                    {
                        "rule": "LAPLACE-TETRAGON-NO-SIGKILL",
                        "detail": f"kprobe {required_call!r} must enforce Sigkill action",
                    }
                )

    passed = len(violations) == 0
    report = {
        "schema": LAPLACE_GUARD_SCHEMA,
        "passed": passed,
        "checked_workloads": sorted(checked_workloads),
        "kvm_workloads": sorted(kvm_workloads),
        "outer_shells_covered": sorted(outer_shells_covered),
        "violations": violations,
    }
    if strict and not passed:
        raise LaplaceRuntimeGuardError(f"Laplace runtime guard verification failed: {violations}")
    return report
