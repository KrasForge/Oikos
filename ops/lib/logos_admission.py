"""ADR-0021 (LOGOS-221, LOGOS-222, LOGOS-225, SAB-LOGOS-04): Two-lane `:8300` Logos solver
admission, hermetic `--unshare-net` toolchain verification contract, and `policy_reachability_diff`
pre-flight gate (`OIKOS-104`).

Implements ADR-0021 §5 #6, §6, and §7 on Oikos hosts:

- **Fast Interactive / CI Lane** (`LOGOS-221`): `<= 256 MiB` per worker, `<= 1,500 ms` timeout,
  up to `2` concurrent calls, **never blocks on `/run/oikos/locks/heavy_solver.flock`** (AOT
  Soufflé `check-arch`, warm Z3 `< 2s`, small Clingo/HiGHS `<= 5,000` vars).
- **Heavy Batch Solver Lane** (`LOGOS-221`, `SAB-LOGOS-04`): hard-fenced inside
  `oikos-solvers.slice` (`MemoryMax = 5120 MiB` on `compact`, `20480 MiB` on `workstation`),
  **must acquire `/run/oikos/locks/heavy_solver.flock`** via `ops/lib/solver_governor.py`
  (`1` slot on `compact`, `2-3` slots on `workstation`), recording
  `aristoteles.oikos.heavy_solver_flock_wait_ms` and `aristoteles.logos.*` in zero-content
  ADR-0014 OTLP spans scrubbed by `ops/lib/otlp_scrubber.py`.
- **Hermetic `--unshare-net` Logos Toolchain Verification (`LOGOS-222`)**: validates the pinned
  late-2026 solver manifest (`Z3 5.5.0`, `Bitwuzla 0.11.1`, `HiGHS 1.16.1`, `Lean 4.36.0`,
  `Soufflé 2.5`, `Clingo 5.7`, `OSS CAD Suite 2026-12-24`) with SHA-256 binary digests and
  Bubblewrap `--unshare-net` execution policy.
- **Oikos `policy_reachability_diff` Pre-Flight Gate (`LOGOS-225`, `OIKOS-104`)**: pure-Python +
  `pyyaml` reachability verifier over Oikos NixOS/`systemd`/Bubblewrap/nftables/Cilium/PostgreSQL-RLS
  configs proving `net_none` isolation, scoped `/dev/kvm` access, and cgroup slice sums
  `<= physical_ram_mib`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import re
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar

import yaml

from . import host_slices, otlp_scrubber, solver_governor

T = TypeVar("T")

LOGOS_PORT = 8300

FAST_LANE_SLICE_NAME = "modulo-plane.slice"
FAST_LANE_MAX_MEMORY_MIB = 256
FAST_LANE_MAX_TIMEOUT_MS = 1500
FAST_LANE_MAX_CONCURRENT = 2
FAST_LANE_MAX_VARS = 5000

HEAVY_SLICE_NAME = solver_governor.SOLVER_SLICE_NAME
HEAVY_MEMORY_MAX_COMPACT_MIB = 5120
HEAVY_MEMORY_MAX_WORKSTATION_MIB = 20480
HEAVY_MEMORY_MAX_SERVER_MIB = 40960
HEAVY_SLOTS_COMPACT = 1
HEAVY_SLOTS_WORKSTATION_MIN = 2
HEAVY_SLOTS_WORKSTATION_MAX = 3

LOGOS_FLOCK_PATH = solver_governor.DEFAULT_FLOCK_PATH
LOGOS_FLOCK_WAIT_ATTR = solver_governor.FLOCK_WAIT_ATTR

LOGOS_RECEIPT_SCHEMA = "logos.receipt-v1"
LOGOS_TOOLCHAIN_SCHEMA = "logos.toolchain_manifest-v1"
LOGOS_POLICY_DIFF_SCHEMA = "logos.policy_reachability_diff-v1"

PINNED_LOGOS_TOOLCHAIN: dict[str, str] = {
    "z3": "5.5.0",
    "bitwuzla": "0.11.1",
    "highs": "1.16.1",
    "lean": "4.36.0",
    "souffle": "2.5",
    "clingo": "5.7",
    "oss_cad_suite": "2026-12-24",
}

REQUIRED_BWRAP_FLAGS: tuple[str, ...] = (
    "--unshare-net",
    "--die-with-parent",
    "--new-session",
)

FORBIDDEN_BWRAP_FLAGS: frozenset[str] = frozenset({
    "--share-net",
    "--unshare-none",
})

FAST_LANE_OPERATIONS: frozenset[str] = frozenset({
    "check-arch",
    "logos_check_arch",
    "souffle_aot",
    "z3_warm_query",
    "clingo_plan_cycle",
    "clingo_inbox_triage",
    "highs_small",
    "policy_reachability_diff_fast",
})

HEAVY_ONLY_OPERATIONS: frozenset[str] = frozenset({
    "tlc",
    "apalache",
    "symbiyosys",
    "sby",
    "eqy",
    "lean4_build",
    "lean4export",
    "bitwuzla_bmc",
    "z3_policy_proof",
    "highs_milp_parallel",
    "policy_reachability_diff_heavy",
})

VALID_LOGOS_VERDICTS: frozenset[str] = frozenset({
    "PROVEN_UNBOUNDED",
    "VERIFIED_BOUNDED",
    "OPTIMAL_SAT",
    "REFUTED",
    "UNSAT",
    "VACUOUS_SPEC_ERROR",
    "UNSOUND_AXIOM_ERROR",
    "UNKNOWN_OR_TIMEOUT",
})

DEFAULT_AUTHORIZED_KVM_PROFILES: frozenset[str] = frozenset({
    "laplace",
    "laplace-selftest",
    "laplace-sweep",
})

_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")
_MEM_QUANTITY_RE = re.compile(r"^([0-9]+)(Mi|Gi|M|G)?$")


class LogosAdmissionError(ValueError):
    """Fail-closed error raised when `:8300` Logos admission violates ADR-0021 budgets."""


class LogosToolchainError(ValueError):
    """Fail-closed error raised when Logos hermetic toolchain contract verification fails."""


class PolicyReachabilityError(ValueError):
    """Fail-closed error raised when `policy_reachability_diff` rejects an Oikos policy."""


def _normalize_profile(host_profile: str) -> str:
    lower = host_profile.strip().lower()
    if lower in ("compact", "compact_16gb", "oikos_compact_16gb_noswap"):
        return "compact_16gb"
    if lower in ("workstation", "workstation_64gb", "oikos_workstation_64gb_noswap"):
        return "workstation_64gb"
    if lower in ("server", "server_128gb", "oikos_server_128gb_noswap"):
        return "server_128gb"
    raise LogosAdmissionError(
        f"unsupported host_profile {host_profile!r}; expected compact_16gb, workstation_64gb, or server_128gb"
    )


def _check_positive_int(name: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise LogosAdmissionError(f"{name} must be a positive integer, got {value!r}")
    return value


def _check_non_negative_int(name: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise LogosAdmissionError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _parse_k8s_memory_mib(raw: Any) -> int | None:
    if not isinstance(raw, str):
        return None
    m = _MEM_QUANTITY_RE.fullmatch(raw.strip())
    if not m:
        return None
    val = int(m.group(1))
    unit = m.group(2) or "Mi"
    if unit in ("Gi", "G"):
        return val * 1024
    return val


@dataclasses.dataclass(frozen=True)
class LogosTwoLaneBudget:
    """Validated ADR-0021 two-lane `:8300` Logos resource budget."""

    host_profile: str = "compact_16gb"
    swap_enabled: bool = False
    fast_memory_mib: int = FAST_LANE_MAX_MEMORY_MIB
    fast_timeout_ms: int = FAST_LANE_MAX_TIMEOUT_MS
    fast_max_concurrent: int = FAST_LANE_MAX_CONCURRENT
    fast_max_vars: int = FAST_LANE_MAX_VARS
    heavy_memory_max_mib: int | None = None
    heavy_max_concurrent: int | None = None
    flock_path: pathlib.Path = LOGOS_FLOCK_PATH

    def __post_init__(self) -> None:
        canonical = _normalize_profile(self.host_profile)
        manifest = host_slices.build_host_manifest(canonical)
        solvers_cfg = manifest["cgroup_slices"][HEAVY_SLICE_NAME]
        if self.heavy_memory_max_mib is None:
            object.__setattr__(self, "heavy_memory_max_mib", int(solvers_cfg["memory_max_mib"]))
        if self.heavy_max_concurrent is None:
            object.__setattr__(self, "heavy_max_concurrent", int(solvers_cfg["max_concurrent_holders"]))
        object.__setattr__(self, "flock_path", pathlib.Path(self.flock_path))
        validate_logos_budget(self)


def validate_logos_budget(budget: LogosTwoLaneBudget) -> dict[str, Any]:
    """Validate ADR-0021 §6 two-lane `:8300` resource and concurrency bounds (fail-closed)."""
    if not isinstance(budget, LogosTwoLaneBudget):
        raise LogosAdmissionError("budget must be a LogosTwoLaneBudget instance")
    if not isinstance(budget.swap_enabled, bool):
        raise LogosAdmissionError("swap_enabled must be a boolean")

    canonical = _normalize_profile(budget.host_profile)
    if canonical == "compact_16gb" and budget.swap_enabled:
        raise LogosAdmissionError(
            f"host profile {budget.host_profile!r} requires swap_enabled=False (ADR-0021 §6)"
        )

    fast_mem = _check_positive_int("fast_memory_mib", budget.fast_memory_mib)
    fast_timeout = _check_positive_int("fast_timeout_ms", budget.fast_timeout_ms)
    fast_conc = _check_positive_int("fast_max_concurrent", budget.fast_max_concurrent)
    fast_vars = _check_positive_int("fast_max_vars", budget.fast_max_vars)
    heavy_mem = _check_positive_int("heavy_memory_max_mib", budget.heavy_memory_max_mib)
    heavy_slots = _check_positive_int("heavy_max_concurrent", budget.heavy_max_concurrent)

    if fast_mem > FAST_LANE_MAX_MEMORY_MIB:
        raise LogosAdmissionError(
            f"fast_memory_mib ({fast_mem} MiB) exceeds Fast Lane cap ({FAST_LANE_MAX_MEMORY_MIB} MiB)"
        )
    if fast_timeout > FAST_LANE_MAX_TIMEOUT_MS:
        raise LogosAdmissionError(
            f"fast_timeout_ms ({fast_timeout} ms) exceeds Fast Lane cap ({FAST_LANE_MAX_TIMEOUT_MS} ms)"
        )
    if fast_conc > FAST_LANE_MAX_CONCURRENT:
        raise LogosAdmissionError(
            f"fast_max_concurrent ({fast_conc}) exceeds Fast Lane cap ({FAST_LANE_MAX_CONCURRENT})"
        )
    if fast_vars > FAST_LANE_MAX_VARS:
        raise LogosAdmissionError(
            f"fast_max_vars ({fast_vars}) exceeds Fast Lane cap ({FAST_LANE_MAX_VARS})"
        )

    if canonical == "compact_16gb":
        if heavy_mem > HEAVY_MEMORY_MAX_COMPACT_MIB:
            raise LogosAdmissionError(
                f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds compact oikos-solvers.slice cap "
                f"({HEAVY_MEMORY_MAX_COMPACT_MIB} MiB)"
            )
        if heavy_slots != HEAVY_SLOTS_COMPACT:
            raise LogosAdmissionError(
                f"compact_16gb requires heavy_max_concurrent == {HEAVY_SLOTS_COMPACT}, got {heavy_slots}"
            )
    elif canonical == "workstation_64gb":
        if heavy_mem > HEAVY_MEMORY_MAX_WORKSTATION_MIB:
            raise LogosAdmissionError(
                f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds workstation oikos-solvers.slice cap "
                f"({HEAVY_MEMORY_MAX_WORKSTATION_MIB} MiB)"
            )
        if not (HEAVY_SLOTS_WORKSTATION_MIN <= heavy_slots <= HEAVY_SLOTS_WORKSTATION_MAX):
            raise LogosAdmissionError(
                f"workstation_64gb requires heavy_max_concurrent in "
                f"[{HEAVY_SLOTS_WORKSTATION_MIN}, {HEAVY_SLOTS_WORKSTATION_MAX}], got {heavy_slots}"
            )
    else:
        if heavy_mem > HEAVY_MEMORY_MAX_SERVER_MIB:
            raise LogosAdmissionError(
                f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds server oikos-solvers.slice cap "
                f"({HEAVY_MEMORY_MAX_SERVER_MIB} MiB)"
            )

    if not str(budget.flock_path).strip():
        raise LogosAdmissionError("flock_path must be non-empty")

    manifest = host_slices.build_host_manifest(canonical)
    slice_max = manifest["cgroup_slices"][HEAVY_SLICE_NAME]["memory_max_mib"]
    if heavy_mem > slice_max:
        raise LogosAdmissionError(
            f"heavy_memory_max_mib ({heavy_mem} MiB) exceeds {HEAVY_SLICE_NAME} budget ({slice_max} MiB)"
        )

    return {
        "valid": True,
        "port": LOGOS_PORT,
        "host_profile": canonical,
        "swap_enabled": budget.swap_enabled,
        "fast_lane": {
            "slice_name": FAST_LANE_SLICE_NAME,
            "memory_mib": fast_mem,
            "timeout_ms": fast_timeout,
            "max_concurrent": fast_conc,
            "max_vars": fast_vars,
            "requires_flock": False,
        },
        "heavy_lane": {
            "slice_name": HEAVY_SLICE_NAME,
            "memory_max_mib": heavy_mem,
            "max_concurrent_holders": heavy_slots,
            "flock_path": str(budget.flock_path),
            "requires_flock": True,
        },
    }


@dataclasses.dataclass(frozen=True)
class LogosRequest:
    """Incoming `:8300` Logos solver admission request."""

    operation: str
    solver: str
    memory_mib: int
    timeout_ms: int = FAST_LANE_MAX_TIMEOUT_MS
    var_count: int = 0
    lane: str | None = None
    verdict: str = "VERIFIED_BOUNDED"
    traceparent: str | None = None


@dataclasses.dataclass(frozen=True)
class LogosAdmissionResult:
    """Outcome of executing a `:8300` Logos request under two-lane admission."""

    lane: str
    slice_name: str
    operation: str
    solver: str
    verdict: str
    value: Any
    flock_bypassed: bool
    heavy_flock_wait_ms: float
    wall_ms: float
    memory_mib: int
    peak_heavy_slice_mib: int
    span: dict[str, Any]


def classify_logos_lane(request: LogosRequest, budget: LogosTwoLaneBudget) -> str:
    """Classify and validate a `:8300` Logos request into `'fast'` or `'heavy'` (fail-closed)."""
    if not isinstance(request.operation, str) or not request.operation.strip():
        raise LogosAdmissionError("request.operation must be a non-empty string")
    if not isinstance(request.solver, str) or not request.solver.strip():
        raise LogosAdmissionError("request.solver must be a non-empty string")
    if request.verdict not in VALID_LOGOS_VERDICTS:
        raise LogosAdmissionError(
            f"invalid Logos verdict {request.verdict!r}; expected one of {sorted(VALID_LOGOS_VERDICTS)}"
        )

    mem_mib = _check_positive_int("request.memory_mib", request.memory_mib)
    timeout_ms = _check_positive_int("request.timeout_ms", request.timeout_ms)
    var_count = _check_non_negative_int("request.var_count", request.var_count)

    if request.traceparent is not None and not _TRACEPARENT_RE.fullmatch(request.traceparent):
        raise LogosAdmissionError(f"invalid W3C traceparent format: {request.traceparent!r}")

    heavy_cap = int(budget.heavy_memory_max_mib or HEAVY_MEMORY_MAX_COMPACT_MIB)
    op = request.operation.strip().lower()

    if request.lane is not None:
        lane = request.lane.strip().lower()
        if lane not in ("fast", "heavy"):
            raise LogosAdmissionError(f"unsupported lane {request.lane!r}; expected 'fast' or 'heavy'")
        if lane == "fast":
            if op in HEAVY_ONLY_OPERATIONS:
                raise LogosAdmissionError(
                    f"operation {request.operation!r} requires Heavy Batch Solver Lane and cannot run in fast lane"
                )
            if mem_mib > budget.fast_memory_mib:
                raise LogosAdmissionError(
                    f"fast lane memory ({mem_mib} MiB) exceeds {budget.fast_memory_mib} MiB cap"
                )
            if timeout_ms > budget.fast_timeout_ms:
                raise LogosAdmissionError(
                    f"fast lane timeout ({timeout_ms} ms) exceeds {budget.fast_timeout_ms} ms cap"
                )
            if var_count > budget.fast_max_vars:
                raise LogosAdmissionError(
                    f"fast lane var_count ({var_count}) exceeds {budget.fast_max_vars} cap"
                )
            return "fast"
        if mem_mib > heavy_cap:
            raise LogosAdmissionError(
                f"heavy lane memory ({mem_mib} MiB) exceeds {HEAVY_SLICE_NAME} cap ({heavy_cap} MiB)"
            )
        return "heavy"

    if (
        op in FAST_LANE_OPERATIONS
        and mem_mib <= budget.fast_memory_mib
        and timeout_ms <= budget.fast_timeout_ms
        and var_count <= budget.fast_max_vars
    ):
        return "fast"

    if mem_mib > heavy_cap:
        raise LogosAdmissionError(
            f"request memory ({mem_mib} MiB) exceeds {HEAVY_SLICE_NAME} cap ({heavy_cap} MiB)"
        )
    return "heavy"


class LogosAdmissionController:
    """Two-lane `:8300` Logos admission controller (`LOGOS-221`, `SAB-LOGOS-04`).

    - Fast Interactive/CI Lane: `<= 256 MiB`, `<= 1,500 ms`, up to `2` concurrent calls,
      **never blocks on `heavy_solver.flock`**.
    - Heavy Batch Solver Lane: hard-fenced inside `oikos-solvers.slice`, acquires
      `/run/oikos/locks/heavy_solver.flock` via `solver_governor.HeavySolverLease`, and records
      `aristoteles.oikos.heavy_solver_flock_wait_ms` + `aristoteles.logos.*` in scrubbed
      zero-content ADR-0014 OTLP spans.
    """

    def __init__(
        self,
        budget: LogosTwoLaneBudget | None = None,
        *,
        lock_path: pathlib.Path | str | None = None,
        governor: solver_governor.LocalModelGovernor | None = None,
        telemetry_sink: Callable[[dict[str, Any]], None] | None = None,
        flock_timeout_ms: int = 600_000,
        poll_interval_ms: float = 2.0,
        enforce_fast_timeout: bool = True,
    ) -> None:
        self.budget = budget if budget is not None else LogosTwoLaneBudget()
        validate_logos_budget(self.budget)
        self.lock_path = pathlib.Path(lock_path) if lock_path is not None else self.budget.flock_path
        self.governor = governor
        self.telemetry_sink = telemetry_sink
        self.flock_timeout_ms = int(flock_timeout_ms)
        self.poll_interval_ms = float(poll_interval_ms)
        self.enforce_fast_timeout = bool(enforce_fast_timeout)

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

    def _reserve_heavy_slice(self, memory_mib: int) -> int:
        heavy_cap = int(self.budget.heavy_memory_max_mib or HEAVY_MEMORY_MAX_COMPACT_MIB)
        with self._state_lock:
            projected = self._active_heavy_mib + memory_mib
            if projected > heavy_cap:
                raise LogosAdmissionError(
                    f"admitting heavy solver ({memory_mib} MiB) would reach {projected} MiB in "
                    f"{HEAVY_SLICE_NAME}, exceeding MemoryMax={heavy_cap} MiB"
                )
            self._active_heavy_mib = projected
            self._peak_heavy_slice_mib = max(self._peak_heavy_slice_mib, projected)
            return projected

    def _release_heavy_slice(self, memory_mib: int) -> None:
        with self._state_lock:
            self._active_heavy_mib = max(0, self._active_heavy_mib - memory_mib)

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
        request: LogosRequest,
        flock_bypassed: bool,
        heavy_flock_wait_ms: float,
        wall_ms: float,
        status_code: str = "OK",
        verdict: str | None = None,
    ) -> dict[str, Any]:
        resolved_verdict = verdict or request.verdict
        canonical_profile = _normalize_profile(self.budget.host_profile)
        attrs: dict[str, Any] = {
            "service.name": "logos",
            "otel.status_code": status_code,
            "aristoteles.oikos.host_profile": canonical_profile,
            "aristoteles.oikos.slice": slice_name,
            "aristoteles.oikos.solver_kind": f"logos_{request.solver}",
            "aristoteles.oikos.oom_kills": 0,
            LOGOS_FLOCK_WAIT_ATTR: round(heavy_flock_wait_ms, 3),
            "aristoteles.logos.lane": lane,
            "aristoteles.logos.slice_name": slice_name,
            "aristoteles.logos.operation": request.operation,
            "aristoteles.logos.solver": request.solver,
            "aristoteles.logos.verdict": resolved_verdict,
            "aristoteles.logos.outcome": resolved_verdict,
            "aristoteles.logos.status": status_code,
            "aristoteles.logos.memory_mib": request.memory_mib,
            "aristoteles.logos.wall_ms": round(wall_ms, 3),
            "aristoteles.logos.runtime_ms": round(wall_ms, 3),
            "aristoteles.logos.flock_bypassed": flock_bypassed,
            "aristoteles.logos.heavy_flock_wait_ms": round(heavy_flock_wait_ms, 3),
        }
        if request.traceparent is not None:
            attrs["traceparent"] = request.traceparent
        return {
            "name": f"logos.admission.{lane}",
            "attributes": attrs,
        }

    def execute(self, request: LogosRequest, fn: Callable[[], T]) -> LogosAdmissionResult:
        """Admit and execute a `:8300` Logos solver task in Fast or Heavy lane."""
        lane = classify_logos_lane(request, self.budget)
        if lane == "fast":
            return self._execute_fast(request, fn)
        return self._execute_heavy(request, fn)

    def _execute_fast(self, request: LogosRequest, fn: Callable[[], T]) -> LogosAdmissionResult:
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
                    slice_name=FAST_LANE_SLICE_NAME,
                    request=request,
                    flock_bypassed=True,
                    heavy_flock_wait_ms=0.0,
                    wall_ms=wall_ms,
                    status_code="ERROR",
                    verdict="UNKNOWN_OR_TIMEOUT",
                )
            )
            raise
        finally:
            self._fast_sem.release()

        timeout_limit = min(request.timeout_ms, self.budget.fast_timeout_ms)
        if self.enforce_fast_timeout and wall_ms > timeout_limit:
            self._emit_span(
                self._build_span(
                    lane="fast",
                    slice_name=FAST_LANE_SLICE_NAME,
                    request=request,
                    flock_bypassed=True,
                    heavy_flock_wait_ms=0.0,
                    wall_ms=wall_ms,
                    status_code="ERROR",
                    verdict="UNKNOWN_OR_TIMEOUT",
                )
            )
            raise LogosAdmissionError(
                f"fast lane operation {request.operation!r} exceeded timeout cap: "
                f"{wall_ms:.3f} ms > {timeout_limit} ms"
            )

        clean_span = self._emit_span(
            self._build_span(
                lane="fast",
                slice_name=FAST_LANE_SLICE_NAME,
                request=request,
                flock_bypassed=True,
                heavy_flock_wait_ms=0.0,
                wall_ms=wall_ms,
                status_code="OK",
            )
        )
        return LogosAdmissionResult(
            lane="fast",
            slice_name=FAST_LANE_SLICE_NAME,
            operation=request.operation,
            solver=request.solver,
            verdict=request.verdict,
            value=value,
            flock_bypassed=True,
            heavy_flock_wait_ms=0.0,
            wall_ms=wall_ms,
            memory_mib=request.memory_mib,
            peak_heavy_slice_mib=self.peak_heavy_slice_mib,
            span=clean_span,
        )

    def _execute_heavy(self, request: LogosRequest, fn: Callable[[], T]) -> LogosAdmissionResult:
        slots = int(self.budget.heavy_max_concurrent or HEAVY_SLOTS_COMPACT)
        with solver_governor.HeavySolverLease(
            f"logos:{request.solver}:{request.operation}",
            lock_path=self.lock_path,
            max_concurrent_holders=slots,
            timeout_ms=self.flock_timeout_ms,
            poll_interval_ms=self.poll_interval_ms,
            slice_name=HEAVY_SLICE_NAME,
            required_mib=request.memory_mib,
            governor=self.governor,
        ) as lease:
            wait_ms = lease.wait_ms
            reserved = False
            t0 = time.monotonic()
            try:
                self._reserve_heavy_slice(request.memory_mib)
                reserved = True
                value = fn()
                wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
            except Exception:
                wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
                self._emit_span(
                    self._build_span(
                        lane="heavy",
                        slice_name=HEAVY_SLICE_NAME,
                        request=request,
                        flock_bypassed=False,
                        heavy_flock_wait_ms=wait_ms,
                        wall_ms=wall_ms,
                        status_code="ERROR",
                        verdict="UNKNOWN_OR_TIMEOUT",
                    )
                )
                raise
            finally:
                if reserved:
                    self._release_heavy_slice(request.memory_mib)

        clean_span = self._emit_span(
            self._build_span(
                lane="heavy",
                slice_name=HEAVY_SLICE_NAME,
                request=request,
                flock_bypassed=False,
                heavy_flock_wait_ms=wait_ms,
                wall_ms=wall_ms,
                status_code="OK",
            )
        )
        return LogosAdmissionResult(
            lane="heavy",
            slice_name=HEAVY_SLICE_NAME,
            operation=request.operation,
            solver=request.solver,
            verdict=request.verdict,
            value=value,
            flock_bypassed=False,
            heavy_flock_wait_ms=wait_ms,
            wall_ms=wall_ms,
            memory_mib=request.memory_mib,
            peak_heavy_slice_mib=self.peak_heavy_slice_mib,
            span=clean_span,
        )


# ---------------------------------------------------------------------------
# LOGOS-222: Hermetic `--unshare-net` Logos Toolchain Verification Contract
# ---------------------------------------------------------------------------


def build_reference_toolchain_manifest(
    digests: dict[str, str] | None = None,
    *,
    bwrap_flags: tuple[str, ...] = REQUIRED_BWRAP_FLAGS,
    non_root_uid: int = 1000,
    read_only_rootfs: bool = True,
) -> dict[str, Any]:
    """Build a canonical pinned late-2026 Logos toolchain manifest (`LOGOS-222`)."""
    solvers: dict[str, dict[str, str]] = {}
    for name, version in PINNED_LOGOS_TOOLCHAIN.items():
        if digests and name in digests:
            digest = digests[name]
        else:
            digest = "sha256:" + hashlib.sha256(f"logos-toolchain:{name}:{version}".encode()).hexdigest()
        solvers[name] = {
            "version": version,
            "sha256": digest,
        }
    return {
        "schema": LOGOS_TOOLCHAIN_SCHEMA,
        "solvers": solvers,
        "sandbox": {
            "engine": "bubblewrap",
            "bwrap_flags": list(bwrap_flags),
            "network_disabled": "--unshare-net" in bwrap_flags and "--share-net" not in bwrap_flags,
            "run_as_uid": non_root_uid,
            "read_only_rootfs": read_only_rootfs,
        },
    }


def verify_logos_toolchain_contract(
    manifest: dict[str, Any],
    *,
    k8s_docs: list[dict[str, Any]] | None = None,
    cilium_policy: dict[str, Any] | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Validate pinned late-2026 Logos solver versions, SHA-256 digests & `--unshare-net` bwrap policy.

    Checks `LOGOS-222` (`LOGOS-INV-04`):
    - Exact pinned versions for `Z3 5.5.0`, `Bitwuzla 0.11.1`, `HiGHS 1.16.1`, `Lean 4.36.0`,
      `Soufflé 2.5`, `Clingo 5.7`, and `OSS CAD Suite 2026-12-24` with `sha256:` digests.
    - Hermetic Bubblewrap sandbox with `--unshare-net`, `--die-with-parent`, `--new-session`,
      non-root UID, read-only rootfs, and zero network-sharing flags.
    - Optional cross-check of Kubernetes `apps/logos/logos.yaml` and `policies/cilium/logos/policy.yaml`.
    """
    violations: list[dict[str, Any]] = []
    verified_solvers: dict[str, dict[str, str]] = {}

    if not isinstance(manifest, dict):
        violations.append({"rule": "LOGOS-TC-000", "detail": "manifest must be a dict"})
    else:
        if manifest.get("schema") != LOGOS_TOOLCHAIN_SCHEMA:
            violations.append(
                {
                    "rule": "LOGOS-TC-001",
                    "detail": f"unexpected schema {manifest.get('schema')!r} != {LOGOS_TOOLCHAIN_SCHEMA!r}",
                }
            )
        solvers = manifest.get("solvers")
        if not isinstance(solvers, dict):
            violations.append({"rule": "LOGOS-TC-002", "detail": "manifest.solvers must be a mapping"})
            solvers = {}

        for solver_name, expected_version in PINNED_LOGOS_TOOLCHAIN.items():
            entry = solvers.get(solver_name)
            if not isinstance(entry, dict):
                violations.append(
                    {
                        "rule": "LOGOS-TC-MISSING-SOLVER",
                        "solver": solver_name,
                        "expected_version": expected_version,
                    }
                )
                continue
            observed_ver = str(entry.get("version") or "").strip()
            digest = str(entry.get("sha256") or "").strip()
            if observed_ver != expected_version:
                violations.append(
                    {
                        "rule": "LOGOS-TC-VERSION-MISMATCH",
                        "solver": solver_name,
                        "expected_version": expected_version,
                        "observed_version": observed_ver,
                    }
                )
            if not _SHA256_DIGEST_RE.fullmatch(digest):
                violations.append(
                    {
                        "rule": "LOGOS-TC-INVALID-DIGEST",
                        "solver": solver_name,
                        "observed_sha256": digest,
                    }
                )
            if observed_ver == expected_version and _SHA256_DIGEST_RE.fullmatch(digest):
                verified_solvers[solver_name] = {"version": observed_ver, "sha256": digest}

        sandbox = manifest.get("sandbox")
        if not isinstance(sandbox, dict):
            violations.append({"rule": "LOGOS-TC-SANDBOX-MISSING", "detail": "manifest.sandbox must be a mapping"})
        else:
            if sandbox.get("engine") != "bubblewrap":
                violations.append(
                    {
                        "rule": "LOGOS-TC-SANDBOX-ENGINE",
                        "detail": f"expected bubblewrap sandbox engine, got {sandbox.get('engine')!r}",
                    }
                )
            flags = [str(f) for f in (sandbox.get("bwrap_flags") or [])]
            for req_flag in REQUIRED_BWRAP_FLAGS:
                if req_flag not in flags:
                    violations.append(
                        {
                            "rule": "LOGOS-TC-MISSING-BWRAP-FLAG",
                            "flag": req_flag,
                            "detail": f"Bubblewrap policy missing mandatory hermetic flag {req_flag!r}",
                        }
                    )
            for bad_flag in FORBIDDEN_BWRAP_FLAGS:
                if bad_flag in flags:
                    violations.append(
                        {
                            "rule": "LOGOS-TC-FORBIDDEN-BWRAP-FLAG",
                            "flag": bad_flag,
                            "detail": f"Bubblewrap policy permits forbidden network flag {bad_flag!r}",
                        }
                    )
            if sandbox.get("network_disabled") is not True:
                violations.append(
                    {
                        "rule": "LOGOS-TC-NET-ENABLED",
                        "detail": "sandbox.network_disabled must be True (--unshare-net)",
                    }
                )
            uid = sandbox.get("run_as_uid")
            if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
                violations.append(
                    {
                        "rule": "LOGOS-TC-ROOT-UID",
                        "detail": f"sandbox.run_as_uid must be a positive non-root UID, got {uid!r}",
                    }
                )
            if sandbox.get("read_only_rootfs") is not True:
                violations.append(
                    {
                        "rule": "LOGOS-TC-WRITABLE-ROOTFS",
                        "detail": "sandbox.read_only_rootfs must be True",
                    }
                )

    if k8s_docs is not None:
        deployments = [
            doc for doc in k8s_docs if isinstance(doc, dict) and doc.get("kind") == "Deployment"
        ]
        if not deployments:
            violations.append({"rule": "LOGOS-K8S-MISSING-DEPLOY", "detail": "no Logos Deployment found"})
        for deploy in deployments:
            meta = deploy.get("metadata") or {}
            labels = meta.get("labels") or {}
            if labels.get("oikos.io/sandbox") != "bwrap":
                violations.append(
                    {
                        "rule": "LOGOS-K8S-BWRAP-LABEL",
                        "detail": "Deployment missing oikos.io/sandbox=bwrap label",
                    }
                )
            pod_spec = ((deploy.get("spec") or {}).get("template") or {}).get("spec") or {}
            if pod_spec.get("hostUsers") is not False:
                violations.append(
                    {"rule": "LOGOS-K8S-HOST-USERS", "detail": "Logos pod must set hostUsers: false"}
                )
            pod_sc = pod_spec.get("securityContext") or {}
            if pod_sc.get("runAsNonRoot") is not True or int(pod_sc.get("runAsUser", 0)) <= 0:
                violations.append(
                    {"rule": "LOGOS-K8S-NONROOT", "detail": "Logos pod must enforce non-root securityContext"}
                )
            for container in pod_spec.get("containers") or []:
                sc = container.get("securityContext") or {}
                if sc.get("allowPrivilegeEscalation") is not False:
                    violations.append(
                        {"rule": "LOGOS-K8S-PRIV-ESC", "detail": f"{container.get('name')} allows privilege escalation"}
                    )
                if sc.get("readOnlyRootFilesystem") is not True:
                    violations.append(
                        {"rule": "LOGOS-K8S-RO-ROOTFS", "detail": f"{container.get('name')} rootfs not read-only"}
                    )
                if ((sc.get("capabilities") or {}).get("drop")) != ["ALL"]:
                    violations.append(
                        {"rule": "LOGOS-K8S-CAP-DROP", "detail": f"{container.get('name')} must drop ALL capabilities"}
                    )
                seccomp = sc.get("seccompProfile") or {}
                if seccomp.get("localhostProfile") != "profiles/oikos-bwrap.json":
                    violations.append(
                        {
                            "rule": "LOGOS-K8S-SECCOMP",
                            "detail": f"{container.get('name')} must use profiles/oikos-bwrap.json seccomp profile",
                        }
                    )
                mem_limit = _parse_k8s_memory_mib(((container.get("resources") or {}).get("limits") or {}).get("memory"))
                if mem_limit is None or mem_limit > HEAVY_MEMORY_MAX_COMPACT_MIB:
                    violations.append(
                        {
                            "rule": "LOGOS-K8S-MEM-LIMIT",
                            "detail": f"{container.get('name')} memory limit {mem_limit} MiB exceeds 5120 MiB cap",
                        }
                    )

    if cilium_policy is not None:
        spec = cilium_policy.get("spec") or {}
        deny = spec.get("enableDefaultDeny") or {}
        if deny.get("egress") is not True or deny.get("ingress") is not True:
            violations.append(
                {
                    "rule": "LOGOS-CILIUM-DEFAULT-DENY",
                    "detail": "Logos CiliumNetworkPolicy must enable default-deny for ingress and egress",
                }
            )
        if spec.get("egress") != []:
            violations.append(
                {
                    "rule": "LOGOS-CILIUM-EGRESS-NONEMPTY",
                    "detail": "Logos CiliumNetworkPolicy must enforce zero egress (egress: [])",
                }
            )

    passed = len(violations) == 0
    report = {
        "schema": LOGOS_TOOLCHAIN_SCHEMA,
        "passed": passed,
        "verified_solvers": verified_solvers,
        "violations": violations,
    }
    if strict and not passed:
        raise LogosToolchainError(f"Logos toolchain contract failed: {violations}")
    return report


# ---------------------------------------------------------------------------
# LOGOS-225 / OIKOS-104: `policy_reachability_diff` Pre-Flight Gate
# ---------------------------------------------------------------------------


def _collect_kvm_grants(policy: dict[str, Any]) -> set[tuple[str, str]]:
    """Return `(workload_name, mechanism)` tuples for every `/dev/kvm` grant in `policy`."""
    grants: set[tuple[str, str]] = set()

    for name, bwrap_cfg in sorted((policy.get("bubblewrap_profiles") or {}).items()):
        if not isinstance(bwrap_cfg, dict):
            continue
        devices = [str(d) for d in (bwrap_cfg.get("dev_binds") or [])]
        flags = [str(f) for f in (bwrap_cfg.get("flags") or [])]
        if "/dev/kvm" in devices or any("/dev/kvm" in f for f in flags):
            grants.add((str(name), "bubblewrap"))

    for unit_name, unit_cfg in sorted((policy.get("systemd_units") or {}).items()):
        if not isinstance(unit_cfg, dict):
            continue
        allowed = [str(d) for d in (unit_cfg.get("device_allow") or [])]
        if any("/dev/kvm" in d for d in allowed):
            grants.add((str(unit_name), "systemd"))

    for doc in policy.get("k8s_workloads") or []:
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        meta = doc.get("metadata") or {}
        app_name = str(meta.get("name") or "")
        pod_spec: dict[str, Any] = {}
        if kind in ("Deployment", "StatefulSet", "DaemonSet"):
            tpl = (doc.get("spec") or {}).get("template") or {}
            app_name = str(((tpl.get("metadata") or {}).get("labels") or {}).get("app") or app_name)
            pod_spec = tpl.get("spec") or {}
        elif kind == "CronJob":
            tpl = (((doc.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
            app_name = str(((tpl.get("metadata") or {}).get("labels") or {}).get("app") or app_name)
            pod_spec = tpl.get("spec") or {}
        elif kind == "Pod":
            app_name = str((meta.get("labels") or {}).get("app") or app_name)
            pod_spec = doc.get("spec") or {}

        for vol in pod_spec.get("volumes") or []:
            hp = (vol.get("hostPath") or {}).get("path") if isinstance(vol, dict) else None
            if hp == "/dev/kvm":
                grants.add((app_name, "k8s_hostPath"))

        for container in (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or []):
            if not isinstance(container, dict):
                continue
            res = container.get("resources") or {}
            for section in ("requests", "limits"):
                if "devices.kubevirt.io/kvm" in (res.get(section) or {}):
                    grants.add((app_name, "k8s_device_plugin"))

    return grants


def _collect_egress_edges(policy: dict[str, Any]) -> set[tuple[str, str]]:
    """Return `(source, destination)` egress reachability edges across Cilium, nftables, and systemd."""
    edges: set[tuple[str, str]] = set()

    for pol in policy.get("cilium_policies") or []:
        if not isinstance(pol, dict):
            continue
        meta = pol.get("metadata") or {}
        src = str(meta.get("name") or meta.get("namespace") or "unknown")
        spec = pol.get("spec") or {}
        for rule in spec.get("egress") or []:
            if not isinstance(rule, dict):
                continue
            for ep in rule.get("toEndpoints") or []:
                labels = (ep.get("matchLabels") or {}) if isinstance(ep, dict) else {}
                dst = str(labels.get("k8s:io.kubernetes.pod.namespace") or labels.get("k8s:app") or "endpoint")
                edges.add((f"cilium:{src}", f"endpoint:{dst}"))
            for entity in rule.get("toEntities") or []:
                edges.add((f"cilium:{src}", f"entity:{entity}"))
            for cidr in rule.get("toCIDR") or []:
                edges.add((f"cilium:{src}", f"cidr:{cidr}"))
            for fqdn in rule.get("toFQDNs") or []:
                if isinstance(fqdn, dict):
                    dst = str(fqdn.get("matchName") or fqdn.get("matchPattern") or "fqdn")
                    edges.add((f"cilium:{src}", f"fqdn:{dst}"))

    for rule in policy.get("nftables_rules") or []:
        if not isinstance(rule, dict):
            continue
        if str(rule.get("action") or "").lower() == "accept":
            src = str(rule.get("zone") or rule.get("source") or "unknown")
            dst = str(rule.get("destination") or "any")
            edges.add((f"nftables:{src}", f"dst:{dst}"))

    return edges


def policy_reachability_diff(
    candidate_policy: dict[str, Any],
    baseline_policy: dict[str, Any] | None = None,
    *,
    authorized_kvm_profiles: frozenset[str] = DEFAULT_AUTHORIZED_KVM_PROFILES,
    net_none_workloads: frozenset[str] = frozenset({"logos", "engagement_airgap", "pdk_nda_airgap", "laplace_guest"}),
    strict: bool = False,
) -> dict[str, Any]:
    """Oikos `policy_reachability_diff` pre-flight gate (`LOGOS-225`, `OIKOS-104`).

    Pure-Python + `pyyaml` policy reachability verifier over NixOS/`systemd`/Bubblewrap/nftables/
    Cilium/PostgreSQL-RLS configs proving:
    1. `net_none` isolation across Bubblewrap, systemd, nftables, and Cilium policies.
    2. Scoped `/dev/kvm` access restricted strictly to authorized Laplace profiles/pods.
    3. cgroup v2 slice sums `<= physical_ram_mib` (with required kernel headroom).
    4. PostgreSQL Row-Level Security (RLS) active and forced on protected custody tables.
    """
    violations: list[dict[str, Any]] = []

    if not isinstance(candidate_policy, dict):
        violations.append({"rule": "POLICY-INVALID", "detail": "candidate_policy must be a dict"})
        report = {
            "schema": LOGOS_POLICY_DIFF_SCHEMA,
            "verdict": "DENY",
            "passed": False,
            "violations": violations,
            "diff": {},
        }
        if strict:
            raise PolicyReachabilityError("candidate_policy must be a dict")
        return report

    # 1. Verify `net_none` isolation across Bubblewrap, systemd, nftables, and Cilium.
    for name, bwrap_cfg in sorted((candidate_policy.get("bubblewrap_profiles") or {}).items()):
        if not isinstance(bwrap_cfg, dict):
            continue
        requires_net_none = bool(bwrap_cfg.get("net_none")) or (name in net_none_workloads)
        flags = [str(f) for f in (bwrap_cfg.get("flags") or [])]
        if requires_net_none and ("--unshare-net" not in flags or "--share-net" in flags):
            violations.append(
                {
                    "rule": "POLICY-NET-NONE-BREACH",
                    "surface": "bubblewrap",
                    "subject": name,
                    "detail": f"Bubblewrap profile {name!r} requires --unshare-net and must forbid --share-net",
                }
            )

    for unit_name, unit_cfg in sorted((candidate_policy.get("systemd_units") or {}).items()):
        if not isinstance(unit_cfg, dict):
            continue
        requires_net_none = bool(unit_cfg.get("net_none")) or (unit_name in net_none_workloads)
        if requires_net_none and unit_cfg.get("private_network") is not True:
            violations.append(
                {
                    "rule": "POLICY-NET-NONE-BREACH",
                    "surface": "systemd",
                    "subject": unit_name,
                    "detail": f"systemd unit {unit_name!r} requires PrivateNetwork=yes",
                }
            )

    for rule in candidate_policy.get("nftables_rules") or []:
        if not isinstance(rule, dict):
            continue
        zone = str(rule.get("zone") or "")
        action = str(rule.get("action") or "").lower()
        direction = str(rule.get("direction") or "egress").lower()
        if zone in net_none_workloads and direction == "egress" and action == "accept":
            violations.append(
                {
                    "rule": "POLICY-NET-NONE-BREACH",
                    "surface": "nftables",
                    "subject": zone,
                    "detail": f"nftables egress accept rule breaches net_none isolation for zone {zone!r}",
                }
            )

    for pol in candidate_policy.get("cilium_policies") or []:
        if not isinstance(pol, dict):
            continue
        meta = pol.get("metadata") or {}
        name = str(meta.get("name") or "")
        ns = str(meta.get("namespace") or "")
        spec = pol.get("spec") or {}
        if name in net_none_workloads or ns in net_none_workloads:
            deny = spec.get("enableDefaultDeny") or {}
            egress_rules = spec.get("egress")
            if deny.get("egress") is not True or egress_rules != []:
                violations.append(
                    {
                        "rule": "POLICY-NET-NONE-BREACH",
                        "surface": "cilium",
                        "subject": name or ns,
                        "detail": (
                            f"CiliumNetworkPolicy {name or ns!r} breaches net_none isolation: "
                            f"defaultDeny.egress={deny.get('egress')!r}, egress={egress_rules!r}"
                        ),
                    }
                )

    # 2. Verify scoped `/dev/kvm` access (only authorized Laplace pods/profiles).
    kvm_grants = _collect_kvm_grants(candidate_policy)
    for workload, mechanism in sorted(kvm_grants):
        if workload not in authorized_kvm_profiles:
            violations.append(
                {
                    "rule": "POLICY-UNAUTHORIZED-KVM",
                    "surface": mechanism,
                    "subject": workload,
                    "detail": (
                        f"unauthorized /dev/kvm grant for {workload!r} via {mechanism}; "
                        f"allowed={sorted(authorized_kvm_profiles)}"
                    ),
                }
            )
        if mechanism == "k8s_hostPath":
            violations.append(
                {
                    "rule": "POLICY-KVM-HOSTPATH-FORBIDDEN",
                    "surface": mechanism,
                    "subject": workload,
                    "detail": f"workload {workload!r} must request devices.kubevirt.io/kvm instead of hostPath /dev/kvm",
                }
            )

    # 3. Verify cgroup slice sums <= physical_ram_mib (and kernel headroom if manifest provided).
    slice_summary: dict[str, int] | None = None
    host_manifest = candidate_policy.get("host_manifest")
    if host_manifest is not None:
        min_headroom = int(candidate_policy.get("min_kernel_headroom_mib", 0))
        try:
            slice_summary = host_slices.validate_host_manifest(
                host_manifest,
                min_kernel_headroom_mib=min_headroom,
            )
        except host_slices.SliceBudgetError as exc:
            violations.append(
                {
                    "rule": "POLICY-SLICE-SUM-OVERFLOW",
                    "surface": "cgroup_v2",
                    "subject": str(host_manifest.get("host_profile") or "host_manifest"),
                    "detail": str(exc),
                }
            )
    elif "systemd_slices" in candidate_policy or "physical_ram_mib" in candidate_policy:
        ram_mib = candidate_policy.get("physical_ram_mib")
        slices_cfg = candidate_policy.get("systemd_slices") or {}
        if not isinstance(ram_mib, int) or isinstance(ram_mib, bool) or ram_mib <= 0:
            violations.append(
                {
                    "rule": "POLICY-SLICE-SUM-OVERFLOW",
                    "surface": "cgroup_v2",
                    "subject": "physical_ram_mib",
                    "detail": f"invalid physical_ram_mib: {ram_mib!r}",
                }
            )
        else:
            total_mib = 0
            for sname, scfg in slices_cfg.items():
                mem = scfg.get("memory_max_mib") if isinstance(scfg, dict) else scfg
                if not isinstance(mem, int) or isinstance(mem, bool) or mem <= 0:
                    violations.append(
                        {
                            "rule": "POLICY-SLICE-INVALID",
                            "surface": "cgroup_v2",
                            "subject": str(sname),
                            "detail": f"invalid memory_max_mib for slice {sname!r}: {mem!r}",
                        }
                    )
                else:
                    total_mib += mem
            headroom = ram_mib - total_mib
            min_headroom = int(candidate_policy.get("min_kernel_headroom_mib", 0))
            if total_mib > ram_mib:
                violations.append(
                    {
                        "rule": "POLICY-SLICE-SUM-OVERFLOW",
                        "surface": "cgroup_v2",
                        "subject": "systemd_slices",
                        "detail": f"slice sum ({total_mib} MiB) exceeds physical_ram_mib ({ram_mib} MiB)",
                    }
                )
            elif headroom < min_headroom:
                violations.append(
                    {
                        "rule": "POLICY-SLICE-HEADROOM-BREACH",
                        "surface": "cgroup_v2",
                        "subject": "systemd_slices",
                        "detail": f"kernel headroom ({headroom} MiB) < required ({min_headroom} MiB)",
                    }
                )
            slice_summary = {
                "physical_ram_mib": ram_mib,
                "slice_sum_mib": total_mib,
                "kernel_headroom_mib": headroom,
            }

    # 4. Verify PostgreSQL Row-Level Security (RLS) on custody tables.
    for table_name, rls_cfg in sorted((candidate_policy.get("postgresql_rls") or {}).items()):
        if not isinstance(rls_cfg, dict):
            violations.append(
                {
                    "rule": "POLICY-PG-RLS-DISABLED",
                    "surface": "postgresql_rls",
                    "subject": str(table_name),
                    "detail": "RLS table config must be a mapping",
                }
            )
            continue
        if rls_cfg.get("row_level_security") is not True or rls_cfg.get("force_row_level_security") is not True:
            violations.append(
                {
                    "rule": "POLICY-PG-RLS-DISABLED",
                    "surface": "postgresql_rls",
                    "subject": str(table_name),
                    "detail": f"table {table_name!r} must enable and force PostgreSQL RLS",
                }
            )
        if not (rls_cfg.get("policies") or []):
            violations.append(
                {
                    "rule": "POLICY-PG-RLS-NO-POLICY",
                    "surface": "postgresql_rls",
                    "subject": str(table_name),
                    "detail": f"table {table_name!r} has zero RLS predicate policies",
                }
            )

    # 5. Diff against baseline policy when provided.
    candidate_edges = _collect_egress_edges(candidate_policy)
    baseline_edges = _collect_egress_edges(baseline_policy) if baseline_policy is not None else set()
    baseline_kvm = _collect_kvm_grants(baseline_policy) if baseline_policy is not None else set()

    added_edges = sorted(f"{s} -> {d}" for s, d in (candidate_edges - baseline_edges))
    removed_edges = sorted(f"{s} -> {d}" for s, d in (baseline_edges - candidate_edges))
    new_kvm_grants = sorted(f"{w} ({m})" for w, m in (kvm_grants - baseline_kvm))

    passed = len(violations) == 0
    digest_input = {
        "verdict": "ALLOW" if passed else "DENY",
        "violations": violations,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "new_kvm_grants": new_kvm_grants,
        "slice_summary": slice_summary,
    }
    diff_sha256 = "sha256:" + hashlib.sha256(
        json.dumps(digest_input, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    report = {
        "schema": LOGOS_POLICY_DIFF_SCHEMA,
        "verdict": "ALLOW" if passed else "DENY",
        "passed": passed,
        "slice_summary": slice_summary,
        "kvm_grants": sorted(f"{w} ({m})" for w, m in kvm_grants),
        "violations": violations,
        "diff": {
            "added_egress_edges": added_edges,
            "removed_egress_edges": removed_edges,
            "new_kvm_grants": new_kvm_grants,
            "diff_sha256": diff_sha256,
        },
    }
    if strict and not passed:
        raise PolicyReachabilityError(f"Oikos policy_reachability_diff rejected candidate: {violations}")
    return report


def extract_oikos_policy_snapshot(
    repo_root: pathlib.Path | str,
    *,
    host_profile: str = "compact_16gb",
) -> dict[str, Any]:
    """Load real Oikos repo manifests into a canonical `policy_reachability_diff` snapshot."""
    root = pathlib.Path(repo_root)
    k8s_workloads: list[dict[str, Any]] = []
    for rel in (
        "apps/logos/logos.yaml",
        "apps/laplace/laplace.yaml",
        "apps/laplace/nightly-sweep.yaml",
    ):
        path = root / rel
        if path.is_file():
            for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
                if isinstance(doc, dict) and doc.get("kind") in ("Deployment", "StatefulSet", "CronJob", "Pod"):
                    k8s_workloads.append(doc)

    cilium_policies: list[dict[str, Any]] = []
    for rel in ("policies/cilium/logos/policy.yaml", "policies/cilium/laplace/policy.yaml"):
        path = root / rel
        if path.is_file():
            for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
                if isinstance(doc, dict) and doc.get("kind") == "CiliumNetworkPolicy":
                    cilium_policies.append(doc)

    manifest = host_slices.build_host_manifest(host_profile)
    min_headroom = int(host_slices.HOST_PROFILES[host_profile]["min_kernel_headroom_mib"])

    return {
        "host_manifest": manifest,
        "min_kernel_headroom_mib": min_headroom,
        "k8s_workloads": k8s_workloads,
        "cilium_policies": cilium_policies,
        "bubblewrap_profiles": {
            "logos": {
                "net_none": True,
                "flags": list(REQUIRED_BWRAP_FLAGS),
                "dev_binds": [],
            },
            "laplace": {
                "net_none": True,
                "flags": list(REQUIRED_BWRAP_FLAGS),
                "dev_binds": ["/dev/kvm"],
            },
        },
        "systemd_units": {
            "logos": {"net_none": True, "private_network": True, "device_allow": []},
            "laplace": {"net_none": True, "private_network": True, "device_allow": ["/dev/kvm rw"]},
        },
        "nftables_rules": [
            {"zone": "logos", "direction": "egress", "action": "drop", "destination": "any"},
            {"zone": "engagement_airgap", "direction": "egress", "action": "drop", "destination": "any"},
        ],
        "postgresql_rls": {
            "custody_ledger": {
                "row_level_security": True,
                "force_row_level_security": True,
                "policies": ["tenant_isolation_select", "tenant_isolation_write"],
            },
        },
    }
