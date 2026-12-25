"""ADR-0017 (CHORA-235 Oikos side & OIKOS-148): Two-lane `:8200` Chora admission,
compact 16 GB swap-disabled RSS budget proof, and Phylax Tetragon probe-budget lowering.

Implements ADR-0017 §4.9 resource governance for `Chora` v2 (`:8200`) on `compact_16gb`
(swap-disabled) Oikos hosts:

- **Fast Interactive Lane**: `<= 64 MiB` arena, `<= 250 ms` wall cap, `<= 2` threads. Bypasses
  `/run/oikos/locks/heavy_solver.flock` to serve `CHORAVP1` frames, `validate_model`, and small
  `p1` CPG centrality queries with zero lock contention.
- **Heavy Batch Lane**: `<= 1,024 MiB` arena, bounded thread pool. Serializes behind
  `/run/oikos/locks/heavy_solver.flock` via `ops/lib/solver_governor.py` (`HeavySolverLease` +
  optional `LocalModelGovernor`) and records `aristoteles.oikos.flock_wait_ms` in zero-content
  ADR-0014 OTLP spans scrubbed by `ops/lib/otlp_scrubber.py`.
- **Sustained RSS Ceiling**: proves sustained parallel Fast (`<= 64 MiB`) + Heavy (`<= 1,024 MiB`)
  + shell overhead (`<= 64 MiB`) remains strictly below **`1,152 MiB` RSS**
  (`CHORA_SUSTAINED_RSS_CAP_MIB = 1152`), failing closed with `ChoraAdmissionBudgetError` whenever
  any configured arena/concurrency sum or live request would breach `1,152 MiB`.
- **Phylax Tetragon Probe-Budget Model (`p10` `monitor-placement`)**: lowers `Phylax` Tetragon
  eBPF `TracingPolicy` kprobe event-rate CPU overhead budgets into a canonical `chora.model-v1`
  manifest (`source_kind: "ast_extracted"` / `"metron_attested"`, zero `unbound` guesses) and
  verifies CPU overhead stays within the compact host ceiling (`CHORA-INV-03`).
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

CHORA_PORT = 8200
CHORA_SUSTAINED_RSS_CAP_MIB = 1152

FAST_LANE_MAX_ARENA_MIB = 64
FAST_LANE_MAX_WALL_MS = 250
FAST_LANE_MAX_THREADS = 2

HEAVY_LANE_MAX_ARENA_MIB = 1024
HEAVY_LANE_DEFAULT_THREADS = 3
HEAVY_LANE_MAX_THREADS_COMPACT = 4

SHELL_OVERHEAD_MAX_MIB = 64
SHELL_OVERHEAD_DEFAULT_MIB = 48

CHORA_FLOCK_PATH = solver_governor.DEFAULT_FLOCK_PATH
CHORA_FLOCK_WAIT_ATTR = "aristoteles.oikos.flock_wait_ms"

CHORA_MODEL_SCHEMA = "chora.model-v1"
CHORA_MODEL_SCHEMA_URI = "https://krasforge.local/schemas/chora.model-v1.json"
CHORA_RECEIPT_SCHEMA = "chora.receipt-v1"
CHORA_WITNESS_SCHEMA = "chora.witness-v1"

DEFAULT_PHYLAX_MAX_CPU_OVERHEAD_PCT = 2.0
COMPACT_HOST_CPUS = 8

FAST_LANE_OPERATIONS: frozenset[str] = frozenset({
    "choravp1",
    "choravp1_frame",
    "render_choravp1",
    "validate_model",
    "chora/validate_model",
    "cpg_centrality_small",
    "p1_cpg_centrality",
    "csr_small",
})

HEAVY_LANE_OPERATIONS: frozenset[str] = frozenset({
    "run_sweep",
    "chora/run_sweep",
    "analyze_csr",
    "chora/analyze_csr",
    "boundary_hunt",
    "des_sweep",
    "ode_sweep",
})

VALID_SOURCE_KINDS: frozenset[str] = frozenset({
    "ast_extracted",
    "metron_attested",
    "noesis_cited",
    "morphe_lumped",
    "caller_assumed",
    "unbound",
})

_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


class ChoraAdmissionBudgetError(ValueError):
    """Fail-closed error raised when Chora `:8200` admission violates ADR-0017 §4.9 budgets."""


def _is_compact_profile(host_profile: str) -> bool:
    return host_profile in ("compact", "compact_16gb", "oikos_compact_16gb_noswap")


def _check_positive_int(name: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ChoraAdmissionBudgetError(f"{name} must be a positive integer, got {value!r}")
    return value


@dataclasses.dataclass(frozen=True)
class ChoraTwoLaneBudget:
    """Validated two-lane `:8200` Chora resource budget for swap-disabled compact hosts."""

    host_profile: str = "compact_16gb"
    swap_enabled: bool = False
    fast_arena_mib: int = FAST_LANE_MAX_ARENA_MIB
    fast_wall_cap_ms: int = FAST_LANE_MAX_WALL_MS
    fast_max_threads: int = FAST_LANE_MAX_THREADS
    fast_max_concurrent: int = 1
    heavy_arena_mib: int = HEAVY_LANE_MAX_ARENA_MIB
    heavy_max_threads: int = HEAVY_LANE_DEFAULT_THREADS
    heavy_max_concurrent: int = 1
    shell_overhead_mib: int = SHELL_OVERHEAD_DEFAULT_MIB
    sustained_rss_cap_mib: int = CHORA_SUSTAINED_RSS_CAP_MIB
    flock_path: pathlib.Path = CHORA_FLOCK_PATH

    def __post_init__(self) -> None:
        object.__setattr__(self, "flock_path", pathlib.Path(self.flock_path))
        validate_two_lane_budget(self)

    @property
    def sustained_peak_rss_mib(self) -> int:
        return (
            (self.fast_arena_mib * self.fast_max_concurrent)
            + (self.heavy_arena_mib * self.heavy_max_concurrent)
            + self.shell_overhead_mib
        )

    @property
    def headroom_mib(self) -> int:
        return self.sustained_rss_cap_mib - self.sustained_peak_rss_mib


def validate_two_lane_budget(budget: ChoraTwoLaneBudget) -> dict[str, Any]:
    """Prove two-lane `:8200` Fast + Heavy + shell RSS stays strictly below `1,152 MiB`.

    Fails closed (`ChoraAdmissionBudgetError`) on any lane limit breach, swap misconfiguration on
    `compact_16gb`, or concurrency/arena sum reaching or exceeding `sustained_rss_cap_mib`.
    """
    if not isinstance(budget, ChoraTwoLaneBudget):
        raise ChoraAdmissionBudgetError("budget must be a ChoraTwoLaneBudget instance")
    if not isinstance(budget.swap_enabled, bool):
        raise ChoraAdmissionBudgetError("swap_enabled must be a boolean")

    compact = _is_compact_profile(budget.host_profile)
    if compact and budget.swap_enabled:
        raise ChoraAdmissionBudgetError(
            f"host profile {budget.host_profile!r} requires swap_enabled=False (ADR-0017 §4.9)"
        )

    fast_arena = _check_positive_int("fast_arena_mib", budget.fast_arena_mib)
    fast_wall = _check_positive_int("fast_wall_cap_ms", budget.fast_wall_cap_ms)
    fast_threads = _check_positive_int("fast_max_threads", budget.fast_max_threads)
    fast_conc = _check_positive_int("fast_max_concurrent", budget.fast_max_concurrent)

    heavy_arena = _check_positive_int("heavy_arena_mib", budget.heavy_arena_mib)
    heavy_threads = _check_positive_int("heavy_max_threads", budget.heavy_max_threads)
    heavy_conc = _check_positive_int("heavy_max_concurrent", budget.heavy_max_concurrent)

    shell_mib = _check_positive_int("shell_overhead_mib", budget.shell_overhead_mib)
    rss_cap = _check_positive_int("sustained_rss_cap_mib", budget.sustained_rss_cap_mib)

    if fast_arena > FAST_LANE_MAX_ARENA_MIB:
        raise ChoraAdmissionBudgetError(
            f"fast_arena_mib ({fast_arena} MiB) exceeds Fast Interactive Lane cap ({FAST_LANE_MAX_ARENA_MIB} MiB)"
        )
    if fast_wall > FAST_LANE_MAX_WALL_MS:
        raise ChoraAdmissionBudgetError(
            f"fast_wall_cap_ms ({fast_wall} ms) exceeds Fast Interactive Lane cap ({FAST_LANE_MAX_WALL_MS} ms)"
        )
    if fast_threads > FAST_LANE_MAX_THREADS:
        raise ChoraAdmissionBudgetError(
            f"fast_max_threads ({fast_threads}) exceeds Fast Interactive Lane cap ({FAST_LANE_MAX_THREADS})"
        )
    if heavy_arena > HEAVY_LANE_MAX_ARENA_MIB:
        raise ChoraAdmissionBudgetError(
            f"heavy_arena_mib ({heavy_arena} MiB) exceeds Heavy Batch Lane cap ({HEAVY_LANE_MAX_ARENA_MIB} MiB)"
        )
    if compact and heavy_threads > HEAVY_LANE_MAX_THREADS_COMPACT:
        raise ChoraAdmissionBudgetError(
            f"heavy_max_threads ({heavy_threads}) exceeds compact bounded pool cap ({HEAVY_LANE_MAX_THREADS_COMPACT})"
        )
    if compact and heavy_conc != 1:
        raise ChoraAdmissionBudgetError(
            f"compact_16gb requires heavy_max_concurrent == 1 behind heavy_solver.flock, got {heavy_conc}"
        )
    if shell_mib > SHELL_OVERHEAD_MAX_MIB:
        raise ChoraAdmissionBudgetError(
            f"shell_overhead_mib ({shell_mib} MiB) exceeds shell overhead cap ({SHELL_OVERHEAD_MAX_MIB} MiB)"
        )
    if compact and rss_cap > CHORA_SUSTAINED_RSS_CAP_MIB:
        raise ChoraAdmissionBudgetError(
            f"sustained_rss_cap_mib ({rss_cap} MiB) exceeds ADR-0017 compact ceiling ({CHORA_SUSTAINED_RSS_CAP_MIB} MiB)"
        )
    if not str(budget.flock_path).strip():
        raise ChoraAdmissionBudgetError("flock_path must be non-empty")

    sustained_peak = (fast_arena * fast_conc) + (heavy_arena * heavy_conc) + shell_mib
    if sustained_peak >= rss_cap:
        raise ChoraAdmissionBudgetError(
            f"sustained parallel Fast ({fast_arena}x{fast_conc} MiB) + "
            f"Heavy ({heavy_arena}x{heavy_conc} MiB) + shell ({shell_mib} MiB) = "
            f"{sustained_peak} MiB breaches strict < {rss_cap} MiB RSS cap"
        )

    # Cross-check against Oikos compact_16gb host cgroup slices when on compact profile.
    slice_check: dict[str, int] | None = None
    if compact:
        manifest = host_slices.build_host_manifest("compact_16gb")
        solvers_max = manifest["cgroup_slices"]["oikos-solvers.slice"]["memory_max_mib"]
        modulo_max = manifest["cgroup_slices"]["modulo-plane.slice"]["memory_max_mib"]
        if sustained_peak > solvers_max or (fast_arena * fast_conc + shell_mib) > modulo_max:
            raise ChoraAdmissionBudgetError(
                f"Chora RSS ({sustained_peak} MiB) exceeds Oikos compact_16gb slice limits"
            )
        slice_check = {
            "oikos_solvers_slice_max_mib": solvers_max,
            "modulo_plane_slice_max_mib": modulo_max,
        }

    return {
        "valid": True,
        "port": CHORA_PORT,
        "host_profile": budget.host_profile,
        "swap_enabled": budget.swap_enabled,
        "fast_lane_total_mib": fast_arena * fast_conc,
        "heavy_lane_total_mib": heavy_arena * heavy_conc,
        "shell_overhead_mib": shell_mib,
        "sustained_peak_rss_mib": sustained_peak,
        "sustained_rss_cap_mib": rss_cap,
        "headroom_mib": rss_cap - sustained_peak,
        "strictly_below_cap": sustained_peak < rss_cap,
        "flock_path": str(budget.flock_path),
        "slice_check": slice_check,
    }


@dataclasses.dataclass(frozen=True)
class ChoraRequest:
    """Incoming `:8200` Chora RPC/MCP admission request."""

    operation: str
    arena_mib: int
    threads: int = 1
    wall_cap_ms: int = FAST_LANE_MAX_WALL_MS
    lane: str | None = None
    traceparent: str | None = None


@dataclasses.dataclass(frozen=True)
class ChoraAdmissionResult:
    """Outcome of executing a `:8200` request under two-lane Chora admission."""

    lane: str
    operation: str
    value: Any
    flock_bypassed: bool
    flock_wait_ms: float
    wall_ms: float
    rss_mib_during_exec: int
    peak_rss_mib: int
    span: dict[str, Any]


def classify_lane(request: ChoraRequest, budget: ChoraTwoLaneBudget) -> str:
    """Classify and validate a `:8200` request into `'fast'` or `'heavy'` (fail-closed)."""
    if not isinstance(request.operation, str) or not request.operation.strip():
        raise ChoraAdmissionBudgetError("request.operation must be a non-empty string")
    arena = _check_positive_int("request.arena_mib", request.arena_mib)
    threads = _check_positive_int("request.threads", request.threads)
    wall_cap = _check_positive_int("request.wall_cap_ms", request.wall_cap_ms)

    if request.traceparent is not None and not _TRACEPARENT_RE.fullmatch(request.traceparent):
        raise ChoraAdmissionBudgetError(f"invalid W3C traceparent format: {request.traceparent!r}")

    if request.lane is not None:
        lane = request.lane.strip().lower()
        if lane not in ("fast", "heavy"):
            raise ChoraAdmissionBudgetError(f"unsupported lane {request.lane!r}; expected 'fast' or 'heavy'")
        if lane == "fast":
            if arena > budget.fast_arena_mib:
                raise ChoraAdmissionBudgetError(
                    f"fast lane request arena ({arena} MiB) exceeds {budget.fast_arena_mib} MiB cap"
                )
            if wall_cap > budget.fast_wall_cap_ms:
                raise ChoraAdmissionBudgetError(
                    f"fast lane wall_cap_ms ({wall_cap} ms) exceeds {budget.fast_wall_cap_ms} ms cap"
                )
            if threads > budget.fast_max_threads:
                raise ChoraAdmissionBudgetError(
                    f"fast lane threads ({threads}) exceeds {budget.fast_max_threads} cap"
                )
            return "fast"
        if arena > budget.heavy_arena_mib:
            raise ChoraAdmissionBudgetError(
                f"heavy lane request arena ({arena} MiB) exceeds {budget.heavy_arena_mib} MiB cap"
            )
        if threads > budget.heavy_max_threads:
            raise ChoraAdmissionBudgetError(
                f"heavy lane threads ({threads}) exceeds bounded pool cap ({budget.heavy_max_threads})"
            )
        return "heavy"

    # Auto-classification: fast-lane interactive operations within fast caps bypass flock.
    if (
        request.operation in FAST_LANE_OPERATIONS
        and arena <= budget.fast_arena_mib
        and wall_cap <= budget.fast_wall_cap_ms
        and threads <= budget.fast_max_threads
    ):
        return "fast"

    if arena > budget.heavy_arena_mib:
        raise ChoraAdmissionBudgetError(
            f"request arena ({arena} MiB) exceeds Heavy Batch Lane cap ({budget.heavy_arena_mib} MiB)"
        )
    if threads > budget.heavy_max_threads:
        raise ChoraAdmissionBudgetError(
            f"request threads ({threads}) exceeds Heavy Batch Lane thread cap ({budget.heavy_max_threads})"
        )
    return "heavy"


class ChoraAdmissionController:
    """Two-lane `:8200` Chora admission controller integrating with `HeavySolverLease` & ADR-0014 OTLP.

    - Fast Interactive Lane requests bypass `/run/oikos/locks/heavy_solver.flock` completely and run
      immediately even while a Heavy Batch Lane job holds the flock.
    - Heavy Batch Lane requests acquire `/run/oikos/locks/heavy_solver.flock` via
      `solver_governor.HeavySolverLease` and emit `aristoteles.oikos.flock_wait_ms` in scrubbed
      zero-content ADR-0014 OTLP spans.
    - Sustained live RSS (`shell_overhead_mib + active_fast_mib + active_heavy_mib`) is enforced
      strictly below `budget.sustained_rss_cap_mib` (`1,152 MiB`), failing closed if breached.
    """

    def __init__(
        self,
        budget: ChoraTwoLaneBudget | None = None,
        *,
        lock_path: pathlib.Path | str | None = None,
        governor: solver_governor.LocalModelGovernor | None = None,
        telemetry_sink: Callable[[dict[str, Any]], None] | None = None,
        flock_timeout_ms: int = 600_000,
        poll_interval_ms: float = 2.0,
        enforce_fast_wall_cap: bool = True,
    ) -> None:
        self.budget = budget if budget is not None else ChoraTwoLaneBudget()
        validate_two_lane_budget(self.budget)
        self.lock_path = pathlib.Path(lock_path) if lock_path is not None else self.budget.flock_path
        self.governor = governor
        self.telemetry_sink = telemetry_sink
        self.flock_timeout_ms = int(flock_timeout_ms)
        self.poll_interval_ms = float(poll_interval_ms)
        self.enforce_fast_wall_cap = bool(enforce_fast_wall_cap)

        self._fast_sem = threading.BoundedSemaphore(self.budget.fast_max_concurrent)
        self._state_lock = threading.Lock()
        self._active_fast_mib = 0
        self._active_heavy_mib = 0
        self._peak_rss_mib = self.budget.shell_overhead_mib
        self.spans: list[dict[str, Any]] = []
        self.otlp_scorecard: dict[str, Any] = {}

    @property
    def current_rss_mib(self) -> int:
        with self._state_lock:
            return self.budget.shell_overhead_mib + self._active_fast_mib + self._active_heavy_mib

    @property
    def peak_rss_mib(self) -> int:
        with self._state_lock:
            return self._peak_rss_mib

    def _reserve_rss(self, lane: str, arena_mib: int) -> int:
        with self._state_lock:
            projected = self.budget.shell_overhead_mib + self._active_fast_mib + self._active_heavy_mib + arena_mib
            if projected >= self.budget.sustained_rss_cap_mib:
                raise ChoraAdmissionBudgetError(
                    f"admitting {lane} lane request ({arena_mib} MiB) would reach {projected} MiB RSS, "
                    f"breaching strict < {self.budget.sustained_rss_cap_mib} MiB cap"
                )
            if lane == "fast":
                self._active_fast_mib += arena_mib
            else:
                self._active_heavy_mib += arena_mib
            self._peak_rss_mib = max(self._peak_rss_mib, projected)
            return projected

    def _release_rss(self, lane: str, arena_mib: int) -> None:
        with self._state_lock:
            if lane == "fast":
                self._active_fast_mib = max(0, self._active_fast_mib - arena_mib)
            else:
                self._active_heavy_mib = max(0, self._active_heavy_mib - arena_mib)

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
        request: ChoraRequest,
        flock_bypassed: bool,
        flock_wait_ms: float,
        wall_ms: float,
        rss_mib: int,
        status_code: str = "OK",
    ) -> dict[str, Any]:
        attrs: dict[str, Any] = {
            "service.name": "chora",
            "otel.status_code": status_code,
            "aristoteles.oikos.host_profile": self.budget.host_profile,
            "aristoteles.oikos.slice": (
                "modulo-plane.slice" if lane == "fast" else solver_governor.SOLVER_SLICE_NAME
            ),
            "aristoteles.oikos.solver_kind": f"chora_{lane}",
            CHORA_FLOCK_WAIT_ATTR: round(flock_wait_ms, 3),
            "aristoteles.chora.lane": lane,
            "aristoteles.chora.operation": request.operation,
            "aristoteles.chora.arena_mib": request.arena_mib,
            "aristoteles.chora.threads": request.threads,
            "aristoteles.chora.wall_ms": round(wall_ms, 3),
            "aristoteles.chora.rss_mib": rss_mib,
            "aristoteles.chora.flock_bypassed": flock_bypassed,
        }
        if not flock_bypassed:
            attrs[solver_governor.FLOCK_WAIT_ATTR] = round(flock_wait_ms, 3)
        if request.traceparent is not None:
            attrs["traceparent"] = request.traceparent
        return {
            "name": f"chora.admission.{lane}",
            "attributes": attrs,
        }

    def execute(self, request: ChoraRequest, fn: Callable[[], T]) -> ChoraAdmissionResult:
        """Admit and run `fn` in the appropriate `:8200` lane, enforcing RSS, wall cap, and flock."""
        lane = classify_lane(request, self.budget)
        if lane == "fast":
            return self._execute_fast(request, fn)
        return self._execute_heavy(request, fn)

    def _execute_fast(self, request: ChoraRequest, fn: Callable[[], T]) -> ChoraAdmissionResult:
        self._fast_sem.acquire()
        reserved = False
        rss_during = self.budget.shell_overhead_mib
        t0 = time.monotonic()
        try:
            rss_during = self._reserve_rss("fast", request.arena_mib)
            reserved = True
            value = fn()
            wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
        except Exception:
            wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
            self._emit_span(
                self._build_span(
                    lane="fast",
                    request=request,
                    flock_bypassed=True,
                    flock_wait_ms=0.0,
                    wall_ms=wall_ms,
                    rss_mib=rss_during,
                    status_code="ERROR",
                )
            )
            raise
        finally:
            if reserved:
                self._release_rss("fast", request.arena_mib)
            self._fast_sem.release()

        wall_limit = min(request.wall_cap_ms, self.budget.fast_wall_cap_ms)
        if self.enforce_fast_wall_cap and wall_ms > wall_limit:
            self._emit_span(
                self._build_span(
                    lane="fast",
                    request=request,
                    flock_bypassed=True,
                    flock_wait_ms=0.0,
                    wall_ms=wall_ms,
                    rss_mib=rss_during,
                    status_code="ERROR",
                )
            )
            raise ChoraAdmissionBudgetError(
                f"fast lane operation {request.operation!r} exceeded wall cap: "
                f"{wall_ms:.3f} ms > {wall_limit} ms"
            )

        clean_span = self._emit_span(
            self._build_span(
                lane="fast",
                request=request,
                flock_bypassed=True,
                flock_wait_ms=0.0,
                wall_ms=wall_ms,
                rss_mib=rss_during,
                status_code="OK",
            )
        )
        return ChoraAdmissionResult(
            lane="fast",
            operation=request.operation,
            value=value,
            flock_bypassed=True,
            flock_wait_ms=0.0,
            wall_ms=wall_ms,
            rss_mib_during_exec=rss_during,
            peak_rss_mib=self.peak_rss_mib,
            span=clean_span,
        )

    def _execute_heavy(self, request: ChoraRequest, fn: Callable[[], T]) -> ChoraAdmissionResult:
        with solver_governor.HeavySolverLease(
            f"chora:{request.operation}",
            lock_path=self.lock_path,
            max_concurrent_holders=self.budget.heavy_max_concurrent,
            timeout_ms=self.flock_timeout_ms,
            poll_interval_ms=self.poll_interval_ms,
            required_mib=request.arena_mib,
            governor=self.governor,
        ) as lease:
            flock_wait_ms = lease.wait_ms
            reserved = False
            rss_during = self.budget.shell_overhead_mib
            t0 = time.monotonic()
            try:
                rss_during = self._reserve_rss("heavy", request.arena_mib)
                reserved = True
                value = fn()
                wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
            except Exception:
                wall_ms = round((time.monotonic() - t0) * 1000.0, 3)
                self._emit_span(
                    self._build_span(
                        lane="heavy",
                        request=request,
                        flock_bypassed=False,
                        flock_wait_ms=flock_wait_ms,
                        wall_ms=wall_ms,
                        rss_mib=rss_during,
                        status_code="ERROR",
                    )
                )
                raise
            finally:
                if reserved:
                    self._release_rss("heavy", request.arena_mib)

        clean_span = self._emit_span(
            self._build_span(
                lane="heavy",
                request=request,
                flock_bypassed=False,
                flock_wait_ms=flock_wait_ms,
                wall_ms=wall_ms,
                rss_mib=rss_during,
                status_code="OK",
            )
        )
        return ChoraAdmissionResult(
            lane="heavy",
            operation=request.operation,
            value=value,
            flock_bypassed=False,
            flock_wait_ms=flock_wait_ms,
            wall_ms=wall_ms,
            rss_mib_during_exec=rss_during,
            peak_rss_mib=self.peak_rss_mib,
            span=clean_span,
        )


# ---------------------------------------------------------------------------
# Phylax Tetragon Probe-Budget Lowering (`chora.model-v1`, p10 monitor-placement)
# ---------------------------------------------------------------------------


def _canonical_sha256(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _sanitize_probe_id(policy_name: str, call_name: str) -> str:
    raw = f"{policy_name}__{call_name}".lower()
    return re.sub(r"[^a-z0-9_]+", "_", raw).strip("_")


def load_phylax_tetragon_probes(tetragon_dir: pathlib.Path | str) -> list[dict[str, str]]:
    """Extract canonical `(policy, call, source_ref)` probe entries from `policies/tetragon/*.yaml`."""
    directory = pathlib.Path(tetragon_dir)
    extracted: list[dict[str, str]] = []
    for path in sorted(directory.glob("*.yaml")):
        if path.name == "kustomization.yaml":
            continue
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not isinstance(doc, dict) or doc.get("kind") != "TracingPolicy":
                continue
            policy_name = str((doc.get("metadata") or {}).get("name") or path.stem)
            for kprobe in (doc.get("spec") or {}).get("kprobes") or []:
                call = str(kprobe.get("call") or "").strip()
                if not call:
                    continue
                extracted.append(
                    {
                        "policy": policy_name,
                        "call": call,
                        "source_ref": f"repo://Oikos/policies/tetragon/{path.name}",
                    }
                )
    return extracted


def build_phylax_probe_budget_model(
    probes: list[dict[str, Any]],
    *,
    host_cpus: int = COMPACT_HOST_CPUS,
    max_cpu_overhead_pct: float = DEFAULT_PHYLAX_MAX_CPU_OVERHEAD_PCT,
    model_id: str = "phylax_tetragon_probe_budget_p10",
    master_seed: int = 20261225,
    allow_caller_assumed: bool = False,
) -> dict[str, Any]:
    """Lower Phylax Tetragon eBPF event-rate CPU overhead budgets into a `chora.model-v1` manifest.

    Every probe entry must provide `policy` (or `name`), `call`, and empirical `events_per_sec` /
    `cost_ns_per_event` (stamped `source_kind: "metron_attested"` with a `sha256:` digest). If an
    empirical rate or cost is missing (`None`), the slot is emitted explicitly as
    `{"status": "unbound", "source_kind": "unbound"}` so zero-guess evaluation halts before
    trajectory 0 (`CHORA-INV-03`).
    """
    if not isinstance(probes, list) or not probes:
        raise ValueError("probes must be a non-empty list of Tetragon probe specifications")
    _check_positive_int("host_cpus", host_cpus)
    if not isinstance(max_cpu_overhead_pct, (int, float)) or isinstance(max_cpu_overhead_pct, bool) or max_cpu_overhead_pct <= 0:
        raise ValueError(f"max_cpu_overhead_pct must be positive, got {max_cpu_overhead_pct!r}")

    parameters: dict[str, dict[str, Any]] = {
        "host_cpus": {
            "type": "u64",
            "value": int(host_cpus),
            "source_kind": "ast_extracted",
            "source_ref": "repo://Oikos/profiles/.env.compact#OIKOS_HOST_CPUS",
        },
        "max_cpu_overhead_pct": {
            "type": "f64",
            "value": float(max_cpu_overhead_pct),
            "source_kind": "ast_extracted",
            "source_ref": "repo://Oikos/ops/lib/chora_admission.py#DEFAULT_PHYLAX_MAX_CPU_OVERHEAD_PCT",
        },
        "probe_count": {
            "type": "u64",
            "value": len(probes),
            "source_kind": "ast_extracted",
            "source_ref": "repo://Oikos/policies/tetragon/kustomization.yaml",
        },
    }

    probe_descriptors: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    overhead_terms: list[str] = []

    for idx, probe in enumerate(probes):
        if not isinstance(probe, dict):
            raise TypeError(f"probe[{idx}] must be a mapping")
        policy = str(probe.get("policy") or probe.get("name") or f"probe_{idx}").strip()
        call = str(probe.get("call") or "kprobe").strip()
        probe_id = _sanitize_probe_id(policy, call)
        if probe_id in seen_ids:
            probe_id = f"{probe_id}_{idx}"
        seen_ids.add(probe_id)

        source_ref = str(probe.get("source_ref") or f"repo://Oikos/policies/tetragon/{policy}.yaml")
        default_source_kind = str(probe.get("source_kind") or "metron_attested")
        digest = probe.get("source_digest") or probe.get("metron_digest")

        probe_descriptors.append(
            {
                "probe_id": probe_id,
                "policy": policy,
                "call": call,
                "source_ref": source_ref,
            }
        )

        # Policy hook presence is AST-extracted from the Tetragon TracingPolicy manifest.
        parameters[f"{probe_id}__enabled"] = {
            "type": "u64",
            "value": 1,
            "source_kind": "ast_extracted",
            "source_ref": source_ref,
        }

        for field_name in ("events_per_sec", "cost_ns_per_event"):
            param_key = f"{probe_id}__{field_name}"
            raw_val = probe.get(field_name)
            if raw_val is None:
                parameters[param_key] = {
                    "type": "f64",
                    "status": "unbound",
                    "source_kind": "unbound",
                }
            else:
                entry: dict[str, Any] = {
                    "type": "f64",
                    "value": float(raw_val),
                    "source_kind": default_source_kind,
                }
                if default_source_kind == "metron_attested":
                    if digest is not None:
                        entry["source_digest"] = str(digest)
                elif default_source_kind == "ast_extracted":
                    entry["source_ref"] = source_ref
                parameters[param_key] = entry

        burst_val = probe.get("burst_factor", 1.0)
        burst_key = f"{probe_id}__burst_factor"
        if burst_val is None:
            parameters[burst_key] = {
                "type": "f64",
                "status": "unbound",
                "source_kind": "unbound",
            }
        else:
            burst_kind = str(probe.get("burst_source_kind") or ("ast_extracted" if float(burst_val) == 1.0 else default_source_kind))
            burst_entry: dict[str, Any] = {
                "type": "f64",
                "value": float(burst_val),
                "source_kind": burst_kind,
            }
            if burst_kind == "metron_attested" and digest is not None:
                burst_entry["source_digest"] = str(digest)
            elif burst_kind == "ast_extracted":
                burst_entry["source_ref"] = source_ref
            parameters[burst_key] = burst_entry

        overhead_terms.append(
            f"({probe_id}__enabled * {probe_id}__events_per_sec * {probe_id}__cost_ns_per_event * {probe_id}__burst_factor)"
        )

    total_ns_expr = " + ".join(overhead_terms)
    return {
        "$schema": CHORA_MODEL_SCHEMA_URI,
        "schema": CHORA_MODEL_SCHEMA,
        "model_id": model_id,
        "mode": "discrete_step",
        "determinism": {
            "master_seed": int(master_seed),
            "trajectories": 1,
            "horizon_ns": 60_000_000_000,
            "fp_contract": "off",
            "reduction": "fixed_tree_4",
        },
        "provenance_policy": {
            "allow_caller_assumed": bool(allow_caller_assumed),
            "halt_on_unbound": True,
        },
        "parameters": parameters,
        "state": {
            "cpu_overhead_pct": {"type": "f64", "init": 0.0},
            "budget_breaches": {"type": "u64", "init": 0},
        },
        "transitions": [
            {
                "id": "compute_phylax_ebpf_cpu_overhead",
                "trigger": "step == 0",
                "expr": f"cpu_overhead_pct' = (({total_ns_expr}) / (host_cpus * 1000000000.0)) * 100.0",
            }
        ],
        "invariants": [
            {
                "id": "inv_phylax_cpu_overhead_within_budget",
                "expr": "cpu_overhead_pct <= max_cpu_overhead_pct",
                "margin_expr": "max_cpu_overhead_pct - cpu_overhead_pct",
            }
        ],
        "outputs": ["receipt", "min_violating_witness", "quantiles"],
        "phylax_probes": probe_descriptors,
    }


def evaluate_phylax_probe_budget(model: dict[str, Any]) -> dict[str, Any]:
    """Validate provenance (`CHORA-INV-03`) and evaluate a Phylax probe-budget `chora.model-v1`.

    - Any parameter with `status == "unbound"`, `source_kind == "unbound"`, or missing `value`
      halts before trajectory `0` and returns `status == "needs_parameters"`.
    - Any parameter with `source_kind == "caller_assumed"` when `allow_caller_assumed == False`
      (or `metron_attested` without a valid `sha256:` digest) halts before trajectory `0` with
      `status == "provenance_rejected"`.
    - Otherwise computes exact per-probe and total eBPF CPU overhead percentage and returns a
      canonical `chora.receipt-v1` (`verified_envelope` or `invariant_violated` + `witness`).
    """
    if not isinstance(model, dict) or model.get("schema") != CHORA_MODEL_SCHEMA:
        raise ValueError(f"expected {CHORA_MODEL_SCHEMA!r} manifest")

    model_sha256 = _canonical_sha256(model)
    policy = model.get("provenance_policy") or {}
    allow_caller_assumed = bool(policy.get("allow_caller_assumed", False))
    halt_on_unbound = bool(policy.get("halt_on_unbound", True))
    parameters = model.get("parameters") or {}
    if not isinstance(parameters, dict) or not parameters:
        raise ValueError("model.parameters must be a non-empty mapping")

    missing_keys: list[str] = []
    rejected_keys: list[dict[str, str]] = []
    provenance_leaves: list[dict[str, Any]] = []

    for key in sorted(parameters):
        param = parameters[key]
        if not isinstance(param, dict):
            rejected_keys.append({"parameter": key, "reason": "malformed_parameter"})
            continue

        status = param.get("status")
        source_kind = param.get("source_kind")
        has_value = "value" in param and param["value"] is not None

        if status == "unbound" or source_kind == "unbound" or not has_value:
            missing_keys.append(key)
            continue

        if source_kind not in VALID_SOURCE_KINDS:
            rejected_keys.append({"parameter": key, "reason": f"invalid_source_kind:{source_kind}"})
            continue

        if source_kind == "caller_assumed" and not allow_caller_assumed:
            rejected_keys.append({"parameter": key, "reason": "caller_assumed_disallowed"})
            continue

        if source_kind == "metron_attested":
            digest = str(param.get("source_digest") or "")
            if not _SHA256_DIGEST_RE.fullmatch(digest):
                rejected_keys.append({"parameter": key, "reason": "missing_or_invalid_metron_digest"})
                continue

        if source_kind == "ast_extracted":
            ref = str(param.get("source_ref") or "").strip()
            if not ref:
                rejected_keys.append({"parameter": key, "reason": "missing_ast_source_ref"})
                continue

        provenance_leaves.append(
            {
                "key": key,
                "source_kind": source_kind,
                "source_ref": param.get("source_ref"),
                "source_digest": param.get("source_digest"),
                "value": param["value"],
            }
        )

    master_seed = int((model.get("determinism") or {}).get("master_seed", 0))

    if missing_keys and halt_on_unbound:
        return {
            "schema": CHORA_RECEIPT_SCHEMA,
            "model_id": model.get("model_id", ""),
            "status": "needs_parameters",
            "passed": False,
            "trajectories_executed": 0,
            "missing_parameters": sorted(missing_keys),
            "model_sha256": model_sha256,
            "master_seed": master_seed,
        }

    if rejected_keys:
        return {
            "schema": CHORA_RECEIPT_SCHEMA,
            "model_id": model.get("model_id", ""),
            "status": "provenance_rejected",
            "passed": False,
            "trajectories_executed": 0,
            "rejected_parameters": rejected_keys,
            "model_sha256": model_sha256,
            "master_seed": master_seed,
        }

    host_cpus = float(parameters["host_cpus"]["value"])
    max_cpu_overhead_pct = float(parameters["max_cpu_overhead_pct"]["value"])
    if host_cpus <= 0:
        raise ValueError("host_cpus must be positive")
    if max_cpu_overhead_pct <= 0:
        raise ValueError("max_cpu_overhead_pct must be positive")

    total_cpu_ns_per_sec = host_cpus * 1_000_000_000.0
    probes = model.get("phylax_probes") or []
    breakdown: list[dict[str, Any]] = []
    total_ns_per_sec = 0.0

    for desc in probes:
        pid = desc["probe_id"]
        enabled = float(parameters[f"{pid}__enabled"]["value"])
        eps = float(parameters[f"{pid}__events_per_sec"]["value"])
        cost_ns = float(parameters[f"{pid}__cost_ns_per_event"]["value"])
        burst = float(parameters[f"{pid}__burst_factor"]["value"])
        if eps < 0 or cost_ns < 0 or burst < 0:
            raise ValueError(f"negative probe metric in {pid}")
        ns_per_sec = enabled * eps * cost_ns * burst
        cpu_pct = (ns_per_sec / total_cpu_ns_per_sec) * 100.0
        total_ns_per_sec += ns_per_sec
        breakdown.append(
            {
                "probe_id": pid,
                "policy": desc["policy"],
                "call": desc["call"],
                "events_per_sec": eps,
                "cost_ns_per_event": cost_ns,
                "burst_factor": burst,
                "cpu_overhead_pct": round(cpu_pct, 6),
            }
        )

    total_cpu_overhead_pct = round((total_ns_per_sec / total_cpu_ns_per_sec) * 100.0, 6)
    margin_pct = round(max_cpu_overhead_pct - total_cpu_overhead_pct, 6)
    passed = total_cpu_overhead_pct <= max_cpu_overhead_pct

    witness: dict[str, Any] | None = None
    if not passed:
        heaviest = sorted(breakdown, key=lambda item: (-item["cpu_overhead_pct"], item["probe_id"]))
        witness = {
            "schema": CHORA_WITNESS_SCHEMA,
            "trajectory_id": 0,
            "violated_invariant": "inv_phylax_cpu_overhead_within_budget",
            "observed_cpu_overhead_pct": total_cpu_overhead_pct,
            "max_cpu_overhead_pct": max_cpu_overhead_pct,
            "breach_pct": round(total_cpu_overhead_pct - max_cpu_overhead_pct, 6),
            "top_offending_probes": heaviest[:3],
        }

    input_provenance_merkle_root = _canonical_sha256(provenance_leaves)
    summary_payload = {
        "model_sha256": model_sha256,
        "input_provenance_merkle_root": input_provenance_merkle_root,
        "master_seed": master_seed,
        "total_cpu_overhead_pct": total_cpu_overhead_pct,
        "max_cpu_overhead_pct": max_cpu_overhead_pct,
        "margin_pct": margin_pct,
        "probe_breakdown": breakdown,
    }
    output_sha256 = _canonical_sha256(summary_payload)

    return {
        "schema": CHORA_RECEIPT_SCHEMA,
        "model_id": model.get("model_id", ""),
        "status": "verified_envelope" if passed else "invariant_violated",
        "passed": passed,
        "trajectories_executed": 1,
        "host_cpus": int(host_cpus),
        "cpu_overhead_pct": total_cpu_overhead_pct,
        "max_cpu_overhead_pct": max_cpu_overhead_pct,
        "margin_pct": margin_pct,
        "probe_breakdown": breakdown,
        "witness": witness,
        "model_sha256": model_sha256,
        "input_provenance_merkle_root": input_provenance_merkle_root,
        "master_seed": master_seed,
        "output_sha256": output_sha256,
    }
