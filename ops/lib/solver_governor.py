"""OIKOS-102 & OIKOS-108 (ADR-0019): Heavy solver flock lease wrapper and local model RAM governor.

- `HeavySolverLease` (`OIKOS-102`): serializes heavy batch solvers (Logos TLC/Z3/Lean/Soufflé,
  Chora multi-physics sweeps, Morphe OpenROAD/Verilator, Basanos p5/p6, MEV backtests) behind
  `/run/oikos/locks/heavy_solver.flock` inside `oikos-solvers.slice`, guaranteeing zero concurrent
  overlap per slot and recording `aristoteles.oikos.heavy_solver_flock_wait_ms` (`SAB-OPS-01`).
- `LocalModelGovernor` (`OIKOS-108`): tracks quantized local model-serving runtimes (`llama.cpp`,
  `vLLM`) and cleanly yields their RAM before `heavy_solver.flock` work executes on `compact_16gb`
  hosts, restoring them cleanly once the solver lease is released.
"""

from __future__ import annotations

import dataclasses
import errno
import fcntl
import json
import logging
import os
import pathlib
import threading
import time
from collections.abc import Callable
from typing import Any

DEFAULT_FLOCK_PATH = pathlib.Path("/run/oikos/locks/heavy_solver.flock")
SOLVER_SLICE_NAME = "oikos-solvers.slice"
FLOCK_WAIT_ATTR = "aristoteles.oikos.heavy_solver_flock_wait_ms"

LOGGER = logging.getLogger("oikos.solver_governor")

# Process-local per-slot mutex registry paired with kernel fcntl.flock() so mutual exclusion is
# guaranteed across BOTH threads in the same Python process AND separate OS processes on all POSIX hosts.
_LOCAL_LOCKS_GUARD = threading.Lock()
_LOCAL_SLOT_LOCKS: dict[str, threading.Lock] = {}


def _slot_mutex(lock_file: pathlib.Path) -> threading.Lock:
    key = str(lock_file.resolve())
    with _LOCAL_LOCKS_GUARD:
        lock = _LOCAL_SLOT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _LOCAL_SLOT_LOCKS[key] = lock
        return lock


class HeavySolverTimeoutError(TimeoutError):
    """Raised when `HeavySolverLease` cannot acquire a solver slot within `timeout_ms`."""


class ModelGovernorError(RuntimeError):
    """Raised when local model-serving RAM cannot be yielded cleanly for a heavy solver."""


@dataclasses.dataclass
class LocalModelRuntime:
    """Registered local quantized LLM runtime managed by `LocalModelGovernor`."""

    name: str
    backend: str  # "llama.cpp" or "vllm"
    memory_mib: int
    state: str = "active"  # "active", "yielded", "stopped"
    yield_hook: Callable[[LocalModelRuntime], None] | None = None
    resume_hook: Callable[[LocalModelRuntime], None] | None = None
    yield_count: int = 0
    resume_count: int = 0

    def __post_init__(self) -> None:
        normalized = self.backend.strip().lower()
        if normalized not in ("llama.cpp", "vllm"):
            raise ValueError(f"unsupported local model backend {self.backend!r}; expected 'llama.cpp' or 'vllm'")
        self.backend = normalized
        if self.memory_mib <= 0:
            raise ValueError(f"memory_mib must be positive, got {self.memory_mib}")
        if self.state not in ("active", "yielded", "stopped"):
            raise ValueError(f"invalid model runtime state: {self.state!r}")


class LocalModelGovernor:
    """OIKOS-108 governor yielding quantized `llama.cpp`/`vLLM` RAM when heavy solvers run on 16 GB hosts."""

    def __init__(
        self,
        *,
        host_profile: str = "compact_16gb",
        solver_slice_budget_mib: int = 5120,
        telemetry_sink: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.host_profile = host_profile
        self.solver_slice_budget_mib = int(solver_slice_budget_mib)
        self.telemetry_sink = telemetry_sink
        self._lock = threading.Lock()
        self._runtimes: dict[str, LocalModelRuntime] = {}
        self.events: list[dict[str, Any]] = []

    def register_runtime(
        self,
        name: str,
        *,
        backend: str,
        memory_mib: int,
        yield_hook: Callable[[LocalModelRuntime], None] | None = None,
        resume_hook: Callable[[LocalModelRuntime], None] | None = None,
    ) -> LocalModelRuntime:
        rt = LocalModelRuntime(
            name=name,
            backend=backend,
            memory_mib=int(memory_mib),
            state="active",
            yield_hook=yield_hook,
            resume_hook=resume_hook,
        )
        with self._lock:
            self._runtimes[name] = rt
        return rt

    def active_model_memory_mib(self) -> int:
        with self._lock:
            return sum(rt.memory_mib for rt in self._runtimes.values() if rt.state == "active")

    def runtime_states(self) -> dict[str, str]:
        with self._lock:
            return {name: rt.state for name, rt in self._runtimes.items()}

    def _emit(self, span: dict[str, Any]) -> None:
        self.events.append(span)
        if self.telemetry_sink is not None:
            self.telemetry_sink(span)

    def should_yield(self, required_mib: int = 0) -> bool:
        """Yield active local models on compact 16 GB hosts or whenever active models crowd the solver slice."""
        active_mib = self.active_model_memory_mib()
        if active_mib == 0:
            return False
        if self.host_profile in ("compact_16gb", "oikos_compact_16gb_noswap"):
            return True
        return (active_mib + max(0, int(required_mib))) > self.solver_slice_budget_mib

    def yield_for_solver(self, solver_name: str, *, required_mib: int = 0) -> dict[str, Any]:
        """Yield active quantized local model runtimes cleanly to free RAM for a heavy solver."""
        t0 = time.monotonic()
        yielded_names: list[str] = []
        reclaimed_mib = 0

        with self._lock:
            needs_yield = False
            active_mib = sum(rt.memory_mib for rt in self._runtimes.values() if rt.state == "active")
            if active_mib > 0 and (
                self.host_profile in ("compact_16gb", "oikos_compact_16gb_noswap")
                or (active_mib + max(0, int(required_mib))) > self.solver_slice_budget_mib
            ):
                needs_yield = True

            if needs_yield:
                for rt in sorted(self._runtimes.values(), key=lambda r: (-r.memory_mib, r.name)):
                    if rt.state != "active":
                        continue
                    if rt.yield_hook is not None:
                        try:
                            rt.yield_hook(rt)
                        except Exception as exc:  # pragma: no cover - defensive fail-closed
                            raise ModelGovernorError(f"failed to yield local model runtime {rt.name!r}: {exc}") from exc
                    rt.state = "yielded"
                    rt.yield_count += 1
                    yielded_names.append(rt.name)
                    reclaimed_mib += rt.memory_mib

        duration_ms = round((time.monotonic() - t0) * 1000.0, 3)
        receipt = {
            "solver": solver_name,
            "host_profile": self.host_profile,
            "yielded_runtimes": yielded_names,
            "reclaimed_mib": reclaimed_mib,
            "yield_duration_ms": duration_ms,
        }
        if yielded_names:
            span = {
                "name": "oikos.model_governor.yield",
                "attributes": {
                    "aristoteles.oikos.host_profile": self.host_profile,
                    "aristoteles.oikos.slice": SOLVER_SLICE_NAME,
                    "aristoteles.oikos.solver_kind": solver_name,
                    "aristoteles.oikos.model_ram_yielded_mib": reclaimed_mib,
                    "aristoteles.oikos.model_yield_duration_ms": duration_ms,
                    "aristoteles.oikos.model_yield_count": len(yielded_names),
                },
            }
            self._emit(span)
            LOGGER.info(
                "local model governor yielded %d MiB (%s) for solver=%s in %.3f ms",
                reclaimed_mib,
                ",".join(yielded_names),
                solver_name,
                duration_ms,
            )
        return receipt

    def restore_after_solver(self, receipt: dict[str, Any]) -> dict[str, Any]:
        """Restore local model runtimes that were yielded for a solver lease."""
        t0 = time.monotonic()
        restored_names: list[str] = []
        restored_mib = 0

        with self._lock:
            for name in receipt.get("yielded_runtimes") or []:
                rt = self._runtimes.get(name)
                if rt is None or rt.state != "yielded":
                    continue
                if rt.resume_hook is not None:
                    rt.resume_hook(rt)
                rt.state = "active"
                rt.resume_count += 1
                restored_names.append(rt.name)
                restored_mib += rt.memory_mib

        duration_ms = round((time.monotonic() - t0) * 1000.0, 3)
        result = {
            "solver": receipt.get("solver", ""),
            "restored_runtimes": restored_names,
            "restored_mib": restored_mib,
            "restore_duration_ms": duration_ms,
        }
        if restored_names:
            span = {
                "name": "oikos.model_governor.restore",
                "attributes": {
                    "aristoteles.oikos.host_profile": self.host_profile,
                    "aristoteles.oikos.slice": SOLVER_SLICE_NAME,
                    "aristoteles.oikos.model_ram_restored_mib": restored_mib,
                    "aristoteles.oikos.model_restore_duration_ms": duration_ms,
                },
            }
            self._emit(span)
        return result


class HeavySolverLease:
    """Shared `/run/oikos/locks/heavy_solver.flock` lease wrapper inside `oikos-solvers.slice`.

    Supports single-holder serialization (`max_concurrent_holders=1`, compact 16 GB default) and
    multi-slot semaphores (`.1`, `.2`, ... for workstation/server tiers), integrates optionally
    with `LocalModelGovernor` (`OIKOS-108`), and emits `aristoteles.oikos.heavy_solver_flock_wait_ms`.
    """

    def __init__(
        self,
        solver_name: str,
        *,
        lock_path: pathlib.Path | str = DEFAULT_FLOCK_PATH,
        max_concurrent_holders: int = 1,
        timeout_ms: int = 600_000,
        poll_interval_ms: float = 5.0,
        slice_name: str = SOLVER_SLICE_NAME,
        required_mib: int = 0,
        governor: LocalModelGovernor | None = None,
        telemetry_sink: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if max_concurrent_holders < 1:
            raise ValueError(f"max_concurrent_holders must be >= 1, got {max_concurrent_holders}")
        if timeout_ms < 0:
            raise ValueError(f"timeout_ms must be >= 0, got {timeout_ms}")
        self.solver_name = str(solver_name)
        self.lock_path = pathlib.Path(lock_path)
        self.max_concurrent_holders = int(max_concurrent_holders)
        self.timeout_ms = int(timeout_ms)
        self.poll_interval_s = max(0.001, float(poll_interval_ms) / 1000.0)
        self.slice_name = slice_name
        self.required_mib = int(required_mib)
        self.governor = governor
        self.telemetry_sink = telemetry_sink

        self._fd: int | None = None
        self._slot_lock: threading.Lock | None = None
        self._yield_receipt: dict[str, Any] | None = None
        self.slot: int | None = None
        self.wait_ms: float = 0.0
        self.acquired_at_monotonic: float | None = None
        self.released_at_monotonic: float | None = None
        self.span: dict[str, Any] | None = None

    def _slot_files(self) -> list[pathlib.Path]:
        base = self.lock_path
        return [
            base if idx == 0 else base.with_name(f"{base.name}.{idx}")
            for idx in range(self.max_concurrent_holders)
        ]

    def acquire(self) -> HeavySolverLease:
        """Acquire an exclusive heavy-solver flock slot or raise `HeavySolverTimeoutError`."""
        if self._fd is not None:
            raise RuntimeError("HeavySolverLease is already held")

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        slot_files = self._slot_files()
        start = time.monotonic()
        deadline = start + (self.timeout_ms / 1000.0)

        while True:
            for slot_idx, candidate in enumerate(slot_files):
                local_mutex = _slot_mutex(candidate)
                if not local_mutex.acquire(blocking=False):
                    continue
                fd = -1
                try:
                    fd = os.open(candidate, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o660)
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    if fd >= 0:
                        os.close(fd)
                    local_mutex.release()
                    if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                        raise
                    continue

                now = time.monotonic()
                self._fd = fd
                self._slot_lock = local_mutex
                self.slot = slot_idx
                self.acquired_at_monotonic = now
                self.wait_ms = round((now - start) * 1000.0, 3)

                try:
                    if self.governor is not None:
                        self._yield_receipt = self.governor.yield_for_solver(
                            self.solver_name,
                            required_mib=self.required_mib,
                        )
                    payload = json.dumps(
                        {
                            "pid": os.getpid(),
                            "tid": threading.get_ident(),
                            "solver": self.solver_name,
                            "slice": self.slice_name,
                            "slot": slot_idx,
                            "wait_ms": self.wait_ms,
                            "acquired_at_ns": time.time_ns(),
                        },
                        sort_keys=True,
                    ).encode("utf-8")
                    os.ftruncate(fd, 0)
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, payload)
                except Exception:
                    self.release()
                    raise

                self.span = {
                    "name": "oikos.heavy_solver.acquire",
                    "attributes": {
                        "aristoteles.oikos.slice": self.slice_name,
                        "aristoteles.oikos.solver_kind": self.solver_name,
                        "aristoteles.oikos.slot": slot_idx,
                        FLOCK_WAIT_ATTR: self.wait_ms,
                    },
                }
                if self.telemetry_sink is not None:
                    self.telemetry_sink(self.span)
                LOGGER.info(
                    "acquired %s slot=%d slice=%s solver=%s %s=%.3f",
                    candidate,
                    slot_idx,
                    self.slice_name,
                    self.solver_name,
                    FLOCK_WAIT_ATTR,
                    self.wait_ms,
                )
                return self

            if time.monotonic() >= deadline:
                waited = round((time.monotonic() - start) * 1000.0, 3)
                raise HeavySolverTimeoutError(
                    f"timed out waiting {waited} ms for {self.lock_path} "
                    f"(solver={self.solver_name}, slots={self.max_concurrent_holders})"
                )
            time.sleep(self.poll_interval_s)

    def release(self) -> None:
        """Release the flock slot and restore any yielded local models cleanly."""
        if self._fd is None:
            return
        self.released_at_monotonic = time.monotonic()
        fd = self._fd
        slot_lock = self._slot_lock
        receipt = self._yield_receipt
        self._fd = None
        self._slot_lock = None
        self._yield_receipt = None
        try:
            try:
                if self.governor is not None and receipt is not None:
                    self.governor.restore_after_solver(receipt)
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            if slot_lock is not None:
                slot_lock.release()

    def __enter__(self) -> HeavySolverLease:  # noqa: PYI034
        return self.acquire()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()
