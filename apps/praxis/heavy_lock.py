"""Shared heavy-solver flock coordination for Praxis and Oikos (OIKOS-INV-02 / OIKOS-105).

Uses the exact same lockfile layout and JSON metadata as ops/lib/heavy.py:
  <OIKOS_HEAVY_LOCK_DIR>/heavy_solver.flock       (slot 0)
  <OIKOS_HEAVY_LOCK_DIR>/heavy_solver.flock.<N>   (slot N, 1 <= N < OIKOS_HEAVY_SLOTS)

When loaded inside the Praxis container via sitecustomize.py, wraps Praxis's async
heavy-solver validator dispatchers (RemoteValidator, LogosValidator, LaplaceReplayValidator)
so every solver invocation acquires an exclusive slot before dispatching work and releases
it immediately on completion, cancellation, or error.
"""
from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import functools
import json
import os
import pathlib
import signal
import subprocess
import sys
import time
from typing import Any, AsyncIterator, Iterable

BUSY = 75  # EX_TEMPFAIL, matching ops/lib/heavy.py
DEFAULT_LOCK_DIR = "/run/oikos/locks"
DEFAULT_HEAVY_SERVICES = ("METRON", "METRON_MCP", "LOGOS", "AUDIT_CORE", "LAPLACE", "CHORA", "MORPHE")


def normalize_unit(name: str) -> str:
    return name.strip().replace("-", "_").upper()


def lock_files(directory: pathlib.Path, slots: int) -> list[pathlib.Path]:
    return [directory / ("heavy_solver.flock" + (f".{n}" if n else "")) for n in range(max(0, slots))]


def acquire_slot(directory: pathlib.Path, slots: int, wait: float = 0.0, note: str = "") -> tuple[int, int] | None:
    """Acquire one exclusive heavy slot. Returns (slot_index, fd) or None if busy."""
    if slots < 1:
        return None
    directory.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(0.0, wait)
    while True:
        for slot, path in enumerate(lock_files(directory, slots)):
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o664)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                os.close(fd)
                if error.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                continue
            os.ftruncate(fd, 0)
            payload = json.dumps({"pid": os.getpid(), "task": note, "since": int(time.time())}).encode()
            os.write(fd, payload)
            return slot, fd
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def release_slot(handle: int | None) -> None:
    if handle is None:
        return
    try:
        fcntl.flock(handle, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(handle)
    except OSError:
        pass


@contextlib.asynccontextmanager
async def async_slot(directory: pathlib.Path, slots: int, wait: float = 300.0, note: str = "") -> AsyncIterator[int]:
    """Acquire an exclusive heavy slot without blocking the asyncio event loop."""
    deadline = time.monotonic() + max(0.0, wait)
    got = acquire_slot(directory, slots, wait=0.0, note=note)
    while got is None and time.monotonic() < deadline:
        await asyncio.sleep(0.1)
        got = acquire_slot(directory, slots, wait=0.0, note=note)
    if got is None:
        raise TimeoutError(f"all {slots} heavy slots in {directory} are busy")
    slot, fd = got
    try:
        yield slot
    finally:
        release_slot(fd)


def configured_heavy_services(raw: str | None = None) -> set[str]:
    text = os.environ.get("OIKOS_HEAVY_SERVICES", "") if raw is None else raw
    if not text.strip():
        return set(DEFAULT_HEAVY_SERVICES)
    return {normalize_unit(item) for item in text.split() if item.strip()}


def _infer_solver_name(validator: Any, check: Any = None) -> str:
    cls_name = type(validator).__name__.lower()
    if "logos" in cls_name:
        return "logos"
    if "laplace" in cls_name:
        return "laplace"
    transport = getattr(validator, "transport", None)
    for attr in ("base_url", "url", "_base_url"):
        val = getattr(transport, attr, None)
        if isinstance(val, str):
            lower = val.lower()
            for candidate in ("chora", "morphe", "logos", "metron", "laplace", "audit-core"):
                if candidate in lower:
                    return candidate
    if check is not None:
        for attr in ("validator", "check_id"):
            val = getattr(check, attr, None)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return cls_name


def _is_light_trigger(source: Any, check: Any) -> bool:
    """Return True when a PRAXIS-201 declarative trigger explicitly sets heavy=false."""
    for obj in (source, check):
        if obj is None:
            continue
        if getattr(obj, "heavy", None) is False:
            return True
        metadata = getattr(obj, "metadata", None)
        if isinstance(metadata, dict):
            trigger = metadata.get("praxis_trigger")
            if isinstance(trigger, dict) and trigger.get("heavy") is False:
                return True
    return False


def wrap_async_validator(cls: type, lock_dir: pathlib.Path, slots: int, wait: float, heavy_services: Iterable[str]) -> bool:
    """Wrap an async validator class's `validate` method with heavy_solver.flock acquisition."""
    original = getattr(cls, "validate", None)
    if original is None or getattr(original, "_oikos_heavy_lock_wrapped", False):
        return False
    allowed = {normalize_unit(item) for item in heavy_services}

    @functools.wraps(original)
    async def guarded_validate(self: Any, source: Any, check: Any, *args: Any, **kwargs: Any) -> Any:
        if _is_light_trigger(source, check):
            return await original(self, source, check, *args, **kwargs)
        solver = _infer_solver_name(self, check)
        if normalize_unit(solver) not in allowed:
            return await original(self, source, check, *args, **kwargs)
        async with async_slot(lock_dir, slots, wait=wait, note=f"praxis:{solver}"):
            return await original(self, source, check, *args, **kwargs)

    guarded_validate._oikos_heavy_lock_wrapped = True  # type: ignore[attr-defined]
    guarded_validate._oikos_original = original  # type: ignore[attr-defined]
    setattr(cls, "validate", guarded_validate)
    return True


def install_praxis_hooks() -> list[str]:
    """Hook Praxis solver validators when OIKOS_HEAVY_LOCK_DIR is configured."""
    raw_dir = os.environ.get("OIKOS_HEAVY_LOCK_DIR", "").strip()
    if not raw_dir:
        return []
    slots = int(os.environ.get("OIKOS_HEAVY_SLOTS", "1"))
    if slots < 1:
        return []
    wait = float(os.environ.get("OIKOS_HEAVY_LOCK_WAIT_SEC", "300"))
    lock_dir = pathlib.Path(raw_dir)
    heavy = configured_heavy_services()
    targets = (
        ("praxis.validators.remote", "RemoteValidator"),
        ("praxis.validators.logos", "LogosValidator"),
        ("praxis.validators.laplace", "LaplaceReplayValidator"),
    )
    hooked: list[str] = []
    for module_name, class_name in targets:
        try:
            module = __import__(module_name, fromlist=[class_name])
            cls = getattr(module, class_name, None)
        except Exception:
            continue
        if cls is not None and wrap_async_validator(cls, lock_dir, slots, wait, heavy):
            hooked.append(f"{module_name}.{class_name}")
    return hooked


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run a Praxis solver command while holding an Oikos heavy_solver.flock slot.")
    parser.add_argument("--dir", default=os.environ.get("OIKOS_HEAVY_LOCK_DIR", DEFAULT_LOCK_DIR))
    parser.add_argument("--slots", type=int, default=int(os.environ.get("OIKOS_HEAVY_SLOTS", "1")))
    parser.add_argument("--wait", type=float, default=float(os.environ.get("OIKOS_HEAVY_LOCK_WAIT_SEC", "0")))
    parser.add_argument("--task", default="praxis-solver")
    parser.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        parser.error("expected a command after --")
    got = acquire_slot(pathlib.Path(args.dir), args.slots, wait=args.wait, note=args.task)
    if got is None:
        print(f"heavy_lock: all {args.slots} heavy slots are taken", file=sys.stderr)
        return BUSY
    _, fd = got
    grace = max(1.0, float(os.environ.get("PRAXIS_RELEASE_ON_GATE_SEC", "2")))
    try:
        child = subprocess.Popen(cmd, start_new_session=True)

        def forward(signum: int, _frame: Any) -> None:
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                return
            try:
                child.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, forward)
        return child.wait()
    finally:
        release_slot(fd)


if __name__ == "__main__":
    raise SystemExit(main())
