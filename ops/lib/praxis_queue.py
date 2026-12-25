"""Chora queueing twin adapter & deterministic chora.workers-v1 simulator (OIKOS-202).

Invokes an external Chora `praxis_queue.py` script (via --praxis-queue or OIKOS_CHORA_PRAXIS_QUEUE),
or a live Chora MCP endpoint (via OIKOS_CHORA_URL), or falls back to an embedded deterministic
discrete-event simulation of the `chora.workers-v1` schema (matching apps/metron/workers.json).
"""
from __future__ import annotations

import json
import math
import os
import pathlib
import random
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from typing import Any


def simulate_pool(model: dict[str, Any], workers: int | None = None, seed: int = 1) -> dict[str, Any]:
    """Deterministic discrete-event queueing & memory-pressure twin for a chora.workers-v1 pool."""
    w = int(model["workers"] if workers is None else workers)
    if w < 1:
        return {
            "schema": "chora.workers-result-v1",
            "workers": w,
            "approved": False,
            "oom_kills": 0,
            "retry_share": 0.0,
            "max_stall_seconds": 0.0,
            "peak_memory_mb": float(model.get("base_memory_mb", 0)),
            "finding": {"where": "workers must be >= 1"},
        }

    mem_limit = float(model["memory_limit_mb"])
    base_mem = float(model.get("base_memory_mb", 0))
    task = model.get("task", {})
    task_mem = float(task.get("memory_mb", 256))
    task_spread = float(task.get("memory_spread", 0))
    task_sec = max(0.1, float(task.get("seconds", 5)))
    failure_share = float(task.get("failure_share", 0.0))

    spill = model.get("spill", {})
    spill_start = float(spill.get("starts_at", 0.9))
    spill_slowdown = max(1.0, float(spill.get("slowdown", 1.0)))

    arrivals = model.get("arrivals", {})
    rate = max(0.0, float(arrivals.get("for_each_second", 0.1)))
    burst_tasks = int(arrivals.get("burst_tasks", 0))
    burst_at = float(arrivals.get("burst_at_second", 120))

    retries = model.get("retries", {})
    max_retries = int(retries.get("most", 2))
    base_delay = float(retries.get("base_delay_seconds", 2))
    max_delay = float(retries.get("longest_delay_seconds", 30))

    restart_sec = float(model.get("restart_seconds", 20))
    horizon = max(10.0, float(model.get("horizon_seconds", 1800)))
    limits = model.get("limits", {})
    max_oom = int(limits.get("oom_kills", 0))
    max_retry_share = float(limits.get("retry_share", 0.5))
    max_stall = float(limits.get("stall_seconds", 300))

    rng = random.Random(seed)
    # Build deterministic arrival schedule over [0, horizon)
    queue: list[dict[str, Any]] = []
    if rate > 0:
        step = 1.0 / rate
        t = 0.0
        while t < horizon:
            queue.append({"ready": t, "enqueued": t, "attempts": 0})
            t += step
    for _ in range(burst_tasks):
        queue.append({"ready": burst_at, "enqueued": burst_at, "attempts": 0})
    queue.sort(key=lambda item: item["ready"])

    # Active workers: list of finish timestamps & memory footprints
    active: list[tuple[float, float, dict[str, Any]]] = []
    oom_kills = 0
    total_attempts = 0
    total_retries = 0
    max_wait = 0.0
    peak_mem = base_mem
    cooldown_until = 0.0

    pending = list(queue)
    idx = 0
    completed = 0

    def next_arrival_time() -> float:
        return pending[idx]["ready"] if idx < len(pending) else math.inf

    def next_finish_time() -> float:
        return min((item[0] for item in active), default=math.inf)

    waiting: list[dict[str, Any]] = []
    now = 0.0

    while idx < len(pending) or waiting or active:
        t_arr = next_arrival_time()
        t_fin = next_finish_time()
        t_wake = cooldown_until if (waiting and now < cooldown_until and not active) else math.inf
        nxt = min(t_arr, t_fin, t_wake)
        if not math.isfinite(nxt) or nxt > horizon * 2:
            break
        now = max(now, nxt)

        # Complete finished tasks
        still_active = []
        for finish_t, mem_mb, job in active:
            if finish_t <= now + 1e-9:
                completed += 1
            else:
                still_active.append((finish_t, mem_mb, job))
        active = still_active

        # Admit newly arrived tasks
        while idx < len(pending) and pending[idx]["ready"] <= now + 1e-9:
            waiting.append(pending[idx])
            idx += 1

        if now < cooldown_until:
            continue

        # Dispatch up to `w` concurrent tasks
        waiting.sort(key=lambda item: item["ready"])
        while waiting and len(active) < w:
            if waiting[0]["ready"] > now + 1e-9:
                break
            job = waiting.pop(0)
            wait_sec = max(0.0, now - job["enqueued"])
            if wait_sec > max_wait:
                max_wait = wait_sec
            total_attempts += 1
            sample_mem = task_mem + (rng.uniform(-task_spread, task_spread) if task_spread > 0 else 0.0)
            projected = base_mem + sum(m for _, m, _ in active) + sample_mem
            if projected > peak_mem:
                peak_mem = projected

            if projected > mem_limit:
                # OOM kill: active tasks and this task are evicted and the pool restarts.
                oom_kills += 1
                evicted = [job, *(j for _, _, j in active)]
                active.clear()
                cooldown_until = now + restart_sec
                for failed_job in evicted:
                    if failed_job["attempts"] < max_retries:
                        failed_job["attempts"] += 1
                        total_retries += 1
                        delay = min(max_delay, base_delay * (2 ** (failed_job["attempts"] - 1)))
                        failed_job["ready"] = cooldown_until + delay
                        waiting.append(failed_job)
                break

            # Non-OOM transient failure check
            if failure_share > 0 and rng.random() < failure_share and job["attempts"] < max_retries:
                job["attempts"] += 1
                total_retries += 1
                delay = min(max_delay, base_delay * (2 ** (job["attempts"] - 1)))
                job["ready"] = now + delay
                waiting.append(job)
                continue

            duration = task_sec * (spill_slowdown if projected >= mem_limit * spill_start else 1.0)
            active.append((now + duration, sample_mem, job))

        # Keep remaining future arrivals if waiting became empty during cooldown
        if not active and waiting and now < cooldown_until:
            now = cooldown_until

    retry_share = (total_retries / total_attempts) if total_attempts else 0.0
    finding = None
    if oom_kills > max_oom:
        finding = {"where": "no OOM cascade", "oom_kills": oom_kills, "peak_memory_mb": round(peak_mem, 1)}
    elif retry_share > max_retry_share:
        finding = {"where": "retry share exceeded", "retry_share": round(retry_share, 4)}
    elif max_wait > max_stall:
        finding = {"where": "queue stall exceeded", "max_stall_seconds": round(max_wait, 1)}

    return {
        "schema": "chora.workers-result-v1",
        "workers": w,
        "approved": finding is None,
        "oom_kills": oom_kills,
        "retry_share": round(retry_share, 4),
        "max_stall_seconds": round(max_wait, 1),
        "peak_memory_mb": round(peak_mem, 1),
        "completed": completed,
        "finding": finding,
    }


def _invoke_external_script(script_path: pathlib.Path, model: dict[str, Any], workers: int) -> dict[str, Any]:
    payload = {**model, "workers": int(workers)}
    with tempfile.TemporaryDirectory() as work:
        model_file = pathlib.Path(work, "workers.json")
        model_file.write_text(json.dumps(payload))
        out = subprocess.run(
            [sys.executable, str(script_path), str(model_file)],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        ).stdout.strip()
    parsed = json.loads(out.splitlines()[-1])
    parsed.setdefault("workers", int(workers))
    return parsed


def _invoke_chora_mcp(base_url: str, model: dict[str, Any], workers: int) -> dict[str, Any]:
    req_body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "chora_run_sweep",
            "arguments": {"model_uri": model.get("name", "oikos.json"), "model": model, "changes": {"workers": int(workers)}},
        },
    }).encode()
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    token = os.environ.get("OIKOS_CHORA_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    ctx = None
    ca = os.environ.get("OIKOS_CHORA_CA_FILE")
    if ca:
        ctx = ssl.create_default_context(cafile=ca)
        cert = os.environ.get("OIKOS_CHORA_CLIENT_CERT_FILE")
        key = os.environ.get("OIKOS_CHORA_CLIENT_KEY_FILE")
        if cert and key:
            ctx.load_cert_chain(cert, key)
    request = urllib.request.Request(base_url.rstrip("/") + "/mcp", req_body, headers)
    with urllib.request.urlopen(request, timeout=30, context=ctx) as response:
        reply = json.loads(response.read().decode())
    result = reply.get("result", reply)
    if isinstance(result, dict):
        result.setdefault("workers", int(workers))
    return result


def evaluate(model: dict[str, Any], candidates: list[int], praxis_queue_path: str | pathlib.Path | None = None) -> dict[str, Any]:
    """Evaluate candidate worker/slot counts via Chora's praxis_queue.py, Chora MCP, or built-in twin."""
    script_raw = str(praxis_queue_path) if praxis_queue_path else os.environ.get("OIKOS_CHORA_PRAXIS_QUEUE", "").strip()
    chora_url = os.environ.get("OIKOS_CHORA_URL", "").strip()
    engine = "builtin:praxis_queue"
    results = []

    for count in candidates:
        if script_raw and pathlib.Path(script_raw).is_file():
            engine = f"script:{script_raw}"
            res = _invoke_external_script(pathlib.Path(script_raw), model, count)
        elif chora_url:
            engine = f"mcp:{chora_url}"
            res = _invoke_chora_mcp(chora_url, model, count)
        else:
            res = simulate_pool(model, workers=count)
        results.append(res)

    approved = [r for r in results if r.get("approved")]
    best = max(approved, key=lambda r: int(r["workers"])) if approved else None
    return {
        "engine": engine,
        "results": results,
        "recommended_slots": int(best["workers"]) if best else None,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("usage: praxis_queue.py <workers.json> [workers]", file=sys.stderr)
        return 2
    model = json.loads(pathlib.Path(args[0]).read_text())
    workers = int(args[1]) if len(args) > 1 else None
    print(json.dumps(simulate_pool(model, workers=workers)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
