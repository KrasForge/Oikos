"""Telemetry of the containers, and changes to a profile that apply only with a signature from Modulo."""
import csv
import difflib
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

from . import compose, praxis_queue, signed
from .profile import ROOT, Refused, budget, choose, lint, load, parse, path

CGROUPS = pathlib.Path("/sys/fs/cgroup")
COLUMNS = ("at", "profile", "service", "memory_bytes", "peak_bytes", "limit_bytes", "oom_kills", "cpu_usec",
           "memory_some_avg60", "memory_full_avg60", "io_some_avg60", "io_full_avg60")
REQUEST = "oikos.capacity-tune"
KEEP_BYTES = 16 << 20
ENOUGH = 288  # samples before a limit shrinks: a day, every five minutes


def number(directory, file):
    try:
        text = (directory / file).read_text().strip()
    except OSError:
        return 0
    return int(text) if text.isdigit() else 0


def field(directory, file, name):
    try:
        found = re.search(rf"^{name} (\d+)$", (directory / file).read_text(), re.M)
    except OSError:
        return 0
    return int(found[1]) if found else 0


def pressure(directory, kind):
    try:
        text = (directory / f"{kind}.pressure").read_text()
    except OSError:
        return 0.0, 0.0
    values = dict(re.findall(r"^(some|full) .*?avg60=([\d.]+)", text, re.M))
    return float(values.get("some", 0)), float(values.get("full", 0))


def sample(name, at=None):
    """One row for each container of this project, and one for the whole machine."""
    if at is None:  # with milliseconds: `at` and the service are the key of Metron's table
        seconds = time.time()
        at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + f".{int(seconds * 1000) % 1000:03d}Z"
    project = os.environ.get("OIKOS_COMPOSE_PROJECT", "oikos")
    listed = subprocess.run(["docker", "ps", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}",
                             "--format", '{{.ID}} {{.Label "com.docker.compose.service"}}'], check=True, capture_output=True, text=True).stdout
    rows = []
    for line in sorted(listed.splitlines(), key=lambda x: x.split()[1]):
        identity, service = line.split()
        if service in {r["service"] for r in rows}:
            continue
        found = list(CGROUPS.glob(f"**/oikos.slice/*/docker-{identity}.scope")) or list(CGROUPS.glob(f"*/docker-{identity}.scope")) or list(CGROUPS.glob(f"**/docker-{identity}.scope"))
        if found:
            rows.append(measured(found[0], at, name, service))
    rows.append(measured(CGROUPS, at, name, "host", pathlib.Path("/proc/pressure")))
    return rows


def measured(group, at, name, service, whole=None):
    if whole:
        try:
            memory, io = [(whole / k).read_text() for k in ("memory", "io")]
        except OSError:
            memory = io = ""
        values = [float((re.search(rf"^{k} .*?avg60=([\d.]+)", text, re.M) or [0, 0])[1]) for text in (memory, io) for k in ("some", "full")]
    else:
        values = [*pressure(group, "memory"), *pressure(group, "io")]
    return dict(zip(COLUMNS, (at, name, service, number(group, "memory.current"), number(group, "memory.peak"), number(group, "memory.max"),
                              field(group, "memory.events", "oom_kill"), field(group, "cpu.stat", "usage_usec"), *values)))


def telemetry(args):
    """Reads /sys and Docker, writes one CSV file. Metron's asset ops/telemetry/assets makes the Parquet table."""
    rows = sample(choose(args))
    if args.print:
        csv.DictWriter(sys.stdout, COLUMNS).writeheader()
        csv.DictWriter(sys.stdout, COLUMNS).writerows(rows)
        return
    file = compose.paths()[0] / "scratch" / "telemetry" / "samples.csv"
    file.parent.mkdir(parents=True, exist_ok=True)
    if file.exists() and file.stat().st_size > KEEP_BYTES:
        lines = file.read_text().splitlines(keepends=True)
        file.write_text(lines[0] + "".join(lines[len(lines) // 2:]))
    new = not file.exists()
    with file.open("a", newline="") as handle:
        writer = csv.DictWriter(handle, COLUMNS)
        if new:
            writer.writeheader()
        writer.writerows(rows)


def build_queue_model(values, rows):
    """Build a Chora chora.workers-v1 queueing-twin model from profile limits and container telemetry."""
    profile_name = values["OIKOS_PROFILE"]
    current_slots = int(values["OIKOS_HEAVY_SLOTS"])
    heavy_units = values["OIKOS_HEAVY"].split()
    heavy_limits = [int(values[f"{u}_MEM_MB"]) for u in heavy_units]
    max_heavy_limit = max(heavy_limits) if heavy_limits else 1024

    observed_peaks = []
    observed_ooms = 0
    max_mem_psi = 0.0
    for row in rows:
        if row.get("profile") != profile_name:
            continue
        unit = row.get("service", "").replace("-", "_").upper()
        if unit in heavy_units:
            observed_peaks.append(int(row.get("peak_bytes", 0)) >> 20)
            observed_ooms += int(row.get("oom_kills", 0))
        max_mem_psi = max(max_mem_psi, float(row.get("memory_some_avg60", 0) or 0))

    task_mem_mb = max(observed_peaks) if observed_peaks else max_heavy_limit
    # Budget available to heavy workers is the host envelope minus resident, light, and reserved memory.
    parts = budget(values)["parts"]
    host = int(values["OIKOS_HOST_RAM_MB"])
    envelope = min(int(host * 0.85), host - int(values["OIKOS_KERNEL_RESERVE_MB"]))
    base_mem = parts["resident"] + parts["reserved"] + parts["light"]

    return {
        "schema": "chora.workers-v1",
        "name": f"oikos-{profile_name}-heavy-slots",
        "workers": current_slots,
        "memory_limit_mb": envelope,
        "base_memory_mb": base_mem,
        "task": {
            "memory_mb": max(64, task_mem_mb),
            "memory_spread": 0,
            "seconds": 5,
            "failure_share": 0.02 if observed_ooms == 0 else min(0.25, 0.05 * observed_ooms),
            "subtask_share": 0,
            "lock_share": 0,
        },
        "spill": {"starts_at": 0.9, "slowdown": 1.5 if max_mem_psi > 5.0 else 1.0},
        "arrivals": {"for_each_second": 0.1, "burst_tasks": max(4, current_slots * 4), "burst_at_second": 120},
        "retries": {"most": 2, "base_delay_seconds": 2, "longest_delay_seconds": 30},
        "restart_seconds": 20,
        "horizon_seconds": 1800,
        "limits": {"oom_kills": 0, "retry_share": 0.5, "stall_seconds": 300},
    }


def simulate_concurrency(values, rows, praxis_queue_path=None):
    """Run Chora's queueing twin across candidate OIKOS_HEAVY_SLOTS values."""
    model = build_queue_model(values, rows)
    current = int(values["OIKOS_HEAVY_SLOTS"])
    heavy_count = max(1, len(values["OIKOS_HEAVY"].split()))
    upper = min(heavy_count, max(current + 1, 1))
    candidates = list(range(1, upper + 1))
    evaluation = praxis_queue.evaluate(model, candidates, praxis_queue_path=praxis_queue_path)
    by_workers = {int(r["workers"]): r for r in evaluation["results"]}
    return {
        "model": model,
        "engine": evaluation["engine"],
        "current": current,
        "current_result": by_workers.get(current),
        "recommended_slots": evaluation["recommended_slots"],
        "results": evaluation["results"],
    }


def propose(values, rows, praxis_queue_path=None):
    """New limits: container memory tuning plus Chora queueing-twin (praxis_queue.py) slot check."""
    changes, reasons = {}, []
    for kind in ("OIKOS_RESIDENT", "OIKOS_LIGHT", "OIKOS_HEAVY"):
        for unit in values[kind].split():
            mine = [r for r in rows if r["service"].replace("-", "_").upper() == unit and r["profile"] == values["OIKOS_PROFILE"]]
            if not mine:
                continue
            key, now = f"{unit}_MEM_MB", int(values[f"{unit}_MEM_MB"])
            peak = max(int(r["peak_bytes"]) for r in mine) >> 20
            kills = max(int(r["oom_kills"]) for r in mine)
            if kills or peak > now * 0.9:
                wanted, why = now * 5 // 4, f"{kills} OOM kills" if kills else f"peak {peak} MB of {now} MB"
            elif len(mine) >= ENOUGH and peak < now * 0.5:
                wanted, why = max(48, peak * 13 // 10), f"peak {peak} MB of {now} MB in {len(mine)} samples"
            else:
                continue
            wanted = (wanted + 15) // 16 * 16
            if wanted != now:
                changes[key] = str(wanted)
                reasons.append(f"{key} {now} -> {wanted}: {why}")

    # Simulate candidate concurrency limits in Chora's queueing twin (praxis_queue.py).
    candidate_values = {**values, **changes}
    sim = simulate_concurrency(candidate_values, rows, praxis_queue_path=praxis_queue_path)
    current_slots = int(values["OIKOS_HEAVY_SLOTS"])
    cur_res = sim["current_result"]
    recommended = sim["recommended_slots"]
    if cur_res and not cur_res.get("approved") and recommended and recommended < current_slots:
        changes["OIKOS_HEAVY_SLOTS"] = str(recommended)
        where = (cur_res.get("finding") or {}).get("where", "twin limit exceeded")
        reasons.append(f"OIKOS_HEAVY_SLOTS {current_slots} -> {recommended}: Chora twin ({sim['engine']}) refused {current_slots} ({where})")
    elif recommended and recommended > current_slots:
        # Propose scaling slots up only if observed pressure/samples warrant it AND the profile budget holds.
        heavy_rows = [r for r in rows if r.get("profile") == values["OIKOS_PROFILE"] and r.get("service", "").replace("-", "_").upper() in values["OIKOS_HEAVY"].split()]
        high_pressure = any(float(r.get("io_some_avg60", 0) or 0) > 10.0 or float(r.get("memory_some_avg60", 0) or 0) > 10.0 for r in heavy_rows)
        if len(heavy_rows) >= ENOUGH and high_pressure:
            trial = {**candidate_values, "OIKOS_HEAVY_SLOTS": str(recommended)}
            if not budget(trial)["problems"]:
                changes["OIKOS_HEAVY_SLOTS"] = str(recommended)
                reasons.append(f"OIKOS_HEAVY_SLOTS {current_slots} -> {recommended}: Chora twin ({sim['engine']}) approved higher concurrency")
    return changes, reasons


def difference(name, changes):
    before = path(name).read_text()
    after = re.sub(r"(?m)^(\w+)=.*$", lambda m: f"{m[1]}={changes[m[1]]}" if m[1] in changes else m[0], before)
    file = f"profiles/.env.{name}"
    return after, "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), f"a/{file}", f"b/{file}"))


def tune(args):
    if args.apply:
        return apply(args)
    name = choose(args)
    file = compose.paths()[0] / "scratch" / "telemetry" / "samples.csv"
    if not file.exists():
        raise Refused("no samples yet: `oikosctl telemetry`, or its timer")
    raw_pq = getattr(args, "praxis_queue", None)
    praxis_queue_path = raw_pq if isinstance(raw_pq, (str, pathlib.Path)) else None
    with file.open(newline="") as handle:
        changes, reasons = propose(load(name), list(csv.DictReader(handle)), praxis_queue_path=praxis_queue_path)
    if not changes:
        print("nothing to change")
        return 0
    after, text = difference(name, changes)
    problems = budget(parse(after))["problems"]
    if problems:
        raise Refused("; ".join(["the containers need more than this profile has", *reasons, *problems]))
    digest = hashlib.sha256(text.encode()).hexdigest()
    out = compose.paths()[0] / "scratch" / "telemetry" / f"tune-{digest[:12]}.diff"
    out.write_text(text)
    print("\n".join(reasons) + f"\n\n{text}\nnothing changed yet. Approve in Modulo ({signed.SIGNOFF}): external_id {REQUEST}, artifact_sha256 {digest}\n"
          f"then: oikosctl capacity-tune --apply {out} --approval SIGNOFF.json")
    return 0


def apply(args):
    if not args.approval:
        raise Refused("--apply needs --approval: a decision that Modulo signed")
    key = pathlib.Path(os.environ.get("OIKOS_APPROVAL_KEY", "/etc/oikos/modulo-approval.pub"))
    if not key.exists():
        raise Refused(f"no public key of Modulo at {key}")
    data = pathlib.Path(args.apply).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    decision = signed.approval(json.loads(pathlib.Path(args.approval).read_text()), key, REQUEST, digest)
    used = compose.paths()[0] / "vault" / "receipts" / f"tune-{hashlib.sha256(decision['decisionId'].encode()).hexdigest()[:24]}.json"
    if used.exists():
        raise Refused("this approval was used before")
    touched = set(re.findall(r"(?m)^(?:---|\+\+\+) [ab]/(.+?)\s*$", data.decode()))
    if len(touched) != 1 or not touched <= {f"profiles/.env.{n}" for n in ("nano", "compact", "expanded")}:
        raise Refused("the change is not to one profile")
    file = ROOT / touched.pop()
    before = file.read_text()
    patch_env = {**os.environ, "TMPDIR": os.environ.get("TMPDIR") or tempfile.gettempdir()}
    subprocess.run(["patch", "--batch", "--silent", "--fuzz=0", "--reject-file=-", "--no-backup-if-mismatch", str(file)], input=data, env=patch_env, check=True)
    problems = lint()
    if problems:
        file.write_text(before)
        raise Refused("; ".join(["taken back", *problems]))
    used.parent.mkdir(parents=True, exist_ok=True)
    used.write_text(json.dumps({"decisionId": decision["decisionId"], "actor": decision["actor"], "change": digest}) + "\n")
    print(f"{file.relative_to(ROOT)} changed, approved by {decision['actor']}. `oikosctl up` applies it.")
    return 0


def register(commands):
    parser = commands.add_parser("telemetry", help="one sample of memory, pressure and OOM kills")
    parser.add_argument("--print", action="store_true", help="show it instead of saving it")
    parser.set_defaults(run=telemetry)
    parser = commands.add_parser("capacity-tune", help="propose new limits; apply them only with Modulo's approval")
    parser.add_argument("--apply", metavar="DIFF")
    parser.add_argument("--approval", metavar="DECISION")
    parser.add_argument("--praxis-queue", metavar="PATH", help="optional path to Chora's praxis_queue.py twin script")
    parser.set_defaults(run=tune)
