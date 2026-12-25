"""Autarkeia (OIKOS-207): host thermal & PSI telemetry sampling and batch-queue shedding.

Samples cgroup memory/CPU/PSI, host Linux PSI (/proc/pressure/{memory,io}), and CPU package
temperature (/sys/class/thermal/thermal_zone*/temp, gracefully returning None/0 when absent in
containers or VMs). `oikosctl shed` evaluates PSI and thermal floor margins and pauses non-critical
batch queues (e.g. `techne model train` / `laplace-sim` nightly sweeps) without ever touching
`oikos-control.slice`.
"""
import csv
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
import time

from . import compose
from .profile import choose

CGROUPS = pathlib.Path("/sys/fs/cgroup")
THERMAL = pathlib.Path("/sys/class/thermal")
PROC_PRESSURE = pathlib.Path("/proc/pressure")
KEEP_BYTES = 16 << 20

COLUMNS = (
    "at", "profile", "service", "memory_bytes", "peak_bytes", "limit_bytes", "oom_kills", "cpu_usec",
    "memory_some_avg60", "memory_full_avg60", "io_some_avg60", "io_full_avg60", "cpu_temp_c",
)

CPU_THERMAL_TYPES = (
    "x86_pkg_temp", "k10temp", "coretemp", "cpu-thermal", "cpu_thermal",
    "soc_thermal", "soc-thermal", "tctl", "tdie", "acpitz",
)

# Services running in oikos-control.slice; shedding MUST NEVER pause or disrupt them.
CONTROL_PLANE_SERVICES = frozenset({
    "caddy", "authelia", "step-ca", "postgres",
    "modulo-backend", "modulo-frontend", "praxis", "praxis-reload",
})

# Non-critical batch queues and worker services eligible for shedding under PSI/thermal load.
DEFAULT_BATCH_TARGETS = ("techne-train", "laplace-sim")
PAUSABLE_BATCH_SERVICES = frozenset({"laplace", "metron", "chora", "morphe", "logos", "audit-core"})

SHED_SCHEMA = "oikos.autarkeia-shed.v1"
DEFAULT_THRESHOLDS = {
    "mem_some_avg60": 25.0,
    "mem_full_avg60": 10.0,
    "io_some_avg60": 40.0,
    "io_full_avg60": 15.0,
    "cpu_temp_c": 85.0,
}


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


def host_pressure(proc_pressure=None):
    """Read host-wide Linux PSI (/proc/pressure/memory and /proc/pressure/io) avg60 values."""
    base = pathlib.Path(proc_pressure) if proc_pressure is not None else PROC_PRESSURE
    result = {}
    for kind in ("memory", "io"):
        try:
            text = (base / kind).read_text()
        except OSError:
            text = ""
        values = dict(re.findall(r"^(some|full) .*?avg60=([\d.]+)", text, re.M))
        result[kind] = (float(values.get("some", 0.0)), float(values.get("full", 0.0)))
    return result["memory"], result["io"]


def cpu_temp_celsius(thermal_root=None):
    """Sample CPU package temperature (C) from /sys/class/thermal/thermal_zone*/temp.

    Returns None when thermal sysfs is absent or unreadable (e.g., containers/VMs).
    """
    root = pathlib.Path(thermal_root) if thermal_root is not None else THERMAL
    if not root.exists():
        return None
    cpu_readings = []
    fallback_readings = []
    try:
        zones = sorted(root.glob("thermal_zone*"))
    except OSError:
        return None
    for zone in zones:
        temp_file = zone / "temp"
        try:
            raw = temp_file.read_text().strip()
            millideg = int(raw)
        except (OSError, ValueError):
            continue
        # Reject bogus/uninitialized readings (<= 0 mC or >= 200 C).
        if millideg <= 0 or millideg >= 200_000:
            continue
        celsius = round(millideg / 1000.0, 1)
        try:
            zone_type = (zone / "type").read_text().strip().lower()
        except OSError:
            zone_type = ""
        if any(hint in zone_type for hint in CPU_THERMAL_TYPES):
            cpu_readings.append(celsius)
        else:
            fallback_readings.append(celsius)
    if cpu_readings:
        return max(cpu_readings)
    if fallback_readings:
        return max(fallback_readings)
    return None


def measured(group, at, name, service, whole=None, *, thermal_root=None):
    if whole:
        mem_psi, io_psi = host_pressure(whole)
        values = [*mem_psi, *io_psi]
        temp_c = cpu_temp_celsius(thermal_root=thermal_root)
    else:
        values = [*pressure(group, "memory"), *pressure(group, "io")]
        temp_c = None
    return dict(zip(COLUMNS, (
        at, name, service, number(group, "memory.current"), number(group, "memory.peak"), number(group, "memory.max"),
        field(group, "memory.events", "oom_kill"), field(group, "cpu.stat", "usage_usec"), *values, temp_c,
    )))


def sample(name, at=None, *, thermal_root=None, proc_pressure=None):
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
    rows.append(measured(CGROUPS, at, name, "host", proc_pressure or PROC_PRESSURE, thermal_root=thermal_root))
    return rows


def _csv_row(row):
    # Serialize unavailable cpu_temp_c (None) as 0 in CSV so numeric table ingestion never fails.
    return {k: (0 if k == "cpu_temp_c" and row.get(k) is None else row.get(k, 0)) for k in COLUMNS}


def telemetry(args):
    """Reads /sys, /proc/pressure and Docker, writes samples.csv (or prints CSV/JSON)."""
    rows = sample(choose(args))
    if getattr(args, "json", False):
        print(json.dumps(rows, indent=2))
        return 0
    if args.print:
        writer = csv.DictWriter(sys.stdout, COLUMNS)
        writer.writeheader()
        writer.writerows(_csv_row(r) for r in rows)
        return 0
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
        writer.writerows(_csv_row(r) for r in rows)
    return 0


def shed_thresholds(args=None):
    def pick(attr, env_name, default):
        val = getattr(args, attr, None) if args is not None else None
        if val is not None:
            return float(val)
        raw = os.environ.get(env_name)
        return float(raw) if raw else float(default)

    return {
        "mem_some_avg60": pick("mem_psi_some", "OIKOS_SHED_MEM_PSI_SOME", DEFAULT_THRESHOLDS["mem_some_avg60"]),
        "mem_full_avg60": pick("mem_psi_full", "OIKOS_SHED_MEM_PSI_FULL", DEFAULT_THRESHOLDS["mem_full_avg60"]),
        "io_some_avg60": pick("io_psi_some", "OIKOS_SHED_IO_PSI_SOME", DEFAULT_THRESHOLDS["io_some_avg60"]),
        "io_full_avg60": pick("io_psi_full", "OIKOS_SHED_IO_PSI_FULL", DEFAULT_THRESHOLDS["io_full_avg60"]),
        "cpu_temp_c": pick("temp_c", "OIKOS_SHED_TEMP_C", DEFAULT_THRESHOLDS["cpu_temp_c"]),
    }


def evaluate_shedding(mem_psi, io_psi, cpu_temp_c, thresholds=None, *, targets=None):
    """Evaluate host PSI and CPU package temperature against floor margins."""
    limits = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    mem_some, mem_full = float(mem_psi[0]), float(mem_psi[1])
    io_some, io_full = float(io_psi[0]), float(io_psi[1])
    reasons = []
    if mem_some >= limits["mem_some_avg60"]:
        reasons.append(f"memory.pressure some avg60={mem_some:.2f}% >= {limits['mem_some_avg60']:.2f}%")
    if mem_full >= limits["mem_full_avg60"]:
        reasons.append(f"memory.pressure full avg60={mem_full:.2f}% >= {limits['mem_full_avg60']:.2f}%")
    if io_some >= limits["io_some_avg60"]:
        reasons.append(f"io.pressure some avg60={io_some:.2f}% >= {limits['io_some_avg60']:.2f}%")
    if io_full >= limits["io_full_avg60"]:
        reasons.append(f"io.pressure full avg60={io_full:.2f}% >= {limits['io_full_avg60']:.2f}%")
    if cpu_temp_c is not None and float(cpu_temp_c) >= limits["cpu_temp_c"]:
        reasons.append(f"cpu_temp_c={float(cpu_temp_c):.1f}C >= {limits['cpu_temp_c']:.1f}C")

    return {
        "schema": SHED_SCHEMA,
        "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "shed": bool(reasons),
        "reasons": reasons,
        "metrics": {
            "memory_some_avg60": mem_some,
            "memory_full_avg60": mem_full,
            "io_some_avg60": io_some,
            "io_full_avg60": io_full,
            "cpu_temp_c": None if cpu_temp_c is None else round(float(cpu_temp_c), 1),
        },
        "thresholds": limits,
        "targets": list(targets if targets is not None else DEFAULT_BATCH_TARGETS),
        "protected_slice": "oikos-control.slice",
        "protected_services": sorted(CONTROL_PLANE_SERVICES),
    }


def sentinel_path(run_dir=None):
    base = pathlib.Path(run_dir) if run_dir is not None else compose.paths()[1]
    return base / "locks" / "batch-queue.paused.json"


def is_batch_paused(run_dir=None):
    path = sentinel_path(run_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return data if data.get("paused") else None


def filter_pausable_services(services):
    """Return (allowed_batch_services, skipped_control_plane) guaranteeing oikos-control.slice is untouched."""
    allowed, skipped = [], []
    for svc in services:
        if svc in CONTROL_PLANE_SERVICES:
            skipped.append(svc)
        elif svc in PAUSABLE_BATCH_SERVICES:
            allowed.append(svc)
    return allowed, skipped


def enforce_shedding(decision, run_dir=None, *, dry_run=False, pause_containers=False, profile_name=None, services=None):
    """Emit/clear the batch-queue pause sentinel and optionally pause non-critical worker containers."""
    sentinel = sentinel_path(run_dir)
    candidate_services = list(services) if services is not None else sorted(PAUSABLE_BATCH_SERVICES)
    pausable, skipped_control = filter_pausable_services(candidate_services)
    paused_services = []
    unpaused_services = []

    if not dry_run:
        if decision["shed"]:
            sentinel.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "schema": SHED_SCHEMA,
                "paused": True,
                "at": decision["at"],
                "reasons": decision["reasons"],
                "metrics": decision["metrics"],
                "targets": decision["targets"],
                "protected_slice": decision["protected_slice"],
            }
            tmp = sentinel.with_name(sentinel.name + ".new")
            tmp.write_text(json.dumps(payload, indent=2) + "\n")
            tmp.replace(sentinel)
            if pause_containers and profile_name and pausable:
                running = compose.call(profile_name, "ps", "--services", "--status", "running", stdout=subprocess.PIPE, text=True).stdout.split()
                to_pause = [s for s in pausable if s in running and s not in CONTROL_PLANE_SERVICES]
                if to_pause:
                    compose.call(profile_name, "pause", *to_pause)
                    paused_services = to_pause
        else:
            sentinel.unlink(missing_ok=True)
            if pause_containers and profile_name and pausable:
                paused = compose.call(profile_name, "ps", "--services", "--status", "paused", stdout=subprocess.PIPE, text=True).stdout.split()
                to_unpause = [s for s in pausable if s in paused and s not in CONTROL_PLANE_SERVICES]
                if to_unpause:
                    compose.call(profile_name, "unpause", *to_unpause)
                    unpaused_services = to_unpause

    return {
        **decision,
        "dry_run": dry_run,
        "sentinel": str(sentinel),
        "state": "paused" if decision["shed"] else "clear",
        "paused_services": paused_services,
        "unpaused_services": unpaused_services,
        "skipped_control_plane": skipped_control,
    }


def shed(args):
    """Evaluate host PSI and CPU temperature and enforce batch-queue shedding state."""
    mem_psi, io_psi = host_pressure()
    temp_c = cpu_temp_celsius()
    decision = evaluate_shedding(mem_psi, io_psi, temp_c, thresholds=shed_thresholds(args))
    prof = choose(args) if getattr(args, "pause_containers", False) else getattr(args, "profile", None)
    result = enforce_shedding(
        decision,
        dry_run=getattr(args, "dry_run", False),
        pause_containers=getattr(args, "pause_containers", False),
        profile_name=prof,
    )
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2))
    else:
        temp_str = f"{result['metrics']['cpu_temp_c']}C" if result["metrics"]["cpu_temp_c"] is not None else "n/a"
        summary = (
            f"mem_psi={result['metrics']['memory_some_avg60']:.1f}/{result['metrics']['memory_full_avg60']:.1f}% "
            f"io_psi={result['metrics']['io_some_avg60']:.1f}/{result['metrics']['io_full_avg60']:.1f}% "
            f"cpu_temp={temp_str}"
        )
        if result["shed"]:
            print(f"shed: PAUSED ({'; '.join(result['reasons'])}) [{summary}] -> {result['sentinel']}")
        else:
            print(f"shed: CLEAR [{summary}]")
    return 0


def register(commands):
    t = commands.add_parser("telemetry", help="one sample of memory, pressure, OOM kills and CPU temperature")
    t.add_argument("--print", action="store_true", help="show CSV instead of saving it")
    t.add_argument("--json", action="store_true", help="show JSON (with null cpu_temp_c when unavailable)")
    t.set_defaults(run=telemetry)

    s = commands.add_parser("shed", help="evaluate host PSI/thermal floor margins and pause non-critical batch queues")
    s.add_argument("--dry-run", action="store_true", help="evaluate without modifying the batch-queue pause sentinel")
    s.add_argument("--pause-containers", action="store_true", help="also docker-pause/unpause eligible worker containers (never oikos-control.slice)")
    s.add_argument("--mem-psi-some", type=float, default=None, help="memory.pressure some avg60 threshold (%%)")
    s.add_argument("--mem-psi-full", type=float, default=None, help="memory.pressure full avg60 threshold (%%)")
    s.add_argument("--io-psi-some", type=float, default=None, help="io.pressure some avg60 threshold (%%)")
    s.add_argument("--io-psi-full", type=float, default=None, help="io.pressure full avg60 threshold (%%)")
    s.add_argument("--temp-c", type=float, default=None, help="CPU package temperature threshold (C)")
    s.add_argument("--json", action="store_true", help="emit machine-readable JSON decision")
    s.set_defaults(run=shed)
