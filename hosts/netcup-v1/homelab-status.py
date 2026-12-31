"""Writes the state of this server for the workbench "Homelab & Oikos Ops" of Modulo. Runs as root, once a minute.

What cannot be read is null, never a made-up value. No logs, no names of files, no addresses of other devices.
"""
import json
import os
import pwd
import re
import subprocess
import sys
import time
from pathlib import Path

WANT = json.loads(Path(sys.argv[1]).read_text())
OUT, STATE = Path(WANT["out"]), Path(WANT["state"])
DAY = 24 * 3600


def said(*argv):
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=30)
    if done.returncode:
        raise OSError(f"{argv[0]} failed")
    return done.stdout


def stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def attempt(read):
    try:
        return read()
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as error:
        print(f"{read.__name__}: {type(error).__name__}: {error}", file=sys.stderr)
        return None


def number(path):
    text = path.read_text().strip()
    return None if text == "max" else int(text)


def pressure(path):
    line = path.read_text().splitlines()[0]
    return {key: float(value) for key, value in (part.split("=") for part in line.split()[1:4])}


def slices():
    found = []
    for name in WANT["slices"]:
        at = Path("/sys/fs/cgroup", name.split("-")[0] + ".slice", name + ".slice")
        if not at.is_dir():
            found.append({"name": name + ".slice", "present": False})
            continue
        events = dict(line.split() for line in (at / "memory.events").read_text().splitlines())
        found.append({"name": name + ".slice", "present": True, "memory_bytes": number(at / "memory.current"),
                      "memory_low_bytes": number(at / "memory.low"), "memory_max_bytes": number(at / "memory.max"),
                      "oom_kills": int(events["oom_kill"]), "cpu_pressure": pressure(at / "cpu.pressure"),
                      "memory_pressure": pressure(at / "memory.pressure")})
    return found


def heavy_solver():
    """Who holds the lock, and how often it was held and waited for in the samples of the last day."""
    inode = str(os.stat(WANT["lock"]).st_ino)
    holder, waiting = None, 0
    for line in Path("/proc/locks").read_text().splitlines():
        words = line.split()
        waits = words[1] == "->"
        words = words[2:] if waits else words[1:]
        if words[0] == "FLOCK" and words[4].split(":")[-1] == inode:
            if waits:
                waiting += 1
            else:
                holder = attempt(lambda: Path("/proc", words[3], "comm").read_text().strip()) or "unknown"
    history = STATE / "lock.json"
    now = int(time.time())
    before = json.loads(history.read_text()) if history.exists() else []
    samples = [s for s in before if s[0] > now - DAY] + [[now, int(holder is not None), waiting]]
    write(history, json.dumps(samples), 0o600)
    return {"holder": holder, "waiting": waiting, "samples_24h": len(samples), "held_24h": sum(s[1] for s in samples),
            "waited_24h": sum(s[2] > 0 for s in samples), "longest_queue_24h": max(s[2] for s in samples)}


def services():
    found = []
    for name in WANT["services"]:
        state = dict(line.split("=", 1) for line in said("systemctl", "show", name, "--timestamp=unix", "-p",
                     "LoadState,ActiveState,SubState,NRestarts,ActiveEnterTimestamp,MemoryCurrent").splitlines())
        if state["LoadState"] != "loaded":
            found.append({"name": name, "state": "not installed"})
            continue
        since, memory = state["ActiveEnterTimestamp"].lstrip("@"), state["MemoryCurrent"]
        found.append({"name": name, "state": state["ActiveState"], "detail": state["SubState"], "restarts": int(state["NRestarts"]),
                      "since": stamp(int(since)) if since.isdigit() else None, "memory_bytes": int(memory) if memory.isdigit() else None})
    return found


def failed_units():
    return [line.split()[0] for line in said("systemctl", "list-units", "--failed", "--plain", "--no-legend").splitlines() if line]


def generations():
    profiles = Path("/nix/var/nix/profiles")
    current, booted = os.path.realpath("/run/current-system"), os.path.realpath("/run/booted-system")
    found = []
    for link in profiles.glob("system-*-link"):
        target = os.path.realpath(link)
        found.append({"number": int(link.name.split("-")[1]), "at": stamp(link.lstat().st_mtime), "digest": target.split("/")[-1][:12],
                      "current": target == current, "booted": target == booted})
    return sorted(found, key=lambda one: -one["number"])[:20]


def inputs():
    nodes = json.loads(Path(WANT["flake_lock"]).read_text())
    direct = nodes["nodes"][nodes["root"]]["inputs"]
    found = []
    for name, node in direct.items():
        lock = nodes["nodes"][node]["locked"] if isinstance(node, str) else {}
        if "rev" in lock:
            found.append({"name": name, "source": "/".join(filter(None, (lock.get("owner"), lock.get("repo")))) or lock.get("type"),
                          "revision": lock["rev"], "at": stamp(lock["lastModified"])})
    return sorted(found, key=lambda one: one["name"])


def mesh():
    """ZeroTier is the private network here; there is no wg0. Peers are counted, not named."""
    peers = [p for p in json.loads(said("zerotier-cli", "-j", "peers")) if p["role"] == "LEAF"]
    networks = json.loads(said("zerotier-cli", "-j", "listnetworks"))
    return {"kind": "zerotier", "online": json.loads(said("zerotier-cli", "-j", "info"))["online"], "peers": len(peers),
            "direct": sum(not p["tunneled"] and any(path.get("active") for path in p["paths"]) for p in peers),
            "networks": [{"name": n["name"], "status": n["status"]} for n in networks]}


def open_ports():
    """Everything that listens on a public address, and whether the firewall lets the internet in."""
    found = {}
    for line in said("ss", "-Hltnup").splitlines():
        words = line.split()
        address, port = words[4].rsplit(":", 1)
        address = address.split("%")[0].strip("[]").removeprefix("::ffff:")
        if not re.match(r"127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|fe80|f[cd]", address):
            process = re.search(r'\(\("([^"]+)"', line)
            found[(words[0], int(port))] = process.group(1) if process else None
    return [{"protocol": kind, "port": port, "process": process, "reachable": port in WANT["open"][kind]}
            for (kind, port), process in sorted(found.items())]


def tetragon():
    policies = json.loads(said("tetra", "tracingpolicy", "list", "-o", "json")).get("policies", [])
    version = re.search(r"(?m)^(?:Server|CLI) version: *v?([\d.]+)", said("tetra", "version"))
    return {"version": version.group(1) if version else None, "policies": [{
        "name": p["name"], "enabled": bool(p.get("enabled")), "enforces": p.get("mode") == "TP_MODE_ENFORCE",
        "events": {kind: int(n) for kind, n in p.get("stats", {}).get("action_counters", {}).items()},
        "hooks": [h["hook_description"] for h in p.get("hook_statuses", [])]} for p in policies]}


def custody():
    found = []
    for at in sorted(Path(WANT["custody"]).iterdir()):
        state = at.stat()
        found.append({"name": at.name, "mode": f"{state.st_mode & 0o7777:04o}", "owner": pwd.getpwuid(state.st_uid).pw_name,
                      "closed": not state.st_mode & 0o007, "is_directory": at.is_dir()})
    return found


def telemetry():
    """The collector drops attributes that could hold content and writes down their keys. Each such span is a violation."""
    spans = violations = 0
    since = time.time() - 30 * DAY
    for file in Path(WANT["telemetry"]).glob("spans-*.jsonl"):
        if file.stat().st_mtime < since:
            continue
        with file.open() as lines:
            for line in lines:
                spans += 1
                violations += bool(json.loads(line).get("scrubbed_keys"))
    return {"days": 30, "spans": spans, "violations": violations}


def backups():
    root = Path(WANT["backups"])
    segments = [p.stat() for p in (root / "wal").iterdir() if p.is_file()]
    bases = [{"id": b.name, "at": (b / "PITR_BASE_STARTED_AT").read_text().strip(), "complete": (b / "PITR_BASE_COMPLETE").exists(),
              "bytes": (b / "postgres-base.tar").stat().st_size} for b in sorted((root / "pitr").glob("20*"), reverse=True)]
    seen = STATE / "last-pull"
    size = sum(s.st_size for s in segments) + sum(b["bytes"] for b in bases)
    history = STATE / "backup-size.json"
    before = json.loads(history.read_text()) if history.exists() else []
    today = stamp(time.time())[:10]
    growth = [one for one in before if one[0] != today][-89:] + [[today, size]]
    write(history, json.dumps(growth), 0o600)
    return {"segments": len(segments), "newest_segment_at": stamp(max(s.st_mtime for s in segments)) if segments else None, "bases": bases,
            "bytes": size, "growth": growth, "last_pull_at": stamp(seen.stat().st_mtime) if seen.exists() else None}


def drills():
    receipts = sorted(Path(WANT["receipts"]).glob("*.json"), reverse=True)[:20]
    state = subprocess.run(["systemctl", "is-active", "oikos-backup-drill"], capture_output=True, text=True, timeout=30).stdout.strip()
    return {"running": state in ("activating", "active"), "asked": Path(WANT["request"]).exists(), "receipts": [json.loads(r.read_text()) for r in receipts]}


def write(path, text, mode):
    new = path.with_name(f".{path.name}.new")
    new.write_text(text)
    new.chmod(mode)
    new.replace(path)


status = {"schema": "oikos.homelab-v1", "collected_at": stamp(time.time()), "host": os.uname().nodename, "kernel": os.uname().release,
          "up_seconds": int(float(Path("/proc/uptime").read_text().split()[0]))}
for part in (slices, heavy_solver, services, failed_units, generations, inputs, mesh, open_ports, tetragon, custody, telemetry, backups, drills):
    status[part.__name__] = attempt(part)
write(OUT, json.dumps(status), 0o644)
