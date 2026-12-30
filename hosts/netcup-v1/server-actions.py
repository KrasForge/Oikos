"""What agents may do to this server. Runs as root, once per batch of requests, see server-actions.nix.

The tool server can only leave a file with a request here. Each action is fixed in this file, a request chooses one and
nothing in it becomes a command. Deploys take what is on the main branch of the repository, nothing else.
"""

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SET = json.loads(Path(sys.argv[1]).read_text())
REQUESTS, STATE = Path(SET["requests"]), Path(SET["state"])
RESULTS, BACKUPS = STATE / "results", Path(SET["backups"])
APP, SITE = Path("/var/lib/modulo/app/backend-1.0-SNAPSHOT.jar"), Path("/var/lib/modulo/frontend")
PROFILE = Path("/nix/var/nix/profiles/system")
WORKER = "praxis-agent-worker"
ID = re.compile(r"[0-9a-f]{32}")
KEEP = 5
PER_HOUR = {"restart": 6, "deploy": 3, "rollback": 3}


class Failed(Exception):
    pass


def run(*argv: str, timeout: int = 600, **more) -> str:
    done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **more)
    if done.returncode:
        raise Failed(f"{Path(argv[0]).name} {argv[1] if len(argv) > 1 else ''}: {(done.stderr or done.stdout).strip()[-600:]}")
    return done.stdout.strip()


def tell(name: str, **said) -> None:
    file = RESULTS / f"{name}.json"
    now = json.loads(file.read_text()) if file.exists() else {"id": name}
    now |= said | {"updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    new = file.with_suffix(".new")
    new.write_text(json.dumps(now))
    new.chmod(0o644)
    new.replace(file)
    print(json.dumps(now), flush=True)


def working() -> bool:
    """An agent runs its commands and its model in bubblewrap, below the unit of the worker."""
    group = run("systemctl", "show", WORKER, "-p", "ControlGroup", "--value")
    if not group:
        return False
    for file in Path("/sys/fs/cgroup" + group).rglob("cgroup.procs"):
        try:
            for pid in file.read_text().split():
                if Path(f"/proc/{pid}/comm").read_text().strip() in ("bwrap", ".bwrap-wrapped"):
                    return True
        except OSError:
            continue
    return False


def when_idle(name: str) -> None:
    """The agent that asked is still working, and this would end its run."""
    tell(name, state="waiting", detail="starts when no agent is working")
    end, quiet = time.monotonic() + SET["patience_seconds"], 0
    while quiet < 3:
        if time.monotonic() > end:
            raise Failed("agents were working all the time")
        quiet = 0 if working() else quiet + 1
        time.sleep(SET["quiet_seconds"])
    tell(name, state="running", detail="")


def answers(url: str) -> int:
    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_):
            return None
    try:
        return urllib.request.build_opener(Stay).open(url, timeout=5).status
    except urllib.error.HTTPError as error:
        return error.code
    except (OSError, ValueError):
        return 0


def healthy() -> str:
    """Nothing, or what is wrong after waiting for it."""
    end, wrong = time.monotonic() + SET["health_seconds"], "?"
    while time.monotonic() < end:
        down = [u for u in SET["critical"] if subprocess.run(["systemctl", "is-active", "-q", u]).returncode]
        off = [url for url, status in SET["checks"].items() if answers(url) != status]
        wrong = ", ".join(down + off)
        if not wrong:
            time.sleep(SET["quiet_seconds"])  # not one that is about to fall over
            if all(subprocess.run(["systemctl", "is-active", "-q", u]).returncode == 0 for u in SET["critical"]):
                return ""
        time.sleep(3)
    return wrong


def backup(name: str) -> Path:
    place = BACKUPS / f"agent-{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}-{name[:8]}"
    place.mkdir(mode=0o700, parents=True)
    with (place / "modulodb.dump").open("wb") as out:
        done = subprocess.run(["runuser", "-u", "postgres", "--", "pg_dump", "-Fc", "modulodb"], stdout=out, stderr=subprocess.PIPE, timeout=900)
    if done.returncode or not (place / "modulodb.dump").stat().st_size:
        raise Failed("no backup of the database, so nothing was changed")
    for file in Path("/var/lib/praxis").glob("*.db"):
        with sqlite3.connect(f"file:{file}?mode=ro", uri=True) as old, sqlite3.connect(place / file.name) as new:
            old.backup(new)
    shutil.copy2("/var/lib/praxis/host.toml", place)
    if APP.is_file():
        shutil.copy2(APP, place)
        shutil.copytree(SITE, place / "frontend", symlinks=True)
    # Only its own backups, never another one.
    for old in sorted(p for p in BACKUPS.iterdir() if re.fullmatch(r"agent-\d{8}T\d{6}-[0-9a-f]{8}", p.name))[:-KEEP]:
        shutil.rmtree(old)
    return place


def remember(**said) -> None:
    file = STATE / "last.json"
    now = json.loads(file.read_text()) if file.exists() else {}
    file.write_text(json.dumps(now | said))


def recall(key: str):
    file = STATE / "last.json"
    return json.loads(file.read_text()).get(key) if file.exists() else None


def head(repository: str) -> str:
    said = run(SET["git"], "ls-remote", repository, "refs/heads/main", timeout=60).split()
    if len(said) != 2 or not re.fullmatch(r"[0-9a-f]{40}", said[0]):
        raise Failed("the main branch cannot be read")
    return said[0]


def start_all() -> None:
    """A unit that failed too often, or that nothing starts again, would stay down in a system that is fine."""
    subprocess.run(["systemctl", "reset-failed", *SET["critical"]], capture_output=True, timeout=60)
    subprocess.run(["systemctl", "start", *SET["critical"]], capture_output=True, timeout=300)


def switch(system: str, back: bool = False) -> bool:
    """Whether this system runs now. The way back does not depend on the boot loader."""
    run("nix-env", "-p", str(PROFILE), "--set", system)
    done = subprocess.run([f"{system}/bin/switch-to-configuration", "switch"], capture_output=True, text=True, timeout=900)
    print(done.stdout[-3000:], done.stderr[-3000:], flush=True)  # a unit that fails to start is found by the health check
    if back and os.path.realpath("/run/current-system") != system:
        subprocess.run([f"{system}/bin/switch-to-configuration", "test"], timeout=900)
    start_all()
    return os.path.realpath("/run/current-system") == system


def deploy_system(name: str) -> str:
    rev = head(SET["system_repository"])
    tell(name, revision=rev, detail="building")
    new = run(*(part.replace("REV", rev) for part in SET["system_build"]), timeout=5400)
    if not Path(new, "etc/systemd/system/oikos-server-actions.service").exists():
        raise Failed("main is older than what runs here")
    old = os.path.realpath(PROFILE)
    if new == old:
        return "this system already runs"
    when_idle(name)
    place = backup(name)
    wrong = healthy() if switch(new) else "the new system was not activated"
    if wrong:
        after = "the system before was not activated" if not switch(old, back=True) else healthy()
        raise Failed(f"went back to the system before, because of: {wrong}." + (f" Still wrong: {after}" if after else ""))
    remember(system_before=old, system_revision=rev)
    return f"runs {rev[:12]}, backup {place}"


def put_modulo(jar: Path, site: Path) -> None:
    """The settings of this server and the files of pages that are still open stay."""
    run("systemctl", "stop", "modulo-server")
    try:
        new = APP.with_suffix(".new")
        shutil.copyfile(jar, new)
        shutil.chown(new, "modulo", "modulo")
        new.chmod(0o640)
        new.replace(APP)
        run("rsync", "-rl", "--safe-links", "--chown=modulo:modulo", "--chmod=D755,F644", "--exclude=/runtime-config.js", f"{site}/", f"{SITE}/")
    finally:
        start_all()


def deploy_modulo(name: str) -> str:
    rev = head(SET["modulo_repository"])
    if rev == recall("modulo_revision"):
        return "this revision already runs"
    tell(name, revision=rev, detail="building")
    unit = "oikos-modulo-build"
    out = Path("/var/lib/private") / unit / "out"
    # The code of the repository builds without rights: it cannot see keys or data of this server.
    Path("/run/oikos-modulo-build.rev").write_text(rev)
    run("systemctl", "start", f"{unit}.service", timeout=3700)
    jar, site = out / "backend.jar", out / "frontend"
    if (out / "revision").read_text().strip() != rev or any(p.is_symlink() for p in (out, jar, site)) or not (site / "index.html").is_file():
        raise Failed("the build is not complete")
    place = backup(name)
    put_modulo(jar, site)
    wrong = healthy()
    if wrong:
        put_modulo(place / APP.name, place / "frontend")
        after = healthy()
        raise Failed(f"went back to the version before, because of: {wrong}." + (f" Still wrong: {after}" if after else ""))
    remember(modulo_before=str(place), modulo_revision=rev)
    return f"runs {rev[:12]}, backup {place}"


def act(name: str, action: str, target: str) -> str:
    if action == "restart" and target in SET["restartable"]:
        if target in SET["needed_by_agents"]:
            when_idle(name)
        run("systemctl", "restart", target, timeout=180)
        wrong = healthy()
        if wrong:
            raise Failed(f"restarted, but: {wrong}")
        return "restarted"
    if action == "deploy" and target == "system":
        return deploy_system(name)
    if action == "deploy" and target == "modulo":
        return deploy_modulo(name)
    if action == "rollback" and target == "system":
        old = recall("system_before")
        if not old or not Path(old, "bin/switch-to-configuration").exists():
            raise Failed("no deploy by an agent to go back from")
        when_idle(name)
        there = switch(old, back=True)
        remember(system_before=None, system_revision=None)
        wrong = healthy() if there else "the system before was not activated"
        if wrong:
            raise Failed(wrong)
        return f"runs {old}"
    if action == "rollback" and target == "modulo":
        place = recall("modulo_before")
        if not place or not Path(place, APP.name).is_file():
            raise Failed("no deploy by an agent to go back from")
        put_modulo(Path(place, APP.name), Path(place, "frontend"))
        remember(modulo_before=None, modulo_revision=None)
        wrong = healthy()
        if wrong:
            raise Failed(wrong)
        return "the version before runs again, with the database as it is"
    raise Failed("unknown action")


def allowed(action: str) -> bool:
    file, now = STATE / "times.json", time.time()
    times = json.loads(file.read_text()) if file.exists() else {}
    recent = [t for t in times.get(action, []) if now - t < 3600]
    if len(recent) >= PER_HOUR.get(action, 0):
        return False
    file.write_text(json.dumps(times | {action: recent + [now]}))
    return True


def take(file: Path) -> dict | None:
    """One request. The one who wrote it is not trusted: no links, no large files."""
    try:
        with os.fdopen(os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
            raw = source.read(2000)
    except OSError:
        raw = b""
    if file.is_dir() and not file.is_symlink():
        shutil.rmtree(file)
    else:
        file.unlink(missing_ok=True)
    try:
        said = json.loads(raw)
        return said if isinstance(said, dict) and all(isinstance(said.get(k), str) for k in ("action", "target")) else None
    except ValueError:
        return None


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    for file in RESULTS.glob("*.json"):  # cut off by a restart of the machine
        if json.loads(file.read_text()).get("state") in ("running", "waiting"):
            tell(file.stem, state="failed", detail="interrupted")
    while waiting := sorted(REQUESTS.glob("*.json"), key=lambda p: p.lstat().st_mtime):
        file = waiting[0]
        name, said = file.stem, take(file)
        if said is None or not ID.fullmatch(name) or (RESULTS / f"{name}.json").exists():
            continue
        action, target = said["action"][:20], said["target"][:60]
        tell(name, action=action, target=target, state="running", detail="")
        try:
            if not allowed(action):
                raise Failed("too many in the last hour")
            tell(name, state="done", detail=act(name, action, target))
        except (Failed, OSError, subprocess.TimeoutExpired, sqlite3.Error, shutil.Error) as error:
            tell(name, state="failed", detail=str(error)[:900])
        for old in sorted(RESULTS.glob("*.json"), key=lambda p: p.stat().st_mtime)[:-50]:
            old.unlink()


main()
