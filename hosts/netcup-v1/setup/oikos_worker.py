"""What `oikos-career-setup` and `oikos-agent-setup` share: files for one user, the login of the model, and the entry in host.toml."""

import getpass
import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

HOST = Path("/var/lib/praxis/host.toml")
SHARED = Path("/var/lib/oikos/keys")
BEGIN, END = "# >>> workers, written by the setup commands of Oikos", "# <<< workers"
NAMES = {"claude": "Claude Code", "antigravity": "Antigravity"}


def write(path: Path, content: bytes, user: str) -> None:
    """In place in one step, and never readable for anybody else."""
    account = pwd.getpwnam(user)
    new = path.with_name(path.name + ".new")
    new.unlink(missing_ok=True)
    with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(content)
        os.fchown(out.fileno(), account.pw_uid, account.pw_gid)
        out.flush()
        os.fsync(out.fileno())
    os.replace(new, path)


def directory(path: Path, user: str) -> None:
    account = pwd.getpwnam(user)
    path.mkdir(mode=0o700, exist_ok=True)
    os.chown(path, account.pw_uid, account.pw_gid)


def settings(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text().splitlines()) if path.exists() else {}


def restart(*units: str) -> None:
    for unit in units:
        subprocess.run(["systemctl", "restart", f"{unit}.service"], check=True)


def as_user(user: str, home: Path, command: list[str], login: str = "antigravity", **more: Any) -> subprocess.CompletedProcess[bytes]:
    env = {"HOME": str(home / login), "PATH": os.environ["PATH"], "TERM": os.environ.get("TERM", "dumb"),
           "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "1", "AGY_CLI_DISABLE_AUTO_UPDATE": "1"}
    return subprocess.run(command, env=env, cwd=home, user=user, group=user, extra_groups=[], umask=0o077, **more)


def claude_account(user: str, home: Path) -> None:
    """Signs Claude Code in with the account itself. Only then does it say what is left of its limits; a token does not."""
    directory(home / "claude", user)
    claude = os.environ["OIKOS_CLAUDE"]
    while as_user(user, home, [claude, "auth", "status"], "claude", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL).returncode:
        if not sys.stdin.isatty():
            sys.exit("Claude Code is not signed in. Nothing was changed about who does the work.")
        # A link, and a code to paste.
        if as_user(user, home, [claude, "auth", "login", "--claudeai"], "claude").returncode \
                and input("Claude Code is not signed in. Enter tries again with a new link, - stops: ").strip() == "-":
            sys.exit("Claude Code is not signed in. Nothing was changed about who does the work.")


def login(user: str, home: Path, chosen: str, now: str, key: str, token: Path | None, asked: bool) -> str:
    """Signs the chosen program in, if it is not yet. Returns the token of Claude Code, and nothing for Antigravity."""
    if chosen == "claude":
        if token:
            key = token.read_text().strip()
        elif sys.stdin.isatty() and (asked or not key):
            key = getpass.getpass(f"Token of `claude setup-token`{' [Enter keeps the present one]' if key else ''}: ").strip() or key
        if not re.fullmatch(r"sk-ant-oat[A-Za-z0-9_-]{20,300}", key):
            sys.exit("Claude Code needs the token of `claude setup-token`; it starts with sk-ant-oat.")
        return key
    if chosen == now and not asked:
        return ""
    directory(home / "antigravity", user)
    # It asks a short question, and signs in first if it has to: a link, and a code to paste within a minute.
    command = [os.environ["OIKOS_ANTIGRAVITY"], "-p=Reply with the word ready."]
    while as_user(user, home, command, **({} if sys.stdin.isatty() else {"stdin": subprocess.DEVNULL})).returncode:
        if not sys.stdin.isatty() or input("Antigravity is not signed in. Enter tries again with a new link, - stops: ").strip() == "-":
            sys.exit("Antigravity is not signed in. Nothing was changed about who does the work.")
    return ""


def engine_env() -> dict[str, str]:
    lines = (SHARED / "noesis-engine.env").read_text().splitlines()
    return dict(line.strip().split("=", 1) for line in lines if "=" in line and not line.lstrip().startswith("#"))


def noesis_token(mine: Path, user: str, entry: dict[str, Any]) -> bool:
    """A token of Noesis for one client, in the file `mine`. Says whether it is new, and then the engine has to restart."""
    path = Path(engine_env().get("NOESIS_MCP_AUTH_TOKENS_FILE", "").strip("\"'"))
    if not path.is_file():
        sys.exit("NOESIS_MCP_AUTH_TOKENS_FILE in noesis-engine.env names no file with tokens.")
    known = json.loads(path.read_text())
    token = mine.read_text().strip() if mine.exists() else secrets.token_hex(32)
    if known.get(token) == entry:
        return False
    write(path, json.dumps({**known, token: entry}, indent=2).encode(), pwd.getpwuid(path.stat().st_uid).pw_name)
    write(mine, token.encode(), user)
    return True


def _workers(text: str, worker: dict[str, str], executor: str, dispatch_env: str | None) -> str:
    """The section [remote] with this worker in it. The other one stays. A section written by hand is not touched."""
    now = tomllib.loads(text).get("remote")
    start, end = text.find(BEGIN), text.find(END)
    if now is not None and (start < 0 or end < start):
        sys.exit(f"{HOST} has a [remote] section that this command did not write. Move its content away, then run this again.")
    now = now or {}
    leased, direct = set(now.get("leased_executors", [])), set(now.get("executors", []))
    (direct if dispatch_env else leased).add(executor)
    dispatch_env = dispatch_env or now.get("dispatch_token_env")
    workers = {w["id"]: w for w in now.get("workers", [])} | {worker["id"]: worker}
    lines = [BEGIN, "[remote]", f"leased_executors = {json.dumps(sorted(leased))}", f"executors = {json.dumps(sorted(direct))}"]
    if dispatch_env:
        lines.append(f'dispatch_token_env = "{dispatch_env}"')
    lines += ["# Work waits while its worker restarts.", "queue_seconds = 3600"]
    for one in sorted(workers.values(), key=lambda w: w["id"]):
        lines += ["", "[[remote.workers]]", *(f"{k} = {json.dumps(v)}" for k, v in sorted(one.items()))]
    block = "\n".join([*lines, END])
    return text[:start] + block + text[end + len(END):] if start >= 0 else text.rstrip("\n") + "\n\n" + block + "\n"


def connect(worker: dict[str, str], executor: str, dispatch_env: str | None = None, tables: dict[str, str] | None = None) -> bool:
    """Adds the worker to host.toml, and each table that is not there yet. A table with the same keys gets the new values.
    Says whether the host has to restart.

    A worker that leases is never called, but as soon as one other worker is, the host wants an address of each."""
    from praxis.host.config import load_host_config

    text = HOST.read_text()
    new = _workers(text, worker, executor, dispatch_env)
    for name, content in (tables or {}).items():
        there, wanted = tomllib.loads(text).get(name), tomllib.loads(content)
        if there is None:
            new = new.rstrip("\n") + f"\n\n[{name}]\n{content}\n"
        elif there != wanted and set(there) == set(wanted):
            new = re.sub(rf"(?ms)^\[{re.escape(name)}\]\n.*?(?=^\s*$|^\[|\Z)", lambda _: f"[{name}]\n{content}\n", new, count=1)
            if tomllib.loads(new).get(name) != wanted:
                sys.exit(f"[{name}] in {HOST} is not in the form that this command writes. Set it to:\n{content}")
    if new == text:
        return False
    trial = HOST.with_name("host.toml.trial")
    try:
        write(trial, new.encode(), "praxis")
        load_host_config(trial)
        shutil.copy2(HOST, HOST.with_name(f"host.toml.before-{worker['id']}"))
        os.replace(trial, HOST)
    finally:
        trial.unlink(missing_ok=True)
    return True
