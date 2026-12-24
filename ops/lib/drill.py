"""Backups, and the drill that proves them. A backup is UNVERIFIED until a drill restored it."""
import datetime
import json
import os
import subprocess
import time
import urllib.request
import uuid

from . import compose, secrets, signed
from .profile import ROOT, Refused, choose

DATABASES = ("modulodb", "authelia")
WRITERS = ("praxis", "noesis", "metron", "chora", "morphe")
# Not in a backup: PostgreSQL's own files (its dumps are), and what the drill itself writes.
SKIPPED = ("postgres", "receipts")


def docker(*arguments, **options):
    options.setdefault("check", True)
    return subprocess.run(["docker", *arguments], **options)


def shell(script, *arguments, image="ALPINE_IMAGE", **options):
    return docker("run", "--rm", "--network", "none", *arguments, "--entrypoint", "sh", compose.images()[image], "-ec", script, **options)


def restic(*arguments, mounts=(), **options):
    repository = os.environ.get("OIKOS_BACKUP_REPOSITORY")
    if not repository:
        raise Refused("set OIKOS_BACKUP_REPOSITORY: a directory on another disk, or what restic takes, for example s3:https://...")
    local = repository.startswith("/")
    where = ["--network", "none", "-v", f"{repository}:/repository"] if local else []
    keys = [part for name in os.environ if name.startswith(("AWS_", "B2_", "AZURE_", "RESTIC_REST_")) for part in ("-e", name)]
    password = compose.paths()[1] / "secrets" / "restic-password"
    return docker("run", "--rm", *where, *keys, "-e", f"RESTIC_REPOSITORY={'/repository' if local else repository}", "-e", "RESTIC_PASSWORD_FILE=/password",
                  "-v", f"{password}:/password:ro", *mounts, compose.images()["RESTIC_IMAGE"], "--no-cache", *arguments, **options)


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def backup(args):
    name = choose(args)
    root, _ = compose.paths()
    stage = root / "scratch" / "backup"
    mounts = ("-v", f"{root}/vault:/vault:ro", "-v", f"{stage}:/stage")
    shell("rm -rf /stage/* && mkdir -p /stage/vault/dumps", *mounts)
    for database in DATABASES:
        dump = compose.call(name, "exec", "-T", "postgres", "pg_dump", "-U", "modulo", "-Fc", database, stdout=subprocess.PIPE).stdout
        docker("run", "--rm", "-i", "--network", "none", "-v", f"{stage}:/stage", compose.images()["ALPINE_IMAGE"], "sh", "-c",
               f"cat > /stage/vault/dumps/{database}.dump", input=dump)
    # Every engine stands still while its files are copied, so a database and its log belong together. On
    # Btrfs, XFS and ZFS the copy shares the blocks and takes a moment.
    running = compose.call(name, "ps", "--services", "--status", "running", stdout=subprocess.PIPE, text=True).stdout.split()
    still = [s for s in WRITERS if s in running]
    skip = " ".join(f"! -name {s}" for s in SKIPPED)
    try:
        if still:
            compose.call(name, "pause", *still)
        shell(f"cd /vault; find . -mindepth 1 -maxdepth 1 {skip} -exec cp -a --reflink=auto {{}} /stage/vault/ \\;", *mounts)
    finally:
        if still:
            compose.call(name, "unpause", *still)
    shell("cd /stage/vault; find . -type f | sort | tr '\\n' '\\0' | xargs -0 sha256sum > /stage/MANIFEST.sha256", *mounts)
    if restic("cat", "config", check=False, capture_output=True).returncode:
        restic("init", stdout=subprocess.DEVNULL)
    restic("backup", "--quiet", "--tag", "oikos", "--host", "oikos", "/stage", mounts=("-v", f"{stage}:/stage:ro"))
    restic("forget", "--quiet", "--tag", "oikos", "--host", "oikos", "--keep-daily", "14", "--keep-weekly", "8", "--keep-monthly", "12", "--prune")
    shell("rm -rf /stage/*", *mounts)
    snapshot = json.loads(restic("snapshots", "--tag", "oikos", "--latest", "1", "--json", capture_output=True, text=True).stdout)[-1]["id"]
    write(root / "vault/receipts/backup.json", {"snapshot": snapshot, "taken": now(), "state": "UNVERIFIED"})
    print(f"snapshot {snapshot[:8]}: UNVERIFIED until `oikosctl dr-drill`")


def write(file, content):
    file.parent.mkdir(parents=True, exist_ok=True)
    new = file.with_name(file.name + ".new")
    new.write_text(json.dumps(content, indent=1) + "\n")
    new.replace(file)


def check_files(work):
    """Every file has the digest it had, none is missing and none was added."""
    shell("cd /restore/stage/vault; sha256sum -c /restore/stage/MANIFEST.sha256 >/tmp/out 2>&1 || { grep -v ': OK$' /tmp/out | head -5 >&2; exit 1; };"
          "test \"$(find . -type f | wc -l)\" = \"$(wc -l < /restore/stage/MANIFEST.sha256)\"", "-v", f"{work}:/restore:ro")


def check_postgres(work, tag):
    images = compose.images()
    name = f"oikos-dr-{tag}-postgres"
    docker("run", "-d", "--rm", "--name", name, "--network", "none", "--memory", "768m", "--cgroup-parent", "oikos-workers.slice", "--oom-score-adj", "500",
           "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_USER=modulo", "-v", f"{work}/stage/vault/dumps:/dumps:ro", images["POSTGRES_IMAGE"],
           stdout=subprocess.DEVNULL)
    docker("exec", name, "bash", "-ec", "for i in {1..240}; do pg_isready -q -h 127.0.0.1 -U modulo && exit; sleep 0.25; done; exit 1")
    script = "psql -q -U modulo -d postgres -c 'CREATE ROLE authelia'; " + "; ".join(
        f"createdb -U modulo {d}; pg_restore -U modulo -d {d} --exit-on-error /dumps/{d}.dump" for d in DATABASES)
    script += "; pg_amcheck -U modulo --all --install-missing --heapallindexed --no-strict-names"
    script += "; test \"$(psql -XAt -U modulo -d modulodb -c \"SELECT count(*) FROM pg_stat_user_tables\")\" -gt 0"
    docker("exec", name, "bash", "-ec", script)


def check_embedded(work):
    """SQLite and DuckDB files with their own checks; Metron compares its tables with their receipts."""
    script = ROOT / "infrastructure/60-observability-dr/dr-verify/check_data.py"
    vault = work / "stage" / "vault"
    images = compose.images()
    docker("run", "--rm", "--network", "none", "--user", "0", "--memory", "1g", "-v", f"{vault}:/restore", "-v", f"{script}:/check.py:ro",
           "--entrypoint", "python", images["NOESIS_IMAGE"], "/check.py")
    if shell("ls -A /restore/metron 2>/dev/null | head -1", "-v", f"{vault}:/restore:ro", capture_output=True).stdout.strip():
        docker("run", "--rm", "--network", "none", "--user", "0", "--memory", "1g", "-e", "METRON_ROOT=/state", "-v", f"{vault}/metron:/state",
               images["METRON_IMAGE"], "metron", "doctor")


def check_secrets(work, tag):
    """The restored keys can be opened, and are those in use."""
    copy = secrets.sealed_file().with_name(f".drill-{tag}.sops.json")
    try:
        text = shell("cat /restore/stage/vault/pki/secrets.sops.json", "-v", f"{work}:/restore:ro", capture_output=True, text=True).stdout
        copy.write_text(text)
        content = json.loads(secrets.sops("decrypt", "--input-type", "json", "--output-type", "json", str(copy)))
    finally:
        copy.unlink(missing_ok=True)
    live = (compose.paths()[1] / "secrets" / "restic-password").read_text()
    if content["keys"]["RESTIC_PASSWORD"] != live:
        raise Refused("the restored secrets are not those in use")
    return content


def check_break_glass(content, tag):
    """A door with the restored CA opens for the drill's certificate and for nobody else."""
    images, network = compose.images(), f"oikos-dr-{tag}"
    docker("network", "create", "--internal", network, stdout=subprocess.DEVNULL)
    ca = content["break_glass"]["ca.crt"]
    config = ("{\n admin off\n}\nhttps://door.oikos:8444 {\n tls internal {\n  client_auth {\n   mode require_and_verify\n   trust_pool file /ca.crt\n  }\n }\n"
              " respond \"open for {http.request.tls.client.subject}\"\n}\n")
    docker("run", "-d", "--rm", "--name", f"oikos-dr-{tag}-door", "--network", network, "--network-alias", "door.oikos", "--memory", "96m", "-e", f"CA={ca}", "-e", f"CONFIG={config}",
           images["CADDY_IMAGE"], "sh", "-c", 'printf %s "$CA" > /ca.crt; printf %s "$CONFIG" > /Caddyfile; exec caddy run --config /Caddyfile --adapter caddyfile',
           stdout=subprocess.DEVNULL)
    script = r"""
cd /tmp; umask 077; printf %s "$CRT" > c.crt; printf %s "$KEY" > c.key
ask() { curl -sk --max-time 5 "$@" https://door.oikos:8444/ || true; }
i=0; until [ -n "$(ask --cert c.crt --key c.key)" ]; do i=$((i+1)); [ $i -lt 60 ] || { echo "the certificate does not open the door" >&2; exit 1; }; sleep 0.25; done
test "$(ask --cert c.crt --key c.key)" = "open for CN=oikos-drill"
test -z "$(ask)" || { echo "open without a certificate" >&2; exit 1; }
step certificate create intruder f.crt f.key --profile self-signed --subtle --no-password --insecure >/dev/null 2>&1
test -z "$(ask --cert f.crt --key f.key)" || { echo "open for a foreign certificate" >&2; exit 1; }
"""
    docker("run", "--rm", "--network", network, "--tmpfs", "/tmp:mode=1777", "-e", "CRT", "-e", "KEY", "--entrypoint", "sh", images["STEP_CA_IMAGE"], "-ec", script,
           env={**os.environ, "CRT": content["break_glass"]["drill.crt"], "KEY": content["break_glass"]["drill.key"]})


def alert(receipt):
    """To Alertmanager, whose alerts Modulo shows in the reviewer inbox."""
    url = os.environ.get("OIKOS_ALERTMANAGER_URL")
    if not url:
        return
    failed = next((f"{k}: {v}" for k, v in receipt["checks"].items() if v != "ok"), "unknown")
    body = [{"labels": {"alertname": "RestoreDrillFailed", "severity": "critical", "profile": receipt["profile"]},
             "annotations": {"summary": f"The restore drill failed at {failed}"}}]
    request = urllib.request.Request(url.rstrip("/") + "/api/v2/alerts", json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(request, timeout=10).close()
    except OSError as error:
        print(f"the alert was not delivered: {error}")


def run(args):
    name = choose(args)
    root, live = compose.paths()
    tag = uuid.uuid4().hex[:8]
    work = root / "scratch" / f"dr_verify_{tag}"
    checks, state = {}, {}
    snapshot = json.loads(restic("snapshots", "--tag", "oikos", "--latest", "1", "--json", capture_output=True, text=True).stdout)
    if not snapshot:
        raise Refused("there is no backup")
    snapshot, started, clock = snapshot[-1]["id"], now(), time.monotonic()

    def keys():
        state["content"] = check_secrets(work, tag)

    steps = (("restore", lambda: restic("restore", snapshot, "--quiet", "--target", "/restore", mounts=("-v", f"{work}:/restore"))),
             ("files", lambda: check_files(work)), ("postgres", lambda: check_postgres(work, tag)), ("embedded", lambda: check_embedded(work)),
             ("secrets", keys), ("break_glass", lambda: check_break_glass(state["content"], tag)))
    try:
        for step, action in steps:
            try:
                action()
                checks[step] = "ok"
            except (Refused, subprocess.CalledProcessError) as error:
                checks[step] = "failed" if isinstance(error, subprocess.CalledProcessError) else f"failed: {error}"
                break  # what comes later would test damaged data
            finally:
                print(f"{checks.get(step, 'failed'):7} {step}", flush=True)
        rto = round(time.monotonic() - clock, 1)
    finally:
        for suffix in ("postgres", "door"):
            docker("rm", "-fv", f"oikos-dr-{tag}-{suffix}", check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        docker("network", "rm", f"oikos-dr-{tag}", check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shell(f"rm -rf /scratch/{work.name}", "-v", f"{root}/scratch:/scratch")
    receipt = {"format": "oikos.dr-receipt.v1", "profile": name, "snapshot": snapshot, "started": started, "finished": now(), "rto_seconds": rto,
               "verified": len(checks) == len(steps) and set(checks.values()) == {"ok"}, "checks": checks}
    envelope = signed.sign(json.dumps(receipt, sort_keys=True, separators=(",", ":")), live / "secrets" / "receipts" / "key.pem")
    file = root / "vault" / "receipts" / f"dr-{started.replace(':', '')}-{tag}.json"
    write(file, envelope)
    write(root / "vault/receipts/backup.json", {"snapshot": snapshot, "drilled": receipt["finished"], "state": "VERIFIED" if receipt["verified"] else "FAILED"})
    print(f"{'verified' if receipt['verified'] else 'FAILED'}: snapshot {snapshot[:8]} in {rto} s; receipt {file}")
    if not receipt["verified"]:
        alert(receipt)
        return 1
    return 0


def register(commands):
    commands.add_parser("backup", help="dump, copy and send the vault to the restic repository").set_defaults(run=backup)
    commands.add_parser("dr-drill", help="restore the newest backup beside the live system and check it").set_defaults(run=run)
