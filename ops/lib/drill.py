"""Backups, and the drill that proves them. A backup is UNVERIFIED until a drill restored it."""
import datetime
import hashlib
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.request
import uuid

from . import compose, secrets, signed
from .profile import ROOT, Refused, choose

DATABASES = ("modulodb", "authelia")
WRITERS = ("praxis", "noesis", "metron", "chora", "morphe")
# Not in a backup: PostgreSQL's own files (its dumps/WAL are), and what the drill itself writes.
SKIPPED = ("postgres", "postgres-wal", "receipts")


def docker(*arguments, **options):
    options.setdefault("check", True)
    return subprocess.run(["docker", *arguments], **options)


def shell(script, *arguments, image="ALPINE_IMAGE", **options):
    return docker("run", "--rm", "--network", "none", *arguments, "--entrypoint", "sh", compose.images()[image], "-ec", script, **options)


OFFSITE_REQUIRED_DENY_ACTIONS = frozenset({
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
    "s3:BypassGovernanceRetention",
})


def assert_append_only_iam_policy(policy):
    """Validate that an off-site S3 IAM policy is strictly append-only (denies DeleteObjectVersion)."""
    if not isinstance(policy, dict) or not isinstance(policy.get("Statement"), list):
        raise Refused("off-site IAM policy must be a JSON object with a Statement list")
    denied = set()
    for stmt in policy["Statement"]:
        effect = stmt.get("Effect")
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if effect == "Allow":
            for act in actions:
                if act in ("*", "s3:*") or act in OFFSITE_REQUIRED_DENY_ACTIONS:
                    raise Refused(f"off-site IAM policy must not allow destructive action: {act}")
        elif effect == "Deny":
            denied.update(actions)
    missing = sorted(OFFSITE_REQUIRED_DENY_ACTIONS - denied)
    if missing:
        raise Refused(f"off-site IAM policy missing explicit Deny for: {', '.join(missing)}")
    return True


def _restic_target(offsite=False):
    if offsite:
        repository = os.environ.get("OIKOS_OFFSITE_REPO", "").strip()
        if not repository:
            raise Refused("set OIKOS_OFFSITE_REPO: off-site restic repository (e.g. s3:https://... or /path)")
        pw_env = os.environ.get("OIKOS_OFFSITE_PASSWORD_FILE", "").strip()
        if pw_env:
            password = pathlib.Path(pw_env)
            if not password.is_file():
                raise Refused(f"OIKOS_OFFSITE_PASSWORD_FILE does not exist: {password}")
        else:
            password = compose.paths()[1] / "secrets" / "restic-password"
        return repository, password
    repository = os.environ.get("OIKOS_BACKUP_REPOSITORY", "").strip()
    if not repository:
        raise Refused("set OIKOS_BACKUP_REPOSITORY: a directory on another disk, or what restic takes, for example s3:https://...")
    return repository, compose.paths()[1] / "secrets" / "restic-password"


def restic(*arguments, mounts=(), offsite=False, **options):
    repository, password = _restic_target(offsite=offsite)
    local = repository.startswith("/")
    where = ["--network", "none", "-v", f"{repository}:/repository"] if local else []
    env_flags = []
    for name in os.environ:
        if name.startswith(("AWS_", "B2_", "AZURE_", "RESTIC_REST_")):
            env_flags.extend(("-e", name))
    if offsite:
        # Allow distinct OIKOS_OFFSITE_AWS_* credentials to override AWS_* for the off-site target.
        for name, value in os.environ.items():
            if name.startswith("OIKOS_OFFSITE_AWS_"):
                mapped = name[len("OIKOS_OFFSITE_"):]
                env_flags.extend(("-e", f"{mapped}={value}"))
    return docker("run", "--rm", *where, *env_flags, "-e", f"RESTIC_REPOSITORY={'/repository' if local else repository}", "-e", "RESTIC_PASSWORD_FILE=/password",
                  "-v", f"{password}:/password:ro", *mounts, compose.images()["RESTIC_IMAGE"], "--no-cache", *arguments, **options)


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_filesystem(directory):
    """Detect underlying filesystem type (e.g., zfs, btrfs, ext4, xfs)."""
    try:
        out = subprocess.run(["stat", "-f", "-c", "%T", str(directory)], check=True, capture_output=True, text=True).stdout.strip().lower()
        return out
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _copy_vault_reflink(name, mounts, skip):
    # Every engine stands still while its files are copied, so a database and its log belong together. On
    # Btrfs, XFS and ZFS the copy shares the blocks and takes a moment.
    running = compose.call(name, "ps", "--services", "--status", "running", stdout=subprocess.PIPE, text=True).stdout.split()
    still = [s for s in WRITERS if s in running]
    try:
        if still:
            compose.call(name, "pause", *still)
        shell(f"cd /vault; find . -mindepth 1 -maxdepth 1 {skip} -exec cp -a --reflink=auto {{}} /stage/vault/ \\;", *mounts)
    finally:
        if still:
            compose.call(name, "unpause", *still)


def snapshot_vault(name, root, stage, snapshot_mode="auto"):
    """Stage vault data via native ZFS/Btrfs snapshot when available, falling back to pause + reflink copy."""
    vault = root / "vault"
    skip = " ".join(f"! -name {s}" for s in SKIPPED)
    mounts = ("-v", f"{vault}:/vault:ro", "-v", f"{stage}:/stage")
    fs = detect_filesystem(vault)
    mode = snapshot_mode
    if mode == "auto":
        if fs == "zfs" and shutil.which("zfs"):
            mode = "zfs"
        elif fs == "btrfs" and shutil.which("btrfs"):
            mode = "btrfs"
        else:
            mode = "reflink"

    if mode == "zfs":
        if not shutil.which("zfs"):
            raise Refused("zfs command not found for --snapshot-mode zfs")
        dataset = subprocess.run(["zfs", "list", "-H", "-o", "name", str(vault)], check=True, capture_output=True, text=True).stdout.strip()
        snap_name = f"oikos-backup-{uuid.uuid4().hex[:8]}"
        full_snap = f"{dataset}@{snap_name}"
        subprocess.run(["zfs", "snapshot", full_snap], check=True)
        try:
            snap_dir = vault / ".zfs" / "snapshot" / snap_name
            shell(f"cd /snap; find . -mindepth 1 -maxdepth 1 {skip} -exec cp -a --reflink=auto {{}} /stage/vault/ \\;",
                  "-v", f"{snap_dir}:/snap:ro", "-v", f"{stage}:/stage")
        finally:
            subprocess.run(["zfs", "destroy", full_snap], check=False)
        return "zfs"

    if mode == "btrfs":
        if not shutil.which("btrfs"):
            raise Refused("btrfs command not found for --snapshot-mode btrfs")
        snap_dir = stage / f".btrfs-snap-{uuid.uuid4().hex[:8]}"
        subprocess.run(["btrfs", "subvolume", "snapshot", "-r", str(vault), str(snap_dir)], check=True)
        try:
            shell(f"cd /snap; find . -mindepth 1 -maxdepth 1 {skip} -exec cp -a --reflink=auto {{}} /stage/vault/ \\;",
                  "-v", f"{snap_dir}:/snap:ro", "-v", f"{stage}:/stage")
        finally:
            subprocess.run(["btrfs", "subvolume", "delete", str(snap_dir)], check=False)
        return "btrfs"

    _copy_vault_reflink(name, mounts, skip)
    return "reflink"


def _archive_postgres_wal(name, root, stage):
    """Force a WAL switch and capture a physical pg_basebackup + archived WAL segments into stage/vault/pg_wal."""
    shell("mkdir -p /stage/vault/pg_wal/archive", "-v", f"{stage}:/stage")
    compose.call(name, "exec", "-T", "postgres", "psql", "-U", "modulo", "-d", "modulodb", "-Atqc", "SELECT pg_switch_wal()", stdout=subprocess.DEVNULL)
    base = compose.call(name, "exec", "-T", "postgres", "pg_basebackup", "-U", "modulo", "-Ft", "-z", "-D", "-", stdout=subprocess.PIPE).stdout
    docker("run", "--rm", "-i", "--network", "none", "-v", f"{stage}:/stage", compose.images()["ALPINE_IMAGE"], "sh", "-c",
           "cat > /stage/vault/pg_wal/base.tar.gz", input=base)
    wal_dir = root / "vault" / "postgres-wal"
    if wal_dir.exists():
        shell("cp -a /wal/. /stage/vault/pg_wal/archive/ 2>/dev/null || true",
              "-v", f"{wal_dir}:/wal:ro", "-v", f"{stage}:/stage")


def replicate_offsite(stage):
    """Append-only restic replication to OIKOS_OFFSITE_REPO (never prunes/deletes; Object Lock safe)."""
    if restic("cat", "config", offsite=True, check=False, capture_output=True).returncode:
        restic("init", offsite=True, stdout=subprocess.DEVNULL)
    restic("backup", "--quiet", "--tag", "oikos", "--tag", "offsite", "--host", "oikos", "/stage",
           mounts=("-v", f"{stage}:/stage:ro"), offsite=True)
    snaps = json.loads(restic("snapshots", "--tag", "oikos", "--latest", "1", "--json", offsite=True, capture_output=True, text=True).stdout)
    if not snaps:
        raise Refused("off-site replication completed without creating a snapshot")
    return snaps[-1]["id"]


def backup(args):
    name = choose(args)
    root, _ = compose.paths()
    stage = root / "scratch" / "backup"
    mounts = ("-v", f"{root}/vault:/vault:ro", "-v", f"{stage}:/stage")
    pg_wal = getattr(args, "pg_wal", False) or os.environ.get("OIKOS_BACKUP_PG_WAL", "").lower() == "true"
    offsite = getattr(args, "offsite", False) or os.environ.get("OIKOS_BACKUP_OFFSITE", "").lower() == "true"
    snapshot_mode = getattr(args, "snapshot_mode", None) or os.environ.get("OIKOS_BACKUP_SNAPSHOT_MODE", "auto")
    if offsite:
        # Fail fast before staging if off-site repository/password configuration is missing.
        _restic_target(offsite=True)
    shell("rm -rf /stage/* && mkdir -p /stage/vault/dumps", *mounts)
    for database in DATABASES:
        dump = compose.call(name, "exec", "-T", "postgres", "pg_dump", "-U", "modulo", "-Fc", database, stdout=subprocess.PIPE).stdout
        docker("run", "--rm", "-i", "--network", "none", "-v", f"{stage}:/stage", compose.images()["ALPINE_IMAGE"], "sh", "-c",
               f"cat > /stage/vault/dumps/{database}.dump", input=dump)
    if pg_wal:
        _archive_postgres_wal(name, root, stage)
    used_mode = snapshot_vault(name, root, stage, snapshot_mode=snapshot_mode)
    shell("cd /stage/vault; find . -type f | sort | tr '\\n' '\\0' | xargs -0 sha256sum > /stage/MANIFEST.sha256", *mounts)
    if restic("cat", "config", check=False, capture_output=True).returncode:
        restic("init", stdout=subprocess.DEVNULL)
    restic("backup", "--quiet", "--tag", "oikos", "--host", "oikos", "/stage", mounts=("-v", f"{stage}:/stage:ro"))
    restic("forget", "--quiet", "--tag", "oikos", "--host", "oikos", "--keep-daily", "14", "--keep-weekly", "8", "--keep-monthly", "12", "--prune")
    offsite_snapshot = replicate_offsite(stage) if offsite else None
    shell("rm -rf /stage/*", *mounts)
    snapshot = json.loads(restic("snapshots", "--tag", "oikos", "--latest", "1", "--json", capture_output=True, text=True).stdout)[-1]["id"]
    record = {"snapshot": snapshot, "taken": now(), "state": "UNVERIFIED", "snapshot_mode": used_mode, "pg_wal": pg_wal, "offsite": offsite}
    if offsite_snapshot:
        record["offsite_snapshot"] = offsite_snapshot
    write(root / "vault/receipts/backup.json", record)
    extra = f", offsite={offsite_snapshot[:8]}" if offsite_snapshot else ""
    print(f"snapshot {snapshot[:8]}: UNVERIFIED until `oikosctl dr-drill` (mode={used_mode}, pg_wal={pg_wal}{extra})")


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


def _modulo_context():
    ca = os.environ.get("OIKOS_MODULO_CA_FILE")
    if not ca:
        return None
    ctx = ssl.create_default_context(cafile=ca)
    cert = os.environ.get("OIKOS_MODULO_CLIENT_CERT_FILE")
    key = os.environ.get("OIKOS_MODULO_CLIENT_KEY_FILE")
    if cert and key:
        ctx.load_cert_chain(cert, key)
    return ctx


def _modulo_headers():
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("OIKOS_MODULO_API_KEY")
    if api_key:
        headers["X-API-Key"] = api_key
    token = os.environ.get("OIKOS_MODULO_BEARER_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def post_receipt_to_modulo(envelope, receipt=None):
    """Post a signed ReceiptEnvelope (receipt.v1.json) to Modulo. Graceful no-op if OIKOS_MODULO_URL is unset."""
    url = os.environ.get("OIKOS_MODULO_URL", "").strip()
    if not url:
        return None
    path = os.environ.get("OIKOS_MODULO_RECEIPT_PATH", "/api/dossiers").strip() or "/api/dossiers"
    target = url.rstrip("/") + "/" + path.lstrip("/")
    payload = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    request = urllib.request.Request(target, payload, _modulo_headers(), method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10, context=_modulo_context()) as response:
            response.read()
        return True
    except (OSError, urllib.error.URLError) as error:
        print(f"the receipt was not delivered to Modulo: {error}")
        return False


def post_alert_to_modulo(receipt, envelope=None):
    """Raise a blocking Modulo Inbox operational_alert card on restore-drill corruption or failure."""
    url = os.environ.get("OIKOS_MODULO_URL", "").strip()
    if not url:
        return None
    path = os.environ.get("OIKOS_MODULO_ALERT_PATH", "/api/inbox/cards").strip() or "/api/inbox/cards"
    target = url.rstrip("/") + "/" + path.lstrip("/")
    failed = next((f"{k}: {v}" for k, v in receipt["checks"].items() if v != "ok"), "unknown")
    canonical = json.dumps(envelope or receipt, sort_keys=True, separators=(",", ":")).encode()
    card = {
        "source": os.environ.get("OIKOS_MODULO_ALERT_SOURCE", "alertmanager"),
        "externalId": f"dr-drill:{receipt['profile']}:{receipt['snapshot'][:12]}",
        "kind": "operational_alert",
        "title": f"Restore drill failed ({receipt['profile']})",
        "summary": f"The restore drill failed at {failed} for snapshot {receipt['snapshot'][:12]}",
        "artifactRef": f"receipt://oikos/dr-drill/{receipt['snapshot'][:12]}",
        "artifactSha256": hashlib.sha256(canonical).hexdigest(),
        "payload": {
            "blocking": True,
            "severity": "critical",
            "alertname": "RestoreDrillFailed",
            "profile": receipt["profile"],
            "snapshot": receipt["snapshot"],
            "failed_check": failed,
            "checks": receipt["checks"],
            "receipt_envelope": envelope,
        },
    }
    request = urllib.request.Request(target, json.dumps(card).encode(), _modulo_headers(), method="PUT")
    try:
        with urllib.request.urlopen(request, timeout=10, context=_modulo_context()) as response:
            response.read()
        return True
    except (OSError, urllib.error.URLError) as error:
        print(f"the Modulo inbox alert was not delivered: {error}")
        return False


def alert(receipt, envelope=None):
    """Notify Alertmanager and (when configured) raise a blocking Modulo Inbox card."""
    post_alert_to_modulo(receipt, envelope)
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
    offsite = bool(getattr(args, "offsite", False))
    source = "offsite" if offsite else "primary"
    root, live = compose.paths()
    tag = uuid.uuid4().hex[:8]
    work = root / "scratch" / f"dr_verify_{tag}"
    checks, state = {}, {}
    snapshot = json.loads(restic("snapshots", "--tag", "oikos", "--latest", "1", "--json", offsite=offsite, capture_output=True, text=True).stdout)
    if not snapshot:
        raise Refused("there is no off-site backup" if offsite else "there is no backup")
    snapshot, started, clock = snapshot[-1]["id"], now(), time.monotonic()

    def keys():
        state["content"] = check_secrets(work, tag)

    steps = (("restore", lambda: restic("restore", snapshot, "--quiet", "--target", "/restore", mounts=("-v", f"{work}:/restore"), offsite=offsite)),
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
    receipt = {"schema": "receipt.v1.json", "envelope_type": "ReceiptEnvelope", "format": "oikos.dr-receipt.v1",
               "subject": "oikos.dr-drill", "source": source, "profile": name, "snapshot": snapshot, "started": started, "finished": now(),
               "rto_seconds": rto, "verified": len(checks) == len(steps) and set(checks.values()) == {"ok"}, "checks": checks}
    envelope = signed.sign_receipt_envelope(receipt, live / "secrets" / "receipts" / "key.pem")
    file = root / "vault" / "receipts" / f"dr-{started.replace(':', '')}-{tag}.json"
    write(file, envelope)
    write(root / "vault/receipts/backup.json", {"snapshot": snapshot, "source": source, "drilled": receipt["finished"], "state": "VERIFIED" if receipt["verified"] else "FAILED"})
    posted = post_receipt_to_modulo(envelope, receipt)
    suffix = " (posted to Modulo)" if posted else ""
    print(f"{'verified' if receipt['verified'] else 'FAILED'} ({source}): snapshot {snapshot[:8]} in {rto} s; receipt {file}{suffix}")
    if not receipt["verified"]:
        alert(receipt, envelope)
        return 1
    return 0


def register(commands):
    b = commands.add_parser("backup", help="dump, copy and send the vault to the restic repository")
    b.add_argument("--pg-wal", action="store_true", help="include PostgreSQL WAL switch, pg_basebackup and archived WAL segments")
    b.add_argument("--offsite", action="store_true", help="also replicate append-only snapshot to OIKOS_OFFSITE_REPO")
    b.add_argument("--snapshot-mode", choices=("auto", "reflink", "zfs", "btrfs"), default=None,
                   help="vault snapshot method (default: auto-detect ZFS/Btrfs, else pause + reflink)")
    b.set_defaults(run=backup)
    d = commands.add_parser("dr-drill", help="restore the newest backup beside the live system and check it")
    d.add_argument("--offsite", action="store_true", help="restore directly from OIKOS_OFFSITE_REPO instead of primary repository")
    d.set_defaults(run=run)
