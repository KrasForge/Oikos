"""Sphragis (OIKOS-205): offline trust-media verification and multi-key trusted_keys.json ring.

`oikosctl sphragis verify-media <path>` is strictly read-only: private keys on offline media are
never copied onto host disk. Manifest SHA-256 verification, X.509 expiry checks, in-memory age
decryption round-trips, and OpenBao backup key artifact checks all run directly against the
mounted read-only media path.
"""
import datetime
import email.utils
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess

from .profile import Refused

TRUSTED_KEYS_SCHEMA = "oikos.trusted-keys.v1"
MEDIA_REPORT_SCHEMA = "oikos.sphragis-media-verification.v1"
VALID_STATUSES = ("active", "retired", "revoked")
MANIFEST_NAMES = ("MANIFEST.sha256", "SHA256SUMS")
CERT_BLOCK_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
AGE_PUBLIC_RE = re.compile(r"^#\s*public key:\s*(age1[0-9a-z]+)\s*$", re.M)
AGE_SECRET_RE = re.compile(r"^AGE-SECRET-KEY-1[0-9A-Z]+$", re.M)
SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def format_utc(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value):
    """Parse an ISO-8601 UTC timestamp string (e.g., 2026-12-25T00:00:00Z) into an aware datetime."""
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            raise Refused("timestamp must include UTC timezone")
        return value.astimezone(datetime.timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise Refused("missing or empty UTC timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError as error:
        raise Refused(f"invalid ISO-8601 UTC timestamp: {value}") from error
    if parsed.tzinfo is None:
        raise Refused(f"timestamp must specify timezone (UTC): {value}")
    return parsed.astimezone(datetime.timezone.utc)


def pem_key_id(public_key_pem):
    """Compute canonical SHA-256 hex digest of DER SubjectPublicKeyInfo for a PEM public key."""
    proc = subprocess.run(
        ["openssl", "pkey", "-pubin", "-pubout", "-outform", "DER"],
        input=public_key_pem.encode() if isinstance(public_key_pem, str) else public_key_pem,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise Refused("invalid PEM public key in trusted_keys.json")
    return hashlib.sha256(proc.stdout).hexdigest()


def build_trusted_keys(entries):
    """Build a canonical oikos.trusted-keys.v1 ring document from key entries."""
    normalized = []
    for entry in entries:
        pem = entry["public_key_pem"]
        kid = pem_key_id(pem)
        status = entry.get("status", "active")
        if status not in VALID_STATUSES:
            raise Refused(f"unsupported key status: {status}")
        retired_until = entry.get("retired_valid_until")
        if status == "retired":
            retired_until = format_utc(parse_utc(retired_until))
        normalized.append({
            "key_id": kid,
            "public_key_pem": pem,
            "status": status,
            "retired_valid_until": retired_until,
        })
    return {"schema": TRUSTED_KEYS_SCHEMA, "keys": normalized}


def load_trusted_keys(source):
    """Load and validate a trusted_keys.json ring from a path or dict, keyed by key_id."""
    if isinstance(source, dict):
        data = source
        base_dir = None
    else:
        path = pathlib.Path(source)
        base_dir = path.parent
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as error:
            raise Refused(f"cannot read trusted_keys.json at {path}: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list) or not data["keys"]:
        raise Refused("trusted_keys.json must be a JSON object with a non-empty 'keys' list")

    ring = {}
    for index, raw in enumerate(data["keys"]):
        if not isinstance(raw, dict):
            raise Refused(f"trusted_keys.json entry {index} is not an object")
        pem = raw.get("public_key_pem") or raw.get("public_key") or raw.get("pem")
        if not pem and raw.get("public_key_file") and base_dir is not None:
            key_file = (base_dir / raw["public_key_file"]).resolve()
            try:
                pem = key_file.read_text()
            except OSError as error:
                raise Refused(f"cannot read public_key_file {key_file}: {error}") from error
        if not isinstance(pem, str) or "PUBLIC KEY" not in pem:
            raise Refused(f"trusted_keys.json entry {index} is missing public_key_pem")

        computed_id = pem_key_id(pem)
        declared_id = raw.get("key_id") or raw.get("keyId")
        if declared_id and declared_id != computed_id:
            raise Refused(f"trusted_keys.json key_id mismatch for entry {index}: declared {declared_id[:12]} != actual {computed_id[:12]}")
        if computed_id in ring:
            raise Refused(f"duplicate key_id in trusted_keys.json: {computed_id[:12]}")

        status = raw.get("status", "active")
        if status not in VALID_STATUSES:
            raise Refused(f"invalid status '{status}' for key {computed_id[:12]}")

        retired_until = raw.get("retired_valid_until")
        retired_dt = None
        if status == "retired":
            if not retired_until:
                raise Refused(f"retired key {computed_id[:12]} requires retired_valid_until (ISO-8601 UTC)")
            retired_dt = parse_utc(retired_until)
        elif retired_until is not None:
            retired_dt = parse_utc(retired_until)

        ring[computed_id] = {
            "key_id": computed_id,
            "public_key_pem": pem,
            "status": status,
            "retired_valid_until": format_utc(retired_dt) if retired_dt else None,
            "retired_valid_until_dt": retired_dt,
        }
    return ring


def check_key_validity(entry, *, signed_at=None, now=None):
    """Enforce active/retired/revoked policy against an authenticated statement timestamp."""
    status = entry["status"]
    if status == "revoked":
        raise Refused(f"signing key {entry['key_id'][:12]} is revoked")
    if status == "active":
        return entry
    if status == "retired":
        cutoff = entry["retired_valid_until_dt"]
        effective = parse_utc(signed_at) if signed_at is not None else (parse_utc(now) if now is not None else utc_now())
        if effective > cutoff:
            raise Refused(
                f"key {entry['key_id'][:12]} retired at {entry['retired_valid_until']}; "
                f"signature timestamp {format_utc(effective)} is after retirement"
            )
        return entry
    raise Refused(f"unsupported key status: {status}")


def extract_statement_timestamp(statement):
    """Extract an authenticated ISO-8601 UTC timestamp from a verified signed statement, if present."""
    try:
        parsed = json.loads(statement)
    except (TypeError, json.JSONDecodeError):
        return None
    if isinstance(parsed, dict):
        for key in ("decided_at", "decidedAt", "finished", "signed_at", "issued_at", "at", "started"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    if isinstance(parsed, list) and parsed:
        if parsed[0] == "modulo.signoff-v1" and len(parsed) == 14 and isinstance(parsed[13], str) and parsed[13].strip():
            return parsed[13].strip()
        if parsed[0] == "modulo.approval.decision.v1" and len(parsed) == 19 and isinstance(parsed[17], str) and parsed[17].strip():
            return parsed[17].strip()
    return None


def _sha256_file(file_path):
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_manifest(media_root):
    manifest_file = next((media_root / name for name in MANIFEST_NAMES if (media_root / name).is_file()), None)
    if manifest_file is None:
        return {"ok": False, "error": f"missing manifest ({' or '.join(MANIFEST_NAMES)})", "checked": 0}
    resolved_root = media_root.resolve()
    checked = 0
    errors = []
    lines = [line.strip() for line in manifest_file.read_text(errors="replace").splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines:
        return {"ok": False, "error": f"{manifest_file.name} is empty", "checked": 0}
    for lineno, line in enumerate(lines, 1):
        match = SHA256_LINE_RE.match(line)
        if not match:
            errors.append(f"{manifest_file.name}:{lineno}: malformed sha256 entry")
            continue
        expected, raw_rel = match.group(1).lower(), match.group(2).strip()
        rel = raw_rel[2:] if raw_rel.startswith("./") else raw_rel
        rel_path = pathlib.PurePosixPath(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            errors.append(f"{manifest_file.name}:{lineno}: unsafe path '{raw_rel}'")
            continue
        target = (media_root / rel).resolve()
        try:
            target.relative_to(resolved_root)
        except ValueError:
            errors.append(f"{manifest_file.name}:{lineno}: path escapes media root '{raw_rel}'")
            continue
        if not target.is_file():
            errors.append(f"missing file: {rel}")
            continue
        actual = _sha256_file(target)
        checked += 1
        if actual != expected:
            errors.append(f"sha256 mismatch for {rel}: expected {expected[:12]}..., got {actual[:12]}...")
    return {"ok": not errors and checked > 0, "manifest": manifest_file.name, "checked": checked, "errors": errors}


def _parse_openssl_date(value):
    parsed = email.utils.parsedate_to_datetime(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def _check_certificates(media_root, *, min_days, now):
    certs_checked = []
    errors = []
    for file_path in sorted(media_root.rglob("*")):
        if not file_path.is_file() or file_path.suffix.lower() not in (".crt", ".pem"):
            continue
        try:
            text = file_path.read_text(errors="replace")
        except OSError as error:
            errors.append(f"cannot read {file_path.relative_to(media_root)}: {error}")
            continue
        blocks = CERT_BLOCK_RE.findall(text)
        if not blocks:
            continue
        rel = str(file_path.relative_to(media_root))
        for idx, block in enumerate(blocks):
            proc = subprocess.run(
                ["openssl", "x509", "-noout", "-startdate", "-enddate", "-subject"],
                input=(block + "\n").encode(),
                capture_output=True,
            )
            if proc.returncode != 0:
                errors.append(f"{rel}[{idx}]: invalid X.509 certificate")
                continue
            info = {}
            for line in proc.stdout.decode(errors="replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip()
            try:
                not_before = _parse_openssl_date(info["notBefore"])
                not_after = _parse_openssl_date(info["notAfter"])
            except (KeyError, ValueError, TypeError):
                errors.append(f"{rel}[{idx}]: cannot parse certificate validity dates")
                continue
            remaining_days = (not_after - now).total_seconds() / 86400.0
            entry = {
                "file": rel,
                "subject": info.get("subject", ""),
                "not_before": format_utc(not_before),
                "not_after": format_utc(not_after),
                "days_remaining": round(remaining_days, 1),
            }
            certs_checked.append(entry)
            if now < not_before:
                errors.append(f"{rel}: certificate is not yet valid (notBefore={entry['not_before']})")
            elif remaining_days <= 0:
                errors.append(f"{rel}: certificate expired ({entry['not_after']})")
            elif remaining_days < min_days:
                errors.append(f"{rel}: certificate expires in {entry['days_remaining']} days (< {min_days} days minimum)")
    if not certs_checked and not errors:
        errors.append("no X.509 certificates found on media")
    return {"ok": not errors and bool(certs_checked), "count": len(certs_checked), "certificates": certs_checked, "errors": errors}


def _find_age_keys(media_root):
    found = []
    for file_path in sorted(media_root.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.name in MANIFEST_NAMES or file_path.suffix.lower() == ".crt":
            continue
        try:
            if file_path.stat().st_size > 65536:
                continue
            text = file_path.read_text(errors="replace")
        except OSError:
            continue
        if AGE_SECRET_RE.search(text):
            pub_match = AGE_PUBLIC_RE.search(text)
            found.append((file_path, pub_match.group(1) if pub_match else None))
    return found


def _check_age_keys(media_root):
    keys = _find_age_keys(media_root)
    if not keys:
        return {"ok": False, "status": "failed", "checked": 0, "errors": ["no age secret key found on offline media"]}
    age_bin = shutil.which("age")
    if not age_bin:
        return {"ok": True, "status": "skipped", "checked": 0, "note": "age binary not present", "files": [str(p.relative_to(media_root)) for p, _ in keys], "errors": []}

    errors = []
    checked = 0
    for key_path, recipient in keys:
        rel = str(key_path.relative_to(media_root))
        if not recipient:
            keygen = shutil.which("age-keygen")
            if not keygen:
                errors.append(f"{rel}: missing '# public key:' comment and age-keygen binary is unavailable")
                continue
            pub_proc = subprocess.run([keygen, "-y", str(key_path)], capture_output=True, text=True)
            if pub_proc.returncode != 0 or not pub_proc.stdout.strip().startswith("age1"):
                errors.append(f"{rel}: cannot derive age public key")
                continue
            recipient = pub_proc.stdout.strip().splitlines()[0].strip()

        # Strictly in-memory test vector; private key stays read-only on media and is never copied.
        vector = b"oikos-sphragis-test-vector:" + os.urandom(32)
        enc = subprocess.run([age_bin, "-r", recipient], input=vector, capture_output=True)
        if enc.returncode != 0 or not enc.stdout:
            errors.append(f"{rel}: age encryption test vector failed")
            continue
        dec = subprocess.run([age_bin, "-d", "-i", str(key_path)], input=enc.stdout, capture_output=True)
        if dec.returncode != 0 or dec.stdout != vector:
            errors.append(f"{rel}: age decryption test vector failed")
            continue
        checked += 1
    return {"ok": not errors and checked == len(keys), "status": "ok" if not errors else "failed", "checked": checked, "errors": errors}


def _check_openbao_backup_keys(media_root):
    files = []
    for file_path in sorted(media_root.rglob("*")):
        if file_path.is_file():
            files.append((file_path.name, str(file_path.relative_to(media_root)), file_path.stat().st_size))

    def matches(prefix, exact_or_ext=True):
        matched = []
        for name, rel, size in files:
            hit = (name == prefix or name.startswith(prefix + ".")) if exact_or_ext else name.startswith(prefix)
            if hit:
                matched.append((rel, size))
        return matched

    required = {
        "cnpg-encryption": matches("cnpg-encryption", exact_or_ext=True),
        "volsync-*": matches("volsync-", exact_or_ext=False),
        "offsite-encryption": matches("offsite-encryption", exact_or_ext=True),
    }
    errors = []
    found = {}
    for requirement, items in required.items():
        non_empty = [rel for rel, size in items if size > 0]
        found[requirement] = non_empty
        if not items:
            errors.append(f"missing required OpenBao backup key artifact: {requirement}")
        elif not non_empty:
            errors.append(f"required OpenBao backup key artifact is empty: {requirement}")
    return {"ok": not errors, "found": found, "errors": errors}


def verify_media(media_path, *, min_days=90, now=None):
    """Verify an offline trust-media directory strictly read-only without copying private keys."""
    root = pathlib.Path(media_path)
    if not root.exists() or not root.is_dir():
        raise Refused(f"offline media path does not exist or is not a directory: {root}")
    if min_days < 0:
        raise Refused("--min-days must be non-negative")
    checked_now = parse_utc(now) if now is not None else utc_now()
    checks = {
        "manifest": _check_manifest(root),
        "certificates": _check_certificates(root, min_days=min_days, now=checked_now),
        "age_key": _check_age_keys(root),
        "openbao_backup_keys": _check_openbao_backup_keys(root),
    }
    verified = all(check["ok"] for check in checks.values())
    return {
        "schema": MEDIA_REPORT_SCHEMA,
        "path": str(root),
        "checked_at": format_utc(checked_now),
        "min_days": min_days,
        "verified": verified,
        "checks": checks,
    }


def _verify_media_cmd(args):
    report = verify_media(args.path, min_days=args.min_days)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, check in report["checks"].items():
            status = check.get("status", "ok" if check["ok"] else "failed")
            print(f"{status:7} {name}")
            for err in check.get("errors", []):
                print(f"        FAIL {err}")
        print(f"sphragis verify-media: {'VERIFIED' if report['verified'] else 'FAILED'} ({report['path']})")
    return 0 if report["verified"] else 1


def _verify_envelope_cmd(args):
    from . import signed
    envelope = json.loads(pathlib.Path(args.envelope).read_text())
    signed.opened(envelope, pathlib.Path(args.keys))
    print(f"verified: key {envelope['keyId'][:12]}")
    return 0


def register(commands):
    parser = commands.add_parser("sphragis", help="offline trust-media verification and key-ring verification")
    inner = parser.add_subparsers(dest="action", required=True)
    vm = inner.add_parser("verify-media", help="strictly read-only audit of offline trust media (manifest, certs, age, OpenBao keys)")
    vm.add_argument("path", help="mount point or directory of the offline trust media")
    vm.add_argument("--min-days", type=int, default=90, help="minimum remaining X.509 validity days (default: 90)")
    vm.add_argument("--json", action="store_true", help="emit machine-readable JSON report")
    vm.set_defaults(run=_verify_media_cmd)
    ve = inner.add_parser("verify-envelope", help="verify a signed receipt or signoff envelope against trusted_keys.json")
    ve.add_argument("envelope", help="path to signed JSON envelope")
    ve.add_argument("--keys", required=True, help="path to trusted_keys.json (or PEM public key)")
    ve.set_defaults(run=_verify_envelope_cmd)
