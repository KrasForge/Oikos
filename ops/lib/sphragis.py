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
import sys
import tempfile

from .profile import ROOT, Refused

TRUSTED_KEYS_SCHEMA = "oikos.trusted-keys.v1"
MEDIA_REPORT_SCHEMA = "oikos.sphragis-media-verification.v1"
ROTATION_REPORT_SCHEMA = "oikos.trust-rotation.v1"
ROTATION_SCOPES = ("ca", "age", "receipt-keys")
VALID_STATUSES = ("active", "retired", "revoked")
MANIFEST_NAMES = ("MANIFEST.sha256", "SHA256SUMS")
CERT_BLOCK_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
AGE_PUBLIC_RE = re.compile(r"^#\s*public key:\s*(age1[0-9a-z]+)\s*$", re.M)
AGE_RECIPIENT_RE = re.compile(r"^age1[0-9a-z]+$")
AGE_RECIPIENT_TOKEN_RE = re.compile(r"\bage1[0-9a-z]+\b")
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


def validate_ed25519_public_key(public_key_pem):
    """Verify PEM is a valid Ed25519 public key and return its canonical SHA-256 SPKI key_id."""
    if not isinstance(public_key_pem, str) or "PUBLIC KEY" not in public_key_pem:
        raise Refused("invalid Ed25519 public key: missing PEM PUBLIC KEY header")
    raw = public_key_pem.encode()
    text_proc = subprocess.run(
        ["openssl", "pkey", "-pubin", "-text", "-noout"],
        input=raw,
        capture_output=True,
    )
    if text_proc.returncode != 0:
        raise Refused("invalid Ed25519 public key: openssl rejected PEM")
    decoded = text_proc.stdout.decode(errors="replace")
    if "ed25519" not in decoded.lower():
        raise Refused("unsupported public key algorithm: expected Ed25519 public key")
    return pem_key_id(public_key_pem)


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


def _write_trusted_keys_atomic(path, doc):
    target = pathlib.Path(path)
    payload = json.dumps(doc, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".trusted_keys.", suffix=".tmp", dir=str(target.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    load_trusted_keys(target)


def rotate_receipt_keys(
    trusted_keys_path,
    *,
    new_public_key_file,
    new_key_id=None,
    retire_key_id=None,
    retired_valid_until=None,
    dry_run=False,
    write=None,
):
    """Append-only rollover on trusted_keys.json: appends new active Ed25519 key and optionally retires one."""
    if not trusted_keys_path:
        raise Refused("--trusted-keys is required for --scope receipt-keys")
    if not new_public_key_file:
        raise Refused("--new-public-key-file is required for --scope receipt-keys")
    if retired_valid_until and not retire_key_id:
        raise Refused("--retired-valid-until requires --retire-key-id")

    ring_path = pathlib.Path(trusted_keys_path)
    existing_ring = load_trusted_keys(ring_path)
    raw_doc = json.loads(ring_path.read_text())

    new_key_path = pathlib.Path(new_public_key_file)
    try:
        new_pem = new_key_path.read_text()
    except OSError as error:
        raise Refused(f"cannot read --new-public-key-file {new_key_path}: {error}") from error
    computed_new_id = validate_ed25519_public_key(new_pem)
    if new_key_id and new_key_id != computed_new_id:
        raise Refused(
            f"--new-key-id mismatch: declared {new_key_id[:12]} != actual {computed_new_id[:12]}"
        )
    if computed_new_id in existing_ring:
        raise Refused(f"duplicate key_id in trusted_keys.json: {computed_new_id[:12]}")

    retired_cutoff = None
    if retire_key_id:
        if not retired_valid_until:
            raise Refused("--retire-key-id requires --retired-valid-until (explicit ISO-8601 UTC timestamp)")
        retired_cutoff = format_utc(parse_utc(retired_valid_until))
        if retire_key_id == computed_new_id:
            raise Refused("--retire-key-id cannot match the newly added key_id")
        target_entry = existing_ring.get(retire_key_id)
        if target_entry is None:
            raise Refused(f"--retire-key-id not found in trusted_keys.json: {retire_key_id[:12]}")
        if target_entry["status"] == "revoked":
            raise Refused(f"cannot retire already revoked key: {retire_key_id[:12]}")

    # Rebuild ring in append-only order: historical public keys are NEVER deleted.
    updated_entries = []
    seen_ids = []
    for raw in raw_doc["keys"]:
        pem = raw.get("public_key_pem") or raw.get("public_key") or raw.get("pem")
        if not pem and raw.get("public_key_file"):
            pem = (ring_path.parent / raw["public_key_file"]).resolve().read_text()
        kid = pem_key_id(pem)
        entry = existing_ring[kid]
        seen_ids.append(kid)
        if retire_key_id and kid == retire_key_id:
            updated_entries.append({
                "key_id": kid,
                "public_key_pem": entry["public_key_pem"],
                "status": "retired",
                "retired_valid_until": retired_cutoff,
            })
        else:
            updated_entries.append({
                "key_id": kid,
                "public_key_pem": entry["public_key_pem"],
                "status": entry["status"],
                "retired_valid_until": entry["retired_valid_until"],
            })

    updated_entries.append({
        "key_id": computed_new_id,
        "public_key_pem": new_pem,
        "status": "active",
        "retired_valid_until": None,
    })

    updated_doc = {"schema": TRUSTED_KEYS_SCHEMA, "keys": updated_entries}
    verified_ring = load_trusted_keys(updated_doc)
    if not set(existing_ring).issubset(verified_ring) or len(verified_ring) != len(existing_ring) + 1:
        raise Refused("append-only invariant violated while updating trusted_keys.json")

    should_write = (not dry_run) if write is None else bool(write)
    if should_write:
        _write_trusted_keys_atomic(ring_path, updated_doc)

    summary = {
        "ok": True,
        "trusted_keys": str(ring_path),
        "append_only": True,
        "previous_count": len(existing_ring),
        "new_count": len(verified_ring),
        "added_key_id": computed_new_id,
        "retired_key_id": retire_key_id,
        "retired_valid_until": retired_cutoff,
        "written": should_write,
        "errors": [],
    }
    return updated_doc, summary


def _parse_x509_block(block, label):
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-startdate", "-enddate", "-subject", "-fingerprint", "-sha256"],
        input=(block + "\n").encode(),
        capture_output=True,
    )
    if proc.returncode != 0:
        raise Refused(f"{label}: invalid X.509 certificate")
    info = {}
    for line in proc.stdout.decode(errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip()
    try:
        not_before = _parse_openssl_date(info["notBefore"])
        not_after = _parse_openssl_date(info["notAfter"])
        fp = info["sha256 Fingerprint"].replace(":", "").lower()
    except (KeyError, ValueError, TypeError) as error:
        raise Refused(f"{label}: cannot parse certificate metadata") from error
    return {
        "label": label,
        "subject": info.get("subject", ""),
        "fingerprint_sha256": fp,
        "not_before": format_utc(not_before),
        "not_after": format_utc(not_after),
        "not_before_dt": not_before,
        "not_after_dt": not_after,
    }


def _read_single_cert(cert_path, flag_name):
    path = pathlib.Path(cert_path)
    try:
        text = path.read_text(errors="replace")
    except OSError as error:
        raise Refused(f"cannot read {flag_name} at {path}: {error}") from error
    blocks = CERT_BLOCK_RE.findall(text)
    if len(blocks) != 1:
        raise Refused(f"{flag_name} ({path}) must contain exactly 1 PEM certificate (found {len(blocks)})")
    return _parse_x509_block(blocks[0], str(path))


def check_ca_rollover(ca_bundle_path, *, old_ca_path=None, new_ca_path=None, min_days=90, now=None):
    """Validate zero-downtime dual-CA overlap bundle and expiry horizons."""
    if not ca_bundle_path:
        raise Refused("--ca-bundle is required for --scope ca")
    if min_days < 0:
        raise Refused("--min-days must be non-negative")
    checked_now = parse_utc(now) if now is not None else utc_now()
    bundle_path = pathlib.Path(ca_bundle_path)
    try:
        text = bundle_path.read_text(errors="replace")
    except OSError as error:
        raise Refused(f"cannot read --ca-bundle {bundle_path}: {error}") from error

    blocks = CERT_BLOCK_RE.findall(text)
    errors = []
    certs = []
    seen_fps = {}
    for idx, block in enumerate(blocks):
        try:
            parsed = _parse_x509_block(block, f"{bundle_path.name}[{idx}]")
        except Refused as error:
            errors.append(str(error))
            continue
        remaining_days = (parsed["not_after_dt"] - checked_now).total_seconds() / 86400.0
        entry = {
            "index": idx,
            "subject": parsed["subject"],
            "fingerprint_sha256": parsed["fingerprint_sha256"],
            "not_before": parsed["not_before"],
            "not_after": parsed["not_after"],
            "days_remaining": round(remaining_days, 1),
        }
        certs.append(entry)
        if parsed["fingerprint_sha256"] in seen_fps:
            errors.append(f"{bundle_path.name}[{idx}]: duplicate certificate in overlap bundle")
        else:
            seen_fps[parsed["fingerprint_sha256"]] = entry
        if checked_now < parsed["not_before_dt"]:
            errors.append(f"{bundle_path.name}[{idx}]: certificate is not yet valid (notBefore={entry['not_before']})")
        elif remaining_days <= 0:
            errors.append(f"{bundle_path.name}[{idx}]: certificate expired ({entry['not_after']})")

    if len(seen_fps) < 2:
        errors.append(
            f"zero-downtime CA rollover requires at least 2 distinct CA certificates in bundle (found {len(seen_fps)})"
        )

    old_fp = None
    new_fp = None
    if old_ca_path:
        old_cert = _read_single_cert(old_ca_path, "--old-ca")
        old_fp = old_cert["fingerprint_sha256"]
        if old_fp not in seen_fps:
            errors.append(f"old CA certificate ({old_fp[:12]}) is missing from overlap bundle")
    if new_ca_path:
        new_cert = _read_single_cert(new_ca_path, "--new-ca")
        new_fp = new_cert["fingerprint_sha256"]
        if new_fp not in seen_fps:
            errors.append(f"new CA certificate ({new_fp[:12]}) is missing from overlap bundle")
        if old_fp and new_fp == old_fp:
            errors.append("old CA and new CA are identical; rollover requires a distinct new CA certificate")
        if new_fp in seen_fps and seen_fps[new_fp]["days_remaining"] < min_days:
            errors.append(
                f"new CA certificate expires in {seen_fps[new_fp]['days_remaining']} days (< {min_days} days minimum)"
            )
    elif seen_fps:
        candidate_certs = [c for fp, c in seen_fps.items() if fp != old_fp]
        if not candidate_certs or max(c["days_remaining"] for c in candidate_certs) < min_days:
            best = max((c["days_remaining"] for c in candidate_certs), default=0.0)
            errors.append(f"no rollover target CA certificate meets {min_days}-day horizon (max {best} days)")

    return {
        "ok": not errors,
        "bundle": str(bundle_path),
        "certificate_count": len(certs),
        "unique_certificates": len(seen_fps),
        "min_days": min_days,
        "old_ca_present": (old_fp in seen_fps) if old_fp else None,
        "new_ca_present": (new_fp in seen_fps) if new_fp else None,
        "certificates": certs,
        "errors": errors,
    }


def _extract_sops_age_recipients(sops_path):
    """Extract age1... recipients from a SOPS JSON file or .sops.yaml config strictly read-only."""
    try:
        text = sops_path.read_text(errors="replace")
    except OSError as error:
        raise Refused(f"cannot read --sops-file {sops_path}: {error}") from error

    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as error:
            raise Refused(f"invalid JSON in --sops-file {sops_path}: {error}") from error
        if "ENC[AES256_GCM" not in text:
            raise Refused(f"{sops_path} does not contain SOPS-encrypted ciphertext (ENC[AES256_GCM)")
        age_entries = (data.get("sops") or {}).get("age")
        if not isinstance(age_entries, list) or not age_entries:
            raise Refused(f"{sops_path} is missing sops.age recipient metadata")
        found = []
        for entry in age_entries:
            recipient = entry.get("recipient") if isinstance(entry, dict) else None
            if isinstance(recipient, str) and AGE_RECIPIENT_RE.fullmatch(recipient.strip()):
                found.append(recipient.strip())
        return sorted(set(found))

    if "creation_rules:" in text or "\nsops:" in text or stripped.startswith("sops:"):
        found = sorted(set(AGE_RECIPIENT_TOKEN_RE.findall(text)))
        if not found:
            raise Refused(f"{sops_path} has no age1... recipients")
        return found

    raise Refused(f"unrecognized SOPS file format: {sops_path}")


def check_age_rollover(*, sops_file=None, recipients=(), retire_recipients=()):
    """Strictly read-only verification of SOPS/age recipient rollover state."""
    expected = list(recipients or ())
    retired = list(retire_recipients or ())
    for label, values in (("--recipient", expected), ("--retire-recipient", retired)):
        for value in values:
            if not isinstance(value, str) or AGE_SECRET_RE.search(value) or not AGE_RECIPIENT_RE.fullmatch(value):
                raise Refused(f"{label} must be a public age key (age1...); secret keys stay offline")
    overlap = sorted(set(expected) & set(retired))
    if overlap:
        raise Refused(f"recipient cannot be both active and retired: {overlap[0]}")
    if not sops_file and not expected:
        raise Refused("--scope age requires --sops-file and/or --recipient")

    errors = []
    found = []
    sops_path = pathlib.Path(sops_file) if sops_file else None
    if sops_path is not None:
        found = _extract_sops_age_recipients(sops_path)
        found_set = set(found)
        for recipient in expected:
            if recipient not in found_set:
                errors.append(f"expected age recipient missing from {sops_path.name}: {recipient}")
        for recipient in retired:
            if recipient in found_set:
                errors.append(f"retired age recipient still present in {sops_path.name}: {recipient}")
        if not found:
            errors.append(f"no age recipients found in {sops_path.name}")

    return {
        "ok": not errors,
        "sops_file": str(sops_path) if sops_path else None,
        "read_only": True,
        "found_recipients": found,
        "expected_recipients": expected,
        "retired_recipients": retired,
        "errors": errors,
    }


def verify_proofs(root=None):
    """Run proofs/prove.py Z3 edge + Cilium network policy verification."""
    repo_root = pathlib.Path(root) if root is not None else ROOT
    script = repo_root / "proofs" / "prove.py"
    if not script.is_file():
        return {"ok": False, "returncode": 1, "script": str(script), "proven": 0, "failed": [], "errors": [f"proofs script not found: {script}"]}
    proc = subprocess.run(
        [sys.executable, str(script), "--root", str(repo_root)],
        capture_output=True,
        text=True,
    )
    proven = []
    failed = []
    for line in proc.stdout.splitlines():
        if line.startswith("proven  "):
            proven.append(line[len("proven  "):].strip())
        elif line.startswith("FAILED  "):
            failed.append(line[len("FAILED  "):].strip())
    errors = []
    if proc.returncode != 0:
        if failed:
            errors.extend(f"proof failed: {item}" for item in failed)
        else:
            detail = (proc.stderr or proc.stdout).strip().splitlines()
            errors.append(detail[-1] if detail else f"prove.py exited with status {proc.returncode}")
    return {
        "ok": proc.returncode == 0 and not failed,
        "returncode": proc.returncode,
        "script": str(script),
        "proven": len(proven),
        "failed": failed,
        "errors": errors,
    }


def rotate_trust(
    *,
    scope,
    trusted_keys=None,
    new_key_id=None,
    new_public_key_file=None,
    retire_key_id=None,
    retired_valid_until=None,
    ca_bundle=None,
    old_ca=None,
    new_ca=None,
    sops_file=None,
    recipients=(),
    retire_recipients=(),
    media=None,
    min_days=90,
    verify_proofs_flag=False,
    proofs_root=None,
    dry_run=False,
    now=None,
):
    """Orchestrate guided CA / age / trusted_keys.json rollover and emit oikos.trust-rotation.v1 receipt."""
    if scope not in ROTATION_SCOPES:
        raise Refused(f"unsupported rotation scope '{scope}' (expected one of {', '.join(ROTATION_SCOPES)})")
    checked_now = parse_utc(now) if now is not None else utc_now()
    checks = {}
    errors = []
    pending_ring_write = None

    if scope == "receipt-keys":
        updated_doc, ring_check = rotate_receipt_keys(
            trusted_keys,
            new_public_key_file=new_public_key_file,
            new_key_id=new_key_id,
            retire_key_id=retire_key_id,
            retired_valid_until=retired_valid_until,
            dry_run=dry_run,
            write=False,
        )
        checks["receipt_keys"] = ring_check
        pending_ring_write = (pathlib.Path(trusted_keys), updated_doc)
    elif scope == "ca":
        ca_check = check_ca_rollover(
            ca_bundle,
            old_ca_path=old_ca,
            new_ca_path=new_ca,
            min_days=min_days,
            now=checked_now,
        )
        checks["ca_bundle"] = ca_check
        errors.extend(ca_check["errors"])
    elif scope == "age":
        age_check = check_age_rollover(
            sops_file=sops_file,
            recipients=recipients,
            retire_recipients=retire_recipients,
        )
        checks["age_recipients"] = age_check
        errors.extend(age_check["errors"])

    media_report = None
    if media is not None:
        media_report = verify_media(media, min_days=min_days, now=checked_now)
        if not media_report["verified"]:
            for name, sub in media_report["checks"].items():
                if not sub["ok"]:
                    errors.extend(sub.get("errors") or [f"media check failed: {name}"])

    proof_report = None
    if verify_proofs_flag:
        proof_report = verify_proofs(root=proofs_root)
        if not proof_report["ok"]:
            errors.extend(proof_report["errors"])

    ok = (
        all(check["ok"] for check in checks.values())
        and (media_report is None or media_report["verified"])
        and (proof_report is None or proof_report["ok"])
    )

    if pending_ring_write is not None and ok and not dry_run:
        ring_path, updated_doc = pending_ring_write
        _write_trusted_keys_atomic(ring_path, updated_doc)
        checks["receipt_keys"]["written"] = True

    return {
        "schema": ROTATION_REPORT_SCHEMA,
        "scope": scope,
        "dry_run": bool(dry_run),
        "rotated_at": format_utc(checked_now),
        "ok": ok,
        "checks": checks,
        "media_verification": media_report,
        "proof_verification": proof_report,
        "errors": errors,
    }


def _rotate_trust_cmd(args):
    receipt = rotate_trust(
        scope=args.scope,
        trusted_keys=args.trusted_keys,
        new_key_id=args.new_key_id,
        new_public_key_file=args.new_public_key_file,
        retire_key_id=args.retire_key_id,
        retired_valid_until=args.retired_valid_until,
        ca_bundle=args.ca_bundle,
        old_ca=args.old_ca,
        new_ca=args.new_ca,
        sops_file=args.sops_file,
        recipients=args.recipient or (),
        retire_recipients=args.retire_recipient or (),
        media=args.media,
        min_days=args.min_days,
        verify_proofs_flag=args.verify_proofs,
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        for name, check in receipt["checks"].items():
            print(f"{'ok' if check['ok'] else 'failed':7} {name}")
            for err in check.get("errors", []):
                print(f"        FAIL {err}")
        if receipt["media_verification"] is not None:
            mv = receipt["media_verification"]
            print(f"{'ok' if mv['verified'] else 'failed':7} media_verification ({mv['path']})")
        if receipt["proof_verification"] is not None:
            pv = receipt["proof_verification"]
            print(f"{'ok' if pv['ok'] else 'failed':7} proof_verification (proven={pv['proven']})")
        mode = "DRY-RUN " if receipt["dry_run"] else ""
        print(f"rotate-trust ({receipt['scope']}): {mode}{'OK' if receipt['ok'] else 'FAILED'}")
    return 0 if receipt["ok"] else 1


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

    rt = commands.add_parser(
        "rotate-trust",
        help="guided CA, SOPS/age, and trusted_keys.json rollover with optional verify-media and Z3 proofs",
    )
    rt.add_argument("--scope", required=True, choices=ROTATION_SCOPES, help="trust boundary to rotate or verify")
    rt.add_argument("--trusted-keys", metavar="PATH", help="path to trusted_keys.json (for --scope receipt-keys)")
    rt.add_argument("--new-key-id", metavar="ID", help="expected SHA-256 SPKI key_id of the new Ed25519 public key")
    rt.add_argument("--new-public-key-file", metavar="FILE", help="PEM file of the new Ed25519 public key")
    rt.add_argument("--retire-key-id", metavar="ID", help="existing key_id to transition to status=retired")
    rt.add_argument("--retired-valid-until", metavar="ISO", help="explicit ISO-8601 UTC cutoff for retired key")
    rt.add_argument("--ca-bundle", metavar="PATH", help="dual-CA overlap bundle PEM file (for --scope ca)")
    rt.add_argument("--old-ca", metavar="PATH", help="optional old CA PEM cert to verify presence in bundle")
    rt.add_argument("--new-ca", metavar="PATH", help="optional new CA PEM cert to verify presence and horizon")
    rt.add_argument("--sops-file", metavar="PATH", help="SOPS JSON or .sops.yaml file to verify age recipients (read-only)")
    rt.add_argument("--recipient", action="append", metavar="AGE_PUB", help="expected active age1... recipient (repeatable)")
    rt.add_argument("--retire-recipient", action="append", metavar="AGE_PUB", help="retired age1... recipient that must be absent (repeatable)")
    rt.add_argument("--media", metavar="PATH", help="offline trust media directory for strictly read-only verify-media gate")
    rt.add_argument("--min-days", type=int, default=90, help="minimum remaining X.509 validity days (default: 90)")
    rt.add_argument("--verify-proofs", action="store_true", help="run proofs/prove.py Z3 policy verification gate")
    rt.add_argument("--dry-run", action="store_true", help="validate and emit receipt without modifying files on disk")
    rt.add_argument("--json", action="store_true", help="emit structured oikos.trust-rotation.v1 JSON audit receipt")
    rt.set_defaults(run=_rotate_trust_cmd)
