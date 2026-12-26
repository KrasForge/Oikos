"""ADR-0023 Seam 2 & Wave 4 (MODULO-208): Oikos Per-Enclave Ephemeral Dataset Shredder.

Provisions per-enclave ephemeral encryption descriptors (`fscrypt` / `zfs` / `luks` metadata
with `0600` key files) for `engagement_airgap` and `pdk_nda_airgap` enclaves, and executes
`/enclave-purge`:
1. Verifies a signed Modulo purge order (`HMAC-SHA256` or OpenSSL `Ed25519` via `ops/lib/signed.py`)
   fail-closed BEFORE touching any key or data file.
2. Performs O(1) cryptographic key overwrite-before-unlink destruction (`0x00`, `0xFF`, random,
   zero + `ftruncate(0)` + `fsync`) before unlinking the key file.
3. Overwrites & unlinks all enclave dataset files, optional DuckDB/Parquet partitions, and
   vacuum markers.
4. Verifies zero surviving key bytes and zero surviving data bytes.
5. Emits a co-signed canonical zero-plaintext `oikos.enclave_purge_certificate-v1`.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import re
from typing import Any

from . import signed
from .profile import Refused

ENCLAVE_DESCRIPTOR_SCHEMA = "aristoteles.oikos.enclave_encryption_descriptor-v1"
PURGE_ORDER_SCHEMA = "aristoteles.modulo.enclave_purge_order-v1"
PURGE_CERTIFICATE_SCHEMA = "oikos.enclave_purge_certificate-v1"

SUPPORTED_ENCLAVE_TIERS: frozenset[str] = frozenset({
    "engagement_airgap",
    "pdk_nda_airgap",
})
SUPPORTED_KEY_BACKENDS: frozenset[str] = frozenset({
    "fscrypt",
    "zfs",
    "luks",
})

KEY_FILE_MODE = 0o600
ENCLAVE_DIR_MODE = 0o700
DEFAULT_KEY_BYTES = 32
DEFAULT_OVERWRITE_PASSES = 3

_ENCLAVE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")


class EnclaveShredderError(ValueError):
    """Fail-closed error raised when enclave provisioning, purge auth, or shredding fails."""


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_enclave_identity(enclave_id: str, custody_tier: str) -> None:
    if not isinstance(enclave_id, str) or not _ENCLAVE_ID_RE.fullmatch(enclave_id):
        raise EnclaveShredderError(
            f"invalid enclave_id {enclave_id!r}; expected safe identifier matching {_ENCLAVE_ID_RE.pattern}"
        )
    if custody_tier not in SUPPORTED_ENCLAVE_TIERS:
        raise EnclaveShredderError(
            f"unsupported custody_tier {custody_tier!r}; expected one of {sorted(SUPPORTED_ENCLAVE_TIERS)}"
        )


def _write_0600_bytes(target: pathlib.Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, KEY_FILE_MODE)
    try:
        os.fchmod(fd, KEY_FILE_MODE)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        if target.exists():
            os.chmod(target, KEY_FILE_MODE)
        raise
    os.chmod(target, KEY_FILE_MODE)


def _is_ed25519_key_path(key: Any) -> bool:
    if isinstance(key, pathlib.Path):
        return True
    if isinstance(key, str):
        p = pathlib.Path(key)
        return p.is_file() or key.endswith((".pem", ".pub", ".json"))
    return False


def _hmac_key_id(secret: bytes) -> str:
    return hashlib.sha256(b"oikos:enclave-hmac-key-id:" + secret).hexdigest()


def _sign_statement(statement: str, signing_key: pathlib.Path | str | bytes) -> dict[str, Any]:
    """Sign a canonical JSON statement via OpenSSL Ed25519 (PEM path) or stdlib HMAC-SHA256."""
    if isinstance(signing_key, bytes):
        if len(signing_key) < 16:
            raise EnclaveShredderError("HMAC signing key must be at least 16 bytes")
        mac = hmac.new(signing_key, statement.encode("utf-8"), hashlib.sha256).digest()
        return {
            "formatVersion": 1,
            "algorithm": "HMAC-SHA256",
            "keyId": _hmac_key_id(signing_key),
            "statement": statement,
            "signature": base64.b64encode(mac).decode("ascii"),
        }
    if _is_ed25519_key_path(signing_key):
        return signed.sign(statement, signing_key)
    raise EnclaveShredderError("signing_key must be bytes (>=16B for HMAC-SHA256) or an Ed25519 PEM key path")


def _verify_envelope(envelope: dict[str, Any], verify_key: pathlib.Path | str | bytes) -> str:
    """Verify a signed envelope fail-closed and return its canonical statement string."""
    if not isinstance(envelope, dict):
        raise EnclaveShredderError("signed envelope must be a mapping")
    algo = envelope.get("algorithm")
    if algo == "HMAC-SHA256":
        if not isinstance(verify_key, bytes) or len(verify_key) < 16:
            raise EnclaveShredderError("HMAC-SHA256 envelope requires bytes verify_key (>=16B)")
        if envelope.get("formatVersion") != 1:
            raise EnclaveShredderError("unsupported envelope formatVersion")
        statement = envelope.get("statement")
        sig_b64 = envelope.get("signature")
        kid = envelope.get("keyId")
        if not isinstance(statement, str) or not isinstance(sig_b64, str) or not isinstance(kid, str):
            raise EnclaveShredderError("malformed HMAC-SHA256 envelope")
        if not hmac.compare_digest(kid, _hmac_key_id(verify_key)):
            raise EnclaveShredderError("signed with unexpected HMAC keyId")
        try:
            provided = base64.b64decode(sig_b64, validate=True)
        except ValueError as exc:
            raise EnclaveShredderError("invalid base64 signature") from exc
        expected = hmac.new(verify_key, statement.encode("utf-8"), hashlib.sha256).digest()
        if not hmac.compare_digest(provided, expected):
            raise EnclaveShredderError("HMAC-SHA256 signature verification failed")
        return statement

    if algo == "Ed25519":
        if not _is_ed25519_key_path(verify_key):
            raise EnclaveShredderError("Ed25519 envelope requires an Ed25519 public key PEM or key ring path")
        try:
            return signed.opened(envelope, verify_key)
        except Refused as exc:
            raise EnclaveShredderError(f"Ed25519 signature verification failed: {exc}") from exc

    raise EnclaveShredderError(f"unsupported signature algorithm: {algo!r}")


def provision_enclave_encryption(
    enclave_id: str,
    custody_tier: str,
    enclave_dir: pathlib.Path | str,
    key_file: pathlib.Path | str,
    *,
    backend: str = "fscrypt",
    key_bytes: int = DEFAULT_KEY_BYTES,
    write_descriptor: bool = True,
) -> dict[str, Any]:
    """Provision an ephemeral per-enclave `0600` key file and zero-plaintext descriptor."""
    _validate_enclave_identity(enclave_id, custody_tier)
    if backend not in SUPPORTED_KEY_BACKENDS:
        raise EnclaveShredderError(
            f"unsupported encryption backend {backend!r}; expected one of {sorted(SUPPORTED_KEY_BACKENDS)}"
        )
    if not isinstance(key_bytes, int) or isinstance(key_bytes, bool) or key_bytes < 32:
        raise EnclaveShredderError(f"key_bytes must be an integer >= 32, got {key_bytes!r}")

    edir = pathlib.Path(enclave_dir)
    kfile = pathlib.Path(key_file)
    edir.mkdir(parents=True, exist_ok=True)
    os.chmod(edir, ENCLAVE_DIR_MODE)

    raw_key = os.urandom(key_bytes)
    _write_0600_bytes(kfile, raw_key)
    key_sha256 = hashlib.sha256(raw_key).hexdigest()
    del raw_key

    descriptor: dict[str, Any] = {
        "schema": ENCLAVE_DESCRIPTOR_SCHEMA,
        "enclave_id": enclave_id,
        "custody_tier": custody_tier,
        "backend": backend,
        "key_size_bytes": key_bytes,
        "key_sha256": f"sha256:{key_sha256}",
        "key_file_mode": "0600",
        "enclave_dir_mode": "0700",
        "crypto_erase_complexity": "O(1)",
        "postgres_rls_drop_required": True,
        "duckdb_partition_vacuum_required": True,
        "created_at": _utc_now_iso(),
    }
    if write_descriptor:
        desc_path = edir / "enclave_encryption_descriptor.json"
        _write_0600_bytes(desc_path, (json.dumps(descriptor, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return descriptor


def create_signed_purge_order(
    enclave_id: str,
    custody_tier: str,
    *,
    order_id: str,
    principal: str,
    modulo_signing_key: pathlib.Path | str | bytes,
    reason: str = "engagement_closed",
    pg_rls_dropped: bool = True,
    duckdb_partitions_dropped: bool = True,
) -> dict[str, Any]:
    """Create a signed Modulo `/enclave-purge` authorization order."""
    _validate_enclave_identity(enclave_id, custody_tier)
    if not isinstance(order_id, str) or not order_id.strip():
        raise EnclaveShredderError("order_id must be a non-empty string")
    if not isinstance(principal, str) or not principal.strip():
        raise EnclaveShredderError("principal must be a non-empty string")

    payload = {
        "schema": PURGE_ORDER_SCHEMA,
        "order_id": order_id.strip(),
        "enclave_id": enclave_id,
        "custody_tier": custody_tier,
        "principal": principal.strip(),
        "reason": str(reason),
        "pg_rls_dropped": bool(pg_rls_dropped),
        "duckdb_partitions_dropped": bool(duckdb_partitions_dropped),
        "issued_at": _utc_now_iso(),
    }
    statement = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    envelope = _sign_statement(statement, modulo_signing_key)
    envelope["order_id"] = payload["order_id"]
    return envelope


def verify_signed_purge_order(
    signed_order: dict[str, Any],
    modulo_verify_key: pathlib.Path | str | bytes,
    *,
    expected_enclave_id: str,
    expected_custody_tier: str,
) -> dict[str, Any]:
    """Verify a signed Modulo purge order fail-closed against enclave identity and custody tier."""
    statement = _verify_envelope(signed_order, modulo_verify_key)
    try:
        order = json.loads(statement)
    except json.JSONDecodeError as exc:
        raise EnclaveShredderError("signed purge order statement is not valid JSON") from exc

    if not isinstance(order, dict) or order.get("schema") != PURGE_ORDER_SCHEMA:
        raise EnclaveShredderError(f"unexpected purge order schema: {order.get('schema') if isinstance(order, dict) else None!r}")
    if order.get("enclave_id") != expected_enclave_id:
        raise EnclaveShredderError(
            f"purge order enclave_id mismatch: {order.get('enclave_id')!r} != {expected_enclave_id!r}"
        )
    if order.get("custody_tier") != expected_custody_tier:
        raise EnclaveShredderError(
            f"purge order custody_tier mismatch: {order.get('custody_tier')!r} != {expected_custody_tier!r}"
        )
    if not order.get("order_id") or not order.get("principal"):
        raise EnclaveShredderError("purge order missing order_id or principal")
    return order


def _overwrite_and_unlink_file(path: pathlib.Path, *, passes: int = DEFAULT_OVERWRITE_PASSES) -> tuple[str, int]:
    """Cryptographically overwrite a regular file in-place before unlinking it.

    Returns `(original_sha256, original_size_bytes)`.
    """
    if path.is_symlink():
        raise EnclaveShredderError(f"refusing to shred symlink: {path.name}")
    if not path.is_file():
        raise EnclaveShredderError(f"target file does not exist or is not a regular file: {path.name}")

    original_bytes = path.read_bytes()
    orig_sha256 = hashlib.sha256(original_bytes).hexdigest()
    size = len(original_bytes)
    del original_bytes

    fd = os.open(path, os.O_RDWR)
    try:
        if size > 0:
            patterns = [b"\x00" * size, b"\xff" * size]
            extra_random = max(1, passes - 2)
            for idx in range(extra_random):
                patterns.append(os.urandom(size))
                _ = idx
            patterns.append(b"\x00" * size)
            for buf in patterns:
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, buf)
                os.fsync(fd)
        os.ftruncate(fd, 0)
        os.fsync(fd)
    finally:
        os.close(fd)

    path.unlink()
    return orig_sha256, size


def _shred_directory_tree(root: pathlib.Path, *, passes: int = 1) -> int:
    """Overwrite-before-unlink all files under `root`, then remove directories bottom-up."""
    if not root.exists():
        return 0
    if root.is_symlink():
        raise EnclaveShredderError(f"refusing to shred symlink directory: {root.name}")
    unlinked = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        current = pathlib.Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            if fpath.is_symlink():
                fpath.unlink()
            else:
                _overwrite_and_unlink_file(fpath, passes=passes)
            unlinked += 1
        for dname in sorted(dirnames):
            dpath = current / dname
            if dpath.is_symlink():
                dpath.unlink()
            elif dpath.exists():
                dpath.rmdir()
    if root.exists():
        root.rmdir()
    return unlinked


def execute_oikos_enclave_purge(
    enclave_id: str,
    custody_tier: str,
    enclave_dir: pathlib.Path | str,
    key_file: pathlib.Path | str,
    *,
    signed_order: dict[str, Any],
    modulo_verify_key: pathlib.Path | str | bytes,
    oikos_signing_key: pathlib.Path | str | bytes,
    vacuum_markers: list[pathlib.Path | str] | tuple[pathlib.Path | str, ...] | None = None,
    duckdb_partition_dirs: list[pathlib.Path | str] | tuple[pathlib.Path | str, ...] | None = None,
    overwrite_passes: int = DEFAULT_OVERWRITE_PASSES,
) -> dict[str, Any]:
    """Execute `MODULO-208` `/enclave-purge` and emit a co-signed zero-plaintext certificate."""
    _validate_enclave_identity(enclave_id, custody_tier)
    if not isinstance(overwrite_passes, int) or isinstance(overwrite_passes, bool) or overwrite_passes < 1:
        raise EnclaveShredderError(f"overwrite_passes must be >= 1, got {overwrite_passes!r}")

    # Step 1: Fail-closed verification of Modulo's signed purge order BEFORE touching disk.
    order = verify_signed_purge_order(
        signed_order,
        modulo_verify_key,
        expected_enclave_id=enclave_id,
        expected_custody_tier=custody_tier,
    )

    kpath = pathlib.Path(key_file)
    edir = pathlib.Path(enclave_dir)
    if not kpath.is_file() or kpath.is_symlink():
        raise EnclaveShredderError(f"ephemeral enclave key_file missing or unsafe: {kpath.name}")

    # Step 2: O(1) cryptographic key overwrite-before-unlink destruction.
    destroyed_key_sha256, destroyed_key_bytes = _overwrite_and_unlink_file(kpath, passes=overwrite_passes)

    # Step 3: Unlink enclave dataset files, DuckDB/Parquet partitions, and vacuum markers.
    unlinked_dataset_files = _shred_directory_tree(edir, passes=1)

    unlinked_duckdb_files = 0
    duckdb_dirs_list = [pathlib.Path(p) for p in (duckdb_partition_dirs or ())]
    for ddir in duckdb_dirs_list:
        unlinked_duckdb_files += _shred_directory_tree(ddir, passes=1)

    unlinked_vacuum_markers = 0
    marker_paths = [pathlib.Path(m) for m in (vacuum_markers or ())]
    for mpath in marker_paths:
        if mpath.exists() or mpath.is_symlink():
            if mpath.is_symlink():
                mpath.unlink()
            else:
                _overwrite_and_unlink_file(mpath, passes=1)
            unlinked_vacuum_markers += 1

    # Step 4: Verify zero surviving key or data bytes.
    surviving_key_bytes = kpath.stat().st_size if kpath.exists() else 0
    surviving_data_bytes = 0
    for check_dir in [edir, *duckdb_dirs_list]:
        if check_dir.exists():
            for child in check_dir.rglob("*"):
                if child.is_file():
                    surviving_data_bytes += child.stat().st_size
    for mpath in marker_paths:
        if mpath.exists():
            surviving_data_bytes += mpath.stat().st_size if mpath.is_file() else 1

    if kpath.exists() or edir.exists() or surviving_key_bytes != 0 or surviving_data_bytes != 0:
        raise EnclaveShredderError(
            f"zero-survivor verification failed: key_exists={kpath.exists()}, "
            f"dir_exists={edir.exists()}, surviving_key_bytes={surviving_key_bytes}, "
            f"surviving_data_bytes={surviving_data_bytes}"
        )

    # Step 5: Emit co-signed canonical zero-plaintext `oikos.enclave_purge_certificate-v1`.
    modulo_order_sha256 = hashlib.sha256(
        str(signed_order["statement"]).encode("utf-8")
    ).hexdigest()

    certificate_body: dict[str, Any] = {
        "schema": PURGE_CERTIFICATE_SCHEMA,
        "enclave_id": enclave_id,
        "custody_tier": custody_tier,
        "order_id": order["order_id"],
        "modulo_principal": order["principal"],
        "modulo_order_key_id": signed_order["keyId"],
        "modulo_order_sha256": f"sha256:{modulo_order_sha256}",
        "destroyed_key_sha256": f"sha256:{destroyed_key_sha256}",
        "destroyed_key_bytes": destroyed_key_bytes,
        "key_overwrite_passes": overwrite_passes,
        "crypto_erase_complexity": "O(1)",
        "unlinked_dataset_files_count": unlinked_dataset_files,
        "unlinked_vacuum_markers_count": unlinked_vacuum_markers,
        "duckdb_partitions_vacuumed_count": len(duckdb_dirs_list),
        "duckdb_partition_files_unlinked_count": unlinked_duckdb_files,
        "postgres_rls_dropped": bool(order.get("pg_rls_dropped", False)),
        "duckdb_partitions_dropped": bool(order.get("duckdb_partitions_dropped", False)),
        "surviving_key_bytes": 0,
        "surviving_data_bytes": 0,
        "zero_survivor_verified": True,
        "zero_plaintext": True,
        "purged_at": _utc_now_iso(),
    }
    cert_statement = json.dumps(certificate_body, sort_keys=True, separators=(",", ":"))
    oikos_cosignature = _sign_statement(cert_statement, oikos_signing_key)

    return {
        "schema": PURGE_CERTIFICATE_SCHEMA,
        "certificate": certificate_body,
        "cosigned": True,
        "modulo_order_envelope": {
            "formatVersion": signed_order["formatVersion"],
            "algorithm": signed_order["algorithm"],
            "keyId": signed_order["keyId"],
            "statement": signed_order["statement"],
            "signature": signed_order["signature"],
        },
        "oikos_cosignature": oikos_cosignature,
    }


def verify_enclave_purge_certificate(
    certificate_envelope: dict[str, Any],
    *,
    modulo_verify_key: pathlib.Path | str | bytes,
    oikos_verify_key: pathlib.Path | str | bytes,
) -> dict[str, Any]:
    """Cryptographically verify BOTH Modulo's purge order signature AND Oikos's co-signature."""
    if not isinstance(certificate_envelope, dict):
        raise EnclaveShredderError("certificate_envelope must be a mapping")
    if certificate_envelope.get("schema") != PURGE_CERTIFICATE_SCHEMA:
        raise EnclaveShredderError(
            f"unexpected certificate schema: {certificate_envelope.get('schema')!r} != {PURGE_CERTIFICATE_SCHEMA!r}"
        )

    oikos_env = certificate_envelope.get("oikos_cosignature")
    modulo_env = certificate_envelope.get("modulo_order_envelope")
    if not isinstance(oikos_env, dict) or not isinstance(modulo_env, dict):
        raise EnclaveShredderError("co-signed certificate must include both modulo_order_envelope and oikos_cosignature")

    cert_stmt = _verify_envelope(oikos_env, oikos_verify_key)
    cert_body = json.loads(cert_stmt)
    if cert_body != certificate_envelope.get("certificate"):
        raise EnclaveShredderError("certificate body does not match Oikos co-signed statement")

    order = verify_signed_purge_order(
        modulo_env,
        modulo_verify_key,
        expected_enclave_id=str(cert_body.get("enclave_id") or ""),
        expected_custody_tier=str(cert_body.get("custody_tier") or ""),
    )
    expected_order_sha = "sha256:" + hashlib.sha256(str(modulo_env["statement"]).encode("utf-8")).hexdigest()
    if cert_body.get("modulo_order_sha256") != expected_order_sha:
        raise EnclaveShredderError("modulo_order_sha256 mismatch between order and Oikos certificate")
    if cert_body.get("order_id") != order["order_id"]:
        raise EnclaveShredderError("order_id mismatch between Modulo order and Oikos certificate")
    if (
        cert_body.get("surviving_key_bytes") != 0
        or cert_body.get("surviving_data_bytes") != 0
        or cert_body.get("zero_survivor_verified") is not True
        or cert_body.get("zero_plaintext") is not True
    ):
        raise EnclaveShredderError("certificate failed zero-survivor / zero-plaintext invariants")

    return {
        "valid": True,
        "schema": PURGE_CERTIFICATE_SCHEMA,
        "enclave_id": cert_body["enclave_id"],
        "custody_tier": cert_body["custody_tier"],
        "order_id": cert_body["order_id"],
        "modulo_key_id": modulo_env["keyId"],
        "oikos_key_id": oikos_env["keyId"],
        "zero_survivor_verified": True,
    }
