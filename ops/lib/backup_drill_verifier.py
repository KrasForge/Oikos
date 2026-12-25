"""OIKOS-107 (ADR-0019, SAB-OPS-06): Automated `/backup-drill` clean-room Bubblewrap verifier.

Verifies Restic chunks/snapshots, PostgreSQL PITR archives, DuckDB snapshots, and Git bundles
against a canonical SHA-256 manifest inside a network-isolated Bubblewrap (`bwrap --unshare-net`)
clean-room cell. Any bit-rot, truncation, missing artifact, or corrupted chunk fails cryptographic
verification closed and emits a high-priority Modulo Reviewer Inbox alert payload (`SAB-OPS-06`).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
from collections.abc import Callable
from typing import Any

BACKUP_MANIFEST_SCHEMA = "aristoteles.oikos.backup_manifest-v1"
BACKUP_DRILL_RECEIPT_SCHEMA = "aristoteles.oikos.backup_drill_receipt-v1"
MODULO_INBOX_ALERT_SCHEMA = "aristoteles.modulo.reviewer_inbox_alert-v1"
BACKUP_LENS_SCHEMA = "aristoteles.oikos.backup_restore_manifest_lens-v1"

REQUIRED_COMPONENTS = (
    "restic",
    "postgres_pitr",
    "duckdb",
    "git_bundle",
)

GIT_BUNDLE_HEADERS = (b"# v2 git bundle\n", b"# v3 git bundle\n")


class BackupManifestError(ValueError):
    """Raised when a backup manifest is malformed or missing required backup classes."""


def sha256_file(path: pathlib.Path) -> tuple[str, int]:
    """Return `(hex_sha256, byte_size)` for a file on disk."""
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65_536)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def build_backup_manifest(
    staging_dir: pathlib.Path | str,
    *,
    snapshot_id: str,
    custody_tier: str = "internal_eng",
    component_dirs: dict[str, str] | None = None,
    write_manifest: bool = True,
) -> dict[str, Any]:
    """Hash every artifact under the 4 required backup components and emit `backup_manifest-v1.json`."""
    root = pathlib.Path(staging_dir).resolve()
    mapping = component_dirs or {comp: comp for comp in REQUIRED_COMPONENTS}

    artifacts: list[dict[str, Any]] = []
    counts: dict[str, int] = {}

    for comp in REQUIRED_COMPONENTS:
        rel_sub = mapping.get(comp, comp)
        comp_root = (root / rel_sub).resolve()
        if not comp_root.is_dir():
            raise BackupManifestError(f"required backup component directory missing: {comp} ({comp_root})")
        files = sorted(p for p in comp_root.rglob("*") if p.is_file())
        if not files:
            raise BackupManifestError(f"required backup component has zero files: {comp}")
        counts[comp] = len(files)
        for fpath in files:
            rel = fpath.relative_to(root).as_posix()
            hex_digest, size = sha256_file(fpath)
            artifacts.append(
                {
                    "component": comp,
                    "path": rel,
                    "sha256": hex_digest,
                    "size_bytes": size,
                }
            )

    manifest = {
        "schema": BACKUP_MANIFEST_SCHEMA,
        "snapshot_id": snapshot_id,
        "custody_tier": custody_tier,
        "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component_counts": counts,
        "artifacts": artifacts,
    }
    if write_manifest:
        (root / "backup_manifest-v1.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return manifest


def build_bwrap_command(
    staging_dir: pathlib.Path | str,
    inner_argv: list[str],
    *,
    bwrap_bin: str = "bwrap",
) -> list[str]:
    """Construct a clean-room, network-isolated Bubblewrap (`--unshare-net`) invocation."""
    root = pathlib.Path(staging_dir).resolve()
    cmd = [
        bwrap_bin,
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
    ]
    if pathlib.Path("/lib64").exists():
        cmd.extend(["--ro-bind", "/lib64", "/lib64"])
    if pathlib.Path("/bin").exists():
        cmd.extend(["--ro-bind", "/bin", "/bin"])
    if pathlib.Path("/etc/alternatives").exists():
        cmd.extend(["--ro-bind", "/etc/alternatives", "/etc/alternatives"])

    # Also expose the active Python interpreter prefix when it lives outside /usr (e.g. mise/pyenv).
    exe_path = pathlib.Path(sys.executable).resolve()
    for extra in (exe_path.parent.parent, pathlib.Path(sys.prefix).resolve()):
        if extra.exists() and not str(extra).startswith("/usr"):
            cmd.extend(["--ro-bind", str(extra), str(extra)])

    cmd.extend(
        [
            "--ro-bind",
            str(root),
            "/staging",
            "--tmpfs",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--chdir",
            "/staging",
            "--",
            *inner_argv,
        ]
    )
    return cmd


def _verify_artifacts_in_dir(root: pathlib.Path, manifest: dict[str, Any]) -> dict[str, Any]:
    """Pure-Python cryptographic and structural verifier used both directly and inside bwrap."""
    if manifest.get("schema") != BACKUP_MANIFEST_SCHEMA:
        raise BackupManifestError(f"unexpected manifest schema: {manifest.get('schema')!r}")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise BackupManifestError("backup manifest contains no artifacts")

    verified_by_comp: dict[str, dict[str, int]] = {
        comp: {"checked": 0, "passed": 0, "failed": 0} for comp in REQUIRED_COMPONENTS
    }
    failures: list[dict[str, Any]] = []

    for entry in artifacts:
        comp = entry.get("component")
        rel = entry.get("path")
        expected_sha = entry.get("sha256")
        expected_size = entry.get("size_bytes")

        if comp not in verified_by_comp:
            failures.append(
                {
                    "component": str(comp),
                    "path": str(rel),
                    "reason": "unknown_component",
                }
            )
            continue

        verified_by_comp[comp]["checked"] += 1
        target = (root / str(rel)).resolve()
        try:
            target.relative_to(root.resolve())
        except ValueError:
            verified_by_comp[comp]["failed"] += 1
            failures.append(
                {
                    "component": comp,
                    "path": str(rel),
                    "reason": "path_traversal_rejected",
                }
            )
            continue

        if not target.is_file():
            verified_by_comp[comp]["failed"] += 1
            failures.append(
                {
                    "component": comp,
                    "path": str(rel),
                    "reason": "missing_artifact",
                    "expected_sha256": expected_sha,
                    "expected_bytes": expected_size,
                }
            )
            continue

        actual_sha, actual_size = sha256_file(target)
        if actual_sha != expected_sha or actual_size != expected_size:
            verified_by_comp[comp]["failed"] += 1
            failures.append(
                {
                    "component": comp,
                    "path": str(rel),
                    "reason": "sha256_mismatch",
                    "expected_sha256": expected_sha,
                    "actual_sha256": actual_sha,
                    "expected_bytes": expected_size,
                    "actual_bytes": actual_size,
                }
            )
            continue

        # Additional lightweight structural sanity check for Git bundles.
        if comp == "git_bundle":
            header = target.read_bytes()[:32]
            if not any(header.startswith(prefix) for prefix in GIT_BUNDLE_HEADERS):
                verified_by_comp[comp]["failed"] += 1
                failures.append(
                    {
                        "component": comp,
                        "path": str(rel),
                        "reason": "invalid_git_bundle_header",
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                    }
                )
                continue

        verified_by_comp[comp]["passed"] += 1

    # Fail closed if any of the 4 required backup artifact classes had zero checked artifacts.
    for comp in REQUIRED_COMPONENTS:
        if verified_by_comp[comp]["checked"] == 0:
            failures.append(
                {
                    "component": comp,
                    "path": "",
                    "reason": "missing_required_component",
                }
            )

    return {
        "verified_components": verified_by_comp,
        "failures": failures,
    }


# Inline verification script executed inside `bwrap --unshare-net` over read-only `/staging`.
_INNER_VERIFY_SCRIPT = """
import hashlib, json, pathlib, sys
root = pathlib.Path("/staging").resolve()
manifest = json.loads((root / sys.argv[1]).read_text(encoding="utf-8"))
required = ("restic", "postgres_pitr", "duckdb", "git_bundle")
git_headers = (b"# v2 git bundle\\n", b"# v3 git bundle\\n")
by_comp = {c: {"checked": 0, "passed": 0, "failed": 0} for c in required}
failures = []
for entry in manifest.get("artifacts", []):
    comp = entry.get("component")
    rel = entry.get("path")
    exp_sha = entry.get("sha256")
    exp_size = entry.get("size_bytes")
    if comp not in by_comp:
        failures.append({"component": str(comp), "path": str(rel), "reason": "unknown_component"})
        continue
    by_comp[comp]["checked"] += 1
    target = (root / str(rel)).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        by_comp[comp]["failed"] += 1
        failures.append({"component": comp, "path": str(rel), "reason": "path_traversal_rejected"})
        continue
    if not target.is_file():
        by_comp[comp]["failed"] += 1
        failures.append({"component": comp, "path": str(rel), "reason": "missing_artifact", "expected_sha256": exp_sha, "expected_bytes": exp_size})
        continue
    h = hashlib.sha256()
    sz = 0
    with target.open("rb") as fh:
        while True:
            buf = fh.read(65536)
            if not buf:
                break
            h.update(buf)
            sz += len(buf)
    act_sha = h.hexdigest()
    if act_sha != exp_sha or sz != exp_size:
        by_comp[comp]["failed"] += 1
        failures.append({"component": comp, "path": str(rel), "reason": "sha256_mismatch", "expected_sha256": exp_sha, "actual_sha256": act_sha, "expected_bytes": exp_size, "actual_bytes": sz})
        continue
    if comp == "git_bundle":
        hdr = target.read_bytes()[:32]
        if not any(hdr.startswith(p) for p in git_headers):
            by_comp[comp]["failed"] += 1
            failures.append({"component": comp, "path": str(rel), "reason": "invalid_git_bundle_header", "expected_sha256": exp_sha, "actual_sha256": act_sha})
            continue
    by_comp[comp]["passed"] += 1
for comp in required:
    if by_comp[comp]["checked"] == 0:
        failures.append({"component": comp, "path": "", "reason": "missing_required_component"})
print(json.dumps({"verified_components": by_comp, "failures": failures}, sort_keys=True))
"""


def build_modulo_inbox_alert(
    *,
    snapshot_id: str,
    custody_tier: str,
    failures: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a high-priority Modulo Reviewer Inbox alert payload on `/backup-drill` failure (`SAB-OPS-06`)."""
    fingerprint = hashlib.sha256(
        json.dumps({"snapshot_id": snapshot_id, "failures": failures}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    affected_components = sorted({str(f.get("component", "unknown")) for f in failures})
    return {
        "schema": MODULO_INBOX_ALERT_SCHEMA,
        "alert_id": f"backup-drill-{fingerprint[:12]}",
        "priority": "high",
        "severity": "critical",
        "category": "backup_integrity_failure",
        "workflow": "/backup-drill",
        "snapshot_id": snapshot_id,
        "custody_tier": custody_tier,
        "requires_human_ack": True,
        "affected_components": affected_components,
        "failure_count": len(failures),
        "summary": (
            f"Clean-room /backup-drill cryptographic verification failed for snapshot {snapshot_id} "
            f"({len(failures)} failure(s) across {', '.join(affected_components)})."
        ),
        "corrupted_artifacts": [
            {
                "component": f.get("component"),
                "path": f.get("path"),
                "reason": f.get("reason"),
                "expected_sha256": f.get("expected_sha256"),
                "actual_sha256": f.get("actual_sha256"),
            }
            for f in failures
        ],
    }


def verify_backup_drill(
    staging_dir: pathlib.Path | str,
    manifest_path: pathlib.Path | str | None = None,
    *,
    use_bwrap: str = "auto",
    bwrap_runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Execute `/backup-drill` cryptographic verification in a `--unshare-net` Bubblewrap cell.

    Args:
        staging_dir: Path containing the staged backup components and manifest.
        manifest_path: Optional path to `backup_manifest-v1.json` (defaults to `<staging_dir>/backup_manifest-v1.json`).
        use_bwrap: `"auto"` (execute inside `bwrap --unshare-net` when permitted, falling back to
            in-process verification if user namespaces are unavailable), `"require"` (fail closed if
            bwrap cannot execute), or `"never"` (in-process only, still emitting exact bwrap argv).
        bwrap_runner: Optional callable for injecting a mock subprocess runner in tests.
    """
    if use_bwrap not in ("auto", "require", "never"):
        raise ValueError(f"invalid use_bwrap mode: {use_bwrap!r}")

    root = pathlib.Path(staging_dir).resolve()
    mpath = pathlib.Path(manifest_path).resolve() if manifest_path is not None else (root / "backup_manifest-v1.json")
    if not mpath.is_file():
        raise BackupManifestError(f"backup manifest not found: {mpath}")

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if manifest.get("schema") != BACKUP_MANIFEST_SCHEMA:
        raise BackupManifestError(f"unexpected backup manifest schema: {manifest.get('schema')!r}")

    rel_manifest = mpath.relative_to(root).as_posix()
    inner_argv = [sys.executable, "-c", _INNER_VERIFY_SCRIPT, rel_manifest]
    bwrap_bin = shutil.which("bwrap") or "bwrap"
    bwrap_argv = build_bwrap_command(root, inner_argv, bwrap_bin=bwrap_bin)

    executed_in_bwrap = False
    bwrap_fallback_reason: str | None = None
    verification: dict[str, Any] | None = None

    if use_bwrap != "never" and (bwrap_runner is not None or shutil.which("bwrap")):
        runner = bwrap_runner or (
            lambda argv: subprocess.run(argv, capture_output=True, text=True, check=False, timeout=60)
        )
        proc = runner(bwrap_argv)
        if proc.returncode == 0 and proc.stdout.strip():
            verification = json.loads(proc.stdout.strip())
            executed_in_bwrap = True
        else:
            detail = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip()
            if use_bwrap == "require":
                raise RuntimeError(f"Bubblewrap clean-room verification failed: {detail}")
            bwrap_fallback_reason = detail
    elif use_bwrap == "require":
        raise RuntimeError("bwrap binary not found for use_bwrap='require'")

    if verification is None:
        verification = _verify_artifacts_in_dir(root, manifest)

    failures = verification["failures"]
    passed = len(failures) == 0
    snapshot_id = str(manifest.get("snapshot_id") or "unknown")
    custody_tier = str(manifest.get("custody_tier") or "internal_eng")

    alert = None
    if not passed:
        alert = build_modulo_inbox_alert(
            snapshot_id=snapshot_id,
            custody_tier=custody_tier,
            failures=failures,
        )

    return {
        "schema": BACKUP_DRILL_RECEIPT_SCHEMA,
        "snapshot_id": snapshot_id,
        "custody_tier": custody_tier,
        "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "passed": passed,
        "sandbox": {
            "engine": "bubblewrap",
            "unshare_net": "--unshare-net" in bwrap_argv,
            "executed_in_bwrap": executed_in_bwrap,
            "fallback_reason": bwrap_fallback_reason,
            "argv": bwrap_argv,
        },
        "verified_components": verification["verified_components"],
        "failures": failures,
        "modulo_inbox_alert": alert,
    }


def backup_restore_manifest_lens(
    receipt: dict[str, Any],
    *,
    max_bytes: int = 2048,
) -> dict[str, Any]:
    """Return a strictly sub-2 KiB `backup_restore_manifest_lens` summary of a `/backup-drill` receipt."""
    lens: dict[str, Any] = {
        "schema": BACKUP_LENS_SCHEMA,
        "snapshot_id": receipt.get("snapshot_id"),
        "custody_tier": receipt.get("custody_tier"),
        "passed": bool(receipt.get("passed")),
        "unshare_net": bool((receipt.get("sandbox") or {}).get("unshare_net")),
        "components": receipt.get("verified_components") or {},
        "failure_count": len(receipt.get("failures") or []),
        "alert_priority": (receipt.get("modulo_inbox_alert") or {}).get("priority"),
    }
    encoded = json.dumps(lens, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > max_bytes:
        lens["components"] = {
            k: v.get("failed", 0) for k, v in (receipt.get("verified_components") or {}).items()
        }
    return lens
