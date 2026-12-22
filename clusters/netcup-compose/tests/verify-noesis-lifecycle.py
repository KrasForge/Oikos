#!/usr/bin/env python3
"""Check the backup contract for Noesis data."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKUP = ROOT / "backup.sh"
COMPOSE = ROOT / "compose.yml"


def require(text: str, fragments: tuple[str, ...], source: Path) -> None:
    missing = [fragment for fragment in fragments if fragment not in text]
    if missing:
        raise SystemExit(f"{source}: missing contract fragments: {missing}")


backup = BACKUP.read_text(encoding="utf-8")
compose = COMPOSE.read_text(encoding="utf-8")

require(
    backup,
    (
        "noesis-data.tar.gz",
        "gzip -t",
        "sha256sum -c SHA256SUMS",
        "touch \"$target/VERIFIED\"",
        "touch \"$target/COMPLETE\"",
    ),
    BACKUP,
)
require(compose, ("noesis_data:/data", "noesis_models:/models-cache"), COMPOSE)
if "noesis_models" in backup:
    raise SystemExit(f"{BACKUP}: model cache must remain excluded")

print("Noesis lifecycle contract verified: durable data included, model cache excluded")
