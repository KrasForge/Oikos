"""OIKOS-103 (ADR-0023): Zero-Content OTLP Daily Zstd/Gzip Partition Collector & DuckDB 1.5.6 `date_trunc` Audit.

Pure Python stdlib ONLY (no `duckdb` or `pyarrow` imports so CI runners installing only
`pyyaml==6.0.3` remain green):
- Ingests raw OTLP/JSON span lists or `ExportTraceServiceRequest` (`resourceSpans`) envelopes.
- Routes every span through `ops/lib/otlp_scrubber.py` (`scrub_otlp_span`), dropping any
  non-allowlisted attribute (raw prompts, file snippets, MEV addresses, NDA net names) and
  incrementing `otlp_schema_violation_count` in `0600` `scorecard.json` (`SAB-OPS-04`).
- Partitions scrubbed spans into daily `date=YYYY-MM-DD/` directories containing `0600`
  Zstd-compressed (Python 3.14+ stdlib `compression.zstd`) or gzip-compressed batch files plus
  canonical zero-content `traces.parquet` partition metadata (`traces.parquet.metadata.json`)
  and `scorecard.json`.
- Audits DuckDB `1.5.6` rollup SQL via `audit_duckdb_156_date_trunc_sql(sql_text)`, failing
  closed on any `date_trunc(...)` expression missing explicit `TIMESTAMP` / `TIMESTAMPTZ` casts.
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import json
import os
import pathlib
import re
from typing import Any

from . import otlp_scrubber

try:  # Python 3.14+ provides stdlib Zstandard (`compression.zstd`).
    from compression import zstd as _stdlib_zstd  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python < 3.14 fallback uses stdlib gzip
    _stdlib_zstd = None

PARQUET_PARTITION_SCHEMA = "aristoteles.oikos.traces_parquet_partition-v1"
DUCKDB_DATE_TRUNC_AUDIT_SCHEMA = "aristoteles.oikos.duckdb_date_trunc_audit-v1"
COLLECTOR_RECEIPT_SCHEMA = "aristoteles.oikos.otlp_collector_batch-v1"
DUCKDB_PINNED_VERSION = "1.5.6"

LOCAL_FILE_MODE = 0o600
LOCAL_DIR_MODE = 0o700

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_GZIP_MAGIC = b"\x1f\x8b"

CANONICAL_TRACES_PARQUET_COLUMNS: tuple[dict[str, str], ...] = (
    {"name": "trace_id", "duckdb_type": "VARCHAR", "nullable": "false"},
    {"name": "span_id", "duckdb_type": "VARCHAR", "nullable": "false"},
    {"name": "name", "duckdb_type": "VARCHAR", "nullable": "false"},
    {"name": "start_ts", "duckdb_type": "TIMESTAMPTZ", "nullable": "false"},
    {"name": "end_ts", "duckdb_type": "TIMESTAMPTZ", "nullable": "true"},
    {"name": "partition_date", "duckdb_type": "DATE", "nullable": "false"},
    {"name": "service_name", "duckdb_type": "VARCHAR", "nullable": "true"},
    {"name": "custody_class", "duckdb_type": "VARCHAR", "nullable": "true"},
    {"name": "status_code", "duckdb_type": "VARCHAR", "nullable": "true"},
    {"name": "attributes_json", "duckdb_type": "VARCHAR", "nullable": "false"},
)

_TIMESTAMP_TYPE_RE = re.compile(
    r"^(?:TIMESTAMPTZ|TIMESTAMP(?:\s+WITH(?:OUT)?\s+TIME\s+ZONE)?)\b",
    re.IGNORECASE,
)
_CAST_OPEN_RE = re.compile(r"\bCAST\s*\(\s*$", re.IGNORECASE)
_CAST_AS_TS_TAIL_RE = re.compile(
    r"^\s+AS\s+(?:TIMESTAMPTZ|TIMESTAMP(?:\s+WITH(?:OUT)?\s+TIME\s+ZONE)?)\s*\)",
    re.IGNORECASE,
)
_DOUBLE_COLON_TS_RE = re.compile(
    r"^\s*::\s*(?:TIMESTAMPTZ|TIMESTAMP(?:\s+WITH(?:OUT)?\s+TIME\s+ZONE)?)\b",
    re.IGNORECASE,
)
_EXPLICIT_INNER_CAST_RE = re.compile(
    r"(?:CAST\s*\(.+\bAS\s+(?:TIMESTAMPTZ|TIMESTAMP(?:\s+WITH(?:OUT)?\s+TIME\s+ZONE)?)\s*\)$"
    r"|::\s*(?:TIMESTAMPTZ|TIMESTAMP(?:\s+WITH(?:OUT)?\s+TIME\s+ZONE)?)\s*$"
    r"|^(?:TIMESTAMPTZ|TIMESTAMP(?:\s+WITH(?:OUT)?\s+TIME\s+ZONE)?)\s*'[^']*'$)",
    re.IGNORECASE | re.DOTALL,
)
_DATE_TRUNC_CALL_RE = re.compile(r"\bdate_trunc\s*\(", re.IGNORECASE)
_PARTITION_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class OtlpCollectorError(ValueError):
    """Fail-closed error raised on malformed OTLP partition collector inputs or invariants."""


class DuckDbDateTruncAuditError(ValueError):
    """Fail-closed error raised when SQL violates DuckDB 1.5.6 `date_trunc` cast rules."""


def _write_0600_bytes(target: pathlib.Path, payload: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, LOCAL_DIR_MODE)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, LOCAL_FILE_MODE)
    try:
        os.fchmod(fd, LOCAL_FILE_MODE)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, target)
    os.chmod(target, LOCAL_FILE_MODE)


def compress_partition_bytes(raw: bytes, *, prefer_zstd: bool = True) -> tuple[bytes, str, str]:
    """Compress bytes using stdlib Zstd when available (Python 3.14+), else stdlib gzip.

    Returns `(compressed_bytes, codec_name, file_extension)`.
    """
    if prefer_zstd and _stdlib_zstd is not None:
        return _stdlib_zstd.compress(raw), "zstd", ".jsonl.zst"
    return gzip.compress(raw, mtime=0), "gzip", ".jsonl.gz"


def decompress_partition_batch(path: pathlib.Path | str) -> list[dict[str, Any]]:
    """Read and decompress a daily `0600` Zstd or gzip JSONL OTLP partition batch."""
    blob = pathlib.Path(path).read_bytes()
    if blob.startswith(_ZSTD_MAGIC):
        if _stdlib_zstd is None:  # pragma: no cover
            raise OtlpCollectorError("Zstd partition batch requires Python 3.14+ stdlib compression.zstd")
        raw = _stdlib_zstd.decompress(blob)
    elif blob.startswith(_GZIP_MAGIC):
        raw = gzip.decompress(blob)
    else:
        raise OtlpCollectorError(f"unrecognized compressed partition header in {path}")
    records: list[dict[str, Any]] = []
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def _extract_spans_from_batch(raw_batch: Any) -> list[dict[str, Any]]:
    """Normalize either a list of spans or an OTLP ExportTraceServiceRequest into a span list."""
    if isinstance(raw_batch, list):
        return [s for s in raw_batch if isinstance(s, dict)]
    if isinstance(raw_batch, dict):
        if "resourceSpans" in raw_batch and isinstance(raw_batch["resourceSpans"], list):
            extracted: list[dict[str, Any]] = []
            for rs in raw_batch["resourceSpans"]:
                if not isinstance(rs, dict):
                    continue
                resource = rs.get("resource")
                for ss in rs.get("scopeSpans") or []:
                    if not isinstance(ss, dict):
                        continue
                    for span in ss.get("spans") or []:
                        if not isinstance(span, dict):
                            continue
                        enriched = dict(span)
                        if resource is not None and "resource" not in enriched:
                            enriched["resource"] = resource
                        extracted.append(enriched)
            return extracted
        if "spans" in raw_batch and isinstance(raw_batch["spans"], list):
            return [s for s in raw_batch["spans"] if isinstance(s, dict)]
    raise OtlpCollectorError("raw_batch must be a list of spans or an OTLP resourceSpans/spans dict")


def _resolve_span_date(span: dict[str, Any], default_date: str | None) -> tuple[str, str]:
    """Return `(YYYY-MM-DD, ISO-8601 UTC timestamp)` for a span."""
    nano = span.get("startTimeUnixNano") or span.get("start_time_unix_nano")
    if nano is not None:
        try:
            sec = int(str(nano)) / 1_000_000_000.0
            dt = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
            return dt.strftime("%Y-%m-%d"), dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except (TypeError, ValueError, OverflowError) as exc:
            raise OtlpCollectorError(f"invalid startTimeUnixNano value: {nano!r}") from exc

    ts = span.get("timestamp") or span.get("start_ts")
    if isinstance(ts, str) and ts.strip():
        normalized = ts.strip().replace("Z", "+00:00")
        try:
            dt = datetime.datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            dt_utc = dt.astimezone(datetime.timezone.utc)
            return dt_utc.strftime("%Y-%m-%d"), dt_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError as exc:
            raise OtlpCollectorError(f"invalid ISO timestamp on span: {ts!r}") from exc

    if default_date is not None:
        if not _PARTITION_DATE_RE.fullmatch(default_date):
            raise OtlpCollectorError(f"invalid partition_date {default_date!r}; expected YYYY-MM-DD")
        return default_date, f"{default_date}T00:00:00.000000Z"

    now = datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y-%m-%d"), now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_daily_rollup_sql(partition_date: str) -> str:
    """Emit canonical DuckDB 1.5.6 zero-content hourly rollup SQL with explicit TIMESTAMPTZ casts."""
    if not _PARTITION_DATE_RE.fullmatch(partition_date):
        raise OtlpCollectorError(f"invalid partition_date {partition_date!r}")
    return (
        "SELECT\n"
        "  CAST(date_trunc('hour', CAST(start_ts AS TIMESTAMPTZ)) AS TIMESTAMPTZ) AS bucket_utc,\n"
        "  service_name,\n"
        "  custody_class,\n"
        "  COUNT(*) AS span_count\n"
        f"FROM read_parquet('date={partition_date}/traces.parquet')\n"
        "GROUP BY 1, 2, 3\n"
        "ORDER BY 1 ASC;\n"
    )


class ZeroContentOtlpCollector:
    """OIKOS-103 daily Zstd/gzip partition collector enforcing ADR-0014 zero-content scrubbing."""

    def __init__(
        self,
        output_dir: pathlib.Path | str,
        *,
        prefer_zstd: bool = True,
        allowlist: frozenset[str] = otlp_scrubber.ALLOWED_SPAN_ATTRIBUTES,
    ) -> None:
        self.output_dir = pathlib.Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.output_dir, LOCAL_DIR_MODE)
        self.prefer_zstd = bool(prefer_zstd)
        self.allowlist = allowlist
        self.scorecard_path = self.output_dir / "scorecard.json"

    def ingest_batch(
        self,
        raw_batch: Any,
        *,
        batch_id: str | None = None,
        default_partition_date: str | None = None,
    ) -> dict[str, Any]:
        """Scrub an OTLP batch via `otlp_scrubber.scrub_otlp_span` and flush daily `0600` partitions."""
        spans = _extract_spans_from_batch(raw_batch)
        if not spans:
            raise OtlpCollectorError("cannot ingest empty OTLP span batch")

        if self.scorecard_path.is_file():
            scorecard = json.loads(self.scorecard_path.read_text(encoding="utf-8"))
        else:
            scorecard = {}

        by_date: dict[str, list[dict[str, Any]]] = {}
        dropped_by_date: dict[str, list[str]] = {}
        total_dropped = 0

        for raw_span in spans:
            part_date, start_iso = _resolve_span_date(raw_span, default_partition_date)
            scrubbed_result = otlp_scrubber.scrub_otlp_span(
                raw_span,
                scorecard=scorecard,
                allowlist=self.allowlist,
            )
            clean_span = scrubbed_result["span"]
            clean_span["_partition_date"] = part_date
            clean_span["_start_ts_utc"] = start_iso
            by_date.setdefault(part_date, []).append(clean_span)
            dropped_by_date.setdefault(part_date, []).extend(scrubbed_result["dropped_attributes"])
            total_dropped += scrubbed_result["violation_count"]

        partitions_written: dict[str, dict[str, Any]] = {}
        for part_date in sorted(by_date):
            part_spans = by_date[part_date]
            part_dir = self.output_dir / f"date={part_date}"
            part_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(part_dir, LOCAL_DIR_MODE)

            jsonl_text = "\n".join(
                json.dumps(sp, sort_keys=True, separators=(",", ":")) for sp in part_spans
            ) + "\n"
            raw_bytes = jsonl_text.encode("utf-8")
            compressed_bytes, codec, ext = compress_partition_bytes(raw_bytes, prefer_zstd=self.prefer_zstd)
            batch_sha = hashlib.sha256(compressed_bytes).hexdigest()
            resolved_batch_id = batch_id or f"batch-{batch_sha[:12]}"

            batch_file = part_dir / f"{resolved_batch_id}{ext}"
            _write_0600_bytes(batch_file, compressed_bytes)

            rollup_sql = build_daily_rollup_sql(part_date)
            sql_audit = audit_duckdb_156_date_trunc_sql(rollup_sql, strict=True)

            meta_path = part_dir / "traces.parquet.metadata.json"
            existing_batches: list[dict[str, Any]] = []
            cumulative_spans = 0
            cumulative_dropped = 0
            if meta_path.is_file():
                prev = json.loads(meta_path.read_text(encoding="utf-8"))
                existing_batches = list(prev.get("batches") or [])
                cumulative_spans = int(prev.get("span_count", 0))
                cumulative_dropped = int(prev.get("dropped_attribute_count", 0))

            batch_entry = {
                "batch_id": resolved_batch_id,
                "file": batch_file.name,
                "compression": codec,
                "span_count": len(part_spans),
                "dropped_attribute_count": len(dropped_by_date[part_date]),
                "compressed_bytes": len(compressed_bytes),
                "uncompressed_bytes": len(raw_bytes),
                "sha256": batch_sha,
            }
            existing_batches.append(batch_entry)

            partition_meta = {
                "schema": PARQUET_PARTITION_SCHEMA,
                "partition_date": part_date,
                "parquet_target": f"date={part_date}/traces.parquet",
                "duckdb_version": DUCKDB_PINNED_VERSION,
                "compression": codec,
                "file_mode": "0600",
                "zero_content_verified": True,
                "span_count": cumulative_spans + len(part_spans),
                "dropped_attribute_count": cumulative_dropped + len(dropped_by_date[part_date]),
                "batches": existing_batches,
                "column_schema": list(CANONICAL_TRACES_PARQUET_COLUMNS),
                "rollup_sql": rollup_sql,
                "rollup_sql_audit_passed": sql_audit["passed"],
            }
            _write_0600_bytes(
                meta_path,
                (json.dumps(partition_meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            )

            partitions_written[part_date] = {
                "partition_dir": str(part_dir),
                "batch_path": str(batch_file),
                "metadata_path": str(meta_path),
                "parquet_target": partition_meta["parquet_target"],
                "compression": codec,
                "span_count": len(part_spans),
                "dropped_attribute_count": len(dropped_by_date[part_date]),
                "sha256": batch_sha,
            }

        board_partitions = scorecard.setdefault("partitions", {})
        for part_date, info in partitions_written.items():
            entry = board_partitions.setdefault(part_date, {"spans": 0, "dropped": 0})
            entry["spans"] = int(entry.get("spans", 0)) + info["span_count"]
            entry["dropped"] = int(entry.get("dropped", 0)) + info["dropped_attribute_count"]
            entry["parquet_target"] = info["parquet_target"]
            entry["compression"] = info["compression"]

        _write_0600_bytes(
            self.scorecard_path,
            (json.dumps(scorecard, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )

        return {
            "schema": COLLECTOR_RECEIPT_SCHEMA,
            "duckdb_version": DUCKDB_PINNED_VERSION,
            "total_spans_ingested": len(spans),
            "batch_violation_count": total_dropped,
            "otlp_schema_violation_count": int(scorecard.get("otlp_schema_violation_count", 0)),
            "scorecard_path": str(self.scorecard_path),
            "partitions": partitions_written,
            "scorecard": scorecard,
        }

    def build_anomaly_slice(self, spans: list[dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
        """Return a strictly sub-2 KiB `otlp_trajectory_anomaly_slice` over scrubbed spans."""
        return otlp_scrubber.otlp_trajectory_anomaly_slice(spans, **kwargs)


def collect_otlp_batch(
    raw_batch: Any,
    output_dir: pathlib.Path | str,
    *,
    batch_id: str | None = None,
    default_partition_date: str | None = None,
    prefer_zstd: bool = True,
) -> dict[str, Any]:
    """Convenience wrapper instantiating `ZeroContentOtlpCollector` and ingesting one batch."""
    collector = ZeroContentOtlpCollector(output_dir, prefer_zstd=prefer_zstd)
    return collector.ingest_batch(
        raw_batch,
        batch_id=batch_id,
        default_partition_date=default_partition_date,
    )


# ---------------------------------------------------------------------------
# DuckDB 1.5.6 `date_trunc` TIMESTAMP / TIMESTAMPTZ Cast Auditor
# ---------------------------------------------------------------------------


def _strip_sql_comments(sql_text: str) -> str:
    """Replace `--` line comments and `/* ... */` block comments with spaces, preserving literals."""
    out: list[str] = []
    i = 0
    n = len(sql_text)
    in_single = False
    in_double = False
    while i < n:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < n else ""
        if in_single:
            out.append(ch)
            if ch == "'" and nxt == "'":
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            out.append(ch)
            if ch == '"' and nxt == '"':
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "-" and nxt == "-":
            while i < n and sql_text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if sql_text[i] == "*" and i + 1 < n and sql_text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if sql_text[i] == "\n" else " ")
                i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_paren(text: str, open_idx: int) -> int:
    """Return index of closing `)` matching `text[open_idx] == '('`, or -1 if unbalanced."""
    depth = 0
    in_single = False
    in_double = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_single:
            if ch == "'" and nxt == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == '"' and nxt == '"':
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_top_level_args(arg_str: str) -> list[str]:
    """Split comma-separated SQL function arguments respecting nested parens and quotes."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        nxt = arg_str[i + 1] if i + 1 < n else ""
        if in_single:
            buf.append(ch)
            if ch == "'" and nxt == "'":
                buf.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == '"' and nxt == '"':
                buf.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
        elif ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _has_explicit_timestamp_cast(expr: str) -> bool:
    """Return True iff `expr` is explicitly cast to TIMESTAMP or TIMESTAMPTZ."""
    stripped = expr.strip()
    # Unwrap outer redundant parentheses
    while stripped.startswith("(") and _find_matching_paren(stripped, 0) == len(stripped) - 1:
        stripped = stripped[1:-1].strip()
    return bool(_EXPLICIT_INNER_CAST_RE.search(stripped))


def _has_outer_timestamp_cast(sql_clean: str, call_start: int, call_end: int) -> bool:
    """Check whether `date_trunc(...)` at `[call_start:call_end+1]` is wrapped in CAST(... AS TIMESTAMP[TZ]) or followed by `::TIMESTAMP[TZ]`."""
    after = sql_clean[call_end + 1 :]
    if _DOUBLE_COLON_TS_RE.match(after):
        return True
    before = sql_clean[:call_start]
    return bool(_CAST_OPEN_RE.search(before) and _CAST_AS_TS_TAIL_RE.match(after))


def audit_duckdb_156_date_trunc_sql(sql_text: str, *, strict: bool = False) -> dict[str, Any]:
    """Audit SQL for DuckDB `1.5.6` `date_trunc(...)` explicit `TIMESTAMP`/`TIMESTAMPTZ` casts.

    Fails closed whenever:
    - `sql_text` is empty or non-string,
    - any `date_trunc(...)` call is syntactically unbalanced or has fewer than 2 arguments,
    - the 2nd argument (`expr`) lacks an explicit `TIMESTAMP`/`TIMESTAMPTZ` cast, or
    - the `date_trunc(...)` return value lacks an explicit outer `CAST(... AS TIMESTAMP|TIMESTAMPTZ)`
      or `::TIMESTAMP|::TIMESTAMPTZ` cast.
    """
    violations: list[dict[str, Any]] = []
    checked: list[dict[str, Any]] = []

    if not isinstance(sql_text, str) or not sql_text.strip():
        violations.append(
            {
                "rule": "DUCKDB156-EMPTY-SQL",
                "detail": "sql_text must be a non-empty SQL string",
            }
        )
    else:
        cleaned = _strip_sql_comments(sql_text)
        for idx, match in enumerate(_DATE_TRUNC_CALL_RE.finditer(cleaned), start=1):
            call_start = match.start()
            open_paren = match.end() - 1
            close_paren = _find_matching_paren(cleaned, open_paren)
            if close_paren < 0:
                violations.append(
                    {
                        "rule": "DUCKDB156-MALFORMED-CALL",
                        "index": idx,
                        "detail": "unclosed parenthesis in date_trunc(...) expression",
                    }
                )
                continue

            call_expr = cleaned[call_start : close_paren + 1].strip()
            inner = cleaned[open_paren + 1 : close_paren]
            args = _split_top_level_args(inner)
            if len(args) < 2 or not args[0] or not args[1]:
                violations.append(
                    {
                        "rule": "DUCKDB156-MALFORMED-CALL",
                        "index": idx,
                        "expression": call_expr,
                        "detail": f"date_trunc requires at least 2 arguments, got {len(args)}",
                    }
                )
                continue

            input_cast_ok = _has_explicit_timestamp_cast(args[1])
            outer_cast_ok = _has_outer_timestamp_cast(cleaned, call_start, close_paren)
            checked.append(
                {
                    "index": idx,
                    "expression": call_expr,
                    "part_arg": args[0],
                    "input_arg": args[1],
                    "input_timestamp_cast": input_cast_ok,
                    "outer_timestamp_cast": outer_cast_ok,
                }
            )
            if not input_cast_ok:
                violations.append(
                    {
                        "rule": "DUCKDB156-UNCAST-INPUT",
                        "index": idx,
                        "expression": call_expr,
                        "detail": (
                            f"date_trunc 2nd argument {args[1]!r} lacks explicit "
                            "TIMESTAMP/TIMESTAMPTZ cast required for DuckDB 1.5.6"
                        ),
                    }
                )
            if not outer_cast_ok:
                violations.append(
                    {
                        "rule": "DUCKDB156-UNCAST-RESULT",
                        "index": idx,
                        "expression": call_expr,
                        "detail": (
                            "date_trunc(...) return value lacks explicit outer "
                            "CAST(... AS TIMESTAMP|TIMESTAMPTZ) or ::TIMESTAMP|::TIMESTAMPTZ cast"
                        ),
                    }
                )

    result = {
        "schema": DUCKDB_DATE_TRUNC_AUDIT_SCHEMA,
        "duckdb_version": DUCKDB_PINNED_VERSION,
        "passed": len(violations) == 0,
        "date_trunc_count": len(checked),
        "checked_expressions": checked,
        "violations": violations,
    }
    if strict and not result["passed"]:
        raise DuckDbDateTruncAuditError(
            f"DuckDB {DUCKDB_PINNED_VERSION} date_trunc SQL audit failed with {len(violations)} violation(s): "
            + "; ".join(v["detail"] for v in violations)
        )
    return result
