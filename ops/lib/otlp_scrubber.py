"""OIKOS-103, OIKOS-106 & OIKOS-109 (ADR-0014 / ADR-0018 / ADR-0019): Zero-content OTLP scrubber,
sub-2 KiB Cognitive Ops lenses, and fleet-wide PrefixGuard / spill CI gate.

Functions:
- `scrub_otlp_span` (`OIKOS-103`, `SAB-OPS-04`): strict allowlist attribute scrubber dropping any
  non-allowlisted attribute (raw file paths, prompt snippets, journal titles, NDA PDK/RTL names)
  and incrementing `otlp_schema_violation_count` in `scorecard.json`.
- `otlp_trajectory_anomaly_slice` (`OIKOS-103`): sub-2 KiB anomaly lens over zero-content spans.
- `oikos_slice_pressure_lens` (`OIKOS-106`): sub-2 KiB PSI/cgroup/flock wait p50/p99 ops lens.
- `check_fleet_prefix_and_spill_gate` (`OIKOS-109`): fleet-wide PrefixGuard (`>= 0.85`) and
  `> 2 KiB` tool-output spill gate across all 6 domain Techne profiles.
"""

from __future__ import annotations

import copy
import json
import math
import os
import pathlib
import re
from typing import Any

SCORECARD_SCHEMA = "aristoteles.oikos.scorecard-v1"
ANOMALY_SLICE_SCHEMA = "aristoteles.oikos.otlp_trajectory_anomaly_slice-v1"
PRESSURE_LENS_SCHEMA = "aristoteles.oikos.slice_pressure_lens-v1"
FLEET_GATE_SCHEMA = "aristoteles.oikos.fleet_prefix_spill_gate-v1"

DEFAULT_MAX_TOOL_OUTPUT_BYTES = 2048
DEFAULT_MIN_PREFIX_HIT_RATE = 0.85
LOCAL_STORAGE_MODE = 0o600

CANONICAL_SLICES = (
    "oikos-core.slice",
    "modulo-plane.slice",
    "praxis-cells.slice",
    "oikos-solvers.slice",
)

CANONICAL_DOMAIN_PROFILES = (
    "security-mev",
    "software-formal",
    "epistemic-research",
    "hardware-eda",
    "sovereign-ops-life",
    "personal-vault",
)

# ADR-0014 strict allowlist: ONLY numeric counters, enums, SHA-256 pointers, and structural IDs.
# No raw prompts, completions, file paths, journal titles, or proprietary NDA PDK/RTL names.
ALLOWED_SPAN_ATTRIBUTES: frozenset[str] = frozenset({
    # W3C / OpenTelemetry structural metadata
    "service.name",
    "service.version",
    "span.kind",
    "traceparent",
    "otel.status_code",
    # ADR-0014 / GenAI zero-content metrics
    "gen_ai.system",
    "gen_ai.operation.name",
    "gen_ai.request.model",
    "gen_ai.response.model",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.usage.cache_read_input_tokens",
    "gen_ai.usage.cache_creation_input_tokens",
    # Custody & TLP classification (enum only)
    "aristoteles.custody.class",
    "aristoteles.custody.tier",
    "aristoteles.custody.tlp",
    "aristoteles.custody.airgap_enforced",
    # Oikos host, cgroup slices, flock & governor (ADR-0019)
    "aristoteles.oikos.host_profile",
    "aristoteles.oikos.slice",
    "aristoteles.oikos.solver_kind",
    "aristoteles.oikos.slot",
    "aristoteles.oikos.flock_wait_ms",
    "aristoteles.oikos.heavy_solver_flock_wait_ms",
    "aristoteles.oikos.model_ram_yielded_mib",
    "aristoteles.oikos.model_yield_duration_ms",
    "aristoteles.oikos.model_yield_count",
    "aristoteles.oikos.model_ram_restored_mib",
    "aristoteles.oikos.model_restore_duration_ms",
    "aristoteles.oikos.psi_mem_some_avg60",
    "aristoteles.oikos.psi_io_some_avg60",
    "aristoteles.oikos.oom_kills",
    # Techne / Praxis trajectory & PrefixGuard metrics (ADR-0014 / OIKOS-109)
    "aristoteles.techne.profile",
    "aristoteles.techne.tool_name",
    "aristoteles.techne.tool_output_bytes",
    "aristoteles.techne.tool_spill",
    "aristoteles.techne.prefix_cache_hit_rate",
    "aristoteles.techne.prefix_cache_hit",
    "aristoteles.techne.latency_ms",
    "aristoteles.techne.retry_count",
    "aristoteles.techne.error_code",
    "aristoteles.praxis.node_id",
    "aristoteles.praxis.worktree_count",
    "aristoteles.praxis.duration_ms",
    "aristoteles.praxis.status",
    # Subscription pools of the agent worker (praxis.quota): names and numbers only
    "aristoteles.quota.pool_id",
    "aristoteles.quota.model_id",
    "aristoteles.quota.remaining_5h_pct",
    "aristoteles.quota.remaining_weekly_pct",
    "aristoteles.quota.spillover_triggered",
    "aristoteles.quota.parked_until_epoch_sec",
    # Morphe / Domain IV zero-content hardware EDA metrics (ADR-0018 MORPHE-116)
    "aristoteles.morphe.stage",
    "aristoteles.morphe.cell_count",
    "aristoteles.morphe.wns_ns",
    "aristoteles.morphe.tns_ns",
    "aristoteles.morphe.drc_count",
    "aristoteles.morphe.lvs_mismatches",
    "aristoteles.morphe.solver_runtime_ms",
    "aristoteles.morphe.artifact_sha256",
    # Logos / Chora / Laplace / Basanos / Modulo zero-content metrics
    "aristoteles.logos.solver",
    "aristoteles.logos.status",
    "aristoteles.logos.runtime_ms",
    "aristoteles.logos.lane",
    "aristoteles.logos.slice_name",
    "aristoteles.logos.operation",
    "aristoteles.logos.verdict",
    "aristoteles.logos.outcome",
    "aristoteles.logos.memory_mib",
    "aristoteles.logos.wall_ms",
    "aristoteles.logos.flock_bypassed",
    "aristoteles.logos.heavy_flock_wait_ms",
    "aristoteles.logos.cover_obligations_satisfied",
    "aristoteles.logos.receipt_sha256",
    "aristoteles.laplace.lane",
    "aristoteles.laplace.slice_name",
    "aristoteles.laplace.operation",
    "aristoteles.laplace.verdict",
    "aristoteles.laplace.outcome",
    "aristoteles.laplace.epochs_diverged",
    "aristoteles.laplace.heavy_flock_wait_ms",
    "aristoteles.laplace.flock_bypassed",
    "aristoteles.laplace.cow_working_set_mib",
    "aristoteles.laplace.wall_ms",
    "aristoteles.laplace.cycles",
    "aristoteles.laplace.minimized_events_count",
    "aristoteles.laplace.schedule_sha256",
    "aristoteles.laplace.receipt_sha256",
    "aristoteles.chora.iterations",
    "aristoteles.chora.runtime_ms",
    "aristoteles.chora.worst_droop_mv",
    "aristoteles.chora.peak_junction_c",
    "aristoteles.chora.lane",
    "aristoteles.chora.operation",
    "aristoteles.chora.arena_mib",
    "aristoteles.chora.threads",
    "aristoteles.chora.wall_ms",
    "aristoteles.chora.rss_mib",
    "aristoteles.chora.flock_bypassed",
    "aristoteles.basanos.phase",
    "aristoteles.basanos.finding_count",
    "aristoteles.modulo.workflow",
    "aristoteles.modulo.decision_status",
    "aristoteles.content.sha256",
})

# Path-like patterns rejected even if someone tries to smuggle a raw filesystem path into an allowlisted string field.
_RAW_PATH_PATTERN = re.compile(
    r"(^|/)(home|Users|var/lib/oikos|etc|srv|tmp|private|root)/|[A-Za-z]:\\\\"
)


def _extract_attr_value(raw: Any) -> Any:
    """Unwrap an OTLP AnyValue dict (`stringValue`, `intValue`, `doubleValue`, `boolValue`) or plain scalar."""
    if isinstance(raw, dict):
        for field_name in ("stringValue", "intValue", "doubleValue", "boolValue"):
            if field_name in raw:
                return raw[field_name]
    return raw


def _is_safe_value(key: str, raw_val: Any) -> bool:
    """Ensure allowlisted string values never carry raw filesystem paths or oversize text blobs."""
    val = _extract_attr_value(raw_val)
    if isinstance(val, (int, float, bool)) or val is None:
        return True
    if isinstance(val, str):
        if len(val) > 256:
            return False
        return not _RAW_PATH_PATTERN.search(val)
    return False


def _scrub_attr_container(
    attributes: Any,
    allowlist: frozenset[str],
) -> tuple[Any, list[str]]:
    """Scrub either a Python dict or an OTLP KeyValue list against `allowlist`."""
    dropped: list[str] = []
    if isinstance(attributes, dict):
        cleaned: dict[str, Any] = {}
        for key, value in attributes.items():
            if isinstance(key, str) and key in allowlist and _is_safe_value(key, value):
                cleaned[key] = value
            else:
                dropped.append(str(key))
        return cleaned, dropped

    if isinstance(attributes, list):
        cleaned_list: list[Any] = []
        for entry in attributes:
            if not isinstance(entry, dict):
                dropped.append("<malformed>")
                continue
            key = entry.get("key")
            value = entry.get("value")
            if isinstance(key, str) and key in allowlist and _is_safe_value(key, value):
                cleaned_list.append(entry)
            else:
                dropped.append(str(key))
        return cleaned_list, dropped

    return attributes, dropped


def _load_or_init_scorecard(
    scorecard: dict[str, Any] | None,
    scorecard_path: pathlib.Path | str | None,
) -> dict[str, Any]:
    if scorecard is not None:
        board = scorecard
    elif scorecard_path is not None and pathlib.Path(scorecard_path).is_file():
        board = json.loads(pathlib.Path(scorecard_path).read_text(encoding="utf-8"))
    else:
        board = {}
    board.setdefault("schema", SCORECARD_SCHEMA)
    board.setdefault("total_spans_scrubbed", 0)
    board.setdefault("otlp_schema_violation_count", 0)
    board.setdefault("violating_attribute_keys", {})
    return board


def _persist_scorecard(scorecard_path: pathlib.Path | str, board: dict[str, Any]) -> None:
    target = pathlib.Path(scorecard_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, LOCAL_STORAGE_MODE)
    try:
        os.fchmod(fd, LOCAL_STORAGE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(board, indent=2, sort_keys=True) + "\n")
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, target)
    os.chmod(target, LOCAL_STORAGE_MODE)


def scrub_otlp_span(
    span: dict[str, Any],
    *,
    scorecard: dict[str, Any] | None = None,
    scorecard_path: pathlib.Path | str | None = None,
    allowlist: frozenset[str] = ALLOWED_SPAN_ATTRIBUTES,
) -> dict[str, Any]:
    """Scrub a single OTLP span against the ADR-0014 strict allowlist (`SAB-OPS-04`).

    Drops any attribute in `attributes`, `events[*].attributes`, or `resource.attributes` whose
    key is not in `allowlist` (or whose string value leaks a raw path / oversize content) and
    increments `otlp_schema_violation_count` in `scorecard.json`.

    Returns:
        {
            "span": <scrubbed_span>,
            "dropped_attributes": [<sorted dropped key names>],
            "violation_count": <int>,
            "scorecard": <updated scorecard dict>,
        }
    """
    cleaned = copy.deepcopy(span)
    dropped: list[str] = []

    if "attributes" in cleaned:
        cleaned["attributes"], removed = _scrub_attr_container(cleaned["attributes"], allowlist)
        dropped.extend(removed)

    if isinstance(cleaned.get("events"), list):
        for event in cleaned["events"]:
            if isinstance(event, dict) and "attributes" in event:
                event["attributes"], removed = _scrub_attr_container(event["attributes"], allowlist)
                dropped.extend(removed)

    resource = cleaned.get("resource")
    if isinstance(resource, dict) and "attributes" in resource:
        resource["attributes"], removed = _scrub_attr_container(resource["attributes"], allowlist)
        dropped.extend(removed)

    board = _load_or_init_scorecard(scorecard, scorecard_path)
    board["total_spans_scrubbed"] = int(board.get("total_spans_scrubbed", 0)) + 1
    if dropped:
        board["otlp_schema_violation_count"] = int(board.get("otlp_schema_violation_count", 0)) + len(dropped)
        key_counts = board.setdefault("violating_attribute_keys", {})
        for key in dropped:
            key_counts[key] = int(key_counts.get(key, 0)) + 1

    if scorecard_path is not None:
        _persist_scorecard(scorecard_path, board)

    return {
        "span": cleaned,
        "dropped_attributes": sorted(dropped),
        "violation_count": len(dropped),
        "scorecard": board,
    }


def _span_attrs_as_dict(span: dict[str, Any]) -> dict[str, Any]:
    raw = span.get("attributes")
    if isinstance(raw, dict):
        return {k: _extract_attr_value(v) for k, v in raw.items()}
    if isinstance(raw, list):
        result: dict[str, Any] = {}
        for item in raw:
            if isinstance(item, dict) and isinstance(item.get("key"), str):
                result[item["key"]] = _extract_attr_value(item.get("value"))
        return result
    return {}


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 3)
    interp = ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)
    return round(interp, 3)


def _compact_json_bytes(obj: Any) -> int:
    return len(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _trim_to_byte_budget(payload: dict[str, Any], list_keys: tuple[str, ...], max_bytes: int) -> dict[str, Any]:
    """Deterministically shrink ranked tail lists until compact JSON fits within `max_bytes`."""
    while _compact_json_bytes(payload) > max_bytes:
        trimmed = False
        for key in list_keys:
            items = payload.get(key)
            if isinstance(items, list) and items:
                items.pop()
                payload["truncated"] = True
                trimmed = True
                if _compact_json_bytes(payload) <= max_bytes:
                    break
        if not trimmed:
            break
    return payload


def otlp_trajectory_anomaly_slice(
    spans: list[dict[str, Any]],
    *,
    prefix_hit_floor: float = DEFAULT_MIN_PREFIX_HIT_RATE,
    max_tool_output_bytes: int = DEFAULT_MAX_TOOL_OUTPUT_BYTES,
    retry_threshold: int = 3,
    top_k: int = 5,
    max_bytes: int = DEFAULT_MAX_TOOL_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Compute a strictly sub-2 KiB ADR-0014 trajectory anomaly summary over zero-content spans."""
    scorecard: dict[str, Any] = {}
    failing_tools: dict[str, dict[str, Any]] = {}
    spilling_tools: dict[str, dict[str, Any]] = {}
    retry_spirals: list[dict[str, Any]] = []
    prefix_rates: list[float] = []
    prefix_breaches: list[dict[str, Any]] = []
    total_spills = 0

    for raw_span in spans:
        scrubbed = scrub_otlp_span(raw_span, scorecard=scorecard)
        attrs = _span_attrs_as_dict(scrubbed["span"])

        tool = str(attrs.get("aristoteles.techne.tool_name") or scrubbed["span"].get("name") or "unknown")
        profile_name = str(attrs.get("aristoteles.techne.profile") or "unknown")
        status = str(attrs.get("otel.status_code") or attrs.get("aristoteles.praxis.status") or "OK").upper()
        error_code = attrs.get("aristoteles.techne.error_code")
        latency_ms = float(attrs.get("aristoteles.techne.latency_ms") or 0.0)

        if status in ("ERROR", "FAILED") or (error_code is not None and str(error_code) != ""):
            entry = failing_tools.setdefault(tool, {"tool": tool, "errors": 0, "latencies": []})
            entry["errors"] += 1
            entry["latencies"].append(latency_ms)

        out_bytes = attrs.get("aristoteles.techne.tool_output_bytes")
        spill_flag = bool(attrs.get("aristoteles.techne.tool_spill"))
        if (isinstance(out_bytes, (int, float)) and out_bytes > max_tool_output_bytes) or spill_flag:
            total_spills += 1
            s_entry = spilling_tools.setdefault(tool, {"tool": tool, "spills": 0, "max_bytes": 0})
            s_entry["spills"] += 1
            if isinstance(out_bytes, (int, float)):
                s_entry["max_bytes"] = max(s_entry["max_bytes"], int(out_bytes))

        hit_rate = attrs.get("aristoteles.techne.prefix_cache_hit_rate")
        if isinstance(hit_rate, (int, float)):
            rate_f = float(hit_rate)
            prefix_rates.append(rate_f)
            if rate_f < prefix_hit_floor:
                prefix_breaches.append({"profile": profile_name, "tool": tool, "hit_rate": round(rate_f, 4)})

        retries = attrs.get("aristoteles.techne.retry_count")
        if isinstance(retries, (int, float)) and int(retries) >= retry_threshold:
            retry_spirals.append(
                {
                    "tool": tool,
                    "node": str(attrs.get("aristoteles.praxis.node_id") or ""),
                    "retries": int(retries),
                }
            )

    top_failing = [
        {
            "tool": item["tool"],
            "errors": item["errors"],
            "p99_ms": _percentile(item["latencies"], 99.0),
        }
        for item in sorted(failing_tools.values(), key=lambda x: (-x["errors"], x["tool"]))[:top_k]
    ]
    top_spilling = sorted(spilling_tools.values(), key=lambda x: (-x["spills"], -x["max_bytes"], x["tool"]))[:top_k]
    retry_spirals = sorted(retry_spirals, key=lambda x: (-x["retries"], x["tool"]))[:top_k]
    prefix_breaches = sorted(prefix_breaches, key=lambda x: (x["hit_rate"], x["profile"]))[:top_k]

    mean_prefix = round(sum(prefix_rates) / len(prefix_rates), 4) if prefix_rates else 1.0
    payload: dict[str, Any] = {
        "schema": ANOMALY_SLICE_SCHEMA,
        "total_spans": len(spans),
        "otlp_schema_violation_count": int(scorecard.get("otlp_schema_violation_count", 0)),
        "prefix_guard_mean_hit_rate": mean_prefix,
        "prefix_guard_breaches": prefix_breaches,
        "tool_spill_count": total_spills,
        "top_spilling_tools": top_spilling,
        "top_failing_tools": top_failing,
        "retry_spirals": retry_spirals,
        "truncated": False,
    }
    return _trim_to_byte_budget(
        payload,
        ("retry_spirals", "prefix_breaches", "top_spilling_tools", "top_failing_tools"),
        max_bytes,
    )


def oikos_slice_pressure_lens(
    slice_metrics: dict[str, dict[str, Any]],
    flock_wait_samples_ms: list[float] | tuple[float, ...],
    *,
    host_profile: str = "compact_16gb",
    active_flock_holders: int = 0,
    max_bytes: int = DEFAULT_MAX_TOOL_OUTPUT_BYTES,
) -> dict[str, Any]:
    """OIKOS-106 Cognitive Ops Lens: strictly sub-2 KiB PSI/cgroup/flock wait p50/p99 summary."""
    slices_summary: dict[str, dict[str, Any]] = {}
    alerts: list[str] = []
    worst_level = "nominal"

    def _elevate(level: str) -> None:
        nonlocal worst_level
        order = {"nominal": 0, "elevated": 1, "critical": 2}
        if order[level] > order[worst_level]:
            worst_level = level

    for name in CANONICAL_SLICES:
        raw = slice_metrics.get(name) or {}
        cur_mib = round(float(raw.get("memory_current_mib", 0.0)), 1)
        peak_mib = round(float(raw.get("memory_peak_mib", cur_mib)), 1)
        max_mib = round(float(raw.get("memory_max_mib", 0.0)), 1)
        util_pct = round((cur_mib / max_mib) * 100.0, 1) if max_mib > 0 else 0.0
        oom_kills = int(raw.get("oom_kills", 0))
        psi_cpu = round(float(raw.get("psi_cpu_some_avg60", 0.0)), 2)
        psi_mem_some = round(float(raw.get("psi_mem_some_avg60", 0.0)), 2)
        psi_mem_full = round(float(raw.get("psi_mem_full_avg60", 0.0)), 2)
        psi_io_some = round(float(raw.get("psi_io_some_avg60", 0.0)), 2)

        slices_summary[name] = {
            "cur_mib": cur_mib,
            "peak_mib": peak_mib,
            "max_mib": max_mib,
            "util_pct": util_pct,
            "oom": oom_kills,
            "psi_cpu": psi_cpu,
            "psi_mem": psi_mem_some,
            "psi_mem_full": psi_mem_full,
            "psi_io": psi_io_some,
        }

        if oom_kills > 0 or psi_mem_full >= 10.0:
            _elevate("critical")
            alerts.append(f"{name}:oom={oom_kills},psi_mem_full={psi_mem_full}")
        elif util_pct >= 85.0 or psi_mem_some >= 25.0 or psi_io_some >= 40.0:
            _elevate("elevated")
            alerts.append(f"{name}:util={util_pct}%,psi_mem={psi_mem_some}")

    waits = [float(w) for w in flock_wait_samples_ms]
    flock_summary = {
        "samples": len(waits),
        "p50_ms": _percentile(waits, 50.0),
        "p99_ms": _percentile(waits, 99.0),
        "max_ms": round(max(waits), 3) if waits else 0.0,
        "holders": int(active_flock_holders),
    }
    if flock_summary["p99_ms"] >= 30_000.0:
        _elevate("elevated")
        alerts.append(f"flock:p99_ms={flock_summary['p99_ms']}")

    payload: dict[str, Any] = {
        "schema": PRESSURE_LENS_SCHEMA,
        "host": host_profile,
        "status": worst_level,
        "slices": slices_summary,
        "flock": flock_summary,
        "alerts": alerts,
        "truncated": False,
    }
    return _trim_to_byte_budget(payload, ("alerts",), max_bytes)


def check_fleet_prefix_and_spill_gate(
    profile_reports: dict[str, dict[str, Any]],
    *,
    min_prefix_hit_rate: float = DEFAULT_MIN_PREFIX_HIT_RATE,
    max_tool_output_bytes: int = DEFAULT_MAX_TOOL_OUTPUT_BYTES,
    required_profiles: tuple[str, ...] | list[str] | None = CANONICAL_DOMAIN_PROFILES,
) -> dict[str, Any]:
    """OIKOS-109 fleet-wide CI gate enforcing PrefixGuard (>= 0.85) and <= 2 KiB tool outputs.

    Each entry in `profile_reports` may provide:
    - `prefix_cache_hit_rate`: float in [0.0, 1.0]
    - `max_tool_output_bytes`: int (largest observed tool payload size in bytes)
    - `tool_spill_count`: int (optional, count of outputs > `max_tool_output_bytes`)
    - `otlp_schema_violation_count`: int (optional, must be 0)
    """
    violations: list[dict[str, Any]] = []
    evaluated: dict[str, dict[str, Any]] = {}

    if required_profiles:
        for req in required_profiles:
            if req not in profile_reports:
                violations.append(
                    {
                        "profile": req,
                        "rule": "missing_profile",
                        "detail": f"required domain profile {req!r} missing from fleet telemetry report",
                    }
                )

    for profile_name in sorted(profile_reports):
        report = profile_reports[profile_name]
        if not isinstance(report, dict):
            violations.append(
                {
                    "profile": profile_name,
                    "rule": "invalid_report",
                    "detail": "profile report must be a dict",
                }
            )
            continue

        hit_rate = report.get("prefix_cache_hit_rate")
        max_out = int(report.get("max_tool_output_bytes", 0))
        spills = int(report.get("tool_spill_count", 0))
        schema_violations = int(report.get("otlp_schema_violation_count", 0))

        profile_ok = True
        if not isinstance(hit_rate, (int, float)) or float(hit_rate) < min_prefix_hit_rate:
            profile_ok = False
            violations.append(
                {
                    "profile": profile_name,
                    "rule": "prefix_guard_floor",
                    "observed": hit_rate,
                    "required_min": min_prefix_hit_rate,
                }
            )
        if max_out > max_tool_output_bytes or spills > 0:
            profile_ok = False
            violations.append(
                {
                    "profile": profile_name,
                    "rule": "tool_output_spill",
                    "observed_max_bytes": max_out,
                    "observed_spills": spills,
                    "limit_bytes": max_tool_output_bytes,
                }
            )
        if schema_violations > 0:
            profile_ok = False
            violations.append(
                {
                    "profile": profile_name,
                    "rule": "otlp_schema_violation",
                    "observed_violations": schema_violations,
                }
            )

        evaluated[profile_name] = {
            "passed": profile_ok,
            "prefix_cache_hit_rate": round(float(hit_rate), 4) if isinstance(hit_rate, (int, float)) else None,
            "max_tool_output_bytes": max_out,
            "tool_spill_count": spills,
            "otlp_schema_violation_count": schema_violations,
        }

    return {
        "schema": FLEET_GATE_SCHEMA,
        "passed": len(violations) == 0 and len(evaluated) > 0,
        "min_prefix_hit_rate": min_prefix_hit_rate,
        "max_tool_output_bytes": max_tool_output_bytes,
        "profiles": evaluated,
        "violations": violations,
    }
