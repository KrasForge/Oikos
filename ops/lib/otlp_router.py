"""ADR-0014 (OIKOS-140) Custody-Class OTLP Routing Guard.

Enforces two telemetry security invariants before any span is persisted or forwarded:

* OBS-INV-01 (Zero-Content-by-Default): Strips plaintext `gen_ai.prompt` and
  `gen_ai.completion` attributes (including `gen_ai.prompt.*` and
  `gen_ai.completion.*` subkeys) from spans, span events, and resource attributes.
  Token counters, model identifiers, and content SHA-256 pointers remain intact.
* OBS-INV-02 (Custody-Tagged Routing): Spans with `aristoteles.custody.class` in
  `('engagement_airgap', 'owner_private', 'tlp_restricted')` — as well as spans with
  a missing or unrecognized custody class (fail-closed) — are NEVER forwarded to a
  remote `OTEL_EXPORTER_OTLP_ENDPOINT` (such as `victoriatraces.oikos.internal:4318`).
  They are dropped from remote forwarding and written strictly to local run storage
  with `0600` permissions. Only `public_reference` and `topical_corpus` spans may
  forward remotely when the `observability-traces` profile is active.
"""
import copy
import json
import os
import pathlib
import urllib.parse
import urllib.request

ROUTER_SCHEMA = "oikos.otlp-custody-router.v1"

CUSTODY_CLASS_ATTR = "aristoteles.custody.class"
LOCAL_ONLY_CUSTODY_CLASSES = frozenset({
    "engagement_airgap",
    "owner_private",
    "tlp_restricted",
})
REMOTE_ALLOWED_CUSTODY_CLASSES = frozenset({
    "public_reference",
    "topical_corpus",
})

FORBIDDEN_CONTENT_ATTRIBUTES = frozenset({
    "gen_ai.prompt",
    "gen_ai.completion",
})
FORBIDDEN_CONTENT_PREFIXES = (
    "gen_ai.prompt.",
    "gen_ai.completion.",
)

DEFAULT_OTLP_ENDPOINT = "http://victoriatraces.oikos.internal:4318"
DEFAULT_OTLP_TRACES_PATH = "/insert/opentelemetry/v1/traces"
LOCAL_STORAGE_MODE = 0o600


def is_forbidden_content_key(key):
    """Return True if an attribute key carries forbidden plaintext prompt/completion content."""
    if not isinstance(key, str):
        return False
    lowered = key.strip().lower()
    return lowered in FORBIDDEN_CONTENT_ATTRIBUTES or lowered.startswith(FORBIDDEN_CONTENT_PREFIXES)


def _otlp_value_to_str(raw):
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict) and "stringValue" in raw:
        val = raw["stringValue"]
        return val if isinstance(val, str) else None
    return None


def _get_attr(attributes, key):
    if isinstance(attributes, dict):
        return _otlp_value_to_str(attributes.get(key))
    if isinstance(attributes, list):
        for entry in attributes:
            if isinstance(entry, dict) and entry.get("key") == key:
                return _otlp_value_to_str(entry.get("value"))
    return None


def _strip_forbidden_attrs(attributes):
    """Remove OBS-INV-01 forbidden keys from either a dict or an OTLP KeyValue list."""
    stripped = []
    if isinstance(attributes, dict):
        cleaned = {}
        for key, value in attributes.items():
            if is_forbidden_content_key(key):
                stripped.append(key)
            else:
                cleaned[key] = value
        return cleaned, stripped
    if isinstance(attributes, list):
        cleaned = []
        for entry in attributes:
            if isinstance(entry, dict) and is_forbidden_content_key(entry.get("key")):
                stripped.append(entry["key"])
            else:
                cleaned.append(entry)
        return cleaned, stripped
    return attributes, stripped


def sanitize_attributes(attributes):
    """Return (sanitized_attributes, stripped_keys) enforcing OBS-INV-01."""
    return _strip_forbidden_attrs(copy.deepcopy(attributes))


def sanitize_span(span):
    """Return (sanitized_span, stripped_keys) with all OBS-INV-01 plaintext content removed."""
    cleaned = copy.deepcopy(span)
    stripped = []

    if "attributes" in cleaned:
        cleaned["attributes"], removed = _strip_forbidden_attrs(cleaned["attributes"])
        stripped.extend(removed)

    events = cleaned.get("events")
    if isinstance(events, list):
        for event in events:
            if isinstance(event, dict) and "attributes" in event:
                event["attributes"], removed = _strip_forbidden_attrs(event["attributes"])
                stripped.extend(removed)

    return cleaned, sorted(stripped)


def extract_custody_class(span, resource_attributes=None):
    """Extract `aristoteles.custody.class` from span attributes, falling back to resource attributes."""
    raw = _get_attr(span.get("attributes"), CUSTODY_CLASS_ATTR)
    if raw is None and resource_attributes is not None:
        raw = _get_attr(resource_attributes, CUSTODY_CLASS_ATTR)
    if raw is None:
        return None
    normalized = raw.strip().lower()
    return normalized or None


def classify_span(span, resource_attributes=None):
    """Return 'remote_allowed' iff custody class permits remote OTLP forwarding; fail closed otherwise."""
    custody = extract_custody_class(span, resource_attributes=resource_attributes)
    if custody in REMOTE_ALLOWED_CUSTODY_CLASSES:
        return "remote_allowed"
    return "local_only"


def is_remote_allowed(span, resource_attributes=None):
    """Boolean convenience wrapper over classify_span()."""
    return classify_span(span, resource_attributes=resource_attributes) == "remote_allowed"


def resolve_otlp_traces_url(endpoint):
    """Normalize an OTLP/HTTP endpoint URL to a concrete traces ingest URL."""
    base = (endpoint or "").strip()
    if not base:
        return ""
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"invalid OTLP/HTTP endpoint URL: {endpoint!r}")
    if parsed.path in ("", "/"):
        return urllib.parse.urlunparse(parsed._replace(path=DEFAULT_OTLP_TRACES_PATH))
    return base


def write_local_spans(local_path, spans, *, resource_attributes=None):
    """Append sanitized spans to local run storage strictly with 0600 permissions."""
    target = pathlib.Path(local_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_APPEND | os.O_WRONLY, LOCAL_STORAGE_MODE)
    try:
        os.fchmod(fd, LOCAL_STORAGE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for span in spans:
                record = dict(span)
                if resource_attributes is not None and "resource" not in record:
                    record["resource"] = {"attributes": resource_attributes}
                handle.write(json.dumps(record, sort_keys=True) + "\n")
    except Exception:
        # fd is closed by os.fdopen once wrapped; ensure mode if file exists.
        if target.exists():
            os.chmod(target, LOCAL_STORAGE_MODE)
        raise
    os.chmod(target, LOCAL_STORAGE_MODE)
    return target


def build_otlp_payload(spans, *, resource_attributes=None):
    """Build an OTLP/JSON ExportTraceServiceRequest body for remote forwarding."""
    resource = {}
    if resource_attributes is not None:
        resource["attributes"] = resource_attributes
    return {
        "resourceSpans": [
            {
                "resource": resource,
                "scopeSpans": [
                    {
                        "scope": {"name": "oikos.otlp_router"},
                        "spans": list(spans),
                    }
                ],
            }
        ]
    }


def post_otlp_json(url, payload, *, timeout=5.0):
    """POST an OTLP/JSON trace batch to an internal collector endpoint."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status)


class CustodyOtlpRouter:
    """Deterministic custody-class OTLP router enforcing ADR-0014 OBS-INV-01 and OBS-INV-02."""

    def __init__(
        self,
        *,
        local_path,
        endpoint=None,
        remote_enabled=False,
        record_all_locally=True,
        sender=None,
        timeout=5.0,
    ):
        self.local_path = pathlib.Path(local_path)
        self.endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "") if endpoint is None else endpoint
        self.remote_enabled = bool(remote_enabled)
        self.record_all_locally = bool(record_all_locally)
        self.sender = sender or post_otlp_json
        self.timeout = float(timeout)

    def route(self, spans, *, resource_attributes=None):
        """Sanitize, classify, persist locally (0600), and forward only permitted spans remotely."""
        sanitized_resource = None
        stripped_keys = []
        if resource_attributes is not None:
            sanitized_resource, res_removed = sanitize_attributes(resource_attributes)
            stripped_keys.extend(res_removed)

        local_batch = []
        remote_batch = []
        dropped_by_custody = {}

        for raw_span in spans:
            clean_span, span_removed = sanitize_span(raw_span)
            stripped_keys.extend(span_removed)
            custody = extract_custody_class(clean_span, resource_attributes=sanitized_resource)
            allowed = custody in REMOTE_ALLOWED_CUSTODY_CLASSES

            if allowed:
                if self.record_all_locally:
                    local_batch.append(clean_span)
                remote_batch.append(clean_span)
            else:
                local_batch.append(clean_span)
                reason = custody or "unspecified"
                dropped_by_custody[reason] = dropped_by_custody.get(reason, 0) + 1

        if local_batch:
            write_local_spans(self.local_path, local_batch, resource_attributes=sanitized_resource)

        forwarded_count = 0
        resolved_url = None
        if self.remote_enabled and self.endpoint and remote_batch:
            resolved_url = resolve_otlp_traces_url(self.endpoint)
            payload = build_otlp_payload(remote_batch, resource_attributes=sanitized_resource)
            self.sender(resolved_url, payload, timeout=self.timeout)
            forwarded_count = len(remote_batch)

        return {
            "schema": ROUTER_SCHEMA,
            "total": len(spans),
            "local_written": len(local_batch),
            "remote_forwarded": forwarded_count,
            "remote_dropped": sum(dropped_by_custody.values()),
            "remote_dropped_by_custody": dropped_by_custody,
            "stripped_content_attributes": sorted(stripped_keys),
            "local_path": str(self.local_path),
            "endpoint": resolved_url,
        }
