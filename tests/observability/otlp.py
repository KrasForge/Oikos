"""OTLP over HTTP with the standard library: enough to send logs and spans in tests."""
import json
import os
import time
import urllib.request


def value(item):
    if isinstance(item, bool):
        return {"boolValue": item}
    if isinstance(item, int):
        return {"intValue": str(item)}
    if isinstance(item, dict):
        return {"kvlistValue": {"values": attributes(item)}}
    if isinstance(item, list):
        return {"arrayValue": {"values": [value(i) for i in item]}}
    return {"stringValue": item}


def attributes(items):
    return [{"key": key, "value": value(item)} for key, item in items.items()]


def http(url, body=None, headers=None):
    request = urllib.request.Request(url, body, headers or {})
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read().decode()


def send(endpoint, signal, resource, records):
    """signal: logs, traces or metrics. Alloy answers 2xx only when the whole pipeline took the data."""
    outer, scope, inner = {"logs": ("resourceLogs", "scopeLogs", "logRecords"),
                           "traces": ("resourceSpans", "scopeSpans", "spans"),
                           "metrics": ("resourceMetrics", "scopeMetrics", "metrics")}[signal]
    body = {outer: [{"resource": {"attributes": attributes(resource)}, scope: [{"scope": {}, inner: records}]}]}
    http(f"{endpoint}/v1/{signal}", json.dumps(body).encode(), {"Content-Type": "application/json"})


def log(body, **attrs):
    return {"timeUnixNano": str(time.time_ns()), "severityText": "INFO", "body": value(body), "attributes": attributes(attrs)}


def span(name, trace_id=None, parent="", attrs=None, start=None, **fields):
    now = time.time_ns()
    return {"traceId": trace_id or os.urandom(16).hex(), "spanId": os.urandom(8).hex(), "parentSpanId": parent,
            "name": name, "kind": 2, "startTimeUnixNano": str(start or now - 1_000_000), "endTimeUnixNano": str(now),
            "attributes": attributes(attrs or {}), **fields}
