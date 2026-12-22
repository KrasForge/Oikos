"""Reads one trace from Tempo and checks that it is one tree with the right parents.

trace_check.py request TRACE CALLER    the request of a user: Modulo, Praxis, Techne and Noesis
trace_check.py mcp TRACE CALLER        Techne's MCP bridge and Noesis
"""
import base64
import json
import sys
import time
import urllib.error
import urllib.request

TEMPO = "http://localhost:3200"
SERVER, CLIENT = "SPAN_KIND_SERVER", "SPAN_KIND_CLIENT"
what, trace, caller = sys.argv[1:]


def load():
    request = urllib.request.Request(f"{TEMPO}/api/v2/traces/{trace}", headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read().decode()
    except (urllib.error.URLError, OSError):
        return "", {}
    spans = {}
    for group in json.loads(raw).get("trace", {}).get("resourceSpans", []):
        resource = {a["key"]: a["value"].get("stringValue") for a in group["resource"]["attributes"]}
        for scope in group["scopeSpans"]:
            for s in scope["spans"]:
                spans[base64.b64decode(s["spanId"]).hex()] = {
                    "service": resource["service.name"], "namespace": resource.get("k8s.namespace.name"), "name": s["name"], "kind": s["kind"],
                    "parent": base64.b64decode(s.get("parentSpanId", "")).hex(),
                    "to": next((a["value"].get("stringValue") for a in s.get("attributes", []) if a["key"] == "server.address"), None)}
    return raw, spans


def problems(spans):
    found = []

    def one(service, kind, name):
        hits = [(i, s) for i, s in spans.items() if (s["service"], s["kind"], s["name"]) == (service, kind, name)]
        if not hits:
            found.append(f"no {kind} span {name!r} of {service}")
        return hits[0] if hits else (None, None)

    def called_by(span, service, peer):
        """The parent is that service's client span to this peer."""
        up = spans.get(span["parent"]) if span else None
        if span and not (up and (up["service"], up["kind"]) == (service, CLIENT) and str(up["to"]).startswith(peer)):
            found.append(f"{span['service']} {span['name']} has the parent {up}")
        return up

    def below(span, top):
        """Somewhere under the span `top`."""
        if span is None:
            return
        while span:
            if span["parent"] == top:
                return
            span = spans.get(span["parent"])
        found.append(f"a client span is not below {top}")

    tops = [s for s in spans.values() if s["parent"] not in spans]
    if len(tops) != 1 or tops[0]["parent"] != caller:
        found.append(f"not one tree under the caller: {tops}")
    if what == "request":
        modulo, _ = one("modulo-backend", SERVER, "POST /api/praxis/processes")
        praxis_id, praxis = one("praxis", SERVER, "POST /v1/processes")
        _, noesis = one("noesis", SERVER, "GET /api/v1/kb/{domain}/search")
        techne_id, techne = one("techne", SERVER, "POST /v1/worker")
        below(called_by(praxis, "modulo-backend", "praxis.praxis.svc"), modulo)
        below(called_by(noesis, "praxis", "noesis.noesis.svc"), praxis_id)
        below(called_by(techne, "praxis", "techne-worker-0."), praxis_id)
        if not any((s["service"], s["kind"], s["parent"], s["to"]) == ("techne", CLIENT, techne_id, "127.0.0.1") for s in spans.values()):
            found.append("no model call below the dispatch")
    else:
        _, noesis = one("noesis", SERVER, "POST /mcp")
        called_by(noesis, "techne", "noesis.noesis.svc")
    for s in spans.values():
        if s["namespace"] != s["service"].removesuffix("-backend"):
            found.append(f"a span of {s['service']} came from namespace {s['namespace']}")
    return found


end = time.time() + 120
while True:
    raw, spans = load()
    wrong = problems(spans)
    if not wrong or time.time() > end:
        break
    time.sleep(4)


def show(parent, depth):
    for i, s in sorted(spans.items(), key=lambda item: item[1]["name"]):
        if s["parent"] == parent:
            print("  " * depth + f"{s['service']}: {s['name']} [{s['kind'].removeprefix('SPAN_KIND_').lower()}]" + (f" -> {s['to']}" if s["to"] else ""))
            show(i, depth + 1)


show(caller, 1)
if "private-marker" in raw or "Bearer" in raw or "eyJ" in raw:
    wrong.append("content or a token is in the trace")
if wrong:
    sys.exit("\n".join(["wrong:", *wrong]))
print(f"one tree of {len(spans)} spans from {len({s['service'] for s in spans.values()})} services")
