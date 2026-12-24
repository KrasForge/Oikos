#!/usr/bin/env python3
"""Checks of the running observability stack, one function per claim. Usage: check.py NAME...
The stores are reached through the port-forwards of tests/cluster/observability.sh."""
import base64
import glob
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import otlp

ALLOY, METRICS, LOGS, TEMPO = "http://localhost:4318", "http://localhost:8428", "http://localhost:9428", "http://localhost:3200"
VMALERT, ALERTMANAGER, GRAFANA, MODULO = "http://localhost:8880", "http://localhost:9093", "https://localhost:3000", "http://localhost:8000"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def until(what, attempt, seconds=240):
    """Repeats attempt() until it returns something true; its last answer explains a failure."""
    end, last = time.time() + seconds, None
    while time.time() < end:
        try:
            last = attempt()
            if last:
                return last
        except (OSError, ValueError, KeyError) as error:
            last = repr(error)
        time.sleep(5)
    sys.exit(f"FAIL {what}: {last!r}"[:3000])


def query(expression):
    url = f"{METRICS}/api/v1/query?" + urllib.parse.urlencode({"query": expression})
    return json.loads(otlp.http(url))["data"]["result"]


def logsql(expression, limit=50):
    url = f"{LOGS}/select/logsql/query?" + urllib.parse.urlencode({"query": expression, "limit": limit})
    return [json.loads(line) for line in otlp.http(url).splitlines()]


def trace():
    """One traceparent through four services is one connected trace, and its logs carry its id."""
    trace_id, root = os.urandom(16).hex(), os.urandom(8).hex()
    otlp.http(f"{MODULO}/api/notes", headers={"traceparent": f"00-{trace_id}-{root}-01"})

    def spans():
        found = []
        for group in json.loads(otlp.http(f"{TEMPO}/api/v2/traces/{trace_id}", headers={"Accept": "application/json"}))["trace"]["resourceSpans"]:
            resource = {a["key"]: a["value"].get("stringValue") for a in group["resource"]["attributes"]}
            for scope in group["scopeSpans"]:
                found += [(resource, base64.b64decode(s["spanId"]).hex(), base64.b64decode(s["parentSpanId"]).hex()) for s in scope["spans"]]
        return found if len(found) == 4 else None

    by_parent = {parent: (resource, span) for resource, span, parent in until("four spans in Tempo", spans)}
    path, parent = [], root
    while parent in by_parent:
        resource, parent = by_parent[parent]
        path.append(resource["service.name"])
        assert resource["k8s.namespace.name"] == resource["service.name"], resource
    assert path == ["modulo", "praxis", "techne", "noesis"], path
    until("the logs of the trace", lambda: len(logsql(f'trace_id:="{trace_id}"')) == 4)
    print("ok   one traceparent is one connected trace:", " -> ".join(path))


def metrics():
    now = str(time.time_ns())
    otlp.send(ALLOY, "metrics", {"service.name": "otlp-test"}, [{"name": "oikos_otlp_test", "gauge": {"dataPoints": [
        {"asInt": "42", "timeUnixNano": now, "attributes": otlp.attributes({"api_key": "x" * 9, "color": "green"})}]}}])
    labels = until("the OTLP metric in VictoriaMetrics", lambda: query("last_over_time(oikos_otlp_test[10m])"))[0]["metric"]
    assert labels["color"] == "green" and "api_key" not in labels, labels
    for job in ("modulo-backend", "noesis", "praxis"):
        until(f"{job} scraped", lambda: query(f'up{{job="{job}"}} == 1'))
    print("ok   metrics over OTLP, and scraped from Modulo, Noesis and (mutual TLS and token) Praxis")


def podlogs(secret):
    """What a pod prints is stored without the secrets, and findable by namespace."""
    rows = until("the pod's log in VictoriaLogs", lambda: logsql('"k8s.namespace.name":="leaky" marker'))
    text = json.dumps(rows)
    assert secret not in text and text.count("REDACTED") >= 2, text
    assert rows[0]["k8s.pod.name"] == "leaky" and rows[0]["service.name"] == "leaky", rows[0]
    print("ok   pod logs scrubbed")


def alerts():
    """Rules are evaluated and fire, also for a failed sweep, reported by the committed script."""
    failed = subprocess.run([sys.executable, f"{ROOT}/apps/laplace/sweep.py", "false"], env={**os.environ, "OTEL_EXPORTER_OTLP_ENDPOINT": ALLOY})
    assert failed.returncode == 1, failed
    groups = until("rules in vmalert", lambda: json.loads(otlp.http(f"{VMALERT}/api/v1/rules"))["data"]["groups"])
    names = {group["name"] for group in groups}
    expected = {"platform", "workflow-health", "authorization_audit.rules", "oikos-dr"}
    assert expected <= names, names
    until("every rule evaluated", lambda: all(rule["lastEvaluation"] > "2001" and not rule.get("lastError") for group in
          json.loads(otlp.http(f"{VMALERT}/api/v1/rules"))["data"]["groups"] for rule in group["rules"]))

    def firing():
        return {alert["labels"]["alertname"] for alert in json.loads(otlp.http(f"{ALERTMANAGER}/api/v2/alerts"))}
    until("alerts in Alertmanager", lambda: {"OikosWatchdog", "WorkflowDeadLetters", "LaplaceSweepFailed"} <= firing())
    print("ok   rules of every labelled ConfigMap evaluated; WorkflowDeadLetters, LaplaceSweepFailed and OikosWatchdog reached Alertmanager:", sorted(firing()))


def grafana(path, body=None):
    # The certificate comes from the test's own CA and names another host than localhost.
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    token = base64.b64encode(f"admin:{os.environ['GRAFANA_PASSWORD']}".encode()).decode()
    request = urllib.request.Request(GRAFANA + path, json.dumps(body).encode() if body else None,
                                     {"Authorization": f"Basic {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise ValueError(f"{path}: {error.code} {error.read().decode()[:600]}") from error


def dashboards():
    """Every query of every dashboard file returns data through Grafana's own data sources."""
    files = {}
    for name in sorted(glob.glob(f"{ROOT}/infrastructure/60-observability-dr/monitoring/grafana/dashboards/*.json")):
        with open(name) as handle:
            files[os.path.basename(name)] = json.load(handle)
    assert {"praxis.json", "techne.json", "noesis.json", "metron.json", "laplace.json", "modulo.json"} <= set(files)
    for uid in ("victoriametrics", "victorialogs"):
        until(f"data source {uid}", lambda: grafana(f"/api/datasources/uid/{uid}/health")["status"] == "OK")
    count = 0
    for name, wanted in files.items():
        stored = until(f"{name} provisioned", lambda: grafana(f"/api/dashboards/uid/{wanted['uid']}"))
        assert stored["meta"]["provisioned"] and len(stored["dashboard"]["panels"]) == len(wanted["panels"]), name
        for panel in wanted["panels"]:
            for target in panel.get("targets", []):
                until(f"{name}, {panel['title']}: {target['expr']}", lambda: has_data(target))
                count += 1
    print(f"ok   {len(files)} dashboards provisioned, all {count} queries return data")


def has_data(target):
    answer = grafana("/api/ds/query", {"from": "now-15m", "to": "now", "queries": [
        {**target, "intervalMs": 30000, "maxDataPoints": 100, **({} if "queryType" in target else {"range": True})}]})["results"][target["refId"]]
    if answer.get("error"):
        raise ValueError(answer["error"])
    columns = [column for frame in answer["frames"] for column in frame["data"]["values"][1:]]
    return any(value is not None for column in columns for value in column)


def tempo():
    """Grafana's Tempo data source finds the traces."""
    search = "/api/datasources/proxy/uid/tempo/api/search?" + urllib.parse.urlencode({"q": '{ resource.service.name = "techne" }'})
    until("traces through Grafana", lambda: grafana(search).get("traces"))
    print("ok   Tempo data source")


def login():
    """The login goes to Authelia with the client that it expects."""
    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_):
            return None
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    opener = urllib.request.build_opener(Stay, urllib.request.HTTPSHandler(context=context))
    try:
        opener.open(f"{GRAFANA}/login/generic_oauth", timeout=30)
        sys.exit("FAIL no redirect to Authelia")
    except urllib.error.HTTPError as answer:
        target = urllib.parse.urlsplit(answer.headers["Location"])
    asked = dict(urllib.parse.parse_qsl(target.query))
    assert target.netloc + target.path == "modulo.oikos.example/sso/api/oidc/authorization", target
    assert asked["client_id"] == "grafana" and asked["code_challenge_method"] == "S256", asked
    assert asked["redirect_uri"] == "https://grafana.oikos.internal/login/generic_oauth", asked
    print("ok   login redirects to Authelia")


if __name__ == "__main__":
    for argument in sys.argv[1:]:
        name, _, value = argument.partition("=")
        globals()[name](*([value] if value else []))
