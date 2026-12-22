"""Stands in for one application of the suite: forwards a W3C traceparent to the next service and
reports its span, serves the sample metrics and prints the sample log lines."""
import http.server
import json
import os
import re
import ssl
import threading
import time
import urllib.request

import otlp

NAME, NEXT, HERE = os.environ["NAME"], os.environ.get("NEXT"), os.path.dirname(os.path.abspath(__file__))
STARTED = time.time()


def sample(kind):
    path = f"{HERE}/{NAME}.{kind}"
    return open(path).read() if os.path.exists(path) else ""


def metrics():
    """Counters grow with time, gauges stay."""
    age, growing, lines = time.time() - STARTED, False, []
    for line in sample("prom").splitlines():
        if line.startswith("# TYPE"):
            growing = line.split()[3] != "gauge"
        elif not line.startswith("#") and growing:
            series, number = line.rsplit(" ", 1)
            line = f"{series} {float(number) * age / 30}"
        lines.append(line)
    return "\n".join(lines) + "\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/metrics", "/actuator/prometheus"):
            allowed = "TOKEN" not in os.environ or self.headers["Authorization"] == f"Bearer {os.environ['TOKEN']}"
            if NAME == "noesis" and "fmt=prometheus" not in self.path:  # Noesis answers JSON by default
                return self.answer(200, "{}", "application/json")
            return self.answer(200 if allowed else 401, metrics() if allowed else "", "text/plain; version=0.0.4")
        match = re.fullmatch(r"00-([0-9a-f]{32})-([0-9a-f]{16})-01", self.headers.get("traceparent", ""))
        if not match:
            return self.answer(400, "no traceparent")
        span = otlp.span(f"GET {path}", match[1], match[2])
        if NEXT:
            urllib.request.urlopen(urllib.request.Request(NEXT + path, headers={"traceparent": f"00-{match[1]}-{span['spanId']}-01"}), timeout=20).read()
        span["endTimeUnixNano"] = str(time.time_ns())
        otlp.send("http://alloy.observability:4318", "traces", {"service.name": NAME}, [span])
        otlp.send("http://alloy.observability:4318", "logs", {"service.name": NAME},
                  [{**otlp.log(f"{NAME} handled the request"), "traceId": match[1], "spanId": span["spanId"]}])
        self.answer(200, json.dumps({"service": NAME}))

    def answer(self, status, text, content_type="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(text.encode())

    def log_message(self, *_):
        pass


def logs():
    while True:
        print(sample("log"), end="", flush=True)
        time.sleep(20)


threading.Thread(target=logs, daemon=True).start()
if "TOKEN" in os.environ:  # like praxis.host: mutual TLS
    secure = http.server.ThreadingHTTPServer(("", 8443), Handler)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="/tls/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
    secure.socket = context.wrap_socket(secure.socket, server_side=True)
    threading.Thread(target=secure.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("", 8000), Handler).serve_forever()
