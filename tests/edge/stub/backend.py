"""Stands in for Modulo's images in the cluster tests, with the ports, paths and metric names of the
real backend: 8080 for the API, 8081 for /actuator/prometheus, Micrometer's
http_server_requests_seconds with its histogram buckets. The fault is part of the image, as a
bad release would be. FAULT: none, errors, slow, unmeasured, leak. ROLE=frontend serves on port 80.
"""
import http.server
import itertools
import json
import os
import random
import re
import threading
import time

FAULT, ROLE, VERSION = os.environ.get("FAULT", "none"), os.environ.get("ROLE", "backend"), os.environ.get("VERSION", "stub")
# Buckets Micrometer publishes with percentiles-histogram, from 1 ms to 1 s.
BUCKETS = [0.001, 0.002446676, 0.005592405, 0.011184811, 0.022369621, 0.044739243, 0.089478485, 0.134217727, 0.156587348,
           0.178956970, 0.223696211, 0.268435456, 0.357913941, 0.447392426, 0.536870911, 0.626349396, 0.805306366, 1.0]
notes, ids, lock, seen = {}, itertools.count(1), threading.Lock(), {}


class Api(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1  # one packet per answer; two would wait 40 ms for an acknowledgement

    def reply(self, status, body=b"", kind="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        for name, value in (("content-type", kind), ("content-length", str(len(body))), ("x-served-by", f"{ROLE} {VERSION}"), ("x-content-type-options", "nosniff")):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return status

    def handle_any(self):
        started, path = time.monotonic(), self.path.partition("?")[0]
        data = self.rfile.read(int(self.headers.get("content-length") or 0))
        uri = re.sub(r"/\d+$", "/{id}", path)
        status = self.answer(path, data)
        with lock:
            seconds = time.monotonic() - started
            entry = seen.setdefault((self.command, str(status), uri), [0, 0.0, [0] * len(BUCKETS)])
            entry[0] += 1
            entry[1] += seconds
            for i, limit in enumerate(BUCKETS):
                entry[2][i] += seconds <= limit

    def answer(self, path, data):
        if ROLE == "frontend":
            return self.reply(200, b"<!doctype html><title>Modulo</title><p>static application</p>" + (LEAK if FAULT == "leak" else b""), "text/html")
        if path == "/api/health":
            return self.reply(200, {"status": "UP"})
        if FAULT == "errors" and random.random() < 0.3:
            return self.reply(500, {"error": "injected"})
        if FAULT == "slow":
            time.sleep(0.6)
        if path == "/api-docs":
            return self.reply(200, API)
        if path == "/api/me":
            return self.reply(200, {"sub": "u1", **({"card": LEAK.decode()} if FAULT == "leak" else {})})
        match = re.fullmatch(r"/api/notes(?:/(\d+))?", path)
        if not match:
            return self.reply(404, {})
        key = int(match[1]) if match[1] else None
        if key is None and self.command == "POST":
            key = next(ids)
            notes[key] = {**json.loads(data), "id": key}
            return self.reply(201, notes[key])
        if key is None:
            return self.reply(200, list(notes.values())[-50:])
        if self.command == "DELETE":
            notes.pop(key, None)
            return self.reply(204)
        if self.command == "PUT":
            notes[key] = {**json.loads(data), "id": key}
        return self.reply(200, notes.get(key, {"id": key}))

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = handle_any

    def log_message(self, *_):
        pass


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        lines = []
        with lock:
            for (method, status, uri), (count, total, buckets) in (() if FAULT == "unmeasured" else seen.items()):
                outcome = {"2": "SUCCESS", "4": "CLIENT_ERROR", "5": "SERVER_ERROR"}[status[0]]
                labels = f'application="modulo-backend",error="none",exception="none",method="{method}",outcome="{outcome}",status="{status}",uri="{uri}",version="1.0.0"'
                lines += [f'http_server_requests_seconds_bucket{{{labels},le="{limit}"}} {n}' for limit, n in zip(BUCKETS, buckets)]
                lines += [f'http_server_requests_seconds_bucket{{{labels},le="+Inf"}} {count}', f"http_server_requests_seconds_count{{{labels}}} {count}",
                          f"http_server_requests_seconds_sum{{{labels}}} {total}"]
        body = ("# TYPE http_server_requests_seconds histogram\n" + "\n".join(lines) + "\n").encode() if lines else b""
        self.send_response(200)
        self.send_header("content-type", "text/plain; version=0.0.4")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


# The well-known test number of a card issuer; ZAP reports it as disclosure of personal data (high).
LEAK = b"card 4111 1111 1111 1111"
ANSWER = {"responses": {"200": {"description": "ok"}}}
API = {"openapi": "3.0.1", "info": {"title": "stub", "version": "1"}, "paths": {"/api/me": {"get": ANSWER}, "/api/notes": {"get": ANSWER}, "/api/health": {"get": ANSWER}}}


class Server(http.server.ThreadingHTTPServer):
    daemon_threads, request_queue_size = True, 128


if ROLE == "backend":
    threading.Thread(target=Server(("", 8081), Metrics).serve_forever, daemon=True).start()
Server(("", 8080 if ROLE == "backend" else int(os.environ.get("PORT", "80"))), Api).serve_forever()
