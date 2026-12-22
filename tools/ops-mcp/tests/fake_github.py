"""The part of the GitHub REST API that a proposal needs, in memory. GET /state shows what was written."""

import base64
import http.server
import json
import re
import sys

POLICY = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: deny}\n"
FILES = {"apps/praxis/praxis.yaml": "kind: Deployment\n", "apps/praxis/net.yaml": POLICY}
STATE = {"trees": [], "commits": [], "refs": [], "pulls": [], "tokens": []}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/state":
            return self.answer(200, STATE)
        if not self.known():
            return self.answer(401, {})
        if self.path == "/repos/KrasForge/Oikos/git/ref/heads/main":
            return self.answer(200, {"object": {"sha": "base"}})
        found = re.fullmatch(r"/repos/KrasForge/Oikos/contents/(.+)\?ref=base", self.path)
        if not found or found[1] not in FILES:
            return self.answer(404, {})
        if "raw" in self.headers["Accept"]:
            return self.answer(200, FILES[found[1]], raw=True)
        self.answer(200, {"type": "file", "content": base64.b64encode(FILES[found[1]].encode()).decode()})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/app/installations/7/access_tokens":
            STATE["tokens"].append({"assertion": self.headers["Authorization"], "body": body})
            return self.answer(201, {"token": "installation-token"})
        kind = {"/git/trees": "trees", "/git/commits": "commits", "/git/refs": "refs", "/pulls": "pulls"}.get(
            self.path.removeprefix("/repos/KrasForge/Oikos"))
        if not self.known() or not kind:
            return self.answer(401 if kind else 404, {})
        STATE[kind].append(body)
        self.answer(201, {"sha": f"new-{kind}", "html_url": "https://github.test/KrasForge/Oikos/pull/1"})

    def known(self):
        return self.headers["Authorization"] in ("Bearer file-token", "Bearer installation-token")

    def answer(self, status, body, raw=False):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode() if raw else json.dumps(body).encode())

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("", int(sys.argv[1])), Handler).serve_forever()
