"""Stub Authelia: the key set and a token endpoint for the client of the release gate."""
import http.server
import json
import pathlib

FILES = pathlib.Path("/tokens")
PATH = "/sso"


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, status, body):
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        known = self.path == f"{PATH}/jwks.json"
        self.reply(200 if known else 404, (FILES / "jwks.json").read_bytes() if known else b"{}")

    def do_POST(self):
        form = self.rfile.read(int(self.headers["content-length"])).decode()
        if self.path != f"{PATH}/api/oidc/token" or "client_id=modulo-load-test" not in form or "client_secret=stub-secret" not in form or "audience=modulo-api" not in form:
            return self.reply(401, b"{}")
        return self.reply(200, json.dumps({"access_token": json.loads((FILES / "tokens.json").read_text())["gate"]}).encode())


http.server.ThreadingHTTPServer(("", 8080), Handler).serve_forever()
