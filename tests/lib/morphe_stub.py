"""Stands in for `morphe-mcp` behind Morphe's real manifests: the image is private, so public CI cannot
pull it. Same port, paths, token file and mutual TLS. The answers are canned, the checks of the callers
are real. Runs in Techne's image, which has the MCP library.

`fab/receipt.json` in a snapshot counts as a good receipt if it says {"signed": true}.
"""
import base64
import http.server
import json
import ssl
import sys
import threading

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse

root = sys.argv[1] if len(sys.argv) > 1 else "/etc/morphe"
callers = json.load(open(f"{root}/clients/tokens.json"))
assert open(f"{root}/clients/receipt.pub").read().startswith("-----BEGIN PUBLIC KEY-----")
mcp = FastMCP("morphe", host="0.0.0.0", stateless_http=True, json_response=True)


@mcp.tool()
def build_parametric_cad(project: str) -> dict:
    """Builds the parts of a project."""
    return {"status": "PASS", "project": project}


@mcp.custom_route("/v1/validate", methods=["POST"])
async def validate(request):
    asked = await request.json()
    files = {f["path"]: base64.b64decode(f["content_base64"]) for f in asked["files"]}
    signed = json.loads(files.get("fab/receipt.json", b"{}")).get("signed") is True
    return JSONResponse({
        "schema": "praxis.validation-result", "schema_version": 1,
        **{key: asked[key] for key in ("process_id", "attempt_id", "snapshot_id")},
        "check_id": asked["check"]["check_id"],
        "status": "pass" if signed else "fail",
        "reason": "morphe.receipt_verified" if signed else "morphe.receipt_refused", "stdout": ""})


class Guard:
    """The token decides, as in Morphe: a worker may not validate, and Praxis may not build."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            token = dict(scope["headers"]).get(b"authorization", b"").decode().removeprefix("Bearer ")
            need = "morphe:validate" if scope["path"] == "/v1/validate" else "morphe:read"
            status = 401 if token not in callers else 403 if need not in callers[token]["scopes"] else None
            print(scope["path"], callers.get(token, {}).get("client_id"), status or "allowed", flush=True)
            if status:
                return await JSONResponse({"error": "refused"}, status)(scope, receive, send)
        await self.app(scope, receive, send)


class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/health" else 404)
        self.end_headers()

    def log_message(self, *args):
        pass


threading.Thread(target=http.server.HTTPServer(("0.0.0.0", 8251), Health).serve_forever, daemon=True).start()
uvicorn.run(Guard(mcp.streamable_http_app()), host="0.0.0.0", port=8250, log_level="warning",
            ssl_certfile=f"{root}/tls/tls.crt", ssl_keyfile=f"{root}/tls/tls.key",
            ssl_ca_certs=f"{root}/ca/oikos-internal-ca.pem", ssl_cert_reqs=ssl.CERT_REQUIRED)
