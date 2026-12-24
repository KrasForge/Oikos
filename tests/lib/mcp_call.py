"""One request over mutual TLS to an engine that speaks MCP without sessions.

mcp_call.py HOST:PORT TOOL JSON         the answer of a tool as JSON, or "error: ..."
mcp_call.py HOST:PORT /PATH FILE        the answer to a POST of that file
The token comes from TOKEN; CERT=none leaves the client certificate out.
"""
import json
import os
import ssl
import sys
from pathlib import Path

import httpx

host, what, given = sys.argv[1:]
context = ssl.create_default_context(cafile="/ca/oikos-internal-ca.pem")
if os.environ.get("CERT") != "none":
    context.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
headers = {"accept": "application/json, text/event-stream", "content-type": "application/json",
           "authorization": "Bearer " + os.environ.get("TOKEN", "")}
if what.startswith("/"):
    path, body = what, Path(given).read_bytes()
else:
    path = "/mcp"
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": what, "arguments": json.loads(given)}}).encode()
try:
    answer = httpx.post(f"https://{host}{path}", content=body, headers=headers, verify=context, timeout=300)
except httpx.TransportError as error:  # with TLS 1.3 a missing certificate shows only when the answer is read
    sys.exit(print("timeout" if isinstance(error, httpx.ConnectTimeout) else "refused"))
if answer.status_code != 200:
    sys.exit(print(answer.status_code))
found = answer.json()
if path == "/mcp":
    result = found.get("result") or sys.exit(print("error: " + found["error"]["message"]))
    text = result["content"][0]["text"] if result.get("content") else ""
    found = result.get("structuredContent") or (json.loads(text) if text.startswith("{") else {"error": text})
print(json.dumps(found))
