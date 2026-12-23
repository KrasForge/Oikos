"""One client of `metron serve` in the cluster, over mutual TLS.

metron_mcp.py status SURFACE            the HTTP status of listing the tools, or "refused"
metron_mcp.py tools SURFACE             the names of the offered tools
metron_mcp.py call SURFACE TOOL JSON    the answer of a tool as JSON, or "error: ..."
metron_mcp.py backfill ASSET            plans a backfill of the table and asks for it
SURFACE is metron or orchestrator. The token comes from TOKEN; CERT=none leaves the client certificate out.
"""
import json
import os
import ssl
import sys

import httpx

context = ssl.create_default_context(cafile="/ca/oikos-internal-ca.pem")
if os.environ.get("CERT") != "none":
    context.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
headers = {"accept": "application/json, text/event-stream"}
if os.environ.get("TOKEN"):
    headers["authorization"] = "Bearer " + os.environ["TOKEN"]
client = httpx.Client(base_url="https://metron.metron.svc:8150", verify=context, headers=headers, timeout=60)


def post(surface, method, params):
    return client.post(f"/{surface}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})


def call(surface, tool, arguments):
    answer = post(surface, "tools/call", {"name": tool, "arguments": arguments})
    answer.raise_for_status()
    result = answer.json()["result"]
    if result.get("isError"):
        raise SystemExit("error: " + result["content"][0]["text"])
    found = result.get("structuredContent") or json.loads(result["content"][0]["text"])
    if "spilled" in found:  # more than 2 KiB: the whole answer is a resource
        read = post(surface, "resources/read", {"uri": found["spilled"]["uri"]})
        read.raise_for_status()
        found = json.loads(read.json()["result"]["contents"][0]["text"])
    return found


command, *rest = sys.argv[1:]
if command == "status":
    try:
        print(post(rest[0], "tools/list", {}).status_code)
    except httpx.ConnectTimeout:
        print("timeout")
    except httpx.TransportError:  # with TLS 1.3 a missing certificate shows only when the answer is read
        print("refused")
elif command == "tools":
    print("\n".join(sorted(tool["name"] for tool in post(rest[0], "tools/list", {}).json()["result"]["tools"])))
elif command == "call":
    print(json.dumps(call(rest[0], rest[1], json.loads(rest[2]))))
elif command == "backfill":
    plan = call("orchestrator", "plan_backfill", {"assets": rest[0]})
    print(json.dumps(call("orchestrator", "execute_backfill", {"plan_token": plan["plan_token"]})))
