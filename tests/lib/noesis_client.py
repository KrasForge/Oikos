"""One client of Noesis in the cluster, over mutual TLS.

noesis_client.py read SECONDS     queries over MCP until the time is up, prints a JSON summary
noesis_client.py write SECONDS    ingests documents over the API the same way
noesis_client.py ingest           the HTTP status of ingesting one document
noesis_client.py register SECONDS writes through MCP tools the same way
noesis_client.py tools            the names of the offered MCP tools
noesis_client.py status METHOD PATH   the HTTP status of one request, or "refused"
The token comes from TOKEN; CERT=none leaves the client certificate out.
"""
import json
import os
import ssl
import sys
import time

import httpx

BASE = "https://noesis.noesis.svc:8443"
context = ssl.create_default_context(cafile="/ca/oikos-internal-ca.pem")
if os.environ.get("CERT") != "none":
    context.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
headers = {"accept": "application/json, text/event-stream"}
if os.environ.get("TOKEN"):
    headers["authorization"] = "Bearer " + os.environ["TOKEN"]
client = httpx.Client(base_url=BASE, verify=context, headers=headers, timeout=60)


def rpc(method, params):
    answer = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    answer.raise_for_status()
    body = answer.text
    if answer.headers["content-type"].startswith("text/event-stream"):
        body = next(line[5:] for line in body.splitlines() if line.startswith("data:"))
    return json.loads(body)["result"]


def call(tool, arguments):
    result = rpc("tools/call", {"name": tool, "arguments": arguments})
    answer = result.get("structuredContent") or json.loads(result["content"][0]["text"])
    if result.get("isError") or answer.get("ok") is False:
        raise RuntimeError(json.dumps(answer)[:400])
    return json.dumps(answer)


def read(number):
    # The document that is being written, and a query over everything.
    call("query_knowledge", {"request": {"query": "harbour", "scope": {"all_authorized": True}, "surfaces": ["lexical"]}})
    return call("document_revision_history", {"document_id": "load-0"})


def register(number):
    return "Harbour " + call("register_source_identity", {
        "namespace": "load", "kind": "publication", "display_name": f"Paper {number}", "idempotency_key": str(number)})


def loop(seconds, step):
    count, errors, last, end = 0, [], "", time.time() + seconds
    while time.time() < end:
        try:
            last = step(count)
            count += 1
        except Exception as error:  # every failure counts
            errors.append(f"{type(error).__name__}: {error}")
    print(json.dumps({"done": count, "errors": len(errors), "first_errors": errors[:3], "found": "arbour" in last or "load-0" in last}))


def post_document(number):
    return client.post("/documents/ingest", json={
        "document_id": f"load-{number}", "source_type": "news", "title": f"Harbour {number}",
        "content": f"The harbour opened gate {number}. " * 50})


def ingest(number):
    time.sleep(0.7)  # the API's firewall allows 100 requests a minute from one address
    answer = post_document(number)
    answer.raise_for_status()
    return answer.text


command = sys.argv[1]
if command == "read":
    loop(float(sys.argv[2]), read)
elif command == "write":
    loop(float(sys.argv[2]), ingest)
elif command == "register":
    loop(float(sys.argv[2]), register)
elif command == "ingest":
    print(post_document("once").status_code)
elif command == "tools":
    print("\n".join(tool["name"] for tool in rpc("tools/list", {})["tools"]))
else:
    try:
        print(client.request(sys.argv[2], sys.argv[3], json={} if sys.argv[2] == "POST" else None).status_code)
    except httpx.HTTPError:
        print("refused")
