"""Runs in the real worker pod: Techne's MCP bridge calls Noesis inside the trace given as TRACEPARENT.

A run on the real path cannot do this yet: praxis.host has no way to grant a process an MCP tool. The
grant is written here; the bridge, the certificates, the token and Noesis are the real ones.
"""
import asyncio
import os
import sys
from pathlib import Path
from tempfile import mkdtemp

from praxis.observability import spans
from praxis_harness.authority import GrantView
from praxis_harness.bridge import Bridge
from praxis_harness.cli import load_config
from praxis_harness.fence import Fence


async def main():
    config = load_config(Path("/etc/techne/config/worker.toml"))
    grants = GrantView(({"resource": "executor", "actions": ["execute"], "scope": "mcp:noesis/query_knowledge"},))
    bridge = Bridge({c.name: c for c in config.connectors}, grants, Path(mkdtemp()), Fence(1))
    answer = await bridge.invoke("noesis", "query_knowledge", {"request": {
        "query": "private-marker", "scope": {"all_authorized": True}, "surfaces": ["lexical"]}})
    await bridge.aclose()
    print("answered" if "error" not in answer else answer)

parent = spans.parse_traceparent([os.environ["TRACEPARENT"].encode()])
if parent is None:
    sys.exit("no valid TRACEPARENT")
spans.configure("techne")
with spans._span("probe", spans.SERVER, parent, {}):
    asyncio.run(main())
spans._exporter.close()
