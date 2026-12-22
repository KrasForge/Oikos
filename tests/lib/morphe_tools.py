"""Runs in the real worker pod: a tool of Morphe through the worker's own configuration and bridge.

Prints the tools that the server offers and the answer of one call, or the refusal.
"""
import asyncio
import json
import sys
from pathlib import Path
from tempfile import mkdtemp

from praxis_harness.authority import GrantView
from praxis_harness.bridge import Bridge, BridgeError
from praxis_harness.cli import load_config


class Fence:
    def check(self):
        pass


async def main(granted):
    config = load_config(Path(sys.argv[2] if len(sys.argv) > 2 else "/etc/techne/config/worker.toml"))
    grants = GrantView.from_json(json.dumps([{"resource": "executor", "actions": ["execute"], "scope": granted}]))
    bridge = Bridge({c.name: c for c in config.connectors}, grants, Path(mkdtemp()), Fence())
    try:
        print(json.dumps(await bridge.invoke("morphe", "build_parametric_cad", {"project": "reference-node"})))
    except BridgeError as error:
        print(error.code)
    finally:
        await bridge.aclose()

asyncio.run(main(sys.argv[1]))
