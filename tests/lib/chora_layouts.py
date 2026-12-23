"""Runs in the real worker pod: the lobby of Chora's examples through the worker's own configuration and bridge.

Moves the crate out of the way as an agent would, and prints the two runs with the digests of their pictures,
and of a plan drawn without a run.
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
    config = load_config(Path("/etc/techne/config/worker.toml"))
    grants = GrantView.from_json(json.dumps(
        [{"resource": "executor", "actions": ["execute"], "scope": f"mcp:chora/{tool}"} for tool in granted]))
    bridge = Bridge({c.name: c for c in config.connectors}, grants, Path(mkdtemp()), Fence())

    async def simulate(scene):
        answer = await bridge.invoke("chora", "simulate_scenario", {"scene": scene, "scenario": "lobby/scenario.json"})
        failed = [c["name"] for c in answer["checks"] if c["status"] != "pass"]
        return {"run": answer["run"], "approved": answer["approved"], "signed": answer["signed"], "failed": failed,
                "pictures": sorted(uri.split("/")[-1].removesuffix(".png") for uri in answer["renders"].values())}

    async def snapshot(scene):
        answer = await bridge.invoke("chora", "render_snapshot", {"scene": scene, "view": "plan"})
        return answer["image"].split("/")[-1].removesuffix(".png")

    try:
        blocked = (await bridge.invoke("chora", "import_scene", {"manifest": "lobby/blocked.json"}))["scene"]
        first = await simulate(blocked)
        moved = await bridge.invoke("chora", "import_scene", {
            "base": blocked, "edits": [{"op": "move", "id": "crate", "by": [0, 1]}]})
        print(json.dumps({"blocked": first, "moved": await simulate(moved["scene"]),
                          "snapshot": await snapshot(moved["scene"])}))
    except BridgeError as error:
        print(error.code)
    finally:
        await bridge.aclose()

asyncio.run(main(sys.argv[1:]))
