"""Runs in the real worker pod: what /sim-system and /capacity-tune do, through the worker's configuration and bridge.

Prints the answers that the cluster test compares.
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
        [{"resource": "executor", "actions": ["execute"], "scope": f"mcp:chora/chora_{tool}"} for tool in granted]))
    bridge = Bridge({c.name: c for c in config.connectors}, grants, Fence(), workspace=Path(mkdtemp()))

    async def chora(tool, **arguments):
        return await bridge.invoke("chora", f"chora_{tool}", arguments)

    try:
        checked = await chora("validate_model", model_uri="examples/models/lending_cascade.json")
        swept = await chora("run_sweep", model_uri="examples/models/lending_cascade.json", sweep_spec="examples/sweeps/lending_cascade.json")
        past = await chora("rewind_inspect", trace_uri=swept["inspect"], target_tick=swept["finding"]["tick"])
        drawn = await chora("render_frame", trace_or_graph_uri=swept["inspect"], tick=swept["finding"]["tick"], camera_preset="timeline")
        huge = await chora("run_sweep", model_uri="examples/models/lending_cascade.json", sweep_spec={"schema": "chora.sweep-v2", "seeds": {"count": 10000000}})
        pool = await chora("run_sweep", model_uri="metron.json")
        crowded = await chora("run_sweep", model_uri="metron.json", changes={"workers": 4})
        print(json.dumps({"valid": checked["approved"], "sweep": swept, "past": past["run_status"], "image": drawn["image"], "huge": huge["error"],
                          "pool": pool, "crowded": crowded}))
    except BridgeError as error:
        print(error.code)
    finally:
        await bridge.aclose()

asyncio.run(main(sys.argv[1:]))
