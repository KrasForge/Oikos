"""Who clobbered batch_limit? Asked by Techne's own MCP bridge, the way a worker's model would.

laplace_debug.py ADDRESS: waits for the machine to stop at the planted bug, then watch_last_write.
"""
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from tempfile import mkdtemp

from praxis_harness.authority import GrantView
from praxis_harness.bridge import Bridge, BridgeError, Connector
from praxis_harness.fence import Fence

connector = Connector("laplace", "http", url="https://laplace.laplace.svc:1236/mcp", bearer=os.environ["TOKEN"],
                      ca_file="/ca/oikos-internal-ca.pem", client_certfile="/tls/tls.crt", client_keyfile="/tls/tls.key")
grants = GrantView(tuple({"resource": "executor", "actions": ["execute"], "scope": f"mcp:laplace/{tool}"}
                         for tool in ("where", "list_processes", "watch_last_write", "read_memory")))


async def main(address):
    bridge = Bridge({"laplace": connector}, grants, Path(mkdtemp()), Fence(1))

    async def ask(tool, **arguments):
        answer = await bridge.invoke("laplace", tool, arguments)
        return answer if isinstance(answer, str) else json.dumps(answer)
    try:
        await bridge.invoke("laplace", "resume", {})
        print("FAIL a tool without a grant was called")
    except BridgeError as error:
        print("without a grant:", error.code)
    print("where:", await ask("where"))
    processes = await ask("list_processes")
    pid = int(re.search(r"pid=(\d+) name=heisenbug", processes).group(1))
    print("now:", await ask("read_memory", pid=pid, addr=address, len=4))
    print("hit:", await ask("watch_last_write", pid=pid, addr=address, len=4))
    await bridge.aclose()

asyncio.run(asyncio.wait_for(main(sys.argv[1]), 300))
