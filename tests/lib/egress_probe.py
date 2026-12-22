"""Runs in the real worker pod: one HTTPS request from a sandboxed command that holds a grant.

egress_probe.py GRANTED_HOST URL. Prints the HTTP status, or why there was none.
"""
import asyncio
import json
import sys
from pathlib import Path
from tempfile import mkdtemp

from praxis_harness.authority import GrantView
from praxis_harness.egress import EgressProxy
from praxis_harness.sandbox import Sandbox

COMMAND = """
import sys, urllib.error, urllib.request
try:
    print("status", urllib.request.urlopen(sys.argv[1], timeout=30).status)
except urllib.error.HTTPError as error:
    print("status", error.code)
except OSError as error:
    print("no connection:", error)
"""


async def main(granted, url):
    grants = GrantView.from_json(json.dumps([{"resource": "network", "actions": ["connect"], "scope": granted}]))
    box = Sandbox(Path(mkdtemp(dir="/var/lib/praxis-harness")), egress=EgressProxy(grants.allows_host))
    result = await box.run([sys.executable, "-c", COMMAND, url])
    await box.aclose()
    print(result.stdout.strip() or result.stderr.strip())

asyncio.run(main(*sys.argv[1:]))
