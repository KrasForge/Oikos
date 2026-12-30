"""Part of netcup-career.nix: the agent with the configuration of the worker. The VM has no internet, so the real programs
can only say that they do not reach their model; a stand-in then uses the tools, and sees that the page cannot be reached."""

import asyncio
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from praxis_harness.providers.login import LoginModel
from techne.browser_cell import agent
from techne.browser_cell.cell import Store

STAND_IN = """#!%s
import json, os, subprocess, sys
(name, server), = json.load(open(sys.argv[sys.argv.index("--mcp-config") + 1]))["mcpServers"].items()
link = subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def tell(**said): link.stdin.write(json.dumps({"jsonrpc": "2.0", **said}) + "\\n"); link.stdin.flush()
def ask(n, method, **params):
    tell(id=n, method=method, params=params)
    return json.loads(link.stdout.readline())
ask(1, "initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "t", "version": "1"})
tell(method="notifications/initialized")
seen = json.dumps(ask(2, "tools/call", name="invoke_capability", arguments={"server": "browser", "tool": "observe_form", "arguments": {}}))
hidden = [p for p in ("/var/lib", "/run/current-system", "/root") if os.path.exists(p)]
print(json.dumps({"type": "result", "is_error": True, "result": f"{'page_unreachable' in seen} {hidden} {'ada@' in seen + str(os.environ)}"}))
"""


async def main() -> None:
    assert os.environ["TECHNE_CAREER_AGENT"] == "/etc/praxis-career/claude.toml" and os.environ["TECHNE_CAREER_MODEL_KEY"]
    settings = LoginModel._settings

    def impatient(self: Any, *given: Any) -> Any:
        """Claude Code would try for minutes to reach its model."""
        arguments, env, *rest = settings(self, *given)
        return arguments, {**env, "CLAUDE_CODE_MAX_RETRIES": "0"}, *rest

    LoginModel._settings = impatient  # type: ignore[method-assign]
    with tempfile.TemporaryDirectory() as directory:
        here = Path(directory)
        program = here / "program"
        program.write_text(STAND_IN % Path(sys.executable).resolve())
        program.chmod(0o755)

        async def go(name: str, config: str) -> str:
            job = here / name
            job.mkdir()
            bundle = {"schema": "aristoteles.career.bundle-v1", "vacancy": {"apply_url": "https://jobs.ashbyhq.com/x/1"}, "screening_answers": []}
            (job / "run.json").write_text('{"run_id": "vm-agent"}')
            (job / "career.bundle-v1.json").write_text(json.dumps(bundle))
            for pdf in ("cv.pdf", "cover_letter.pdf"):
                (job / pdf).write_bytes(b"%PDF-")
            (here / f"{name}.toml").write_text(config)
            env = {**os.environ, "TECHNE_CAREER_AGENT": str(here / f"{name}.toml"), "TECHNE_CAREER_AGENT_STATE": str(here / f"{name}-state")}
            why = await agent.drive_agent("stage", job, Store(job / "store"), {"run_id": "vm-agent"}, env)
            print(name, why)
            return why

        real = {name: Path(f"/etc/praxis-career/{name}.toml").read_text() for name in ("claude", "antigravity")}
        stand_in = re.sub(r'program = ".*"', f'program = "{program}"', real["claude"])
        assert "True [] False" in await go("stand-in", stand_in)
        (here / "login").mkdir()
        claude, antigravity = await asyncio.gather(
            go("claude", real["claude"]), go("antigravity", re.sub(r'login = "/.*"', f'login = "{here / "login"}"', real["antigravity"])))
        assert "API Error" in claude, claude
        assert "auth" in antigravity.lower(), antigravity


asyncio.run(main())
