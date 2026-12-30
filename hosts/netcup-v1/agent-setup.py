"""Signs the general worker of Techne in, makes its keys, and connects it with Praxis and Noesis.

Claude Code or Antigravity does the thinking, with your login and no API key. For Claude Code run `claude setup-token` on any
computer and paste the token here; if job applications have one already, Enter takes that. Antigravity shows a link to sign in.
"pools" signs both in: work goes to the subscription that has quota left, and the last 20% of each stay for you. There Claude Code
shows a link too, because with a token it does not say how much is left.
Run it as root, and again to change the program: keys that exist stay, and no value is printed.
"""

import argparse
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

from oikos_worker import HOST, NAMES, SHARED, claude_account, connect, directory, login, noesis_token, restart, settings, write

CONFIGS = Path("/etc/praxis-agent")
USER, HOME = "praxis-agent", Path("/var/lib/praxis-agent")
CAREER = Path("/var/lib/praxis-career/keys/worker.env")


def main() -> None:
    parser = argparse.ArgumentParser(prog="oikos-agent-setup", description=(__doc__ or "").split("\n\n")[0])
    modes = [*NAMES, *(["pools"] if (CONFIGS / "pools.toml").exists() else [])]
    parser.add_argument("--agent", choices=modes, help="the program that thinks")
    parser.add_argument("--claude-token", type=Path, help="file with the token of `claude setup-token`")
    options = parser.parse_args()
    if options.claude_token and options.agent != "claude":
        sys.exit("--claude-token belongs to --agent claude.")
    if os.geteuid() != 0:
        sys.exit("Run this with sudo.")
    if not HOST.exists():
        sys.exit(f"{HOST} is missing: Praxis is not set up.")
    keys, dispatch_file = HOME / "keys", SHARED / "praxis-agent-dispatch.env"
    known = settings(keys / "worker.env")
    now, chosen = Path(known.get("AGENT_CONFIG", "none")).stem, options.agent
    while chosen is None:
        said = input(f"Who thinks: {', '.join(modes)} [{now if now in modes else 'claude'}]: ").strip().lower()
        said = said or (now if now in modes else "claude")
        chosen = said if said in modes else None
    for path in (HOME, keys):
        directory(path, USER)
    key = known.get("AGENT_MODEL_KEY") or settings(CAREER).get("TECHNE_CAREER_MODEL_KEY", "")
    if chosen == "pools":
        claude_account(USER, HOME)
    for program in ("antigravity",) if chosen == "pools" else (chosen,):
        # Neither program is asked again if it already works for this mode.
        key = login(USER, HOME, program, program if now == chosen else now, key, options.claude_token, options.agent is None) or key

    registry, dispatch = (known.get(name) or secrets.token_hex(32) for name in ("AGENT_REGISTRY_TOKEN", "AGENT_DISPATCH_TOKEN"))
    renewed = noesis_token(keys / "noesis.token", USER, {"client_id": "agent", "scopes": ["knowledge:read"]})
    values = {"AGENT_CONFIG": f"{CONFIGS}/{chosen}.toml", "AGENT_REGISTRY_TOKEN": registry, "AGENT_DISPATCH_TOKEN": dispatch,
              "AGENT_NOESIS_TOKEN": (keys / "noesis.token").read_text().strip()} | ({"AGENT_MODEL_KEY": key} if key else {})
    write(keys / "worker.env", "".join(f"{name}={value}\n" for name, value in values.items()).encode(), USER)

    shared = settings(dispatch_file) != {"PRAXIS_AGENT_DISPATCH_TOKEN": dispatch}
    if shared:
        write(dispatch_file, f"PRAXIS_AGENT_DISPATCH_TOKEN={dispatch}\n".encode(), "praxis")
    worker = {"id": "agent", "token_sha256": hashlib.sha256(registry.encode()).hexdigest(), "url": f"http://127.0.0.1:{os.environ['AGENT_PORT']}"}
    # The most that a node of a graph may ask for: to write its own output, to read in Noesis and the state of this server,
    # and the internet, which the worker narrows to public addresses.
    tools = json.loads(os.environ["AGENT_TOOLS"])
    authority = f'fs_stage_write = ["."]\nmcp_scopes = {json.dumps(tools)}'
    authority += f'\nnet_egress_fqdns = {json.dumps(["*"] if os.environ["AGENT_INTERNET"] == "1" else [])}'
    if connect(worker, "harness", "PRAXIS_AGENT_DISPATCH_TOKEN", {"authority": authority}) or shared:
        restart("praxis-orchestrator")
    if renewed:
        restart("noesis-engine")
    restart("praxis-agent-worker")
    print(f"Done. {NAMES.get(chosen, 'Whichever subscription has quota left')} thinks for the executor \"harness\". The worker runs: systemctl status praxis-agent-worker")


if __name__ == "__main__":
    main()
