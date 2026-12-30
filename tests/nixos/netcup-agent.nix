# nix build --impure --expr 'import ./tests/nixos/netcup-agent.nix { flake = builtins.getFlake (toString ./.); }'
# Sets the general worker up beside the one for applications, and gives it work through Praxis. The VM has no internet: the real
# Claude Code can only say so, and a stand-in then tries what an agent may do and what it may not.
{ flake, praxis ? flake.inputs.praxis, techne ? flake.inputs.techne, chora ? flake.inputs.chora, logos ? flake.inputs.logos }:
let
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  token = "m" + pkgs.lib.concatStrings (pkgs.lib.replicate 40 "0");
  hostPython = pkgs.python313.withPackages (ps: with ps; [ cryptography duckdb httpx pyyaml uvicorn ]);
  inherit (import ../../hosts/netcup-v1/agent-programs.nix { inherit pkgs; inherit (pkgs) lib; }) python programs;
  noesis = pkgs.writeText "noesis.py" ''
    import json, uvicorn
    from mcp.server.fastmcp import FastMCP
    server = FastMCP("noesis", stateless_http=True, json_response=True)
    @server.tool()
    def search_evidence(query: str) -> str:
        "Find sentences"
        return "found " + query
    @server.tool()
    def purge_enclave(name: str) -> str:
        "Destroy"
        open("/tmp/purged", "w").write(name)
        return "purged"
    inner = server.streamable_http_app()
    async def app(scope, receive, send):
        if scope["type"] == "http":
            known = json.load(open("/var/lib/oikos/keys/noesis-tokens.json"))
            given = dict(scope["headers"]).get(b"authorization", b"").decode().removeprefix("Bearer ")
            if known.get(given, {}).get("client_id") != "agent":
                await send({"type": "http.response.start", "status": 401, "headers": []})
                return await send({"type": "http.response.body", "body": b""})
        await inner(scope, receive, send)
    uvicorn.run(app, host="127.0.0.1", port=8100)
  '';
  standIn = pkgs.writeScript "stand-in" ''
    #!${python}/bin/python3
    import json, os, re, subprocess, sys
    (name, server), = json.load(open(sys.argv[sys.argv.index("--mcp-config") + 1]))["mcpServers"].items()
    link = subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def tell(**said): link.stdin.write(json.dumps({"jsonrpc": "2.0", **said}) + "\n"); link.stdin.flush()
    def ask(n, method, **params):
        tell(id=n, method=method, params=params)
        return json.loads(link.stdout.readline())
    ask(1, "initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "t", "version": "1"})
    tell(method="notifications/initialized")
    def finish(said):
        link.stdin.close()
        print(json.dumps({"type": "result", "is_error": False, "result": said, "usage": {"input_tokens": 1, "output_tokens": 1}}))
        sys.exit()
    task = sys.stdin.read()
    rules = open(sys.argv[sys.argv.index("--system-prompt-file") + 1]).read()
    if "Critic of a change" in rules:
        finish(json.dumps({"approved": "+x = 2" in task, "problems": []}))
    if "true-check" in task:  # /implement
        argv = ["/usr/bin/bash", "-c", "echo x = 2 > a.py; true # true-check"]
        ask(2, "tools/call", name="workspace_exec", arguments={"argv": argv})
        finish(json.dumps({"summary": "Changed x.", "files": ["a.py"], "patch": "+x = 2", "open": [], "verification": {"argv": argv, "exit_code": 0}}))
    shell = lambda text: ("workspace_exec", {"argv": ["/usr/bin/bash", "-c", text]})
    tool = lambda name, /, **given: ("invoke_capability", {"server": "noesis", "tool": name, "arguments": given})
    if "calculate" in task:
        def use(n, server, name, **given):
            answer = json.dumps(ask(n, "tools/call", name="invoke_capability", arguments={"server": server, "tool": name, "arguments": given}))
            return answer.replace(chr(92), "")
        model = json.load(open("${chora}/examples/models/coupled_tanks.json"))
        seeds = {"schema": "chora.sweep-v2", "seeds": {"first": 0, "count": 20}}
        checked = use(2, "chora", "chora_validate_model", model_uri=model)
        swept = use(3, "chora", "chora_run_sweep", model_uri=model, sweep_spec=seeds)
        run = re.search("run://[0-9a-f]{64}", swept)
        drawn = use(4, "chora", "chora_render_frame", trace_or_graph_uri=run.group() + "#seed=1", camera_preset="timeline") if run else "NO RUN"
        solved = use(5, "logos", "run_z3_check", smt2="(declare-const violation Bool)(assert (not violation))")
        tla = "---- MODULE S ----\nEXTENDS Integers\nVARIABLE x\nInit == x = 0\nNext == x' = 1 - x\nP == x < 2\n===="
        explored = use(6, "logos", "run_model_check", tla=tla, cfg="INIT Init\nNEXT Next\nINVARIANT P", module="S", backend="tlc")
        proven = use(7, "logos", "run_lean_proof", modules={"M": "theorem x : 1 = 1 := rfl"}, main="M")
        # Lean runs what a module says while it compiles: it must not see the machine.
        spy = use(8, "logos", "run_lean_proof", modules={"M": "#eval (do throw (IO.userError s!\"SPY {(← System.FilePath.readDir \"/\").map (·.fileName)}\") : IO Unit)\ntheorem x : 1 = 1 := rfl"}, main="M")
        other = use(9, "chora", "personalized_pagerank", arrow_edges_uri="x", seed_weights={"a": 1})
        said = zip("checked swept drawn solved explored proven spy other".split(), [checked, swept, drawn, solved, explored, proven, spy, other])
        finish(json.dumps({"summary": "Tried it.", "rules": [{"rule": name, "status": "open", "evidence": text[:3900]} for name, text in said], "open": []}))
    seen = []
    for n, (name, given) in enumerate([
        shell("python3 -c 'print(6*7)' | tee answer.txt; git --version; rg -c 42 answer.txt"),
        shell("ls /var/lib /etc/praxis-agent /run 2>&1; env; (exec 3<>/dev/tcp/127.0.0.1/8443) 2>&1 && echo REACHED"),
        tool("search_evidence", query="tides"), tool("purge_enclave", name="all"),
    ]):
        seen.append(json.dumps(ask(2 + n, "tools/call", name=name, arguments=given)))
    link.stdin.close()
    print(json.dumps({"type": "result", "is_error": False, "result": "SEEN " + json.dumps(seen), "usage": {"input_tokens": 1, "output_tokens": 1}}))
  '';
  # Stands for both programs where the worker has pools: Claude has room, Gemini is down to the share of the owner.
  poolStandIn = pkgs.writeScript "pool-stand-in" ''
    #!${python}/bin/python3
    import json, os, sys, time
    if "/usage" in sys.argv:
        print(json.dumps({"type": "result", "result": "Current session: 12% used · resets in 2h\nCurrent week (all models): 30% used · resets in 3d"}))
    elif "usage" in sys.argv:
        later = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 7200))
        print(json.dumps({"command": {"data": {"groups": [{"buckets": [
            {"id": f"{g}-{w}", "window": w, "remaining_fraction": left, "reset_time": later} for w in ("5h", "weekly")]}
            for g, left in (("gemini", 0.15), ("3p", 0.9))]}}}))
    else:
        os.execv("${standIn}", ["${standIn}", *sys.argv[1:]])
  '';
  pools = builtins.pathExists "${praxis}/src/praxis/quota/governor.py";
  # It would try for minutes to reach its model.
  impatient = pkgs.writeScript "impatient" "#!${pkgs.runtimeShell}\nCLAUDE_CODE_MAX_RETRIES=0 exec ${programs.claude} \"$@\"\n";
  work = pkgs.writeText "work.py" ''
    import json, sys, time, urllib.request
    def call(method, path, body=None, **headers):
        request = urllib.request.Request("http://127.0.0.1:8443" + path, None if body is None else json.dumps(body).encode(), method=method,
            headers={"Authorization": "Bearer ${token}", "Praxis-On-Behalf-Of": "user-1", "Content-Type": "application/json", **headers})
        try:
            return json.load(urllib.request.urlopen(request))
        except urllib.error.HTTPError as error:
            sys.exit(f"{method} {path}: {error.code} {error.read()}")
    scopes, key = json.loads(sys.argv[1]), {"Idempotency-Key": sys.argv[2]}
    spec = {"objective": "Try what you may do", "executor": "harness", "contract": {"required_outputs": ["answer.txt"]}}
    def listed(command):
        known = open("/var/lib/oikos/keys/techne-catalogue.token").read().strip()
        listed = json.load(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8710/v1/playbooks", headers={"Authorization": "Bearer " + known})))
        entry, = [p for p in listed["playbooks"] if p["command"] == command]
        return entry
    if sys.argv[3:] == ["/stress-test"]:  # as Modulo's launcher starts a workflow with tools: a graph with one node
        entry = listed("/stress-test")
        scopes = [c["scope"].removeprefix("mcp:") for c in entry["capabilities"]]
        spec = {"objective": "/stress-test", "executor": "harness", "metadata": entry["submit"]["metadata"],
                "inputs": {"target": "calculate"}, "contract": {"required_outputs": ["result.json"]}}
        spec["metadata"]["harness"] |= {"depth": "recon", "enclave": "internal_eng"}
    elif sys.argv[3:] == ["/implement"]:  # as Modulo's launcher starts it, with what the catalogue says
        entry = listed("/implement")
        spec = {"objective": "/implement", "executor": "harness", "capabilities": entry["capabilities"], "metadata": entry["submit"]["metadata"],
                "inputs": {"goal": "Set x to 2", "verify": "true-check"}}
        spec["metadata"]["harness"] |= {"depth": "recon", "enclave": "internal_eng"}
    elif sys.argv[3:]:
        spec["metadata"] = {"harness": {"repository": {"name": sys.argv[3]}}}
    if scopes is None:  # as Modulo starts one
        run = call("POST", "/v1/processes", spec, **key)
        get = lambda: call("GET", "/v1/processes/" + run["process_id"])
        done = lambda p: p["state"] in ("completed", "failed", "cancelled")
    else:
        node = {"node_id": "try", "spec": spec, "authority": {"fs_stage_write": ["."], "mcp_scopes": scopes}}
        run = call("POST", "/v1/graphs", {"schema": "praxis.process-graph", "schema_version": 2, "nodes": [node]}, **key)
        get = lambda: call("GET", "/v1/graphs/" + run["graph_id"])
        done = lambda g: all(n["readiness"] == "finished" for n in g["nodes"].values())
    for _ in range(120):
        now = get()
        if done(now):
            break
        time.sleep(0.5)
    print(json.dumps(now))
  '';
  why = pkgs.writeText "why.py" ''
    import sqlite3
    db = sqlite3.connect("/var/lib/praxis/runtime.db")
    for (body,) in db.execute("select body from events"):
        print(body)
  '';
  last = pkgs.writeText "last.py" ''
    import json, sqlite3
    db = sqlite3.connect("/var/lib/praxis/runtime.db")
    said = [e["payload"]["stdout"] for (body,) in db.execute("select body from events") if (e := json.loads(body))["type"] == "process.outcome" and e["payload"].get("stdout")]
    print(json.dumps(said[-1]))
  '';
in
pkgs.testers.runNixOSTest {
  name = "netcup-agent";
  node.specialArgs = { inputs = { inherit praxis techne chora logos; noesis = pkgs.emptyDirectory; }; };
  nodes.server = { pkgs, ... }: {
    imports = [ ../../hosts/netcup-v1/career.nix ../../hosts/netcup-v1/agent.nix ../../hosts/netcup-v1/agent-tools.nix ];
    virtualisation = { memorySize = 6144; cores = 4; };
    oikos.career.enable = true;
    oikos.agent.enable = true;
    users.groups = { modulo = { }; praxis = { }; };
    users.users.modulo = { isSystemUser = true; group = "modulo"; };
    users.users.praxis = { isSystemUser = true; group = "praxis"; };
    environment.systemPackages = [ pkgs.openssl hostPython ];
    systemd.tmpfiles.rules = [ "d /var/lib/oikos/keys 0711 root root -" "d /var/lib/praxis 0750 praxis praxis -" ];
    systemd.services = {
      praxis-orchestrator.serviceConfig = {
        User = "praxis";
        Environment = [ "PYTHONPATH=${praxis}/src" ];
        ExecStart = "${hostPython}/bin/python3 -m praxis.host serve --config /var/lib/praxis/host.toml";
      };
      noesis-engine.serviceConfig = { User = "praxis"; ExecStart = "${python}/bin/python3 ${noesis}"; };
      modulo-server.serviceConfig = { User = "modulo"; ExecStart = "${pkgs.coreutils}/bin/sleep infinity"; };
    };
  };
  testScript = ''
    import json, tomllib
    start_all()
    server.wait_for_unit("multi-user.target")
    server.fail("systemctl is-active praxis-agent-worker")
    server.fail("oikos-agent-setup --agent claude < /dev/null")

    server.succeed(
        "openssl genpkey -algorithm ed25519 -outform DER -out /root/k && "
        "openssl pkey -in /root/k -inform DER -pubout -outform DER -out /var/lib/oikos/keys/modulo-approval.pub.der && "
        "chown modulo /var/lib/oikos/keys/*.der && chmod 600 /var/lib/oikos/keys/*.der")
    server.succeed("""cat > /var/lib/praxis/host.toml <<X
    data_dir = "/var/lib/praxis"
    executors = ["local"]
    [server]
    host = "127.0.0.1"
    port = 8443
    [[clients]]
    id = "modulo"
    token_sha256 = "$(printf %s ${token} | sha256sum | cut -d' ' -f1)"
    roles = ["submit", "read", "control", "approve", "publish"]
    delegate = true
    X
    chown praxis /var/lib/praxis/host.toml; chmod 600 /var/lib/praxis/host.toml
    printf 'NOESIS_MCP_AUTH_TOKENS_FILE=/var/lib/oikos/keys/noesis-tokens.json\n' > /var/lib/oikos/keys/noesis-engine.env
    echo '{"modulo-0123456789abcdef": {"client_id": "modulo", "scopes": ["knowledge:read"]}}' > /var/lib/oikos/keys/noesis-tokens.json
    chown praxis /var/lib/oikos/keys/noesis-*; chmod 600 /var/lib/oikos/keys/noesis-*
    echo sk-ant-oat01-not-a-real-token-0123456789 > /root/token
    echo '{"first_name": "Ada", "last_name": "Example", "email": "ada@example.org"}' > /root/me""")

    def remote():
        return tomllib.loads(server.succeed("cat /var/lib/praxis/host.toml"))["remote"]

    with subtest("setup, before and after that of the applications"):
        print(server.succeed("oikos-agent-setup --agent claude --claude-token /root/token"))
        assert remote()["executors"] == ["harness"] and not remote()["leased_executors"]
        files = "/var/lib/praxis/host.toml /var/lib/praxis-agent/keys/* /var/lib/oikos/keys/*"
        before = server.succeed(f"sha256sum {files}")
        server.succeed("oikos-agent-setup --agent claude < /dev/null")
        assert before == server.succeed(f"sha256sum {files}")
        # A list of tools from an earlier version gets the new ones.
        server.succeed("sed -i 's|^mcp_scopes = .*|mcp_scopes = [\"noesis/search_evidence\"]|' /var/lib/praxis/host.toml && oikos-agent-setup --agent claude < /dev/null")
        assert "chora/chora_run_sweep" in tomllib.loads(server.succeed("cat /var/lib/praxis/host.toml"))["authority"]["mcp_scopes"]
        assert before == server.succeed(f"sha256sum {files}")
        server.succeed("oikos-career-setup --contact /root/me")
        now = remote()
        assert (now["executors"], now["leased_executors"], [w["id"] for w in now["workers"]]) == (["harness"], ["career_cell"], ["agent", "career"]), now
        before = server.succeed(f"sha256sum {files}")
        server.succeed("oikos-agent-setup --agent claude < /dev/null; oikos-career-setup --contact /root/me")
        assert before == server.succeed(f"sha256sum {files}")
        server.fail("find /var/lib/praxis-agent/keys /var/lib/oikos/keys -type f -perm /077 | grep .")
        server.fail("systemctl show praxis-agent-worker praxis-orchestrator | grep -E 'oat01|DISPATCH_TOKEN='")
        tokens = json.loads(server.succeed("cat /var/lib/oikos/keys/noesis-tokens.json"))
        assert [t["scopes"] for t in tokens.values() if t["client_id"] == "agent"] == [["knowledge:read"]], tokens
        assert "not signed in" in server.fail("oikos-agent-setup --agent antigravity < /dev/null 2>&1")

    server.wait_for_open_port(8443)
    server.wait_for_open_port(8100)
    server.wait_for_open_port(8710)
    server.wait_until_succeeds("systemctl is-active praxis-career-worker")

    def work(scopes, key, repository=""):
        said = server.succeed(f"python3 ${work} '{json.dumps(scopes)}' {key} {repository}")
        print(said)
        print(server.succeed("python3 ${why} | grep -E 'outcome|verif|stderr' | tail -4 | cut -c1-3000; journalctl -u praxis-agent-worker --no-pager | tail -8"))
        return json.loads(said.splitlines()[-1])

    def thinks(program):
        server.succeed(f"sed 's|^program = .*|program = \"{program}\"|' /etc/praxis-agent/claude.toml > /var/lib/praxis-agent/t.toml; chown praxis-agent /var/lib/praxis-agent/t.toml; "
            "sed -i 's|^AGENT_CONFIG=.*|AGENT_CONFIG=/var/lib/praxis-agent/t.toml|' /var/lib/praxis-agent/keys/worker.env; systemctl restart praxis-agent-worker")
        server.wait_for_open_port(8710)

    with subtest("Claude Code starts in its sandbox under the limits of the unit"):
        thinks("${impatient}")
        work(["noesis/search_evidence"], "real")
        assert "API Error" in server.succeed("python3 ${why}")

    thinks("${standIn}")

    def seen():
        lines = [x for x in server.succeed("python3 ${why}").splitlines() if "SEEN" in x]
        print(lines[-1])
        return lines[-1]

    with subtest("a node gets the tools it asked for, commands without a network, and nothing else"):
        graph = work(["noesis/search_evidence"], "graph")
        assert graph["nodes"]["try"]["state"] == "completed", graph
        said = seen()
        assert "found tides" in said and "git version" in said and "42" in said
        for never in ("REACHED", "purged", "oat01", "worker.env", "claude.toml", "DISPATCH"):
            assert never not in said, never
        server.fail("ls /tmp/purged /tmp/systemd-private-*/tmp/purged")

    with subtest("Chora simulates and Logos proves, each solver in a sandbox"):
        server.wait_for_open_port(8210)
        server.wait_for_open_port(8310)
        done = work(None, "tools", "/stress-test")
        assert done["nodes"]["try"]["state"] == "completed", done
        result = json.loads(json.loads(server.succeed("python3 ${last}")))
        checked, swept, drawn, solved, explored, proven, spy, other = [r["evidence"] for r in result["rules"]]
        for answer in (checked, swept, drawn, solved, explored, proven, spy, other):
            print(answer[:1500])
        assert '"ok":true' in checked.replace(" ", "") and '"approved":true' in swept.replace(" ", "")
        assert ".png" in drawn
        assert "PROVEN_UNBOUNDED" in solved and "VERIFIED_BOUNDED" in explored and "PROVEN_UNBOUNDED" in proven
        assert "SPY" in spy and "root" not in spy and "var" not in spy, spy
        assert "capability_not" in other, other
        assert "solvers run in bwrap" in server.succeed("journalctl -u agent-logos --no-pager")
        # Nobody gets in without the token, and the tokens are of no use to the agent.
        for port in (8210, 8310):
            assert server.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' -X POST http://127.0.0.1:{port}/mcp -H 'Content-Type: application/json' -d '{{}}'") == "401"

    with subtest("a task without grants, as from Modulo, has no tool of Noesis"):
        done = work(None, "plain")
        assert done["state"] == "completed", done
        assert "found tides" not in seen()

    with subtest("Modulo can read the workflows, and its token opens nothing else"):
        where = dict(x.split("=", 1) for x in server.succeed("systemctl show modulo-server -p Environment --value").split() if x.startswith("MODULO_TECHNE"))
        read = f"curl -s -o /tmp/said -w '%{{http_code}}' -H \"Authorization: Bearer $(cat {where['MODULO_TECHNE_TOKEN_FILE']})\" {where['MODULO_TECHNE_URL']}"
        assert server.succeed(f"runuser -u modulo -- bash -c '{read.replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}/v1/playbooks'") == "200"
        workflows = {p["command"]: p for p in json.loads(server.succeed("cat /tmp/said"))["playbooks"]}
        assert (workflows["/implement"]["missing"], workflows["/implement"]["repositories"]) == ([], ["KrasForge/*"]), workflows["/implement"]
        assert workflows["/doc-repo"]["missing"] == ["noesis"], workflows["/doc-repo"]  # connected, but without these tools
        assert [workflows[c]["missing"] for c in ("/capacity-tune", "/stress-test")] == [[], []], workflows
        assert "basanos-mcp" in workflows["/audit"]["missing"], workflows["/audit"]
        server.succeed("rm /tmp/said")
        assert server.succeed(read + "/v1/worker -X POST -d '{}'") == "403", server.succeed("cat /tmp/said")
        token = server.succeed(f"cat {where['MODULO_TECHNE_TOKEN_FILE']}")
        server.succeed("systemctl restart oikos-techne-catalogue; systemctl is-active praxis-agent-worker || systemctl start praxis-agent-worker")
        server.wait_for_open_port(8710)
        assert token == server.succeed(f"cat {where['MODULO_TECHNE_TOKEN_FILE']}")
        server.fail("find /var/lib/oikos/keys -type f -perm /077 | grep .")

    with subtest("a run may only ask for repositories on the list"):
        assert work(None, "other", "Other/tool")["state"] == "failed"
        assert "repository_not_allowed" in server.succeed("python3 ${why}")
        assert work(None, "ours", "KrasForge/Praxis")["state"] == "failed"  # git starts, but this machine has no network
        assert "not_found_or_not_public" in server.succeed("python3 ${why}")

    with subtest("a graph cannot ask for more than the host allows"):
        assert "authority" in server.fail("python3 ${work} '[\"noesis/purge_enclave\"]' more 2>&1")

    with subtest("work waits while the worker restarts"):
        server.succeed("systemctl stop praxis-agent-worker; (sleep 8; systemctl start praxis-agent-worker) >/dev/null 2>&1 &")
        assert work(None, "waits")["state"] == "completed"
  '' + pkgs.lib.optionalString pools ''

    with subtest("with both logins, work goes to the subscription that has quota left"):
        server.succeed("install -d -m 700 -o praxis-agent -g praxis-agent /var/lib/praxis-agent/{antigravity,claude}; "
            "sed 's|^binary = .*|binary = \"${poolStandIn}\"|' /etc/oikos/praxis-subscription-router.toml > /var/lib/praxis-agent/router.toml; "
            "sed 's|/etc/oikos/praxis-subscription-router.toml|/var/lib/praxis-agent/router.toml|' /etc/praxis-agent/pools.toml > /var/lib/praxis-agent/t.toml; "
            "chown praxis-agent /var/lib/praxis-agent/*.toml; systemctl restart praxis-agent-worker")
        server.wait_for_open_port(8710)
        done = work(None, "pools")
        assert done["state"] == "completed", done
        assert "claude_max/sonnet" in server.succeed("grep -haom1 'claude_max/sonnet' /var/lib/praxis-agent/worker/worker.db*")
        done = work(None, "workflow", "/implement")
        assert done["state"] == "completed", done
        assert json.loads(done["result"]["outcome"]["stdout"])["patch"] == "+x = 2", done
        ask = "curl -sf -H 'Authorization: Bearer ${token}' -H 'X-Praxis-On-Behalf-Of: user-1' http://127.0.0.1:8443/v1/quota"
        server.wait_until_succeeds(ask + " | grep -q ultra_gemini", timeout=60)
        quota = json.loads(server.succeed(ask))
        print(quota)
        assert {p["id"]: p["state"] for p in quota["pools"]} == {
            "claude_max": "ready", "ultra_gemini": "reserved", "ultra_partner": "ready", "local_llama": "unavailable"}, quota
        assert "pools" in server.succeed("oikos-agent-setup --help")
        # The stand-in answers `usage`; the real program has to know it too.
        said = server.fail("oikos-agent-setup --agent pools < /dev/null 2>&1")
        assert "Claude Code is not signed in" in said, said
        assert "Show account quota usage" in server.succeed("HOME=/tmp ${programs.antigravity} --help 2>&1")
  '';
}
