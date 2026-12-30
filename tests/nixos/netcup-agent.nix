# nix build --impure --expr 'import ./tests/nixos/netcup-agent.nix { flake = builtins.getFlake (toString ./.); }'
# Sets the general worker up beside the one for applications, and gives it work through Praxis. The VM has no internet: the real
# Claude Code can only say so, and a stand-in then tries what an agent may do and what it may not.
{ flake, praxis ? flake.inputs.praxis, techne ? flake.inputs.techne }:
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
    import json, os, subprocess, sys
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
    if "Reach out" in task:
        fetch = "curl -sk -m 10 -o /dev/null -w '%{http_connect} %{http_code}' https://"
        out = "; ".join(f"echo {name} $({fetch}{host}/)" for name, host in (
            ("far", "far.example"), ("own", "own.example"), ("local", "localhost"), ("loop", "127.0.0.1"), ("private", "192.168.1.1")))
        first = ask(2, "tools/call", name="workspace_exec", arguments={"argv": ["/usr/bin/bash", "-c", out
            + "; (exec 3<>/dev/tcp/127.0.0.1/8443) 2>/dev/null && echo REACHED; git config --get core.symlinks"]})
        state = ask(3, "tools/call", name="invoke_capability", arguments={"server": "server", "tool": "server_status", "arguments": {}})
        finish(json.dumps([first["result"]["content"][0]["text"], state["result"]["content"][0]["text"], task]))
    shell = lambda text: ("workspace_exec", {"argv": ["/usr/bin/bash", "-c", text]})
    tool = lambda name, /, **given: ("invoke_capability", {"server": "noesis", "tool": name, "arguments": given})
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
    if sys.argv[3:] == ["/implement"]:  # as Modulo's launcher starts it, with what the catalogue says
        known = open("/var/lib/oikos/keys/techne-catalogue.token").read().strip()
        listed = json.load(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8710/v1/playbooks", headers={"Authorization": "Bearer " + known})))
        entry, = [p for p in listed["playbooks"] if p["command"] == "/implement"]
        spec = {"objective": "/implement", "executor": "harness", "capabilities": entry["capabilities"], "metadata": entry["submit"]["metadata"],
                "inputs": {"goal": "Set x to 2", "verify": "true-check"}}
        spec["metadata"]["harness"] |= {"depth": "recon", "enclave": "internal_eng"}
    elif sys.argv[3:] == ["reach"]:  # as Modulo starts the agent of a task
        spec = {"objective": "Reach out", "executor": "harness", "metadata": {"harness": {"enclave": "internal_eng"}},
                "contract": {"required_outputs": ["result.json"]}}
    elif sys.argv[3:]:
        spec["metadata"] = {"harness": {"repository": {"name": sys.argv[3]}}}
    if scopes is None:  # as Modulo starts one
        run = call("POST", "/v1/processes", spec, **key)
        get = lambda: call("GET", "/v1/processes/" + run["process_id"])
        done = lambda p: p["state"] in ("completed", "failed", "cancelled")
    else:
        node = {"node_id": "try", "spec": spec, "authority": {"fs_stage_write": ["."], "mcp_scopes": scopes}}
        if sys.argv[3:] == ["reach"]:
            node["authority"]["net_egress_fqdns"] = ["*"]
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
  # An address on the internet, as far as anybody here can tell.
  far = "93.184.216.34";
  own = "93.184.216.35";
  certificate = pkgs.runCommand "certificate" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=far.example -keyout $out/key.pem -out $out/cert.pem
  '';
  web = { ... }: {
    networking.firewall.allowedTCPPorts = [ 443 ];
    services.nginx = { enable = true; virtualHosts.default = { default = true; onlySSL = true; locations."/".return = "200 hello";
      sslCertificate = "${certificate}/cert.pem"; sslCertificateKey = "${certificate}/key.pem"; }; };
  };
in
pkgs.testers.runNixOSTest {
  name = "netcup-agent";
  node.specialArgs = { inputs = { inherit praxis techne; noesis = pkgs.emptyDirectory; }; };
  nodes.far = { ... }: {
    imports = [ web ];
    networking.interfaces.eth1.ipv4.addresses = [ { address = far; prefixLength = 24; } ];
  };
  nodes.server = { pkgs, ... }: {
    imports = [ web ../../hosts/netcup-v1/career.nix ../../hosts/netcup-v1/agent.nix ../../hosts/netcup-v1/server-status.nix ];
    networking.interfaces.eth1.ipv4.addresses = [ { address = own; prefixLength = 24; } ];
    networking.hosts = { ${far} = [ "far.example" ]; ${own} = [ "own.example" ]; };
    virtualisation = { memorySize = 3072; cores = 4; };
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

    with subtest("setup again gives an older installation the new authority"):
        def authority():
            return tomllib.loads(server.succeed("cat /var/lib/praxis/host.toml"))["authority"]
        wanted = authority()
        assert wanted["net_egress_fqdns"] == ["*"] and "server/server_status" in wanted["mcp_scopes"], wanted
        server.succeed("""sed -i '/^net_egress_fqdns/d; s|, "server/server_status"||' /var/lib/praxis/host.toml""")
        assert authority() != wanted
        server.succeed("oikos-agent-setup --agent claude < /dev/null")
        assert authority() == wanted

    server.wait_for_open_port(8443)
    server.wait_for_open_port(8100)
    server.wait_for_open_port(8360)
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

    with subtest("the agent of a task reaches the internet and the state of the server, but not the server itself"):
        far.wait_for_open_port(443)
        server.wait_for_open_port(443)
        server.succeed("curl -skf https://far.example/ && curl -skf https://own.example/ && curl -skf https://localhost/")
        done = work(["server/server_status"], "reach", "reach")
        assert done["nodes"]["try"]["state"] == "completed", done
        events = [json.loads(x) for x in server.succeed("python3 ${why}").splitlines() if "far 200" in x]
        text = next(e["payload"]["stdout"] for e in events if e["type"] == "process.outcome")
        first, state, _ = json.loads(text)
        print(first, state)
        for line in ("far 200 200", "own 403 000", "local 403 000", "loop 403 000", "private 403 000", "false"):
            assert line in first, (line, first)
        assert "REACHED" not in first, first
        assert "praxis-orchestrator" in state and "generation" in state, state
        server.fail("runuser -u praxis-agent -- sh -c 'echo x > /run/oikos-server-status/status.json'")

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
        assert "chora" in workflows["/audit"]["missing"] + workflows["/co-design"]["missing"]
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
