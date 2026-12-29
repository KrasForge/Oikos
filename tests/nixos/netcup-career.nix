# nix build --impure --expr 'import ./tests/nixos/netcup-career.nix { flake = builtins.getFlake (toString ./.); }'
# Sets the worker up the way the server does it, and runs job-stage as Modulo starts it. The VM has no internet, so the
# posting cannot be opened: the run has to get to the browser, and then say so.
# praxis and techne: other sources than those of the lock file, as paths.
{ flake, praxis ? flake.inputs.praxis, techne ? flake.inputs.techne }:
let
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  token = "m" + pkgs.lib.concatStrings (pkgs.lib.replicate 40 "0");
  hostPython = pkgs.python313.withPackages (ps: with ps; [ cryptography duckdb httpx pyyaml uvicorn ]);
  # Stands for `noesis career-import`, which needs packages that nixpkgs does not have. Noesis tests the import itself; here
  # it is about who runs it, with what, and that the engine comes back.
  noesis = pkgs.writeTextDir "src/noesis/__main__.py" ''
    import json, os, pathlib, sys
    assert sys.argv[1] == "career-import" and sys.argv[3:4] in ([], ["--clients"]), sys.argv
    home = pathlib.Path(os.environ["NOESIS_HOME"])
    assert home.stat().st_uid == os.getuid() and not os.getgroups(), "not the user of the engine"
    assert os.system("systemctl is-active -q noesis-engine") != 0, "the engine holds its files"
    notes = [p.read_text() for p in pathlib.Path(sys.argv[2]).glob("*.md")]
    if not all(n.startswith("---") for n in notes): sys.exit("invalid_career_note")
    (home / "custody").mkdir(exist_ok=True)
    clients = pathlib.Path(sys.argv[4]).read_text().split("\n")[:-1] if sys.argv[3:] else "kept"
    if clients != "kept": (home / "custody/engagement_airgap.bloom").write_text("x")
    print(json.dumps({"notes": len(notes), "clients": clients if clients == "kept" else len(clients)}))
  '';
  modulo = pkgs.writeText "modulo.py" ''
    import http.server, json, os
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            known = "Bearer " + open(os.environ["MODULO_CAREER_WORKER_TOKEN_FILE"]).read().strip()
            ok = self.path == "/api/public/career/events" and self.headers["Authorization"] == known
            if ok: open("/tmp/events", "a").write(json.dumps(body) + "\n")
            self.send_response(202 if ok else 403); self.end_headers()
    http.server.HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
  '';
  # What the journal of the host says about its runs.
  why = pkgs.writeText "why.py" ''
    import glob, sqlite3
    for path in glob.glob("/var/lib/praxis/**/*.db", recursive=True):
        db = sqlite3.connect(path)
        for (table,) in db.execute("select name from sqlite_master where type = 'table' and name like '%event%'").fetchall():
            for row in db.execute(f"select * from {table}").fetchall():
                text = str(row)
                if any(word in text for word in ("error", "failed", "reason")):
                    print(table, text if len(text) < 5000 else text[:1000] + " … " + text[-4000:])
  '';
  stage = pkgs.writeText "stage.py" ''
    import json, sys, time, urllib.request
    fixtures = "${praxis}/tests/fixtures/career/grounded."
    def call(method, path, body=None, **headers):
        request = urllib.request.Request("http://127.0.0.1:8443" + path, None if body is None else json.dumps(body).encode(), method=method,
            headers={"Authorization": "Bearer ${token}", "Praxis-On-Behalf-Of": "user-1", "Content-Type": "application/json", **headers})
        try:
            return json.load(urllib.request.urlopen(request))
        except urllib.error.HTTPError as error:
            sys.exit(f"{method} {path}: {error.code} {error.read()}")
    flow = call("POST", "/v1/workflows", {"source": open("${praxis}/examples/workflows/ops_life/" + sys.argv[1] + ".toml").read()})
    inputs = {"run_id": "career-vm-1", **{k: json.load(open(fixtures + k + ".json")) for k in ("bundle", "receipt")}}
    if sys.argv[1] == "job-tailor":
        inputs = {"run_id": "career-vm-2", "vacancy": {"vacancy_id": "app-1", "role_title": "Engineer", "employer": "Example",
                  "apply_url": "https://jobs.ashbyhq.com/x/1", "description": "We look for somebody who runs platforms. " * 9}}
    run = call("POST", f"/v1/workflows/{flow['name']}/{flow['version']}/runs", {"digest": flow["digest"], "inputs": inputs}, **{"Idempotency-Key": "career-" + sys.argv[1]})
    for _ in range(240):
        graph = call("GET", "/v1/graphs/" + run["graph_id"])
        if all(node["readiness"] == "finished" for node in graph["nodes"].values()):
            break
        time.sleep(0.5)
    print(json.dumps(graph))
  '';
in
pkgs.testers.runNixOSTest {
  name = "netcup-career";
  node.specialArgs = { inputs = { inherit praxis techne; noesis = noesis; }; };
  nodes.server = { pkgs, ... }: {
    imports = [ ../../hosts/netcup-v1/career.nix ];
    virtualisation = { memorySize = 3072; cores = 4; };
    oikos.career.enable = true;
    oikos.career.noesisPython = "${pkgs.python313}/bin/python3";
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
      noesis-engine.serviceConfig = { User = "praxis"; ExecStart = "${pkgs.coreutils}/bin/sleep infinity"; };
      modulo-server.serviceConfig = { User = "modulo"; ExecStart = "${hostPython}/bin/python3 ${modulo}"; };
    };
  };
  testScript = ''
    import json
    start_all()
    server.wait_for_unit("multi-user.target")

    with subtest("without setup nothing runs"):
        server.fail("systemctl is-active praxis-career-worker")
        server.fail("oikos-career-setup --contact /dev/null")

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
    chown praxis /var/lib/praxis/host.toml; chmod 600 /var/lib/praxis/host.toml""")
    server.succeed("""echo '{"first_name": "Ada", "last_name": "Example", "email": "ada@example.org", "github_url": "https://github.com/example"}' > /root/me""")

    server.succeed("""install -d -o praxis -g praxis /var/lib/noesis-home
    printf 'NOESIS_HOME=/var/lib/noesis-home\nNOESIS_MCP_AUTH_TOKENS_FILE=/var/lib/oikos/keys/noesis-tokens.json\n' > /var/lib/oikos/keys/noesis-engine.env
    echo '{"modulo-0123456789abcdef": {"client_id": "modulo", "scopes": ["knowledge:read"]}}' > /var/lib/oikos/keys/noesis-tokens.json
    chown praxis /var/lib/oikos/keys/noesis-*; chmod 600 /var/lib/oikos/keys/noesis-*""")

    with subtest("setup"):
        print(server.succeed("oikos-career-setup --contact /root/me"))
        gate = server.succeed("grep gate_public_key /var/lib/praxis/host.toml")
        made = server.succeed("openssl pkey -in /var/lib/oikos/keys/noesis-career-gate.pem -pubout -outform DER | base64 -w0")
        assert made in gate
        before = server.succeed("sha256sum /var/lib/praxis/host.toml /var/lib/praxis-career/keys/{state.key,worker.env} /var/lib/oikos/keys/*")
        server.succeed("oikos-career-setup --contact /root/me")
        assert before == server.succeed("sha256sum /var/lib/praxis/host.toml /var/lib/praxis-career/keys/{state.key,worker.env} /var/lib/oikos/keys/*")
        server.fail("find /var/lib/praxis-career/keys /var/lib/oikos/keys -type f -perm /077 | grep .")
        server.fail("sudo -u praxis cat /var/lib/praxis-career/keys/contact.json")

    with subtest("the worker may read the dossier in Noesis, and the setup imports it"):
        tokens = json.loads(server.succeed("cat /var/lib/oikos/keys/noesis-tokens.json"))
        mine = server.succeed("cat /var/lib/praxis-career/keys/noesis.token").strip()
        assert tokens[mine]["scopes"] == ["knowledge:read", "noesis:kb:kb_career_dossier:read"] and len(tokens) == 2, tokens
        server.succeed("""mkdir /root/notes; printf -- '---\nkind: career.role\ncustody_class: owner_private\ntlp: TLP:AMBER\n---\n# Engineer, Example, 2025-01\n\n- Ran it\n' > /root/notes/a.md
        echo 'Secret Client GmbH' > /root/clients; chmod -R go= /root/notes /root/clients""")
        said = server.succeed("oikos-career-setup --contact /root/me --dossier /root/notes --clients /root/clients")
        assert '"notes": 1' in said and '"clients": 1' in said, said
        server.succeed("systemctl is-active noesis-engine; test -s /var/lib/noesis-home/custody/engagement_airgap.bloom")
        server.fail("ls -d /run/career-dossier-*")
        server.fail("find /var/lib/noesis-home ! -user praxis | grep .")
        server.succeed("echo broken > /root/notes/b.md")
        server.fail("oikos-career-setup --contact /root/me --dossier /root/notes")
        server.succeed("systemctl is-active noesis-engine")

    # The receipt of the fixture is signed with another key than that of this machine.
    server.succeed("cp /var/lib/praxis/host.toml /root/host.toml")
    server.succeed("""key=$(grep -v -- ----- ${praxis}/tests/fixtures/career/gate.pub | tr -d '\\n')
    sed -i "s|^gate_public_key.*|gate_public_key = \\"$key\\"|" /var/lib/praxis/host.toml""")
    server.succeed("systemctl start modulo-server; systemctl restart praxis-orchestrator")
    server.wait_for_open_port(8443)
    server.wait_for_open_port(8080)

    with subtest("job-stage gets to the browser"):
        said = server.succeed("python3 ${stage} job-stage")
        print(said)
        print(server.succeed("python3 ${why}"))
        graph = json.loads(said.splitlines()[-1])
        print(server.succeed("journalctl -u praxis-career-worker --no-pager | tail -40"))
        states = {name: node["state"] for name, node in graph["nodes"].items()}
        assert states["verify_and_compile"] == "completed", states
        assert states["stage_browser_form"] == "failed", states
        assert "page_unreachable" in server.succeed("python3 ${why}")

    with subtest("job-tailor asks Noesis about the employer before anything else"):
        graph = json.loads(server.succeed("python3 ${stage} job-tailor").splitlines()[-1])
        assert graph["nodes"]["tailor_and_compile"]["state"] == "failed", graph
        assert "check_employer_conflict" in server.succeed("python3 ${why}")  # there is no engine here to answer

    with subtest("Chromium draws a page with letters, in its sandbox and under the limits of the unit"):
        server.succeed("""pid=$(systemctl show -P MainPID praxis-career-worker)
        tr '\\0' '\\n' < /proc/$pid/environ | grep -v TOKEN= > /root/env
        systemd-run --wait --pipe -p User=praxis-career -p NoNewPrivileges=true -p PrivateDevices=true -p ProtectSystem=strict \
          -p PrivateTmp=true -p EnvironmentFile=/root/env -p CapabilityBoundingSet= \
          $(grep ^PATH= /root/env | cut -d= -f2 | cut -d: -f1)/python3 -P ${./career-browser.py}""")

    with subtest("Claude Code and Antigravity operate the browser with a login, in a sandbox that starts under the limits of the unit"):
        server.fail("grep -q TECHNE_CAREER_AGENT= /var/lib/praxis-career/keys/worker.env")
        server.succeed("cp /root/host.toml /var/lib/praxis/host.toml; chown praxis /var/lib/praxis/host.toml")
        server.fail("oikos-career-setup --agent claude < /dev/null")
        server.succeed("echo sk-ant-api03-not-a-real-key-0123456789 > /root/key")
        server.fail("oikos-career-setup --agent claude --claude-token /root/key")
        server.succeed("echo sk-ant-oat01-not-a-real-token-0123456789 > /root/token")
        assert "Claude Code" in server.succeed("oikos-career-setup --agent claude --claude-token /root/token")
        assert "Claude Code" in server.succeed("oikos-career-setup --contact /root/me")  # it stays
        server.fail("systemctl show praxis-career-worker | grep oat01")
        assert "not signed in" in server.fail("oikos-career-setup --agent antigravity < /dev/null 2>&1")
        server.succeed("grep -q TECHNE_CAREER_AGENT=/etc/praxis-career/claude.toml /var/lib/praxis-career/keys/worker.env")
        server.succeed("""pid=$(systemctl show -P MainPID praxis-career-worker)
        tr '\\0' '\\n' < /proc/$pid/environ | grep -v WORKER_TOKEN= > /root/env
        systemd-run --wait --pipe -p User=praxis-career -p NoNewPrivileges=true -p PrivateDevices=true -p ProtectSystem=strict \
          -p PrivateTmp=true -p ProtectHome=true -p ReadWritePaths=/var/lib/praxis-career -p EnvironmentFile=/root/env -p CapabilityBoundingSet= \
          -p RestrictSUIDSGID=true -p LockPersonality=true -p ProtectControlGroups=true -p ProtectClock=true \
          $(grep ^PATH= /root/env | cut -d= -f2 | cut -d: -f1)/python3 -P ${./career-agent.py}""")
        server.succeed("oikos-career-setup --agent none; ! grep TECHNE_CAREER_AGENT= /var/lib/praxis-career/keys/worker.env")

    with subtest("the worker reports to Modulo"):
        events = server.succeed("cat /tmp/events || cat /tmp/systemd-private-*modulo*/tmp/events").strip().splitlines()
        assert json.loads(events[-1])["event"] == "takeover_done", events
  '';
}
