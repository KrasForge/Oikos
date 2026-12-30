# The tool server "server" on 127.0.0.1:8360, for agents: the state of this server, and requests for the few actions of
# server-actions.nix.
#
# A timer collects the state as root and writes one file. The tool server has no rights: it can read that file and leave a
# request, and only the worker for agents has its token. There are no logs in the state: they can hold personal data, and
# an agent also reaches the internet.
{ config, pkgs, lib, ... }:
let
  inherit (import ./agent-programs.nix { inherit pkgs lib; }) python;
  file = "/run/oikos-server-status/status.json";
  actions = config.oikos.agent.actions;
  token = "/var/lib/oikos/keys/agent-server";
  collect = pkgs.writeText "collect.py" ''
    import hashlib, json, os, shutil, subprocess, sys, time
    from pathlib import Path
    def run(*argv):
        return subprocess.run(argv, capture_output=True, text=True, timeout=30).stdout.strip()
    def unit(name):
        said = dict(line.split("=", 1) for line in run("systemctl", "show", name,
                    "-p", "LoadState,ActiveState,SubState,Result,NRestarts,ActiveEnterTimestamp").splitlines() if "=" in line)
        return said if said.pop("LoadState", "") == "loaded" else None
    def memory():
        found = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        return {name: int(found[name].split()[0]) // 1024 for name in ("MemTotal", "MemAvailable")}
    disk, jar = shutil.disk_usage("/"), Path("/var/lib/modulo/app/backend-1.0-SNAPSHOT.jar")
    profile = Path("/nix/var/nix/profiles/system")
    status = {
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "system": {"running": os.path.realpath("/run/current-system"), "generation": os.readlink(profile) if profile.is_symlink() else None,
                   "kernel": os.uname().release, "up_seconds": int(float(Path("/proc/uptime").read_text().split()[0]))},
        "services": {name: found for name in json.loads(sys.argv[2]) if (found := unit(name))},
        "failed": [line.split()[0] for line in run("systemctl", "list-units", "--failed", "--plain", "--no-legend").splitlines()],
        "disk_gb": {"total": disk.total >> 30, "free": disk.free >> 30}, "memory_mb": memory(), "load": os.getloadavg(),
    }
    if jar.is_file():
        with jar.open("rb") as content:
            status["modulo"] = {"jar_sha256": hashlib.file_digest(content, "sha256").hexdigest(),
                                "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(jar.stat().st_mtime))}
    out = Path(sys.argv[1])
    new = out.with_suffix(".new")
    new.write_text(json.dumps(status))
    new.chmod(0o644)
    new.replace(out)
  '';
  serve = pkgs.writeText "serve.py" ''
    import hmac, json, os, re, uuid
    from pathlib import Path
    import uvicorn
    from mcp.server.fastmcp import FastMCP
    TOKEN = Path(os.environ["CREDENTIALS_DIRECTORY"], "token").read_text().strip()
    REQUESTS, RESULTS = Path("${actions.requests}"), Path("${actions.state}/results")
    server = FastMCP("server", stateless_http=True, json_response=True)
    @server.tool()
    def server_status() -> str:
        "The state of the server that runs Modulo, Praxis and Noesis: services, failed units, deployed versions with digests, disk, memory. At most two minutes old."
        said = json.loads(open("${file}").read())
        newest = sorted(RESULTS.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:5] if RESULTS.is_dir() else []
        return json.dumps(said | {"latest_actions": [json.loads(p.read_text()) for p in newest]})
    def ask(action, target):
        if len(list(REQUESTS.glob("*.json"))) >= 10:
            return json.dumps({"error": "too many requests are waiting"})
        name = uuid.uuid4().hex
        new = REQUESTS / f".{name}"
        new.write_text(json.dumps({"action": action, "target": target}))
        new.rename(REQUESTS / f"{name}.json")
        return json.dumps({"id": name, "state": "asked", "next": "action_status says what became of it"})
    ${lib.optionalString actions.enable ''
    @server.tool()
    def restart_service(service: str) -> str:
        "Restart a service of the user's server: one of ${lib.concatStringsSep ", " actions.restartable}. Those that agents need restart when no agent is working, so after your own run."
        return ask("restart", service)
    @server.tool()
    def deploy(target: str) -> str:
        "Deploy what is on the main branch: target `modulo` (KrasForge/Modulo) or `system` (KrasForge/Oikos: all other services). Makes a backup first and goes back by itself if a service does not come up. `modulo` takes about five minutes. `system` starts when no agent is working, so after your own run: say that it is waiting, do not wait for it."
        return ask("deploy", target)
    @server.tool()
    def rollback(target: str) -> str:
        "Go back to what ran before the last deploy by an agent: target `modulo` or `system`. The database stays as it is."
        return ask("rollback", target)
    @server.tool()
    def action_status(id: str) -> str:
        "What became of a restart, deploy or rollback."
        if not re.fullmatch("[0-9a-f]{32}", id):
            return json.dumps({"error": "unknown id"})
        file = RESULTS / f"{id}.json"
        if file.is_file():
            return file.read_text()
        return json.dumps({"id": id, "state": "asked"} if (REQUESTS / f"{id}.json").exists() else {"error": "unknown id"})
    ''}
    inner = server.streamable_http_app()
    async def app(scope, receive, send):
        if scope["type"] == "http":
            given = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(given, b"Bearer " + TOKEN.encode()):
                await send({"type": "http.response.start", "status": 401, "headers": []})
                return await send({"type": "http.response.body", "body": b""})
        await inner(scope, receive, send)
    uvicorn.run(app, host="127.0.0.1", port=8360, log_level="warning")
  '';
in
{
  options.oikos.agent.watched = lib.mkOption {
    type = lib.types.listOf lib.types.str;
    default = [ "modulo-server" "praxis-orchestrator" "praxis-agent-worker" "noesis-engine" "postgresql" "caddy" "authelia" "nats"
      "basanos-mcp" "oikos-otlp-collector" "netcup-pitr-base" "netcup-pitr-wal" ];
    description = "Services whose state an agent may read.";
  };
  config = lib.mkIf config.oikos.agent.enable {
    systemd.services.oikos-server-status-collect = {
      description = "Writes the state of this server to a file for agents";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.python313}/bin/python3 -I ${collect} ${file} ${lib.escapeShellArg (builtins.toJSON config.oikos.agent.watched)}";
        RuntimeDirectory = "oikos-server-status";
        RuntimeDirectoryPreserve = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateNetwork = true;
        NoNewPrivileges = true;
      };
      path = [ pkgs.systemd ];
    };
    systemd.timers.oikos-server-status-collect = {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnBootSec = "10s"; OnActiveSec = "1s"; OnUnitActiveSec = "2min"; AccuracySec = "10s"; };
    };
    # Every program on this server can reach the port, so the worker for agents shows a token.
    systemd.services.agent-server-token = {
      description = "Token with which the worker for agents reaches the tool server of this server";
      requiredBy = [ "praxis-agent-worker.service" ];
      before = [ "praxis-agent-worker.service" ];
      unitConfig.ConditionPathIsDirectory = "/var/lib/oikos/keys";
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; UMask = "0077"; };
      script = ''
        if [ ! -s ${token}.token ]; then
          head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' > ${token}.token.new
          mv ${token}.token.new ${token}.token
        fi
        printf 'AGENT_SERVER_TOKEN=%s\n' "$(cat ${token}.token)" > ${token}.env.new
        mv ${token}.env.new ${token}.env
      '';
    };
    systemd.services.praxis-agent-worker.serviceConfig.EnvironmentFile = [ "${token}.env" ];
    systemd.services.agent-server-status = {
      description = "Tool server with the state of this server (127.0.0.1:8360)";
      wantedBy = [ "multi-user.target" ];
      requires = [ "agent-server-token.service" ];
      after = [ "agent-server-token.service" ];
      unitConfig.ConditionPathExists = "${token}.token";
      serviceConfig = {
        ExecStart = "${python}/bin/python3 -I ${serve}";
        LoadCredential = "token:${token}.token";
        SupplementaryGroups = lib.optional actions.enable "oikos-server-actions";
        ReadWritePaths = lib.optional actions.enable actions.requests;
        UMask = "0027";
        DynamicUser = true;
        Restart = "on-failure";
        RestartSec = "3s";
        MemoryMax = "256M";
        TasksMax = 32;
        CapabilityBoundingSet = "";
        ProtectHome = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [ "AF_INET" "AF_UNIX" ];
        IPAddressDeny = "any";
        IPAddressAllow = "localhost";
        InaccessiblePaths = [ "-/var/lib/oikos" "-/var/lib/modulo" "-/var/lib/noesis" "-/var/lib/praxis" "-/var/lib/praxis-agent" ];
      };
    };
  };
}
