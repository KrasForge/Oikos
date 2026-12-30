# The state of this server for agents, to read only: `server_status` of the tool server "server" on 127.0.0.1:8360.
#
# A timer collects it as root and writes one file. The tool server can read that file and nothing else, so that no question
# can start anything here. There are no logs in it: they can hold personal data, and an agent also reaches the internet.
{ config, pkgs, lib, ... }:
let
  inherit (import ./agent-programs.nix { inherit pkgs lib; }) python;
  file = "/run/oikos-server-status/status.json";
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
    import uvicorn
    from mcp.server.fastmcp import FastMCP
    server = FastMCP("server", stateless_http=True, json_response=True)
    @server.tool()
    def server_status() -> str:
        "The state of the server that runs Modulo, Praxis and Noesis: services, failed units, deployed versions with digests, disk, memory. At most two minutes old."
        return open("${file}").read()
    uvicorn.run(server.streamable_http_app(), host="127.0.0.1", port=8360, log_level="warning")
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
    systemd.services.agent-server-status = {
      description = "Tool server with the state of this server (127.0.0.1:8360)";
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${python}/bin/python3 -I ${serve}";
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
