# The tool server "device" on 127.0.0.1:8361, for agents: other devices of the owner, over the private network.
#
# It holds the key for them, and no agent sees it. What an agent may do there is decided on the device itself, by
# hosts/homelab/agent-device. The worker gives these tools only to a run without internet, secrets and other tools
# (`isolated_tools`), so what an agent reads there cannot leave through a page or a repository.
#
# Which devices there are is not in this repository: `sudo oikos-agent-device add NAME ADDRESS "HOST KEY" [DESCRIPTION]`.
{ config, pkgs, lib, ... }:
let
  inherit (import ./agent-programs.nix { inherit pkgs lib; }) python;
  home = "/var/lib/agent-devices";
  token = "/var/lib/oikos/keys/agent-devices";
  serve = pkgs.writeText "devices.py" ''
    import asyncio, hmac, json, os
    from pathlib import Path
    import uvicorn
    from mcp.server.fastmcp import FastMCP
    HOME, MOST = Path("${home}"), 1_000_000
    TOKEN = Path(os.environ["CREDENTIALS_DIRECTORY"], "token").read_text().strip()
    server, places = FastMCP("device", stateless_http=True, json_response=True), asyncio.Semaphore(4)
    def known():
        file = HOME / "devices.json"
        return json.loads(file.read_text()) if file.exists() else {}
    async def ask(device, patience, **request):
        found = known().get(device)
        if found is None:
            return json.dumps({"error": "unknown device", "devices": sorted(known())})
        async with places:
            work = await asyncio.create_subprocess_exec(
                "ssh", "-F", "none", "-T", "-i", str(HOME / "key"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={HOME / 'known_hosts'}", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ServerAliveInterval=15", "oikos-agent@" + found["address"],
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            try:
                out, _ = await asyncio.wait_for(work.communicate(json.dumps(request).encode()), patience + 30)
            except TimeoutError:
                return json.dumps({"error": "the device did not answer in time"})
            finally:
                if work.returncode is None:
                    work.kill()
        if work.returncode or not out or len(out) > MOST:
            return json.dumps({"error": "the device cannot be reached, or does not know this server"})
        return out.decode(errors="replace")
    @server.tool()
    def list_devices() -> str:
        "The devices of the user that you can reach."
        return json.dumps({name: found["description"] for name, found in known().items()})
    @server.tool()
    async def device_status(device: str) -> str:
        "State of a device: disks, memory, temperature, failed units, and its containers with their health."
        return await ask(device, 90, do="status")
    @server.tool()
    async def device_run(device: str, command: str, seconds: int = 60) -> str:
        "Run a shell command on a device, to look at its system: /etc, /usr, /boot, packages, hardware. The command has no network, sees no personal data and no other processes, and what it writes to /work is gone afterwards. Use device_status for services and containers."
        return await ask(device, min(max(seconds, 1), 300), do="run", command=command, seconds=seconds)
    @server.tool()
    async def device_logs(device: str, container: str, lines: int = 200) -> str:
        "The last lines of the log of a container. Only where device_status says logs: true."
        return await ask(device, 60, do="logs", container=container, lines=lines)
    @server.tool()
    async def device_restart(device: str, container: str) -> str:
        "Restart a container. Only where device_status says may_restart: true, and only if the task asks for it."
        return await ask(device, 240, do="restart", container=container)
    inner = server.streamable_http_app()
    async def app(scope, receive, send):
        if scope["type"] == "http":
            given = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(given, b"Bearer " + TOKEN.encode()):
                await send({"type": "http.response.start", "status": 401, "headers": []})
                return await send({"type": "http.response.body", "body": b""})
        await inner(scope, receive, send)
    uvicorn.run(app, host="127.0.0.1", port=8361, log_level="warning")
  '';
  command = pkgs.writeShellScriptBin "oikos-agent-device" "exec ${python}/bin/python3 -I ${pkgs.writeText "agent-device.py" ''
    """oikos-agent-device list | key | add NAME ADDRESS "ssh-ed25519 HOST_KEY" [DESCRIPTION] | remove NAME"""
    import ipaddress, json, os, re, sys
    from pathlib import Path
    HOME = Path("${home}")
    if os.geteuid() != 0:
        sys.exit("Run this with sudo.")
    file = HOME / "devices.json"
    known = json.loads(file.read_text()) if file.exists() else {}
    match sys.argv[1:]:
        case ["list"]:
            for name, found in known.items():
                print(name, found["address"], found["description"])
            sys.exit()
        case ["key"]:
            sys.exit(print(" ".join((HOME / "key.pub").read_text().split()[:2])))
        case ["add", name, address, key, *more] if len(more) < 2:
            if not re.fullmatch("[a-z0-9][a-z0-9-]{0,30}", name) or not re.fullmatch("ssh-ed25519 [A-Za-z0-9+/=]+", key):
                sys.exit("A name has small letters, digits and -. The key is the first two words of /etc/ssh/ssh_host_ed25519_key.pub on the device.")
            if not ipaddress.ip_address(address).is_private or ipaddress.ip_address(address).is_loopback:
                sys.exit("Only a device in a private network.")
            known[name] = {"address": address, "host_key": key, "description": more[0] if more else ""}
        case ["remove", name] if name in known:
            del known[name]
        case _:
            sys.exit(__doc__)
    for path, text in ((file, json.dumps(known)), (HOME / "known_hosts", "".join(f"{d['address']} {d['host_key']}\n" for d in known.values()))):
        new = path.with_suffix(".new")
        new.write_text(text)
        new.chmod(0o644)
        new.replace(path)
  ''} \"$@\"";
in
{
  options.oikos.agent.devices = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "Whether a run without internet may use other devices of the owner. Run oikos-agent-setup again after a change.";
  };
  config = lib.mkIf (config.oikos.agent.enable && config.oikos.agent.devices) {
    environment.systemPackages = [ command ];
    users.groups.agent-devices = { };
    users.users.agent-devices = { isSystemUser = true; group = "agent-devices"; inherit home; };
    systemd.services.agent-devices-keys = {
      description = "Key for the devices of the owner, and the token with which the worker reaches their tool server";
      requiredBy = [ "praxis-agent-worker.service" "agent-devices.service" ];
      before = [ "praxis-agent-worker.service" "agent-devices.service" ];
      unitConfig.ConditionPathIsDirectory = "/var/lib/oikos/keys";
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; UMask = "0077"; };
      path = [ pkgs.openssh ];
      script = ''
        install -d -o root -g agent-devices -m 0750 ${home}
        if [ ! -s ${home}/key ]; then
          rm -f ${home}/key.new ${home}/key.new.pub
          ssh-keygen -q -t ed25519 -N "" -C agent-devices -f ${home}/key.new
          chown agent-devices:agent-devices ${home}/key.new
          mv ${home}/key.new.pub ${home}/key.pub
          mv ${home}/key.new ${home}/key
        fi
        if [ ! -s ${token}.token ]; then
          head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' > ${token}.token.new
          mv ${token}.token.new ${token}.token
        fi
        printf 'AGENT_DEVICES_TOKEN=%s\n' "$(cat ${token}.token)" > ${token}.env.new
        mv ${token}.env.new ${token}.env
      '';
    };
    systemd.services.praxis-agent-worker = {
      after = [ "agent-devices.service" ];
      serviceConfig = { EnvironmentFile = [ "${token}.env" ]; InaccessiblePaths = [ "-${home}" ]; };
    };
    systemd.services.agent-devices = {
      description = "Tool server for other devices of the owner (127.0.0.1:8361)";
      wantedBy = [ "multi-user.target" ];
      after = [ "agent-devices-keys.service" "zerotierone.service" ];
      unitConfig.ConditionPathExists = "${token}.token";
      path = [ pkgs.openssh ];
      serviceConfig = {
        ExecStart = "${python}/bin/python3 -I ${serve}";
        LoadCredential = "token:${token}.token";
        User = "agent-devices";
        Group = "agent-devices";
        Restart = "on-failure";
        RestartSec = "3s";
        MemoryMax = "256M";
        TasksMax = 64;
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        # Private networks only, so a mistake here does not open the internet either.
        IPAddressDeny = "any";
        IPAddressAllow = [ "localhost" "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "fc00::/7" ];
        InaccessiblePaths = [ "-/var/lib/oikos" "-/var/lib/modulo" "-/var/lib/noesis" "-/var/lib/praxis" "-/var/lib/praxis-agent" ];
      };
    };
  };
}
