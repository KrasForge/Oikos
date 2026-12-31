# nix build --impure --expr 'import ./tests/nixos/agent-devices.nix { flake = builtins.getFlake (toString ./.); }'
# The tool server for other devices, and a device with a stand-in for Docker: what an agent may do there, and what it may not.
{ flake }:
let
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  inherit (import ../../hosts/netcup-v1/agent-programs.nix { inherit pkgs; inherit (pkgs) lib; }) python;
  tool = pkgs.runCommand "oikos-agent-device" { } ''
    mkdir -p $out/bin; sed '1s|.*|#!${pkgs.python313}/bin/python3 -I|' ${../../hosts/homelab/agent-device/oikos-agent-device} > $out/bin/oikos-agent-device
    chmod +x $out/bin/oikos-agent-device
  '';
  docker = pkgs.writeScriptBin "docker" ''
    #!${pkgs.python313}/bin/python3
    import json, sys
    known = {"web": "example/web:1", "chat": "example/chat:1", "chat-postgres": "sha256:1", "cache": "valkey/valkey:9"}
    match sys.argv[1:]:
        case ["ps", "-aq"]: print(*known, sep="\n")
        case ["inspect", *names]:
            print(json.dumps([{"Name": "/" + n, "RestartCount": 0, "Config": {"Image": known[n], "Env": ["PASSWORD=geheim"]},
                "State": {"Status": "running", "StartedAt": "now", "ExitCode": 0, "OOMKilled": False}} for n in names]))
        case ["logs", *_, name]: print("log of", name)
        case ["restart", name]: open("/root/restarted", "a").write(name + "\n")
        case _: sys.exit(1)
  '';
  call = pkgs.writeText "call.py" ''
    import json, sys, urllib.request
    token = open("/var/lib/oikos/keys/agent-devices.token").read()
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": sys.argv[1], "arguments": json.loads(sys.argv[2])}}
    said = urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8361/mcp", json.dumps(body).encode(), {"Authorization": "Bearer " + token,
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}))
    print(json.load(said)["result"]["content"][0]["text"])
  '';
in
pkgs.testers.runNixOSTest {
  name = "agent-devices";
  nodes.server = { lib, ... }: {
    imports = [ ../../hosts/netcup-v1/agent-devices.nix ];
    options.oikos.agent.enable = lib.mkEnableOption "agents";
    config = {
      virtualisation.memorySize = 512;
      oikos.agent.enable = true;
      environment.systemPackages = [ pkgs.python313 ];
      systemd.tmpfiles.rules = [ "d /var/lib/oikos/keys 0711 root root -" ];
      systemd.services.agent-devices-keys.after = [ "systemd-tmpfiles-setup.service" ];
      systemd.services.praxis-agent-worker.serviceConfig.ExecStart = "${pkgs.coreutils}/bin/true";
    };
  };
  nodes.device = { ... }: {
    virtualisation.memorySize = 512;
    services.openssh.enable = true;
    environment.systemPackages = [ docker tool ];
    # What install.sh does on Debian.
    users.groups.oikos-agent = { };
    users.users.oikos-agent = { isSystemUser = true; group = "oikos-agent"; home = "/var/lib/oikos-agent"; shell = pkgs.bash; };
    security.sudo.extraRules = [ { users = [ "oikos-agent" ]; commands = [ { command = ''${tool}/bin/oikos-agent-device ""''; options = [ "NOPASSWD" ]; } ]; } ];
    environment.etc."oikos-agent-device.json".text = builtins.toJSON { logs = [ "web" ]; never_restart = [ ]; };
    networking.firewall.allowedTCPPorts = [ 80 ];
    services.nginx = { enable = true; virtualHosts.default.locations."/".return = "200 hello"; };
  };
  testScript = ''
    import json
    start_all()
    server.wait_for_unit("agent-devices.service")
    server.wait_for_open_port(8361)
    device.wait_for_unit("sshd.service")
    device.wait_for_open_port(80)

    def call(name, **given):
        said = server.succeed(f"python3 ${call} {name} '{json.dumps(given)}'")
        print(name, given, said[:1500])
        return json.loads(said)

    def run(command, **more):
        return call("device_run", device="pi", command="export PATH=${pkgs.coreutils}/bin; " + command, **more)

    address = device.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1 | head -1").strip()
    mine = server.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1 | head -1").strip()
    host = " ".join(device.succeed("cat /etc/ssh/ssh_host_ed25519_key.pub").split()[:2])

    with subtest("before the owner names a device there is none, and none without the token"):
        assert call("list_devices") == {}
        assert server.succeed("curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8361/mcp") == "401"
        server.fail("runuser -u nobody -- cat /var/lib/agent-devices/key")
        for wrong in (f"add pi 8.8.8.8 '{host}'", f"add pi 127.0.0.1 '{host}'", f"add pi {address} nonsense", f"add 'a b' {address} '{host}'"):
            server.fail(f"oikos-agent-device {wrong}")
        server.succeed(f"oikos-agent-device add pi {address} '{host}' 'a small computer'")
        assert call("list_devices") == {"pi": "a small computer"}
        assert "cannot be reached" in call("device_status", device="pi")["error"]  # the device does not know the server yet

    key = server.succeed("oikos-agent-device key").strip()
    device.succeed("mkdir -p /var/lib/oikos-agent/.ssh; cat > /var/lib/oikos-agent/.ssh/authorized_keys <<'X'\n"
        f'restrict,from="{mine}",command="/run/wrappers/bin/sudo -n ${tool}/bin/oikos-agent-device" {key}\nX\nchmod 755 /var/lib/oikos-agent /var/lib/oikos-agent/.ssh')

    with subtest("the state of the device, without the settings of containers"):
        said = call("device_status", device="pi")
        assert said["host"] == "device" and "geheim" not in json.dumps(said), said
        assert {n: (c["may_restart"], c["logs"]) for n, c in said["containers"].items()} == {
            "web": (True, True), "chat": (True, False), "chat-postgres": (False, False), "cache": (False, False)}, said

    with subtest("a command sees the system, but no data, no network, no other process, and leaves nothing"):
        device.succeed("mkdir -p /srv/photos /opt/stacks /home/ada; echo geheim | tee /srv/photos/a /opt/stacks/b /home/ada/c /var/lib/d; chmod -R a+rX /srv /opt /home")
        said = run("id -u; cat /etc/hostname; echo x > /work/x && cat /work/x; exit 3")
        assert said["exit_code"] == 3 and "device" in said["output"] and "x" in said["output"].split(), said
        assert said["output"].split()[0] not in ("0", device.succeed("id -u oikos-agent").strip()), said
        said = run("ls /work /srv /opt /home /mnt /root /var/lib /run 2>&1; cat /srv/photos/a /opt/stacks/b /home/ada/c /var/lib/d /proc/1/cmdline")
        for never in ("geheim", "photos\n", "stacks\n", "ada\n", "dbus", "sshd.pid"):
            assert never not in said["output"], (never, said)
        # What is mounted there from the disk of the device: the empty root, and what the list names.
        disk = device.succeed("findmnt -no MAJ:MIN /").strip()
        mounts = [line.split() for line in run("cat /proc/self/mountinfo")["output"].splitlines()]
        from_disk = {m[3] for m in mounts if m[2] == disk}
        assert from_disk <= {"/var/lib/oikos-agent-device/root", "/usr", "/etc", "/boot", "/bin", "/lib64"}, from_disk
        assert {m[4] for m in mounts} & {"/", "/work", "/etc"} == {"/", "/work", "/etc"}, mounts
        print(sorted((m[4], m[2], m[3]) for m in mounts))
        said = run("for a in 127.0.0.1 " + address + " " + mine + "; do (exec 3<>/dev/tcp/$a/80) 2>/dev/null && echo REACHED; done; "
            "(exec 3<>/dev/tcp/" + mine + "/22) 2>/dev/null && echo REACHED; cat /proc/net/dev; echo end")
        assert "REACHED" not in said["output"] and "eth" not in said["output"] and "end" in said["output"], said
        for command in ("echo x > /etc/x", "echo x > /usr/x", "${docker}/bin/docker restart chat", "${tool}/bin/oikos-agent-device"):
            run(command)
        device.fail("test -e /etc/x -o -e /usr/x -o -e /root/restarted")

    with subtest("a command cannot use up the device"):
        said = run("while :; do echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; done", seconds=3)
        assert said["cut_off"] and len(said["output"]) <= 200_000 and said["exit_code"] != 0, said["exit_code"]
        assert "error" in run("true", seconds=100000)
        device.succeed("! systemctl list-units 'run-*' --plain --no-legend | grep running")

    with subtest("logs only where the owner opened them, and no restart of a database"):
        assert call("device_logs", device="pi", container="web") == {"log": "log of web\n"}
        for name in ("chat", "chat-postgres", "nobody", "--help", "../web"):
            assert "error" in call("device_logs", device="pi", container=name), name
        for name in ("chat-postgres", "cache", "nobody", "-f"):
            assert "error" in call("device_restart", device="pi", container=name), name
        assert call("device_restart", device="pi", container="chat")["state"] == "running"
        assert device.succeed("cat /root/restarted") == "chat\n"
        for _ in range(9):
            call("device_restart", device="pi", container="web")
        assert "too many" in call("device_restart", device="pi", container="web")["error"]

    with subtest("the key opens nothing else, and only from the server"):
        ssh = f"ssh -i /var/lib/agent-devices/key -o StrictHostKeyChecking=no -o BatchMode=yes oikos-agent@{address} "
        assert "unknown request" in server.succeed(ssh + "'cat /srv/photos/a' <<< '{}'")
        server.fail(f"ssh -N -L 9999:127.0.0.1:80 -o ExitOnForwardFailure=yes -i /var/lib/agent-devices/key -o StrictHostKeyChecking=no oikos-agent@{address} & sleep 3; curl -sf -m 3 http://127.0.0.1:9999/")
        device.succeed("sed -i 's/from=\"[^\"]*\"/from=\"192.0.2.1\"/' /var/lib/oikos-agent/.ssh/authorized_keys")
        assert "cannot be reached" in call("device_status", device="pi")["error"]
        device.succeed("runuser -u oikos-agent -- /run/wrappers/bin/sudo -n id && exit 1 || true")

    with subtest("another machine at the address of the device is refused, and a removed one is gone"):
        other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPIjlQUKMBbAP06t2NsmM672FlLTB0QoffZLxfUKKPHM"
        server.succeed(f"oikos-agent-device add pi {address} '{other}'")
        assert "cannot be reached" in call("device_status", device="pi")["error"]
        server.succeed("oikos-agent-device remove pi")
        assert "unknown device" in call("device_status", device="pi")["error"]
  '';
}
