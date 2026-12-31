# nix build --impure --expr 'import ./tests/nixos/homelab.nix { flake = builtins.getFlake (toString ./.); }'
# The state that Modulo shows, and the restore drill that it can ask for: with a good backup, and with a rotten one.
{ flake }:
let
  stubs = final: prev: {
    tetragon = final.writeShellScriptBin "tetra" ''
      if [ "$1" = version ]; then echo "CLI version: 1.8.0"; exit; fi
      echo '{"policies":[{"name":"custody-path-guard","enabled":true,"mode":"TP_MODE_MONITOR_ONLY","stats":{"action_counters":{"post":"52"}},"hook_statuses":[{"hook_description":"security_file_open"}]}]}'
    '';
    zerotierone = final.writeShellScriptBin "zerotier-cli" "exit 1";
  };
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux.extend stubs;
in
pkgs.testers.runNixOSTest {
  name = "homelab";
  nodes.server = { lib, pkgs, ... }: {
    imports = [ ../../hosts/netcup-v1/backup.nix ../../hosts/netcup-v1/homelab.nix ];
    virtualisation.memorySize = 1536;
    virtualisation.diskSize = 6144;
    users.groups.modulo = { };
    users.users.modulo = { isSystemUser = true; group = "modulo"; };
    networking.firewall.allowedTCPPorts = [ 22 ];
    services.openssh.enable = true;
    services.postgresql = {
      enable = true;
      package = pkgs.postgresql_17;
      ensureDatabases = [ "modulodb" ];
      authentication = lib.mkForce ''
        local all all trust
        local replication postgres peer
      '';
    };
    systemd.slices."oikos-core".sliceConfig.MemoryMax = "300M";
    systemd.services.holder = {
      serviceConfig = { Slice = "oikos-core.slice"; ExecStart = "${pkgs.util-linux}/bin/flock /run/oikos/locks/heavy_solver.flock ${pkgs.coreutils}/bin/sleep infinity"; };
    };
    systemd.tmpfiles.rules = [
      "d /run/oikos/locks 0755 root root -" "f /run/oikos/locks/heavy_solver.flock 0644 root root -"
      "d /var/lib/oikos/custody/internal_eng 0750 modulo modulo -" "d /var/lib/oikos/custody/wrong 0755 modulo modulo -"
      "d /var/lib/oikos/telemetry/traces.parquet 0755 root root -"
    ];
  };
  testScript = ''
    import json
    server.wait_for_unit("postgresql.target")
    server.wait_for_unit("multi-user.target")

    def status():
        server.succeed("systemctl start oikos-homelab-status.service")
        return json.loads(server.succeed("runuser -u modulo -- cat /run/oikos-homelab/status.json"))

    def drill():
        before = server.succeed("ls /var/lib/oikos-backup-drill/receipts 2>/dev/null || true").split()
        server.succeed("runuser -u modulo -- touch /run/oikos-homelab/requests/backup-drill")
        server.wait_until_succeeds(f"test $(ls /var/lib/oikos-backup-drill/receipts | wc -l) -gt {len(before)}", timeout=240)
        server.wait_until_fails("systemctl is-active oikos-backup-drill.service | grep -E '^(active|activating)$'", timeout=60)
        server.fail("test -e /run/oikos-homelab/requests/backup-drill")
        server.fail("test -e /var/lib/oikos-backup-drill/work")
        return status()["drills"]["receipts"][0]

    with subtest("state, and null for what cannot be read"):
        server.succeed("systemctl start holder.service")
        server.succeed("echo '{\"scrubbed_keys\": [\"prompt\"]}' > /var/lib/oikos/telemetry/traces.parquet/spans-20270101.jsonl; echo '{\"scrubbed_keys\": []}' >> /var/lib/oikos/telemetry/traces.parquet/spans-20270101.jsonl")
        s = status()
        core = next(x for x in s["slices"] if x["name"] == "oikos-core.slice")
        assert core["present"] and core["memory_max_bytes"] == 300 << 20 and core["oom_kills"] == 0 and "avg10" in core["memory_pressure"], core
        assert not next(x for x in s["slices"] if x["name"] == "praxis-cells.slice")["present"]
        assert s["heavy_solver"]["holder"] == "flock" and s["heavy_solver"]["held_24h"] >= 1, s["heavy_solver"]
        assert s["mesh"] is None
        assert {"protocol": "tcp", "port": 22, "process": "sshd", "reachable": True} in s["open_ports"], s["open_ports"]
        assert all(p["port"] == 22 or not p["reachable"] for p in s["open_ports"])
        assert s["tetragon"]["policies"][0]["events"] == {"post": 52} and not s["tetragon"]["policies"][0]["enforces"]
        assert {c["name"]: c["closed"] for c in s["custody"]} == {"internal_eng": True, "wrong": False}
        assert s["telemetry"] == {"days": 30, "spans": 2, "violations": 1}
        assert next(x for x in s["services"] if x["name"] == "postgresql")["state"] == "active"
        assert next(x for x in s["services"] if x["name"] == "nats")["state"] == "not installed"
        assert any(i["name"] == "nixpkgs" for i in s["inputs"])
        server.fail("runuser -u nobody -- cat /run/oikos-homelab/status.json")
        server.fail("runuser -u modulo -- ls /var/lib/oikos-backup-drill")

    with subtest("without a backup the drill says so"):
        assert drill()["error"] == "there is no complete base backup"

    with subtest("a good backup is restored with the WAL after it"):
        sql = lambda q: server.succeed(f"sudo -u postgres psql -XAtd modulodb -c \"{q}\"").strip()
        sql("create table t as select n, repeat('geheim', 20) v from generate_series(1, 20000) n")
        server.succeed("systemctl start netcup-pitr-wal.service")
        sql("create table later as select 1 n")
        server.succeed("systemctl start netcup-pitr-wal.service")
        receipt = drill()
        assert receipt["ok"] and receipt["databases"]["modulodb"]["tables"] == 2 and receipt["restored_to"], receipt
        assert "geheim" not in json.dumps(receipt)
        assert sql("select count(*) from t") == "20000"
        b = status()["backups"]
        assert b["bases"][0]["complete"] and b["segments"] > 0 and b["last_pull_at"] is None, b

    with subtest("a rotten backup is found"):
        server.succeed("f=$(ls /srv/backups/netcup/pitr/20*/postgres-base.tar); printf rot | dd of=$f bs=1 seek=4000 conv=notrunc")
        receipt = drill()
        assert not receipt["ok"] and receipt["error"] == "the base backup does not match its digest", receipt
  '';
}
