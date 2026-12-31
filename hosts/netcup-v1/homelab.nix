# The state of this server for the workbench "Homelab & Oikos Ops" of Modulo, and the restore drill that it can ask for.
#
# A timer writes one file as root. Modulo runs as its own user: it reads that file, and may leave one empty file as a request.
# Only the drill comes from that. It has no parameters, no network and no access to the live database.
{ config, pkgs, lib, ... }:
let
  cfg = config.oikos.homelab;
  run = "/run/oikos-homelab";
  state = "/var/lib/oikos-homelab";
  drillState = "/var/lib/oikos-backup-drill";
  backups = "/srv/backups/netcup";
  request = "${run}/requests/backup-drill";
  firewall = config.networking.firewall;
  settings = pkgs.writeText "homelab-status.json" (builtins.toJSON ({
    out = "${run}/status.json";
    inherit state backups request;
    receipts = "${drillState}/receipts";
    slices = [ "oikos-core" "modulo-plane" "praxis-cells" "oikos-solvers" ];
    lock = "/run/oikos/locks/heavy_solver.flock";
    custody = "/var/lib/oikos/custody";
    telemetry = "/var/lib/oikos/telemetry/traces.parquet";
    flake_lock = ../../flake.lock;
    open = { tcp = firewall.allowedTCPPorts; udp = firewall.allowedUDPPorts; };
    services = [ "postgresql" "nats" "modulo-server" "praxis-orchestrator" "praxis-agent-worker" "noesis-engine" "chora-daemon"
      "logos-daemon" "laplace-daemon" "tetragon" "oikos-otlp-collector" "basanos-mcp" "authelia" "caddy" "zerotierone" ];
  } // cfg.settings));
in
{
  options.oikos.homelab.settings = lib.mkOption { type = lib.types.attrs; default = { }; description = "Other settings for homelab-status.py, for tests."; };

  config = {
    systemd.tmpfiles.rules = [
      "d ${run} 0750 root modulo -"
      "d ${run}/requests 0770 root modulo -"
      "d ${state} 0700 root root -"
    ];

    systemd.services.oikos-homelab-status = {
      description = "Writes the state of this server for Modulo";
      after = [ "systemd-tmpfiles-setup.service" ];
      path = [ pkgs.systemd pkgs.iproute2 config.services.zerotierone.package pkgs.tetragon ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.python313}/bin/python3 -I ${./homelab-status.py} ${settings}";
        ReadWritePaths = [ run state ];
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_NETLINK" ];
        IPAddressDeny = "any";
        IPAddressAllow = "localhost";
        MemoryMax = "256M";
        TimeoutStartSec = "50s";
        Nice = 10;
      };
    };
    systemd.timers.oikos-homelab-status = {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnBootSec = "20s"; OnActiveSec = "1s"; OnUnitActiveSec = "1min"; AccuracySec = "5s"; };
    };

    systemd.paths.oikos-backup-drill = {
      wantedBy = [ "multi-user.target" ];
      pathConfig.PathExists = request;
    };
    systemd.services.oikos-backup-drill = {
      description = "Restores the newest backup in a closed room and reads all of it";
      after = [ "postgresql.service" ];
      restartIfChanged = false;
      stopIfChanged = false;
      startLimitIntervalSec = 0; # else a few requests in a row would end the path unit for good
      path = [ pkgs.gnutar pkgs.gzip pkgs.coreutils ];
      serviceConfig = {
        Type = "oneshot";
        User = "postgres";
        Group = "postgres";
        # First, as root: a request that stays would start the drill again.
        ExecStartPre = "+${pkgs.coreutils}/bin/rm -rf ${request}";
        ExecStart = "${pkgs.python313}/bin/python3 -I ${./backup-drill.py} ${backups} ${drillState} ${config.services.postgresql.finalPackage}/bin";
        StateDirectory = "oikos-backup-drill";
        StateDirectoryMode = "0700";
        PrivateNetwork = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        NoNewPrivileges = true;
        InaccessiblePaths = [ "-/run/postgresql" "-/var/lib/postgresql" "-/var/lib/modulo" "-/var/lib/noesis" "-/var/lib/praxis" ];
        MemoryMax = "1G";
        CPUWeight = 20;
        Nice = 15;
        IOSchedulingClass = "idle";
        TimeoutStartSec = "1h";
      };
    };
  };
}
