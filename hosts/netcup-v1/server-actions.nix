# The few things that agents may do to this server: restart a listed service, deploy what is on main, go back.
#
# The tool server of server-status.nix has no rights. It leaves a request in a directory, and this service, which runs as
# root, reads it. A request only chooses from the list in server-actions.py. Everything it does is in the journal of
# oikos-server-actions, and `server_status` shows the latest.
{ config, pkgs, lib, ... }:
let
  cfg = config.oikos.agent.actions;
  settings = pkgs.writeText "server-actions.json" (builtins.toJSON ({
    inherit (cfg) requests state restartable;
    git = lib.getExe pkgs.git;
    backups = "/srv/backups";
    needed_by_agents = [ "praxis-agent-worker" "praxis-orchestrator" "noesis-engine" "agent-server-status" ];
    critical = [ "modulo-server" "praxis-orchestrator" "praxis-agent-worker" "noesis-engine" "postgresql" "caddy" "agent-server-status" ];
    checks = {
      "http://127.0.0.1:8080/api/praxis/quota/status" = 401;
      "http://127.0.0.1:8081/" = 200;
      "http://127.0.0.1:8443/v1/quota" = 401;
      "http://127.0.0.1:8710/v1/playbooks" = 403;
    };
    system_repository = "https://github.com/KrasForge/Oikos.git";
    modulo_repository = "https://github.com/KrasForge/Modulo.git";
    system_build = [ "nix" "--extra-experimental-features" "nix-command flakes" "build" "--no-link" "--print-out-paths"
      "github:KrasForge/Oikos/REV#nixosConfigurations.aristoteles-netcup.config.system.build.toplevel" ];
    patience_seconds = 5 * 3600; # longer than a run may take
    quiet_seconds = 5;
    health_seconds = 240;
  } // cfg.settings));
  # Maven and npm bring programs that expect the directories of other distributions.
  tools = pkgs.buildFHSEnv {
    name = "modulo-build-tools";
    targetPkgs = p: with p; [ bash cacert coreutils findutils git gnugrep gnused gnutar gzip maven nodejs openjdk21 python3 stdenv.cc.cc.lib which zlib ];
    runScript = "bash";
  };
  build = pkgs.writeText "modulo-build.sh" ''
    set -euo pipefail
    cd "$STATE_DIRECTORY"
    export HOME=$PWD/home JAVA_HOME=/usr/lib/openjdk CI=1 HUSKY=0
    rev=$(cat /run/oikos-modulo-build.rev)
    [[ $rev =~ ^[0-9a-f]{40}$ ]]
    chmod -R u+w src out 2>/dev/null || true
    rm -rf src out; mkdir -p home src out
    cd src
    git init -q
    git fetch -q --depth 1 https://github.com/KrasForge/Modulo.git "$rev"
    git checkout -q FETCH_HEAD
    [ "$(git rev-parse HEAD)" = "$rev" ]
    grep -q MODULO_PRAXIS_TASK_WRITES backend/src/main/resources/application.properties || { echo "main is older than what runs here"; exit 1; }
    JAVA_HOME=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")
    mvn -B -q -pl backend -am package -DskipTests -Djacoco.skip=true
    npm ci --no-audit --no-fund
    (cd frontend && npm run build)
    cp backend/target/backend-1.0-SNAPSHOT.jar ../out/backend.jar
    cp -r frontend/dist ../out/frontend
    cd ..
    rm -rf src
    echo "$rev" > out/revision
  '';
in
{
  options.oikos.agent.actions = {
    enable = lib.mkOption { type = lib.types.bool; default = config.oikos.agent.enable; defaultText = "oikos.agent.enable"; description = "Whether agents may restart, deploy and roll back."; };
    restartable = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "modulo-server" "praxis-orchestrator" "praxis-agent-worker" "noesis-engine" "noesis-daemon" "chora-daemon" "logos-daemon"
        "laplace-daemon" "nats" "basanos-mcp" "oikos-otlp-collector" "agent-server-status" ];
      description = "Services that an agent may restart. Not the database, the sign-in or the network.";
    };
    requests = lib.mkOption { type = lib.types.path; default = "/run/oikos-server-actions"; internal = true; };
    state = lib.mkOption { type = lib.types.path; default = "/var/lib/oikos-server-actions"; internal = true; };
    settings = lib.mkOption { type = lib.types.attrs; default = { }; description = "Other settings for server-actions.py, for tests."; };
  };

  config = lib.mkIf (config.oikos.agent.enable && cfg.enable) {
    users.groups.oikos-server-actions = { };
    systemd.tmpfiles.rules = [
      "d ${cfg.requests} 0770 root oikos-server-actions -"
      "d ${cfg.state} 0755 root root -"
      "d /srv/backups 0755 root root -"
    ];
    systemd.paths.oikos-server-actions = {
      wantedBy = [ "multi-user.target" ];
      pathConfig.PathExistsGlob = "${cfg.requests}/*.json";
    };
    systemd.services.oikos-server-actions = {
      description = "Restarts, deploys and rollbacks that agents asked for";
      # It is what runs the switch, so a switch must not end it.
      restartIfChanged = false;
      stopIfChanged = false;
      startLimitIntervalSec = 0; # else a few requests in a row would end the path unit for good
      path = [ config.nix.package pkgs.git pkgs.rsync pkgs.systemd pkgs.util-linux config.services.postgresql.package ];
      environment.HOME = "/root";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.python313}/bin/python3 -I ${./server-actions.py} ${settings}";
        TimeoutStartSec = "infinity"; # it has limits of its own, and waits for agents
        PrivateTmp = true;
      };
    };
    # Code of a repository runs here, with the internet and without rights, keys or data.
    systemd.services.oikos-modulo-build = {
      description = "Builds Modulo from its main branch";
      restartIfChanged = false;
      stopIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = lib.mkDefault "${lib.getExe tools} ${build}";
        TimeoutStartSec = "1h";
        DynamicUser = true;
        StateDirectory = "oikos-modulo-build";
        ExecPaths = "/var/lib/private/oikos-modulo-build"; # Maven and npm bring programs of their own
        MemoryMax = "7G";
        CPUWeight = 20;
        Nice = 10;
        NoNewPrivileges = true;
        PrivateDevices = true;
        ProtectHome = true;
        CapabilityBoundingSet = "";
        IPAddressDeny = [ "localhost" "link-local" "multicast" "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "100.64.0.0/10" "fc00::/7" "185.162.249.37" ];
        InaccessiblePaths = [ "-/var/lib/oikos" "-/var/lib/modulo" "-/var/lib/noesis" "-/var/lib/praxis" "-/var/lib/praxis-agent"
          "-/var/lib/praxis-career" "-/srv/backups" "-/run/postgresql" ];
      };
    };
  };
}
