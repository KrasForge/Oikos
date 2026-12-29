# The worker of job-tailor, job-stage and job-submit (ADR-0023, Domain VI). It leases its work from Praxis and opens no port.
#
# Off until `oikos.career.enable = true`. Afterwards `sudo oikos-career-setup` asks for the contact data, makes the keys on
# this machine and connects Praxis, Noesis and Modulo. Until then the unit does not start. Nothing of that is in the store.
{ config, pkgs, lib, inputs, ... }:
let
  cfg = config.oikos.career;
  home = "/var/lib/praxis-career";
  # The version of Techne's uv.lock: Techne needs mcp 1, nixpkgs has mcp 2, which renamed what the harness imports.
  mcp1 = ps: ps.buildPythonPackage {
    pname = "mcp";
    version = "1.30.0";
    format = "wheel";
    src = pkgs.fetchurl {
      url = "https://files.pythonhosted.org/packages/f5/f4/e58bc33317c92a0203664daaf00bf6f41166cc0149e5d6870a03f7cd004a/mcp-1.30.0-py3-none-any.whl";
      sha256 = "666edb5009503e1047c9d60346a756f94b261f05cc2625f23d41c728ffc484d0";
    };
    dependencies = with ps; [
      anyio httpx httpx-sse jsonschema pydantic pydantic-settings pyjwt cryptography python-multipart sse-starlette starlette
      typing-extensions typing-inspection uvicorn
    ];
    pythonImportsCheck = [ "mcp.server.fastmcp" "mcp.client.streamable_http" ];
  };
  python = pkgs.python313.withPackages (ps: with ps; [
    certifi
    cryptography
    duckdb
    h11
    httpx
    jsonschema
    (mcp1 ps)
    playwright
    pyyaml
    starlette
    tree-sitter
    uvicorn
  ]);
  sources = "${cfg.praxis}/src:${cfg.techne}/src";
  worker = (pkgs.formats.toml { }).generate "praxis-career-worker.toml" {
    worker_id = "career";
    data_dir = "${home}/worker";
    registry_url = "http://127.0.0.1:8443";
    registration_token_env = "CAREER_WORKER_TOKEN";
    lease = true;
    executors.career_cell = "career";
    # One browser at a time.
    capacity = 1;
    # Memory is limited by the unit: Praxis limits addresses, which does not work for Chromium.
    sandbox = { cpu_seconds = 3600; open_files = 4096; };
  };
  # Claude Code or Antigravity writes the CV and operates the browser, with the login of the owner. `oikos-career-setup` asks
  # which; without one a script fills in the forms it knows, and nothing writes a CV. The program only thinks: the harness of
  # Techne runs its tool calls, with the grants of the career profiles (praxis_harness/providers/login.py).
  unfree = import pkgs.path {
    inherit (pkgs.stdenv.hostPlatform) system;
    config.allowUnfreePredicate = p: builtins.elem (lib.getName p) [ "claude-code" "antigravity-cli" ];
  };
  programs = { claude = lib.getExe unfree.claude-code; antigravity = lib.getExe unfree.antigravity-cli; };
  agent = kind: login: (pkgs.formats.toml { }).generate "praxis-career-${kind}.toml" {
    worker_id = "career-agent";
    default_model = "login/${if cfg.model == null then "default" else cfg.model}";
    profiles_dir = "${cfg.techne}/profiles";
    providers.login = { inherit kind; } // login;
  };
  agents = {
    claude = agent "claude_code" { program = programs.claude; api_key_env = "TECHNE_CAREER_MODEL_KEY"; };
    antigravity = agent "antigravity" { program = programs.antigravity; login = "${home}/antigravity"; };
  };
  setup = pkgs.writeShellScriptBin "oikos-career-setup" ''
    export PYTHONPATH="${cfg.praxis}/src"
    export CAREER_ANTIGRAVITY=${programs.antigravity}
    export CAREER_NOESIS_SOURCE="${cfg.noesis}/src" CAREER_NOESIS_PYTHON=${cfg.noesisPython}
    exec ${python}/bin/python3 -P ${./career-setup.py} "$@"
  '';
in
{
  options.oikos.career = {
    enable = lib.mkEnableOption "the worker that fills in and sends job applications";
    praxis = lib.mkOption { type = lib.types.path; default = inputs.praxis; description = "Sources of Praxis."; };
    techne = lib.mkOption { type = lib.types.path; default = inputs.techne; description = "Sources of Techne."; };
    noesis = lib.mkOption { type = lib.types.path; default = inputs.noesis; description = "Sources of Noesis, for the import of the dossier."; };
    noesisPython = lib.mkOption { type = lib.types.str; default = "/var/lib/noesis/venv-engine/bin/python3"; description = "Python of the Noesis engine."; };
    model = lib.mkOption { type = lib.types.nullOr lib.types.str; default = null; description = "Model for Claude Code or Antigravity, in its own spelling; null for its default."; };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = builtins.pathExists "${cfg.praxis}/src/praxis/career" && builtins.pathExists "${cfg.techne}/src/techne/browser_cell";
      message = "oikos.career needs Praxis and Techne with ADR-0023; update both flake inputs first.";
    }];

    users.groups.praxis-career = { };
    users.users.praxis-career = {
      isSystemUser = true;
      group = "praxis-career";
      inherit home;
    };
    environment.systemPackages = [ setup ];
    # The settings of the worker name these paths, which stay the same after an update.
    environment.etc = lib.mapAttrs' (name: file: lib.nameValuePair "praxis-career/${name}.toml" { source = file; }) agents;

    # The host reads the finished PDFs again itself (career-bundle).
    systemd.services.praxis-orchestrator.path = [ pkgs.poppler-utils ];

    # The private key of the gate is with Noesis, the token of the worker's reports with Modulo.
    systemd.services.noesis-engine.environment.NOESIS_PUBLISH_GATE_KEY = "/var/lib/oikos/keys/noesis-career-gate.pem";
    systemd.services.modulo-server.environment.MODULO_CAREER_WORKER_TOKEN_FILE = "/var/lib/oikos/keys/career-worker.token";

    systemd.services.praxis-career-worker = {
      description = "Praxis worker for job applications (fenced browser)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" "praxis-orchestrator.service" ];
      wants = [ "network-online.target" ];
      unitConfig.ConditionPathExists = "${home}/keys/worker.env";
      path = [ python pkgs.typst pkgs.poppler-utils pkgs.bubblewrap pkgs.util-linux ];
      environment = {
        HOME = home;
        PYTHONPATH = sources;
        SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt";
        PRAXIS_CAREER_IDENTITY_FILE = "${home}/keys/identity.json";
        PRAXIS_CAREER_LEDGER = "${home}/ledger-praxis";
        TECHNE_CAREER_PII_FILE = "${home}/keys/contact.json";
        TECHNE_CAREER_STATE_KEY_FILE = "${home}/keys/state.key";
        TECHNE_CAREER_LEDGER = "${home}/ledger-techne";
        TECHNE_CAREER_STORE = "${home}/store";
        TECHNE_CAREER_AGENT_STATE = "${home}/agent";
        TECHNE_CAREER_MODULO_URL = "http://127.0.0.1:8080";
        TECHNE_CAREER_MODULO_TOKEN_FILE = "${home}/keys/modulo.token";
        TECHNE_CAREER_NOESIS_URL = "http://127.0.0.1:8100";
        TECHNE_CAREER_NOESIS_TOKEN_FILE = "${home}/keys/noesis.token";
        TECHNE_CHROMIUM = lib.getExe pkgs.chromium;
      };
      serviceConfig = {
        Slice = "praxis-cells.slice";
        User = "praxis-career";
        Group = "praxis-career";
        StateDirectory = "praxis-career";
        StateDirectoryMode = "0700";
        UMask = "0077";
        WorkingDirectory = home;
        # The tokens and the public key of Modulo.
        EnvironmentFile = "${home}/keys/worker.env";
        ExecStart = "${python}/bin/python3 -P -m praxis.host worker --config ${worker}";
        Restart = "always";
        RestartSec = "3s";
        # Chromium and its sandbox end with the worker.
        KillMode = "control-group";
        MemoryMax = "3G";
        TasksMax = 512;
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        LockPersonality = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        CapabilityBoundingSet = "";
        InaccessiblePaths = [ "-/var/lib/oikos/keys" "-/var/lib/modulo" "-/var/lib/noesis" "-/var/lib/praxis" ];
        # Not here: ProtectProc, ProtectHostname and ProtectKernel*. With them Bubblewrap cannot mount the /proc of its own namespace.
      };
    };
  };
}
