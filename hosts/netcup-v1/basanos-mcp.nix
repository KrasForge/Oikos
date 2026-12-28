# Basanos MCP server (:8600, praxis-cells.slice, 127.0.0.1 ONLY) — BAS-FIX-01.
#
# Its solvers come from here. Basanos goes on without a missing tool and records the
# gap, which on this host hid that souffle and logos were on no unit's PATH.
{ config, pkgs, lib, inputs, ... }:
let
  # The pinned nixpkgs has mcp 2.3.0. audit-core needs 2.4 or later.
  python = pkgs.python313.override {
    self = python;
    packageOverrides = final: prev: {
      # mcp-types takes its source from here as well.
      mcp = prev.mcp.overridePythonAttrs (_: {
        version = "2.4.0";
        src = pkgs.fetchFromGitHub {
          owner = "modelcontextprotocol";
          repo = "python-sdk";
          tag = "v2.4.0";
          hash = "sha256-cFXJ+3ayyREDuqzaeF12Xz9wR678sVAUxTZpMeleO7Y=";
        };
        # Its suite is written for the version nixpkgs has: three stdio tests and one
        # import fail in the build sandbox, 8258 pass.
        doCheck = false;
      });
    };
  };
  # Not in nixpkgs, and its releases have no Linux archive. The revision that
  # audit-core's own image builds (deploy/oci/Dockerfile).
  aderyn = pkgs.rustPlatform.buildRustPackage {
    pname = "aderyn";
    version = "0.6.8";
    src = pkgs.fetchFromGitHub {
      owner = "Cyfrin";
      repo = "aderyn";
      rev = "a288420403cb1ae5f38ce606c3a6d4e605b9c81d";
      hash = "sha256-uHOg7Wsr2LVVnKYWdWx49lPRTEtc7YMgxXsCpR6oG6U=";
    };
    cargoHash = "sha256-5OS0zzRvYDc7VJlZ3UGhBr9ZY+djd1t1lPv0WD5ONhg=";
    env = {
      RUSTC_BOOTSTRAP = "aderyn,aderyn_core,aderyn_driver";
      # svm-rs downloads this while it builds. foundry has it pinned.
      inherit (pkgs.foundry) SVM_RELEASES_LIST_JSON;
    };
    cargoBuildFlags = [ "-p" "aderyn" ];
    nativeBuildInputs = [ pkgs.pkg-config ];
    buildInputs = [ pkgs.openssl ];
    # The tests need the network and Foundry projects.
    doCheck = false;
  };
  basanosPython = python.withPackages (ps: with ps; [
    mcp
    cryptography
    uvicorn
    starlette
    pyyaml
    opentelemetry-api
    opentelemetry-sdk
  ]);
  # Its own environment: Logos needs mcp 1.x, and audit-core 2.4. Installed, not put on
  # PYTHONPATH as in services.nix: Logos starts each solver in a process that does not
  # inherit PYTHONPATH, so that command answers every problem with SOLVER_ERROR.
  logosPackage = pkgs.python313.pkgs.buildPythonPackage {
    pname = "logos-verify";
    version = "0.1.0";
    pyproject = true;
    src = inputs.logos;
    build-system = [ pkgs.python313.pkgs.hatchling ];
    # Its exact pins of z3 and clingo are not what nixpkgs has.
    pythonRelaxDeps = true;
    dependencies = with pkgs.python313.pkgs; [
      jsonschema
      pyyaml
      z3-solver
      clingo
      # Imported by the command, and not in its dependencies.
      mcp_1
      cryptography
    ];
    doCheck = false;
  };
  # Only the command: on the unit's PATH a second python3 could hide its own.
  logosPython = pkgs.python313.withPackages (_: [ logosPackage ]);
  logos = pkgs.runCommand "logos" { } "mkdir -p $out/bin; ln -s ${logosPython}/bin/logos $out/bin/logos";
  # A target is built without a network, so every compiler has to be here already. Same
  # pinned list as audit-core's image. Without it slither and aderyn find nothing.
  # NixOS cannot start them as published, so they get its loader, and each is run once here.
  solcVersions = pkgs.runCommand "svm" {
    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [ pkgs.stdenv.cc.cc.lib ];
  } (lib.concatStrings (lib.mapAttrsToList
    (version: pin:
      let
        parts = lib.splitString " " pin;
        binary = pkgs.fetchurl {
          url = "https://binaries.soliditylang.org/linux-amd64/${lib.elemAt parts 1}";
          sha256 = lib.elemAt parts 0;
          name = "solc-${version}";
        };
      in
      "install -Dm755 ${binary} $out/${version}/solc-${version}\n")
    (lib.importJSON "${inputs.basanos}/deploy/oci/solc.json")) + ''
    autoPatchelf $out
    for solc in $out/*/solc-*; do
      "$solc" --version > /dev/null || { echo "$solc does not start"; exit 1; }
    done
  '');
in
{
  systemd.services.basanos-mcp = {
    description = "Basanos MCP server (127.0.0.1:8600)";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "systemd-tmpfiles-setup.service" "logos-daemon.service" ];
    path = with pkgs; [
      basanosPython
      logos
      souffle
      gcc # souffle -o compiles C++
      bash
      git
      bubblewrap
      ruff
      semgrep
      trivy
      osv-scanner
      foundry
      aderyn
      slither-analyzer
      solc
    ];
    environment = {
      PYTHONPATH = "${inputs.basanos}/src";
      # Asked first. It counts as a solver only once it serves /mcp and
      # LOGOS_TOKEN is set in the EnvironmentFile; until then the command above solves.
      LOGOS_ENDPOINT = "http://127.0.0.1:8300";
      BASANOS_SOUFFLE_AOT_CACHE = "/var/cache/basanos/souffle-aot";
      BASANOS_MCP_WORKSPACE = "/var/lib/basanos";
      OIKOS_HEAVY_FLOCK_PATH = "/run/oikos/locks/heavy_solver.flock";
      HOME = "/var/lib/basanos";
    };
    preStart = "ln -sfn ${solcVersions} /var/lib/basanos/.svm";
    serviceConfig = {
      Slice = "praxis-cells.slice";
      User = "basanos";
      Group = "basanos";
      # The lock file belongs to this group.
      SupplementaryGroups = [ "oikos-solvers" ];
      ExecStart = "${basanosPython}/bin/python3 -m audit_core.basanos_mcp --host 127.0.0.1 --port 8600 --strict-toolchain";
      EnvironmentFile = "-/var/lib/oikos/keys/basanos-mcp.env";
      StateDirectory = "basanos";
      CacheDirectory = "basanos/souffle-aot";
      Restart = "on-failure";
      RestartSec = "10s";
      NoNewPrivileges = true;
    };
  };
}
