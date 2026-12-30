# Chora and Logos as tool servers for the general worker of Techne (agent.nix): simulations, and proofs.
#
# Real servers, on ports of their own. `chora-daemon` and `logos-daemon` in services.nix only answer health checks.
# Each listens on this machine only, takes one token that is made here, and runs as a user of its own without the
# keys and the data of the others. They calculate with what a call brings along; they send and publish nothing.
{ config, pkgs, lib, inputs, ... }:
let
  cfg = config.oikos.agent;
  keys = "/var/lib/oikos/keys";
  # As in basanos-mcp.nix: the pinned nixpkgs has mcp 2.3.0, and Chora needs 2.4.
  python = pkgs.python313.override {
    self = python;
    packageOverrides = final: prev: {
      mcp = prev.mcp.overridePythonAttrs (_: {
        version = "2.4.0";
        src = pkgs.fetchFromGitHub {
          owner = "modelcontextprotocol";
          repo = "python-sdk";
          tag = "v2.4.0";
          hash = "sha256-cFXJ+3ayyREDuqzaeF12Xz9wR678sVAUxTZpMeleO7Y=";
        };
        doCheck = false;
      });
    };
  };
  chora = python.withPackages (ps: [
    (ps.buildPythonPackage {
      pname = "chora";
      version = "2.0.0";
      pyproject = true;
      src = inputs.chora;
      # Exact pins of build tools that nixpkgs has in other versions.
      postPatch = "sed -i 's/scikit-build-core==[0-9.]*/scikit-build-core/; s/nanobind==[0-9.]*/nanobind/' pyproject.toml";
      build-system = [ ps.scikit-build-core ps.nanobind ];
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja ];
      dontUseCmakeConfigure = true;
      dependencies = with ps; [ cryptography jsonschema mcp numpy pillow pyarrow starlette uvicorn ];
      pythonImportsCheck = [ "chora._engine" "chora.mcp.server" ];
      doCheck = false;
    })
  ]);
  choraCli = pkgs.stdenv.mkDerivation {
    pname = "chora-cli";
    version = "2.0.0";
    src = inputs.chora;
    nativeBuildInputs = [ pkgs.cmake pkgs.ninja ];
    cmakeFlags = [ "-DCHORA_BUILD_TESTS=OFF" "-DCHORA_BUILD_PYTHON=OFF" "-DCHORA_BUILD_GL=OFF" ];
    installPhase = "install -Dm755 -t $out/bin chora-cli";
  };

  logos = pkgs.python313.withPackages (ps: [
    (ps.buildPythonPackage {
      pname = "logos-verify";
      version = "0.1.0";
      pyproject = true;
      src = inputs.logos;
      # Its sandbox shows a solver the usual directories only. Without the store nothing starts in it here, and Logos then
      # goes on without a sandbox, where a Lean module could run commands.
      postPatch = ''
        # Lean runs with a PATH of its own, on which there is no bwrap here.
        substituteInPlace src/logos/runners/process.py --replace-fail 'argv = ["bwrap", ' 'argv = ["${pkgs.bubblewrap}/bin/bwrap", '
        substituteInPlace src/logos/runners/process.py --replace-fail 'shown = ["/usr", ' 'shown = ["/nix/store", "/usr", '
      '';
      build-system = [ ps.hatchling ];
      pythonRelaxDeps = true;
      dependencies = with ps; [ clingo cryptography jsonschema mcp_1 pyyaml z3-solver ];
      doCheck = false;
    })
  ]);
  # The solvers in the versions that Logos pins; it takes no others.
  pins = lib.importJSON "${inputs.logos}/toolchain.lock.json";
  pinned = tool: pkgs.fetchurl { inherit (pins.${tool}) url sha256; };
  toolchain = pkgs.runCommand "logos-toolchain" {
    nativeBuildInputs = [ pkgs.autoPatchelfHook pkgs.zstd ];
    buildInputs = [ pkgs.stdenv.cc.cc.lib pkgs.zlib pkgs.gmp ];
    dontStrip = true;
  } ''
    at() { mkdir -p "$out/$1"; echo "$out/$1"; }
    cp ${pinned "tlc"} "$(at tlc-${pins.tlc.version})/${pins.tlc.entry}"
    tar -xf ${pinned "apalache"} -C "$(at apalache-${pins.apalache.version})"
    tar -xf ${pinned "lean"} -C "$(at lean-${pins.lean.version})"
    chmod -R u+w $out
    patchShebangs $out/apalache-${pins.apalache.version}
    autoPatchelfIgnoreMissingDeps=1 autoPatchelf $out
    $out/lean-${pins.lean.version}/${pins.lean.entry} --version
  '';

  service = name: port: more: lib.recursiveUpdate {
    description = "${name} as a tool server for agents (127.0.0.1:${toString port})";
    wantedBy = [ "multi-user.target" ];
    before = [ "praxis-agent-worker.service" ];
    after = [ "oikos-agent-tools.service" ];
    requires = [ "oikos-agent-tools.service" ];
    unitConfig.ConditionPathIsDirectory = keys;
    serviceConfig = {
      Slice = "praxis-cells.slice";
      DynamicUser = true;
      StateDirectory = "agent-${name}";
      StateDirectoryMode = "0700";
      WorkingDirectory = "/var/lib/agent-${name}";
      LoadCredential = "tokens:${keys}/agent-${name}.json";
      Restart = "on-failure";
      RestartSec = "5s";
      TasksMax = 256;
      IPAddressAllow = "localhost";
      IPAddressDeny = "any";
      PrivateDevices = true;
      ProtectHome = true;
      ProtectClock = true;
      ProtectControlGroups = true;
      LockPersonality = true;
      RestrictRealtime = true;
      CapabilityBoundingSet = "";
      InaccessiblePaths = [ "-/var/lib/oikos" "-/var/lib/modulo" "-/var/lib/noesis" "-/var/lib/praxis" "-/var/lib/praxis-agent" "-/var/lib/praxis-career" ];
    };
  } more;
in
{
  options.oikos.agent.tools = lib.mkOption {
    type = lib.types.attrsOf (lib.types.listOf lib.types.str);
    default = {
      chora = [ "chora_validate_model" "chora_run_sweep" "chora_rewind_inspect" "chora_render_frame" "chora_layout_graph" "chora_solve_field" ];
      logos = [ "run_z3_check" "run_model_check" "run_lean_proof" "read_result" ];
    };
    description = "Tools of Chora and Logos that a run may ask for. Run oikos-agent-setup again after a change.";
  };

  config = lib.mkIf cfg.enable {
    # One token for each server, which the worker gets as well. Made once, so that no setup has to run for it.
    systemd.services.oikos-agent-tools = {
      description = "Tokens for the tool servers of agents";
      requiredBy = [ "praxis-agent-worker.service" ];
      before = [ "praxis-agent-worker.service" ];
      unitConfig.ConditionPathIsDirectory = keys;
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; UMask = "0077"; };
      script = ''
        cd ${keys}
        [ -s agent-tools.env ] && [ -s agent-chora.json ] && [ -s agent-logos.json ] && exit 0
        new() { head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n'; }
        chora=$(new) logos=$(new)
        printf '{"%s": {"client_id": "agent", "scopes": ["chora:use"]}}\n' "$chora" > agent-chora.json
        printf '{"%s": {"client_id": "agent", "scopes": ["logos:check", "logos:prove"]}}\n' "$logos" > agent-logos.json
        printf 'AGENT_CHORA_TOKEN=%s\nAGENT_LOGOS_TOKEN=%s\n' "$chora" "$logos" > agent-tools.env.new
        mv agent-tools.env.new agent-tools.env
      '';
    };

    systemd.services.agent-chora = service "chora" 8210 {
      environment = {
        CHORA_CLI_BIN = "${choraCli}/bin/chora-cli";
        CHORA_MEMORY_MB = "1024"; # a sweep that needs more is refused
        # It draws with Mesa's software renderer.
        LD_LIBRARY_PATH = "${pkgs.libglvnd}/lib";
        __EGL_VENDOR_LIBRARY_FILENAMES = "${pkgs.mesa}/share/glvnd/egl_vendor.d/50_mesa.json";
        LIBGL_DRIVERS_PATH = "${pkgs.mesa}/lib/dri";
        MESA_SHADER_CACHE_DISABLE = "true";
      };
      serviceConfig = {
        ExecStart = "${chora}/bin/chora serve --workspace /var/lib/agent-chora --port 8210 --tokens %d/tokens";
        MemoryMax = "2G";
      };
    };

    systemd.services.agent-logos = service "logos" 8310 {
      path = [ pkgs.bubblewrap pkgs.jdk21_headless pkgs.bash ];
      # LOGOS_ROOT: the proofs of its repository, which its package does not hold.
      environment = { LOGOS_ROOT = "${inputs.logos}"; LOGOS_TOOLCHAIN = "${toolchain}"; HOME = "/var/lib/agent-logos"; };
      serviceConfig = {
        ExecStart = "${logos}/bin/logos serve --http --port 8310 --tokens %d/tokens --spill /var/lib/agent-logos/results --solvers 1";
        MemoryMax = "4G";
      };
    };

    # Pictures, tables and runs that nobody has read for a month.
    systemd.tmpfiles.rules = [
      "e /var/lib/private/agent-chora/.praxis/artifacts - - - 30d"
      "e /var/lib/private/agent-chora/.chora/runs - - - 30d"
    ];
  };
}
