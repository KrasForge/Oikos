# What both workers with a model need: career.nix and agent.nix.
{ pkgs, lib }:
let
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
  ] ++ map (language: tree-sitter-grammars."tree-sitter-${language}") [ "c" "cpp" "java" "python" "rust" "solidity" ]);
  unfree = import pkgs.path {
    inherit (pkgs.stdenv.hostPlatform) system;
    config.allowUnfreePredicate = p: builtins.elem (lib.getName p) [ "claude-code" "antigravity-cli" ];
  };
  # The quota governor asks `agy usage`, which the version of nixpkgs does not have yet. Drop this when nixpkgs has 1.6 or later.
  antigravity = unfree.antigravity-cli.overrideAttrs {
    version = "1.6.5";
    src = pkgs.fetchurl {
      url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.5-6320729260687360/linux-x64/cli_linux_x64.tar.gz";
      hash = "sha256-MI8ZIeMUjmvQo0FMAzsuEx7KUwAWxjO7OgKDx8LVEws=";
    };
  };
  programs = { claude = lib.getExe unfree.claude-code; antigravity = lib.getExe antigravity; };
in
{ inherit python programs; }
