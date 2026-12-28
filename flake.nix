{
  description = "Aristoteles v1.0.0 — Sovereign NixOS 26.11 Release Flake (Oikos + 9 locked engines)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # 9 locked Aristoteles peer repositories (pinned in flake.lock for v1.0.0)
    modulo = {
      url = "github:KrasForge/Modulo/main";
      flake = false;
    };
    praxis = {
      url = "github:KrasForge/Praxis/main";
      flake = false;
    };
    techne = {
      url = "github:KrasForge/Techne/main";
      flake = false;
    };
    noesis = {
      url = "github:KrasForge/Noesis/main";
      flake = false;
    };
    logos = {
      url = "github:KrasForge/Logos/main";
      flake = false;
    };
    chora = {
      url = "github:KrasForge/Chora/main";
      flake = false;
    };
    laplace = {
      url = "github:KrasForge/Laplace/main";
      flake = false;
    };
    morphe = {
      url = "github:KrasForge/Morphe/main";
      flake = false;
    };
    basanos = {
      # fix/post-benchmark-remediation. Back to /main once that is merged.
      url = "github:KrasForge/audit-core/b581e4ac108787742175e3778c6cc36085e1d545";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, disko, ... }@inputs:
    let
      system = "x86_64-linux";
    in
    {
      nixosConfigurations.aristoteles-netcup = nixpkgs.lib.nixosSystem {
        inherit system;
        specialArgs = {
          inherit inputs;
          oikosSrc = self;
        };
        modules = [
          disko.nixosModules.disko
          ./hosts/netcup-v1/configuration.nix
        ];
      };
    };
}
