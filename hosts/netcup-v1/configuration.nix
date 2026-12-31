{ config, pkgs, lib, inputs, ... }:
{
  imports = [
    ./disko.nix
    ./hardware-configuration.nix
    ./services.nix
    ./basanos-mcp.nix
    ./backup.nix
    ./career.nix
    ./agent.nix
    ./agent-devices.nix
    ./server-status.nix
    ./server-actions.nix
    ./homelab.nix
  ];

  system.stateVersion = "26.11";
  nix.settings.experimental-features = [ "nix-command" "flakes" ];

  # Legacy BIOS GRUB on Netcup KVM (/dev/vda with EF02 BIOS boot partition from disko.nix)
  boot.loader.grub = {
    enable = true;
    efiSupport = false;
  };

  # 1. Hostname & Static Netcup IPv4/IPv6 Networking (eth0)
  networking.hostName = "aristoteles-netcup";
  networking.usePredictableInterfaceNames = false;
  networking.useDHCP = false;
  networking.interfaces.eth0 = {
    ipv4.addresses = [
      {
        address = "185.162.249.37";
        prefixLength = 22;
      }
    ];
    ipv6.addresses = [
      {
        address = "2a03:4000:1a:36b:b438:5cff:fe84:c4f3";
        prefixLength = 64;
      }
    ];
  };
  networking.defaultGateway = {
    address = "185.162.248.1";
    interface = "eth0";
  };
  networking.defaultGateway6 = {
    address = "fe80::1";
    interface = "eth0";
  };
  networking.nameservers = [ "1.1.1.1" "9.9.9.9" "2606:4700:4700::1111" ];

  # 2. Public NIC Firewall: Key-only SSH + WireGuard + ZeroTier ONLY (zero public Aristoteles ports)
  networking.firewall = {
    enable = true;
    allowedTCPPorts = [ 22 ];
    allowedUDPPorts = [ 51820 9993 ];
    trustedInterfaces = [ "wg0" "ztpp6mnpl3" ];
    extraCommands = ''
      iptables -A nixos-fw -i zt+ -j ACCEPT || true
      ip6tables -A nixos-fw -i zt+ -j ACCEPT || true
    '';
    extraStopCommands = ''
      iptables -D nixos-fw -i zt+ -j ACCEPT || true
      ip6tables -D nixos-fw -i zt+ -j ACCEPT || true
    '';
  };

  services.openssh = {
    enable = true;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "prohibit-password";
    };
  };

  # 3. Users, Groups & Authorized SSH Keys
  users.groups = {
    modulo = { };
    basanos = { };
    morphe = { };
    praxis = { };
    oikos-otlp = { };
    oikos-eng = { };
    oikos-solvers = { };
  };

  users.users = {
    root.openssh.authorizedKeys.keys = [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFc6vRmvgw/XEjogXubKW8x2T1awuKwKgrjisHj7q8H6 dev-netcup-2026-09-20"
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDoTzwbp67Lz3dvsptWzK3Am0PlS1/CufpRJmstD/0FI ik@fedora-pc"
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH/bciDVDVAySeXpd4lQR01eiMWvC1In/JlTetmP3+Ln netcup-codex-breakglass-2026-09-22"
    ];
    ik = {
      isNormalUser = true;
      extraGroups = [ "wheel" "oikos-eng" "oikos-solvers" ];
      openssh.authorizedKeys.keys = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFc6vRmvgw/XEjogXubKW8x2T1awuKwKgrjisHj7q8H6 dev-netcup-2026-09-20"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDoTzwbp67Lz3dvsptWzK3Am0PlS1/CufpRJmstD/0FI ik@fedora-pc"
      ];
    };
    modulo = {
      isSystemUser = true;
      group = "modulo";
      extraGroups = [ "oikos-eng" "oikos-solvers" ];
      home = "/var/lib/modulo";
      homeMode = "755";
      createHome = true;
    };
    praxis = {
      isSystemUser = true;
      group = "praxis";
      extraGroups = [ "oikos-eng" "oikos-solvers" ];
      home = "/var/lib/praxis";
      createHome = true;
    };
    basanos = {
      isSystemUser = true;
      group = "basanos";
      extraGroups = [ "oikos-solvers" ];
    };
    morphe = {
      isSystemUser = true;
      group = "morphe";
      extraGroups = [ "oikos-solvers" ];
    };
    oikos-otlp = {
      isSystemUser = true;
      group = "oikos-otlp";
    };
  };

  # Waits for `sudo oikos-career-setup`, see career.nix
  oikos.career.enable = true;
  # Waits for `sudo oikos-agent-setup`, see agent.nix
  oikos.agent.enable = true;

  # The Pi's backup pull: read-only, see backup.nix
  oikos.backup.pullKeys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINRT4xZzFXjMwwq9WuIdUiDUj3eoxH2DXPiruMNHn3QY pi5-pull-netcup-backup-2026-12-07"
  ];

  security.sudo.wheelNeedsPassword = false;

  # 4. Swap-Disabled Deterministic Kernel + Userns for Bubblewrap v0.13.1
  swapDevices = [ ];
  boot.kernelParams = [ "systemd.unified_cgroup_hierarchy=1" "cgroup_no_v1=all" ];
  boot.kernel.sysctl = {
    "kernel.unprivileged_userns_clone" = 1;
    "vm.swappiness" = 0;
    "net.ipv4.ip_nonlocal_bind" = 1;
  };

  # 5. Four Deterministic cgroup v2 Slices (16 GB compact_16gb_noswap profile)
  systemd.slices = {
    "oikos-core".sliceConfig = {
      MemoryAccounting = true;
      MemoryLow = "1024M";
      MemoryMax = "1536M";
      MemorySwapMax = "0";
    };
    "modulo-plane".sliceConfig = {
      MemoryAccounting = true;
      MemoryLow = "2560M";
      MemoryMax = "3584M";
      MemorySwapMax = "0";
    };
    "praxis-cells".sliceConfig = {
      MemoryAccounting = true;
      MemoryMax = "5120M";
      MemorySwapMax = "0";
      OOMPolicy = "kill";
    };
    "oikos-solvers".sliceConfig = {
      MemoryAccounting = true;
      MemoryMax = "5120M";
      MemorySwapMax = "0";
      OOMPolicy = "kill";
    };
  };

  # 6. Runtime Lock, Custody Enclaves & Telemetry Directories
  systemd.tmpfiles.rules = [
    "d /run/oikos 0755 root root -"
    "d /run/oikos/locks 0750 root oikos-solvers -"
    "f /run/oikos/locks/heavy_solver.flock 0660 root oikos-solvers -"
    "d /var/lib/oikos 0755 root root -"
    "d /var/lib/oikos/keys 0711 root root -"
    "d /var/lib/oikos/custody 0700 root root -"
    "d /var/lib/oikos/custody/personal_vault 0700 modulo modulo -"
    "d /var/lib/oikos/custody/internal_eng 0750 modulo oikos-eng -"
    "d /var/lib/oikos/custody/engagement_airgap 0700 basanos basanos -"
    "d /var/lib/oikos/custody/pdk_nda_airgap 0700 morphe morphe -"
    "d /var/lib/oikos/telemetry 0750 oikos-otlp oikos-otlp -"
    "d /var/lib/oikos/telemetry/traces.parquet 0750 oikos-otlp oikos-otlp -"
    "d /var/lib/modulo 0755 modulo modulo -"
    "d /var/lib/modulo/app 0750 modulo modulo -"
    "d /var/lib/modulo/frontend 0755 modulo modulo -"
    "d /var/lib/modulo/uploads 0750 modulo modulo -"
    "d /var/lib/noesis 0755 praxis praxis -"
    "d /var/lib/noesis/engine 0750 praxis praxis -"
    "d /var/lib/noesis/engine/.cache 0750 praxis praxis -"
    "d /var/lib/noesis/engine/.cache/huggingface 0750 praxis praxis -"
    "d /var/lib/noesis/metron 0750 praxis praxis -"
    "d /var/lib/noesis/cold 0750 praxis praxis -"
    "d /var/lib/noesis/compat 0755 praxis praxis -"
  ];
}
