# PostgreSQL point-in-time backups plus a state export, pulled by the Pi (`netcup-pull`).
#
# The Pi logs in as root with a key that can do exactly two things: read this directory with
# rsync, or receive the export. Nothing here can write to, or delete from, the Pi.
#   wal/   uncompressed 16 MiB segments, at least one an hour
#   pitr/  <UTC stamp>/ weekly base backups, the newest two; each appears only when complete
{ config, lib, pkgs, ... }:
let
  cfg = config.oikos.backup;
  root = "/srv/backups/netcup";
  pg = config.services.postgresql.finalPackage;

  archiveWal = pkgs.writeShellScript "archive-wal" ''
    set -eu
    PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.diffutils ]}
    dst=${root}/wal/$2 tmp=${root}/incoming/$2
    # PostgreSQL may offer a segment twice after a crash; a different one must never replace it.
    if [ -e "$dst" ]; then exec cmp -s "$1" "$dst"; fi
    cp "$1" "$tmp"
    sync "$tmp"
    mv "$tmp" "$dst"
    sync ${root}/wal
  '';

  pitr = pkgs.writeShellApplication {
    name = "netcup-pitr";
    runtimeInputs = [ pg pkgs.coreutils pkgs.findutils pkgs.gnutar pkgs.gzip pkgs.util-linux ];
    text = ''
      umask 077
      mode=''${1:?usage: netcup-pitr wal|base}
      exec 9>${root}/incoming/.lock
      flock -w 3600 9

      ship_wal() {
        # A restore point is WAL, so the switch also yields a segment on an idle database.
        local segment
        segment=$(psql -XAtqc "select pg_walfile_name(pg_create_restore_point('hourly'))")
        psql -XAtqc "select pg_switch_wal()" >/dev/null
        for _ in $(seq 60); do
          [[ -e ${root}/wal/$segment ]] && return 0
          sleep 1
        done
        echo "WAL segment $segment was not archived within 60 s" >&2
        return 1
      }

      take_base() {
        local stamp work
        stamp=$(date -u +%Y%m%dT%H%M%SZ) work=${root}/incoming/base
        rm -rf "$work"
        mkdir -p "$work/raw" "$work/out"
        date -u +%Y-%m-%dT%H:%M:%SZ > "$work/out/PITR_BASE_STARTED_AT"
        pg_basebackup --format=tar --gzip --wal-method=stream --checkpoint=fast --pgdata="$work/raw"
        tar -cf "$work/out/postgres-base.tar" -C "$work/raw" base.tar.gz pg_wal.tar.gz backup_manifest
        (cd "$work/out" && sha256sum postgres-base.tar > SHA256SUMS)
        touch "$work/out/PITR_BASE_COMPLETE"
        sync -f "$work/out"
        mv "$work/out" "${root}/pitr/$stamp"
        rm -rf "$work"
      }

      mapfile -t bases < <(find ${root}/pitr -mindepth 1 -maxdepth 1 -name '20*' | sort)
      if [[ $mode == base ]] || (( ''${#bases[@]} == 0 )); then take_base; fi
      ship_wal

      # Only after both succeeded: keep two bases and the WAL that reaches back to the older one.
      mapfile -t bases < <(find ${root}/pitr -mindepth 1 -maxdepth 1 -name '20*' | sort)
      while (( ''${#bases[@]} > 2 )); do
        rm -rf "''${bases[0]}"
        bases=("''${bases[@]:1}")
      done
      cutoff=$(date -u -d "$(<"''${bases[0]}/PITR_BASE_STARTED_AT") - 1 hour" +%Y-%m-%dT%H:%M:%SZ)
      find ${root}/wal -maxdepth 1 -type f ! -newermt "$cutoff" -delete
    '';
  };

  exporter = pkgs.writeShellApplication {
    name = "netcup-export";
    runtimeInputs = [ pg pkgs.gnutar pkgs.util-linux (pkgs.python313.withPackages (ps: [ ps.duckdb ])) ];
    text = ''exec nice -n 10 python3 -I ${./backup-export.py}'';
  };

  # Forced command: whatever the client asks for, it gets one of these two or nothing.
  serve = pkgs.writeShellScript "netcup-backup-serve" ''
    # When the Pi was last here, for homelab-status.py. A backup never fails because of it.
    ${pkgs.coreutils}/bin/touch /var/lib/oikos-homelab/last-pull 2>/dev/null || true
    if [ "''${SSH_ORIGINAL_COMMAND:-}" = export ]; then exec ${lib.getExe exporter}; fi
    exec ${pkgs.rrsync}/bin/rrsync -ro ${root}
  '';

  job = mode: {
    description = "PostgreSQL ${if mode == "base" then "base backup" else "WAL shipping"} for the Pi";
    after = [ "postgresql.service" ];
    requires = [ "postgresql.service" ];
    serviceConfig = {
      Type = "oneshot";
      User = "postgres";
      Group = "postgres";
      ExecStart = "${lib.getExe pitr} ${mode}";
      Nice = 10;
      IOSchedulingClass = "idle";
      ProtectSystem = "strict";
      ReadWritePaths = [ root ];
      ProtectHome = true;
      PrivateTmp = true;
      NoNewPrivileges = true;
      TimeoutStartSec = "3h";
    };
  };
in
{
  options.oikos.backup.pullKeys = lib.mkOption {
    type = lib.types.listOf lib.types.str;
    default = [ ];
    description = "SSH public keys that may pull backups, and do nothing else.";
  };

  config = {
    users.users.root.openssh.authorizedKeys.keys =
      map (key: ''restrict,command="${serve}" ${key}'') cfg.pullKeys;

    environment.systemPackages = [ pitr exporter ];

    systemd.tmpfiles.rules = [
      "d /srv/backups 0755 root root -"
      "d ${root} 0700 postgres postgres -"
      "d ${root}/wal 0700 postgres postgres -"
      "d ${root}/pitr 0700 postgres postgres -"
      "d ${root}/incoming 0700 postgres postgres -"
    ];

    services.postgresql.settings = {
      wal_level = "replica";
      archive_mode = "on";
      archive_command = "${archiveWal} %p %f";
    };
    systemd.services.postgresql.serviceConfig.ReadWritePaths = [ root ];

    systemd.services.netcup-pitr-wal = job "wal";
    systemd.services.netcup-pitr-base = job "base";
    systemd.timers.netcup-pitr-wal = {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnCalendar = "*:20"; Persistent = true; }; # the Pi pulls at :40
    };
    systemd.timers.netcup-pitr-base = {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnCalendar = "Sun 02:30"; Persistent = true; };
    };
  };
}
