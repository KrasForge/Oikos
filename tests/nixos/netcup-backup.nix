# nix build --impure --expr 'import ./tests/nixos/netcup-backup.nix { flake = builtins.getFlake (toString ./.); }'
# Pulls the way the Pi does and restores the result, including a row written after the base backup.
{ flake }:
let
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  keys = pkgs.runCommand "test-key" { nativeBuildInputs = [ pkgs.openssh ]; } ''
    mkdir $out; ssh-keygen -q -t ed25519 -N "" -C pi-test -f $out/id
  '';
  rsh = "ssh -i /root/id -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new";
in
pkgs.testers.runNixOSTest {
  name = "netcup-backup";
  nodes.server = { lib, pkgs, ... }: {
    imports = [ ../../hosts/netcup-v1/backup.nix ];
    virtualisation.memorySize = 2048;
    services.openssh = { enable = true; settings.PermitRootLogin = "prohibit-password"; };
    services.postgresql = {
      enable = true;
      package = pkgs.postgresql_17;
      ensureDatabases = [ "modulodb" ];
      authentication = lib.mkForce ''
        local all all trust
        local replication postgres peer
      '';
    };
    environment.systemPackages = [ (pkgs.python313.withPackages (ps: [ ps.duckdb ])) ];
    oikos.backup.pullKeys = [ (builtins.readFile "${keys}/id.pub") ];
  };
  nodes.pi = { pkgs, ... }: {
    virtualisation.diskSize = 4096;
    environment.systemPackages = [ pkgs.rsync pkgs.postgresql_17 pkgs.python313 ];
    users.users.pg = { isNormalUser = true; };
  };
  testScript = ''
    start_all()
    server.wait_for_unit("postgresql.target")
    server.wait_for_unit("sshd.service")
    pi.wait_for_unit("multi-user.target")
    pi.succeed("install -m 600 ${keys}/id /root/id")
    sql = lambda q: server.succeed(f"sudo -u postgres psql -XAtd modulodb -c \"{q}\"").strip()

    # The first hourly run makes the missing base backup by itself.
    sql("create table t(v text); insert into t values ('before base')")
    server.succeed("systemctl start netcup-pitr-wal.service")
    sql("insert into t values ('after base')")
    server.succeed("systemctl start netcup-pitr-wal.service")
    n = int(server.succeed("ls /srv/backups/netcup/wal | grep -cE '^[0-9A-F]{24}$'"))
    server.succeed("systemctl start netcup-pitr-wal.service")  # idle database: still a new segment
    assert int(server.succeed("ls /srv/backups/netcup/wal | grep -cE '^[0-9A-F]{24}$'")) > n

    with subtest("the Pi's rsync and verification"):
        pull = ("mkdir -p /mirror; for d in wal pitr; do rsync -a --no-owner --no-group --chmod=D700,F600 --delete "
                "--delete-after --max-delete=2000 --partial-dir=.partial --exclude=.lock "
                "--exclude='modulo-pitr-drill.*' -e '${rsh}' root@server:$d/ /mirror/$d/ || exit 1; done")
        pi.succeed(pull)
        print(pi.succeed("python3 -I ${./pi-verify.py} /mirror"))

    with subtest("the key can do nothing else"):
        pi.fail("${rsh} root@server id")
        pi.fail("${rsh} root@server 'cat /etc/shadow'")
        pi.fail("rsync -a -e '${rsh}' /etc/hostname root@server:wal/")
        pi.fail("rsync -a -e '${rsh}' root@server:../../../etc/shadow /tmp/x")
        server.fail("test -e /srv/backups/netcup/wal/hostname")

    with subtest("restore base plus WAL on the other machine"):
        pi.succeed("cp -r /mirror /home/pg/m; mkdir -m 700 /home/pg/raw /home/pg/data; tar xf /home/pg/m/pitr/20*/postgres-base.tar -C /home/pg/raw; "
                   "tar xzf /home/pg/raw/base.tar.gz -C /home/pg/data; tar xzf /home/pg/raw/pg_wal.tar.gz -C /home/pg/data/pg_wal; "
                   "touch /home/pg/data/recovery.signal; "
                   "printf \"restore_command='cp /home/pg/m/wal/%%f %%p'\\nunix_socket_directories='/tmp'\\narchive_mode=off\\n\" > /home/pg/data/postgresql.conf; "
                   "printf 'local all all trust\\n' > /home/pg/data/pg_hba.conf; chown -R pg /home/pg")
        pi.succeed("su pg -c '${pkgs.postgresql_17}/bin/pg_ctl -w -t 60 -D /home/pg/data -l /home/pg/log start' || { cat /home/pg/log; exit 1; }")
        pi.wait_until_succeeds("su pg -c \"psql -h /tmp -U postgres -Atc 'select pg_is_in_recovery()'\" | grep -x f", timeout=60)
        rows = pi.succeed("su pg -c \"psql -h /tmp -U postgres -Atd modulodb -c 'select v from t order by v'\"").split("\n")
        assert rows[:2] == ["after base", "before base"], rows

    with subtest("export"):
        server.succeed("mkdir -p /var/lib/noesis /var/lib/modulo/logs; echo x > /var/lib/modulo/logs/big; echo keep > /var/lib/modulo/file")
        server.succeed("python3 -c \"import sqlite3,duckdb; c=sqlite3.connect('/var/lib/noesis/a.sqlite'); c.execute('pragma journal_mode=wal'); c.execute('create table s(i)'); c.commit(); d=duckdb.connect('/var/lib/noesis/n.duckdb'); d.execute('create table d as select 42 i')\"")
        pi.succeed("${rsh} root@server export > /tmp/e.tar")
        names = pi.succeed("tar tf /tmp/e.tar").split("\n")
        for want in ("postgres/modulodb.dump", "postgres/globals.sql", "databases/var/lib/noesis/a.sqlite",
                     "databases/var/lib/noesis/n.duckdb", "var/lib/modulo/file"):
            assert want in names, (want, names)
        for never in ("databases/var/lib/noesis/a.sqlite-wal", "var/lib/noesis/n.duckdb", "var/lib/noesis/a.sqlite", "var/lib/modulo/logs/big"):
            assert never not in names, never
        server.succeed("test -z \"$(ls -d /var/tmp/netcup-export-* 2>/dev/null)\"")

    with subtest("retention keeps two bases"):
        for _ in range(3):
            server.succeed("sleep 1; systemctl start netcup-pitr-base.service")
        assert int(server.succeed("ls /srv/backups/netcup/pitr | wc -l")) == 2
        pi.succeed(pull)
        pi.succeed("python3 -I ${./pi-verify.py} /mirror")
  '';
}
