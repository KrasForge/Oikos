"""Restores the newest base backup with all WAL into an empty directory, without network, and reads every row of it.

Runs as the user postgres. The live database is not touched. Leaves one receipt with counts and digests, no data.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT, STATE, PG = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
work, receipts = STATE / "work", STATE / "receipts"
began = time.time()
receipt = {"id": time.strftime("drill-%Y%m%dT%H%M%SZ", time.gmtime(began)), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(began)),
           "ok": False, "covers": ["postgresql"]}


class Failed(Exception):
    pass


def run(*argv, timeout=1800, **more):
    done = subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=timeout, **more)
    if done.returncode:
        print(done.stderr[-2000:], file=sys.stderr)  # the journal of root, not the receipt
        raise Failed(f"{Path(argv[0]).name} failed")
    return done.stdout.strip()


def sql(database, text):
    return run(PG / "psql", "-XAtq", "-h", work, "-U", "postgres", "-d", database, "-c", text)


def drill():
    bases = [b for b in sorted((ROOT / "pitr").glob("20*")) if (b / "PITR_BASE_COMPLETE").exists()]
    if not bases:
        raise Failed("there is no complete base backup")
    base = bases[-1]
    archive = base / "postgres-base.tar"
    receipt["base"] = base.name
    with archive.open("rb") as content:
        digest = hashlib.file_digest(content, "sha256").hexdigest()
    if digest != (base / "SHA256SUMS").read_text().split()[0]:
        raise Failed("the base backup does not match its digest")
    receipt["base_sha256"] = digest
    wal = sorted(p.name for p in (ROOT / "wal").iterdir() if len(p.name) == 24)
    receipt["newest_wal"] = wal[-1] if wal else None
    # Compressed, a database takes a fraction of its size.
    if shutil.disk_usage(STATE).free < 8 * archive.stat().st_size + (2 << 30):
        raise Failed("not enough free disk for a restore")
    shutil.rmtree(work, ignore_errors=True)
    (work / "raw").mkdir(parents=True)
    data = work / "data"
    data.mkdir(mode=0o700)
    with tarfile.open(archive) as outer:
        outer.extractall(work / "raw", filter="data")
    for name, to in (("base.tar.gz", data), ("pg_wal.tar.gz", data / "pg_wal")):
        run("tar", "-xzf", work / "raw" / name, "-C", to)
    shutil.rmtree(work / "raw")
    (data / "recovery.signal").touch()
    # Recovery wants at least the limits of the live server. No old setting may run a command.
    (data / "postgresql.auto.conf").write_text("")
    (data / "postgresql.conf").write_text(f"""
restore_command = 'cp {ROOT}/wal/%f %p'
unix_socket_directories = '{work}'
listen_addresses = ''
archive_mode = off
max_connections = 500
max_worker_processes = 32
max_wal_senders = 20
max_prepared_transactions = 100
max_locks_per_transaction = 256
shared_buffers = '64MB'
""")
    (data / "pg_hba.conf").write_text("local all all trust\n")
    run(PG / "pg_ctl", "-w", "-t", 1200, "-D", data, "-l", work / "log", "start", timeout=1300)
    try:
        until = time.time() + 1200
        while sql("postgres", "select pg_is_in_recovery()") != "f":
            if time.time() > until:
                raise Failed("the replay of the WAL did not end")
            time.sleep(1)
        # Whatever the newest transaction in the backup is: up to there nothing would be lost.
        receipt["restored_to"] = sql("postgres", "select to_char(pg_last_xact_replay_timestamp() at time zone 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')") or None
        databases = {}
        for name in sql("postgres", "select datname from pg_database where not datistemplate and datname <> 'postgres' order by 1").splitlines():
            tables = int(sql(name, "select count(*) from pg_class c join pg_namespace n on n.oid = c.relnamespace "
                                   "where c.relkind = 'r' and n.nspname !~ '^(pg_|information_schema)'"))
            # A dump reads each row of each table, so a rotten page cannot hide.
            run(PG / "pg_dump", "-h", work, "-U", "postgres", "-Fc", "-Z0", "--no-sync", "-f", "/dev/null", name)
            databases[name] = {"tables": tables, "bytes": int(sql(name, "select pg_database_size(current_database())"))}
        receipt["databases"] = databases
        if not any(d["tables"] for d in databases.values()):
            raise Failed("the restored databases are empty")
    finally:
        subprocess.run([PG / "pg_ctl", "-D", data, "-m", "immediate", "stop"], capture_output=True, timeout=120)


try:
    drill()
    receipt["ok"] = True
except Failed as error:
    receipt["error"] = str(error)
except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
    print(repr(error), file=sys.stderr)
    receipt["error"] = type(error).__name__
finally:
    shutil.rmtree(work, ignore_errors=True)
receipt["seconds"] = round(time.time() - began)
receipt["sha256"] = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
receipts.mkdir(exist_ok=True)
new = receipts / ".new"
new.write_text(json.dumps(receipt))
os.replace(new, receipts / f"{receipt['id']}.json")
print(json.dumps(receipt))
sys.exit(not receipt["ok"])
