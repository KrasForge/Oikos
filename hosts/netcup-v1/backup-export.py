"""Write a restorable tar of the Netcup state to stdout (daily `export` pull by the Pi).

Live databases are never tarred in place: PostgreSQL is dumped, SQLite is copied with its
backup API, DuckDB is copied only while the source holds still and the copy must open.
"""

import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing

ROOTS = [pathlib.Path("/var/lib") / n for n in
         ("modulo", "noesis", "praxis", "authelia", "caddy", "nats", "oikos", "basanos", "zerotier-one")]
SKIP_DIRS = ["/var/lib/modulo/logs", "/var/lib/modulo/media-cache", "/var/lib/noesis/engine/.cache"]
SKIP_NAMES = {".git", "node_modules"}
SQLITE_MAGIC = b"SQLite format 3\0"
SIDECARS = ("-wal", "-shm", "-journal", ".wal")


def kind(path: pathlib.Path) -> str | None:
    with path.open("rb") as f:
        head = f.read(16)
    if head == SQLITE_MAGIC:
        return "sqlite"
    return "duckdb" if head[8:12] == b"DUCK" else None


def signature(path: pathlib.Path) -> list[tuple[int, int, int] | None]:
    out: list[tuple[int, int, int] | None] = []
    for p in (path, pathlib.Path(f"{path}.wal")):
        try:
            s = p.stat()
            out.append((s.st_ino, s.st_size, s.st_mtime_ns))
        except FileNotFoundError:
            out.append(None)
    return out


def copy_sqlite(src: pathlib.Path, dst: pathlib.Path) -> None:
    with closing(sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=60)) as a, closing(sqlite3.connect(dst)) as b:
        a.backup(b)
        b.execute("PRAGMA journal_mode=DELETE")  # one self-contained file, no -wal next to it
        if b.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise SystemExit(f"integrity check failed for {src}")


def copy_duckdb(src: pathlib.Path, dst: pathlib.Path) -> None:
    import duckdb

    wal, dst_wal = pathlib.Path(f"{src}.wal"), pathlib.Path(f"{dst}.wal")
    for _ in range(20):
        before = signature(src)
        dst_wal.unlink(missing_ok=True)
        try:
            shutil.copy2(src, dst)
            if before[1]:
                shutil.copy2(wal, dst_wal)
        except FileNotFoundError:
            continue
        if signature(src) == before:
            with tempfile.TemporaryDirectory(dir=dst.parent) as t:  # opening replays the WAL: use a throwaway
                probe = pathlib.Path(t) / "probe.duckdb"
                shutil.copy2(dst, probe)
                if before[1]:
                    shutil.copy2(dst_wal, f"{probe}.wal")
                duckdb.connect(str(probe)).execute("select count(*) from duckdb_tables()").fetchone()
            return
        time.sleep(3)
    raise SystemExit(f"{src} never held still long enough to copy")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="netcup-export-", dir="/var/tmp") as tmp:
        stage = pathlib.Path(tmp)
        pg = stage / "postgres"
        pg.mkdir()
        run = ["runuser", "-u", "postgres", "--"]
        names = subprocess.run(
            [*run, "psql", "-Atc", "select datname from pg_database where datallowconn and datname <> 'template1'"],
            check=True, capture_output=True, text=True).stdout.split()
        with (pg / "globals.sql").open("wb") as f:
            subprocess.run([*run, "pg_dumpall", "--globals-only"], check=True, stdout=f)
        for name in names:
            with (pg / f"{name}.dump").open("wb") as f:
                subprocess.run([*run, "pg_dump", "-Fc", name], check=True, stdout=f)

        exclude = list(SKIP_DIRS)
        for root in ROOTS:
            for d, dirs, files in root.walk():
                dirs[:] = [x for x in dirs if x not in SKIP_NAMES and str(d / x) not in SKIP_DIRS]
                for name in files:
                    src = d / name
                    if src.is_symlink() or not src.is_file():
                        continue
                    try:
                        found = kind(src)
                    except FileNotFoundError:
                        continue
                    if not found:
                        continue
                    dst = stage / "databases" / src.relative_to("/")
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    (copy_sqlite if found == "sqlite" else copy_duckdb)(src, dst)
                    exclude += [str(src), *(f"{src}{s}" for s in SIDECARS)]

        (stage / "README").write_text(
            "postgres/: pg_restore input. databases/: consistent copies, put back at the same path "
            "below /. var/lib/: everything else.\n")
        listing = stage / ".exclude"
        listing.write_text("".join(f"{e.lstrip('/')}\n" for e in exclude))
        roots = [str(r).lstrip("/") for r in ROOTS if r.exists()]
        code = subprocess.run(
            ["tar", "--create", "--file=-", "--numeric-owner", "--sort=name", "--anchored", "--no-wildcards",
             f"--exclude-from={listing}", "-C", str(stage), "README", "postgres",
             *(["databases"] if (stage / "databases").exists() else []), "-C", "/", *roots],
            stdout=sys.stdout.buffer, check=False).returncode
        if code > 1:  # 1 = a log or similar grew while being read
            raise SystemExit(f"tar failed with {code}")


if __name__ == "__main__":
    main()
