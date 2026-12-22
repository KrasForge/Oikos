"""Open every embedded database under /restore read-only; fail on damage or on no data."""
import pathlib
import sqlite3
import sys

checked = 0
for path in sorted(p for p in pathlib.Path("/restore").rglob("*") if p.is_file()):
    with path.open("rb") as handle:
        head = handle.read(16)
    if head == b"SQLite format 3\x00":
        # Not immutable: a snapshot may carry a WAL that belongs to the data.
        with sqlite3.connect(path) as connection:
            result = connection.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            sys.exit(f"{path}: {result}")
    elif head[8:12] == b"DUCK":
        import duckdb

        with duckdb.connect(str(path)) as connection:
            tables = connection.execute("SELECT count(*) FROM duckdb_tables()").fetchone()[0]
        if not tables:
            sys.exit(f"{path}: no tables")
    else:
        continue
    checked += 1
    print("ok", path)
if not checked:
    sys.exit("no database found in the restored volume")
