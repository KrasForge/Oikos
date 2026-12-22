"""metron_writer.py ROOT: publishes four tables again and again, as fast as it can, until it is stopped.

It keeps both databases open. Metron itself opens them for moments only, and SQLite empties the -wal file when the
last connection closes; so held open, there is always something in it that the database file does not have yet.
"""
import itertools
import pathlib
import sqlite3
import sys

from metron.catalog import Catalog
from metron.contract import load
from metron.orchestrator import Ledger
from metron.refinery import build

catalog, assets = Catalog(pathlib.Path(sys.argv[1])), pathlib.Path("/tmp/written")
ledger, held = Ledger(catalog.root), []
for number in itertools.count(1):
    for table in (f"t{n}" for n in range(4)):
        home = assets / table
        home.mkdir(parents=True, exist_ok=True)
        (home / "asset.toml").write_text(f"""
id = "{table}"
title = "Written during the backup"
version = 1
key = ["id"]
source = {{ path = "data.csv", format = "csv" }}
columns = [{{ name = "id", type = "integer" }}]
checks = {{ max_drift = 1 }}
""")
        (home / "data.csv").write_text("id\n" + "".join(f"{n}\n" for n in range(number, number + 1000)))
        ledger.begin(f"writer:{table}", {table: []})
        build(load(home), catalog, memory="200MB", threads=1)
        ledger.end(f"writer:{table}")
        if not held:
            for name in ("catalog.db", "orchestrator.db"):
                held.append(sqlite3.connect(catalog.root / name))
                held[-1].execute("SELECT count(*) FROM sqlite_master").fetchall()
        print(number, table, flush=True)
