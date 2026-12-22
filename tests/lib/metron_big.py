"""metron_big.py DIRECTORY: an asset of 3 million rows, to build within the limits of production."""
import pathlib
import sys

home = pathlib.Path(sys.argv[1]) / "big"
home.mkdir()
(home / "asset.toml").write_text("""
id = "big"
title = "Three million rows"
version = 1
key = ["id"]
source = { path = "data.csv", format = "csv" }
columns = [{ name = "id", type = "integer" }, { name = "day", type = "date", required = true },
  { name = "station", type = "text", required = true }, { name = "value", type = "number", required = true }]
schedule = { every_minutes = 10080 }
""")
with open(home / "data.csv", "w") as file:
    file.write("id,day,station,value\n")
    for n in range(3_000_000):
        file.write(f"{n},{2000 + n % 25}-{1 + n % 12:02}-{1 + n % 28:02},station {n * 7919 % 100_003},{n * 31 % 1_000_003 / 100}\n")
