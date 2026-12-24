"""python3 -m unittest discover -s apps/noesis -p '*_test.py'"""
import io
import json
import pathlib
import tempfile
import unittest

import lakehouse

OLD, NEW = "20260101T000000-aa", "20260201T000000-bb"


class Bucket:
    """The four S3 calls the script makes, over a dict."""

    class exceptions:
        class NoSuchKey(Exception):
            pass

    def __init__(self, objects):
        self.objects, self.broken, self.order = objects, set(), []

    def get_paginator(self, _):
        return self

    def paginate(self, Bucket, Prefix="", Delimiter=None):
        names = [k for k in self.objects if k.startswith(Prefix)]
        if Delimiter:
            return [{"CommonPrefixes": [{"Prefix": p + "/"} for p in sorted({k.split("/")[0] for k in names})]}]
        return [{"Contents": [{"Key": k} for k in names]}]

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise self.exceptions.NoSuchKey(Key)
        return {"Body": io.BytesIO(self.objects[Key])}

    def download_file(self, bucket, key, path):
        pathlib.Path(path).write_bytes(b"half")
        if key in self.broken:
            raise OSError("connection lost")
        pathlib.Path(path).write_bytes(self.objects[key])


def manifest(*entries):
    return json.dumps({"history": [dict({"snapshot_id": s}, **more) for s, more in entries]}).encode()


class Copy(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        self.bucket = Bucket({"rates/current_manifest.json": manifest((OLD, {})), f"rates/snapshots/{OLD}/data.parquet": b"old",
                              "incoming/upload.csv": b"x"})

    def files(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file())

    def test_only_tables_arrive(self):
        self.assertEqual(lakehouse.copy(self.bucket, "b", self.root), 0)
        self.assertEqual(self.files(), ["rates/current_manifest.json", f"rates/snapshots/{OLD}/data.parquet"])

    def test_an_interrupted_copy_keeps_the_old_table(self):
        lakehouse.copy(self.bucket, "b", self.root)
        before = (self.root / "rates/current_manifest.json").read_bytes()
        self.bucket.objects.update({"rates/current_manifest.json": manifest((OLD, {}), (NEW, {})), f"rates/snapshots/{NEW}/data.parquet": b"new",
                                    "other/current_manifest.json": manifest()})
        self.bucket.broken = {f"rates/snapshots/{NEW}/data.parquet"}
        self.assertEqual(lakehouse.copy(self.bucket, "b", self.root), 1)
        self.assertEqual((self.root / "rates/current_manifest.json").read_bytes(), before)
        self.assertFalse((self.root / f"rates/snapshots/{NEW}/data.parquet").exists())
        self.assertTrue((self.root / "other/current_manifest.json").exists(), "one broken table held up another")
        self.bucket.broken = set()
        self.assertEqual(lakehouse.copy(self.bucket, "b", self.root), 0)
        self.assertEqual((self.root / f"rates/snapshots/{NEW}/data.parquet").read_bytes(), b"new")

    def test_expired_snapshots_go(self):
        lakehouse.copy(self.bucket, "b", self.root)
        self.bucket.objects.update({"rates/current_manifest.json": manifest((OLD, {"expired_at": "x"}), (NEW, {})), f"rates/snapshots/{NEW}/data.parquet": b"new"})
        lakehouse.copy(self.bucket, "b", self.root)
        self.assertEqual(self.files(), ["rates/current_manifest.json", f"rates/snapshots/{NEW}/data.parquet"])

    def test_a_manifest_cannot_name_another_directory(self):
        self.bucket.objects["rates/current_manifest.json"] = manifest(("../../etc", {"expired_at": "x"}))
        self.assertEqual(lakehouse.copy(self.bucket, "b", self.root), 1)
        self.assertEqual(self.files(), [])


if __name__ == "__main__":
    unittest.main()
