"""Copies Metron's published tables from Garage to a directory that Noesis reads.

Metron's volume belongs to its own namespace and has one writer, so the copy in the bucket is the way.
A manifest names files, so it is read first and put in place last: Noesis never sees one whose files
are missing. Snapshots never change. Runs in Metron's image, which has the S3 client. If Garage cannot
be reached, the tables stay as they are until the next round.
"""
import json
import os
import pathlib
import re
import shutil
import sys
import time

MANIFEST = "current_manifest.json"
ASSET = re.compile(r"[a-z][a-z0-9_]*")
SNAPSHOT = re.compile(r"[0-9]{8}T[0-9]{6}-[0-9a-f]+")


def put(path, write):
    """Creates the file completely or not at all."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    write(part)
    os.replace(part, path)


def keys(client, bucket, prefix):
    for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        yield from (entry["Key"] for entry in page.get("Contents", []))


def copy_table(client, bucket, root, asset):
    body = client.get_object(Bucket=bucket, Key=f"{asset}/{MANIFEST}")["Body"].read()
    target = root / asset / MANIFEST
    if target.is_file() and target.read_bytes() == body:
        return False
    history = json.loads(body)["history"]
    for entry in history:
        snapshot = entry["snapshot_id"]
        if not SNAPSHOT.fullmatch(snapshot):
            raise ValueError(f"{asset}: unexpected snapshot {snapshot!r}")
        if "expired_at" in entry:
            continue
        for key in keys(client, bucket, f"{asset}/snapshots/{snapshot}/"):
            file = root / asset / "snapshots" / snapshot / key.rsplit("/", 1)[1]
            if not file.is_file():
                put(file, lambda part, key=key: client.download_file(bucket, key, str(part)))
    put(target, lambda part: part.write_bytes(body))
    for entry in history:  # only after the manifest that says so
        if "expired_at" in entry:
            shutil.rmtree(root / asset / "snapshots" / entry["snapshot_id"], ignore_errors=True)
    return True


def copy(client, bucket, root):
    """Every table for itself: a broken one does not hold up the others. Returns the number of failures."""
    failed = 0
    pages = client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Delimiter="/")
    found = [p["Prefix"].rstrip("/") for page in pages for p in page.get("CommonPrefixes", [])]
    for asset in filter(ASSET.fullmatch, found):
        try:
            if copy_table(client, bucket, root, asset):
                print(f"{asset}: copied", flush=True)
        except client.exceptions.NoSuchKey:
            continue  # a directory without a manifest is not a table, or not yet
        except Exception as error:
            failed += 1
            print(f"{asset}: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    return failed


def main():
    import boto3
    from botocore.config import Config

    client = boto3.client("s3", endpoint_url=os.environ["LAKEHOUSE_ENDPOINT"], region_name="us-east-1", config=Config(
        s3={"addressing_style": "path"}, connect_timeout=10, retries={"max_attempts": 3}))
    root = pathlib.Path(os.environ["LAKEHOUSE_DIR"])
    while True:
        try:
            copy(client, os.environ["LAKEHOUSE_BUCKET"], root)
        except Exception as error:
            print(f"no copy this time: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        time.sleep(float(os.environ.get("LAKEHOUSE_SECONDS", "60")))


if __name__ == "__main__":
    main()
