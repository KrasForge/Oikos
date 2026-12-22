"""metron_check.py: what a consumer of the table "demo" sees, read with DuckDB from the address in the newest NATS event."""
import asyncio
import json
import os
import tempfile

import boto3
import duckdb
import nats
from botocore.config import Config


async def events():
    client = await nats.connect("nats://nats.nats.svc:4222")
    jetstream = client.jetstream()
    state = (await jetstream.stream_info("METRON_ASSET")).state
    found = [json.loads((await jetstream.get_msg("METRON_ASSET", n)).data) for n in range(state.first_seq, state.last_seq + 1)]
    await client.close()
    return [event for event in found if event["asset"] == "demo"]

found = asyncio.run(events())
s3 = boto3.client("s3", endpoint_url=os.environ["METRON_S3_ENDPOINT"], region_name=os.environ["AWS_REGION"],
                  config=Config(s3={"addressing_style": "path"}))
bucket, key = found[-1]["data"].removeprefix("s3://").split("/", 1)
manifest = json.loads(s3.get_object(Bucket=bucket, Key="demo/current_manifest.json")["Body"].read())
with tempfile.NamedTemporaryFile(suffix=".parquet") as file:
    s3.download_fileobj(bucket, key, file)
    file.flush()
    rows = duckdb.sql(f"SELECT count(*), sum(amount) FROM read_parquet('{file.name}')").fetchall()[0]
print(json.dumps({"events": len(found), "rows": rows[0], "sum": rows[1], "announced": found[-1]["snapshot_id"], "current": manifest["current"]}))
