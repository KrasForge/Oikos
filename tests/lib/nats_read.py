"""nats_read.py STREAM: every message of a stream, one "SUBJECT MESSAGE-ID PAYLOAD" per line."""
import asyncio
import sys

import nats


async def main(stream):
    client = await nats.connect("nats://nats.nats.svc:4222")
    jetstream = client.jetstream()
    state = (await jetstream.stream_info(stream)).state
    for sequence in range(state.first_seq, state.last_seq + 1):
        message = await jetstream.get_msg(stream, sequence)
        print(message.subject, (message.headers or {}).get("Nats-Msg-Id"), message.data.decode())
    await client.close()

asyncio.run(main(sys.argv[1]))
