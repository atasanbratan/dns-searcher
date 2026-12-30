"""Offline check against a fake local DNS server: python test_dns_searcher.py"""
import asyncio
import struct

from dns_searcher import probe


async def run(make_reply):
    async def handle(reader, writer):
        size = struct.unpack(">H", await reader.readexactly(2))[0]
        reply = make_reply(await reader.readexactly(size))
        writer.write(struct.pack(">H", len(reply)) + reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    result = await probe("127.0.0.1", 2, port)
    server.close()
    await server.wait_closed()
    return result, await probe("127.0.0.1", 2, port)


def good(q):
    answer = b"\xc0\x0c" + struct.pack(">2HIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
    return q[:2] + struct.pack(">5H", 0x8180, 1, 1, 0, 0) + q[12:] + answer


def refused(q):
    return q[:2] + struct.pack(">5H", 0x8185, 1, 0, 0, 0) + q[12:]


assert asyncio.run(run(good)) == ((True, "1.2.3.4"), None)  # None: closed port
assert asyncio.run(run(refused))[0] == (False, "DNS error code 5")
assert asyncio.run(run(lambda q: good(q)[:-8]))[0] == (False, "malformed DNS reply")
assert asyncio.run(run(lambda q: b"xx"))[0] == (False, "malformed DNS reply")
print("ok")
