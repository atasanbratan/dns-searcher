"""Offline check against a fake local DNS server: python test_dns_searcher.py"""
import argparse
import asyncio
import struct

from dns_searcher import domain_name, ip_range, probe


async def run(make_reply):
    async def handle(reader, writer):
        size = struct.unpack(">H", await reader.readexactly(2))[0]
        reply = make_reply(await reader.readexactly(size))
        writer.write(struct.pack(">H", len(reply)) + reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    result = await probe("127.0.0.1", "example.org", 2, port)
    server.close()
    await server.wait_closed()
    return result, await probe("127.0.0.1", "example.org", 2, port)


def good(q, ip=(1, 2, 3, 4)):
    assert q[12:] == b"\x07example\x03org\0\0\x01\0\x01"  # asks for the chosen domain
    answer = b"\xc0\x0c" + struct.pack(">2HIH", 1, 1, 60, 4) + bytes(ip)
    return q[:2] + struct.pack(">5H", 0x8180, 1, 1, 0, 0) + q[12:] + answer


def refused(q):
    return q[:2] + struct.pack(">5H", 0x8185, 1, 0, 0, 0) + q[12:]


assert asyncio.run(run(good)) == (["1.2.3.4"], None)  # None: closed port
assert asyncio.run(run(lambda q: good(q, (127, 0, 0, 1))))[0] is None  # blocked
assert asyncio.run(run(refused))[0] is None
assert asyncio.run(run(lambda q: good(q)[:-8]))[0] is None  # cut short
assert asyncio.run(run(lambda q: b"xx"))[0] is None

assert domain_name("example.org.") == "example.org"
for bad in ("", "a..b", "a" * 64 + ".com"):
    try:
        domain_name(bad)
    except ValueError:
        continue
    raise AssertionError(bad)

assert str(ip_range("192.168")) == "192.168.0.0/16"
block = ip_range("95.85.96.0/19")
assert (block.num_addresses, str(block[0]), str(block[-1])) == (8192, "95.85.96.0", "95.85.127.255")
for bad in ("10.0.0.0/8", "95.85.97.0/19", "999.1"):  # too big, not a range start, not an IP
    try:
        ip_range(bad)
    except (ValueError, argparse.ArgumentTypeError):
        continue
    raise AssertionError(bad)
print("ok")
