"""Find working DNS servers in an IP range, over TCP.

Usage: python dns_searcher.py 192.168.0.0/20 [-n 200] [-d google.com] [--timeout 3]
       python dns_searcher.py 192.168          (same as 192.168.0.0/16)
Scan only networks you own or have permission to test.
"""
import argparse
import asyncio
import ipaddress
import random
import struct


def build_query(txid, domain):
    name = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\0"
    # flags 0x0100 = recursion desired; type A, class IN
    return struct.pack(">6H", txid, 0x0100, 1, 0, 0, 0) + name + struct.pack(">2H", 1, 1)


def skip_name(msg, pos):
    while msg[pos]:
        if msg[pos] >= 0xC0:  # compression pointer: 2 bytes, ends the name
            return pos + 2
        pos += msg[pos] + 1
    return pos + 1


def parse_response(msg, txid):
    """Return the A records; raise ValueError if this is not a usable answer."""
    try:
        rid, flags, questions, answers = struct.unpack_from(">4H", msg)
        if rid != txid or not flags & 0x8000:
            raise ValueError("not a DNS reply to our query")
        if flags & 0xF:
            raise ValueError(f"DNS error code {flags & 0xF}")
        pos = 12
        for _ in range(questions):
            pos = skip_name(msg, pos) + 4
        ips = []
        for _ in range(answers):
            pos = skip_name(msg, pos)
            rtype, _, _, size = struct.unpack_from(">2HIH", msg, pos)
            pos += 10
            if rtype == 1:
                ips.append(str(ipaddress.IPv4Address(msg[pos:pos + size])))
            pos += size
    except (IndexError, struct.error):
        raise ValueError("malformed DNS reply") from None
    if not ips:
        raise ValueError("no A records")
    if "127.0.0.1" in ips:  # a server that blocks the domain answers with this
        raise ValueError("blocked answer")
    return ips


async def ask(reader, writer, domain):
    txid = random.randrange(65536)
    query = build_query(txid, domain)
    writer.write(struct.pack(">H", len(query)) + query)  # DNS over TCP has a length prefix
    await writer.drain()
    size = struct.unpack(">H", await reader.readexactly(2))[0]
    return parse_response(await reader.readexactly(size), txid)


async def probe(ip, domain, timeout, port=53):
    """Return the A records, or None if this is not a working DNS server."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        return await asyncio.wait_for(ask(reader, writer, domain), timeout)
    except (OSError, asyncio.TimeoutError, EOFError, ValueError):
        return None
    finally:
        writer.close()


async def scan(network, domain, workers, timeout):
    size = network.num_addresses
    hosts = iter(random.sample(range(size), size))  # every address once, random order
    working = 0

    async def worker():
        nonlocal working
        for i in hosts:
            ip = str(network[i])
            answers = await probe(ip, domain, timeout)
            if answers:
                working += 1
                print(f"{ip}\t{', '.join(answers)}", flush=True)

    await asyncio.gather(*(worker() for _ in range(workers)))
    print(f"Done: {working} working DNS servers for {domain}")


def ip_range(text):
    network = ipaddress.IPv4Network(text if "/" in text else f"{text}.0.0/16")
    if network.prefixlen < 16:
        raise argparse.ArgumentTypeError("range too big, /16 is the largest allowed")
    return network


def domain_name(text):
    name = text.encode("idna").decode().rstrip(".")  # raises ValueError on bad labels
    if not 0 < len(name) <= 253:
        raise ValueError
    return name


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", type=ip_range, metavar="range", help="e.g. 192.168.0.0/20, or 192.168 for a whole /16")
    ap.add_argument("-n", "--workers", type=int, default=200, help="connections at once, more is faster (default 200)")
    ap.add_argument("-d", "--domain", type=domain_name, default="google.com", help="name to look up (default google.com)")
    ap.add_argument("--timeout", type=float, default=3, help="seconds per step (default 3)")
    args = ap.parse_args()
    if args.workers < 1:
        ap.error("-n must be 1 or more")
    try:
        asyncio.run(scan(args.network, args.domain, args.workers, args.timeout))
    except KeyboardInterrupt:
        print("Stopped")
