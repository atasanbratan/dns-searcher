"""Find working DNS servers in an IP range.

Usage: python dns_searcher.py 192.168.0.0/20 [-n 300] [-d google.com] [-t 1] [--tcp]
       python dns_searcher.py 192.168          (same as 192.168.0.0/16)
       python dns_searcher.py 192.168.5        (same as 192.168.5.0/24)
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
    if any(ip.startswith("127.") or ip == "0.0.0.0" for ip in ips):
        raise ValueError("blocked answer")  # servers that block the domain answer with these
    return ips


class UDPReply(asyncio.DatagramProtocol):
    def __init__(self):
        self.reply = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr):
        if not self.reply.done():
            self.reply.set_result(data)

    def error_received(self, exc):
        if not self.reply.done():
            self.reply.set_exception(exc)


async def ask_udp(ip, port, query, timeout):
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(UDPReply, remote_addr=(ip, port))
    transport.sendto(query)
    # UDP packets get lost, so ask once more halfway through the wait
    again = loop.call_later(timeout / 2, transport.sendto, query)
    try:
        return await asyncio.wait_for(protocol.reply, timeout)
    finally:
        again.cancel()
        transport.close()


async def ask_tcp(ip, port, query, timeout):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    try:
        writer.write(struct.pack(">H", len(query)) + query)  # DNS over TCP has a length prefix
        size = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), timeout))[0]
        return await asyncio.wait_for(reader.readexactly(size), timeout)
    finally:
        writer.close()


async def probe(ip, domain, timeout, tcp=False, port=53):
    """Return the A records, or None if this is not a working DNS server."""
    txid = random.randrange(65536)
    ask = ask_tcp if tcp else ask_udp
    try:
        return parse_response(await ask(ip, port, build_query(txid, domain), timeout), txid)
    except (OSError, asyncio.TimeoutError, EOFError, ValueError):
        return None


async def scan(network, domain, workers, timeout, tcp, output):
    size = network.num_addresses
    hosts = iter(random.sample(range(size), size))  # every address once, random order
    working = 0
    print(f"Scanning {size:,} addresses for {domain} over {'TCP' if tcp else 'UDP'}", flush=True)

    async def worker():
        nonlocal working
        for i in hosts:
            ip = str(network[i])
            answers = await probe(ip, domain, timeout, tcp)
            if answers:
                working += 1
                line = f"{ip}\t{', '.join(answers)}"
                print(line, flush=True)
                print(line, file=output, flush=True)

    await asyncio.gather(*(worker() for _ in range(workers)))
    print(f"Done: {working} working DNS servers, saved to {output.name}")


def ip_range(text):
    if "/" not in text:
        text += {1: ".0.0/16", 2: ".0/24"}.get(text.count("."), "")
    network = ipaddress.IPv4Network(text, strict=False)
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
    ap.add_argument("network", type=ip_range, metavar="range", help="e.g. 192.168.0.0/20, 192.168 or 192.168.5")
    ap.add_argument("-n", "--workers", type=int, default=300, help="servers asked at once, more is faster (default 300)")
    ap.add_argument("-d", "--domain", type=domain_name, default="google.com", help="name to look up (default google.com)")
    ap.add_argument("-t", "--timeout", type=float, default=1, help="seconds to wait for an answer (default 1)")
    ap.add_argument("-o", "--output", default="working_dns.txt", help="results are added to this file (default working_dns.txt)")
    ap.add_argument("--tcp", action="store_true", help="ask over TCP instead of UDP")
    args = ap.parse_args()
    if args.workers < 1:
        ap.error("-n must be 1 or more")
    try:
        with open(args.output, "a", encoding="utf-8") as output:
            asyncio.run(scan(args.network, args.domain, args.workers, args.timeout, args.tcp, output))
    except KeyboardInterrupt:
        print("Stopped")
