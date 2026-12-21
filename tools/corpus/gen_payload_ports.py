#!/usr/bin/env python3
"""Seeded captures for TCP ports whose dissector takes a segment by its payload (#210): 500
(ISAKMP: 28 bytes and more) and 199 (SMUX: a payload starting with 0x41 to 0x44, which among the
first letters of HTTP methods are B, C and D). Streams of one to three segments with requests of
all kinds of methods (the first letter matters), of lengths around the limit, and responses;
the port is the client's or the server's, the other port is free, HTTP's, or another dissector's.
Every stream has its own port pair. No CONNECT: after it and a 200 the rest of the stream is a
tunnel for tshark, which oxishark does not model.
Usage: gen_payload_ports.py <outdir> <seed>
"""

import os
import random
import sys

from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import PcapWriter

STREAMS = 400
METHODS = [b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"TRACE", b"PATCH",
           b"BCOPY", b"BDELETE", b"BMOVE", b"BPROPFIND", b"CHECKIN", b"CHECKOUT", b"COPY", b"LOCK",
           b"MKCOL", b"MOVE", b"PROPFIND", b"SEARCH", b"UNLOCK", b"REPORT", b"NOTIFY", b"SUBSCRIBE",
           b"M-SEARCH", b"BASELINE-CONTROL", b"LABEL", b"MERGE"]  # fmt: skip
OTHER = [None, None, 80, 8080, 1900, 22, 12345, 40000]


def request(rnd):
    m = rnd.choice(METHODS)
    uri = b"/" + b"a" * rnd.choice([0, 0, 1, 2, 3, 5, 8, 9, 10, 11, 12, 20, 40])
    head = m + b" " + uri + b" HTTP/1.1\r\n"
    return head + rnd.choice(
        [
            b"\r\n",
            b"Host: a\r\n\r\n",
            b"Host: \r\n\r\n",
            b"X: " + b"b" * rnd.randrange(30) + b"\r\n\r\n",
        ]
    )


def response(rnd):
    return rnd.choice(
        [
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\n",
        ]
    )


def generate(outdir, seed):
    os.makedirs(outdir, exist_ok=True)
    rnd = random.Random(seed * 15485863 + 210)
    w = PcapWriter(f"{outdir}/payload_ports_seed{seed}.pcap", linktype=1)
    t = 1_700_000_000.0
    used = set()
    for n in range(STREAMS):
        port = rnd.choice([199, 500])
        other = rnd.choice(OTHER) or rnd.randrange(1024, 60000)
        client = rnd.randrange(1024, 60000)
        while client in used or client in (other, 3689):
            client = rnd.randrange(1024, 60000)
        used.add(client)
        if rnd.random() < 0.5:
            sport, dport = other, port  # the special port is the server's
        else:
            sport, dport = port, other
        if rnd.random() < 0.3:
            sport, dport = dport, sport
        src, dst = f"10.{n // 250}.{n % 250}.1", f"10.{n // 250}.{n % 250}.2"
        seq = rnd.randrange(1, 2**31)
        for _ in range(rnd.randrange(1, 4)):
            pl = response(rnd) if rnd.random() < 0.2 else request(rnd)
            ip = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, ack=1, flags="PA")
            p = Ether() / ip / Raw(pl)
            p.time = t
            t += 0.001
            w.write(p)
            seq += len(pl)
    w.close()


if __name__ == "__main__":
    generate(sys.argv[1], int(sys.argv[2]))
