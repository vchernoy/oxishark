#!/usr/bin/env python3
"""Seeded captures for segments that overlap the previous one (#202), with TCP reassembly on.

Each stream has its own port pair and one of a few shapes: a message put together from two
segments (cut headers, or a body with `Content-Length`) followed by a segment that starts inside
its last bytes; a segment that overlaps while the message is still open; a plain message followed
by an overlap; a message and a second one in the same segment. Outside a message put together from
several segments the overlapping bytes are made up: a segment that begins with a line end is not
HTTP to tshark on port 80, which oxishark does not model yet. The overlap is one byte (what no
TCP analysis flag marks) or a few bytes (flagged), the bytes repeated or conflicting, on the HTTP
ports (80, 8080, 1900), on a port that belongs to nobody, in both directions.
Overlaps that complete a message and are flagged are left out: tshark 4.6 shows `http.*` on them
and 4.2 does not (#93).
Usage: gen_overlap.py <outdir> <seed>
"""

import os
import random
import sys

from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import PcapWriter

STREAMS = 240
PORTS = [80, 8080, 1900, 12345, 23456]

REQ = b"POST /a HTTP/1.1\r\nHost: abc\r\nContent-Length: 0\r\n\r\n"
GET = b"GET /g HTTP/1.1\r\nHost: a\r\n\r\n"
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"


def _msg(rnd, response):
    if response:
        return RESP.replace(b"200 OK", rnd.choice([b"200 OK", b"404 Not Found", b"301 Moved"]))
    return REQ.replace(b"/a", b"/p%d" % rnd.randrange(99))


def _cuts(rnd, full, n):
    """n sorted cut points inside the message, none right before a line feed (a segment that
    begins with one is not HTTP to tshark, which oxishark does not model yet)."""
    ok = [c for c in range(5, len(full) - 3) if full[c] != 10]
    return sorted(rnd.sample(ok, n))


def _shapes(rnd, response):  # noqa: PLR0911
    """The segments of one shape, as (sequence offset, payload)."""
    full = _msg(rnd, response)
    shape = rnd.choice(["hdr", "body", "tail", "single", "open", "open", "fewer"])
    k = rnd.choice([1, 1, 1, 2, 3, 5])
    conflict = rnd.random() < 0.4
    follow = _msg(rnd, False)
    if shape == "hdr":
        cut1, cut2 = _cuts(rnd, full, 2)
        s = [(0, full[:cut1]), (cut1, full[cut1:cut2]), (cut2, full[cut2:])]
        # the last segment ends the message; the one after it overlaps its end
        end = len(full)
        return [*s, (end - k, (b"X" * k if conflict else full[-k:]) + follow)]
    if shape == "body":
        head = full.replace(b"Content-Length: 0", b"Content-Length: 12")
        body = bytes(rnd.choice(b"abcdefgh") for _ in range(12))
        cut = rnd.randrange(1, 11)  # the body has no line feed
        a, b = head + body[:cut], body[cut:]
        end = len(a) + len(b)
        return [(0, a), (len(a), b), (end - k, (b"X" * k if conflict else b[-k:]) + follow)]
    if shape == "tail":
        # the message ends in the middle of the second segment, a second message follows in it
        (cut,) = _cuts(rnd, full, 1)
        a, b = full[:cut], full[cut:] + GET
        end = len(full)
        if rnd.random() < 0.5:  # overlap at the end of the first message
            return [(0, a), (cut, b), (end - k, full[-k:] + follow)]
        tot = len(a) + len(b)  # overlap into the second message
        return [(0, a), (cut, b), (tot - k, b"Z" * k + follow)]
    if shape == "single":
        end = len(GET)
        return [(0, GET), (end - k, b"Z" * k + follow)]
    if shape == "open":
        cut1, cut2 = _cuts(rnd, full, 2)
        s = [(0, full[:cut1])]
        k1 = min(1, cut1)  # unflagged only: one byte
        data = b"X" * k1 if conflict else full[cut1 - k1 : cut1]
        s.append((cut1 - k1, data + full[cut1:cut2]))
        s.append((cut2, full[cut2:]))
        return s
    # fewer: repeats of a whole segment of a finished message, flagged and dropped
    (cut,) = _cuts(rnd, full, 1)
    a, b = full[:cut], full[cut:]
    return [(0, a), (cut, b), (rnd.choice([0, cut]), rnd.choice([a, b]))]


def generate(outdir, seed):
    os.makedirs(outdir, exist_ok=True)
    rnd = random.Random(seed * 7919 + 202)
    w = PcapWriter(f"{outdir}/overlap_seed{seed}.pcap", linktype=1)
    t = 1_700_000_000.0
    used = set()
    for n in range(STREAMS):
        client = rnd.randrange(1024, 60000)
        while client in used:
            client = rnd.randrange(1024, 60000)
        used.add(client)
        port = rnd.choice(PORTS)
        response = rnd.random() < 0.3
        base = rnd.randrange(1, 2**31)
        src, dst = f"10.{n // 250}.{n % 250}.1", f"10.{n // 250}.{n % 250}.2"
        for off, data in _shapes(rnd, response):
            if response:  # the sender is the server
                ip = IP(src=dst, dst=src) / TCP(sport=port, dport=client)
            else:
                ip = IP(src=src, dst=dst) / TCP(sport=client, dport=port)
            ip[TCP].seq = (base + off) % 2**32
            ip[TCP].ack = 1
            ip[TCP].flags = "PA"
            p = Ether() / ip / Raw(data)
            p.time = t
            t += 0.001
            w.write(p)
    w.close()


if __name__ == "__main__":
    generate(sys.argv[1], int(sys.argv[2]))
