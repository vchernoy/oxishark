#!/usr/bin/env python3
"""Seeded captures for HART-IP on TCP port 5094 and HTTP (#98, #209): streams of segments cut from
HART-IP messages (headers whole or cut short, a length of 0, bodies that run over several
segments), HTTP requests and header lines, and rests that follow the end of a message and start no
other one (text with and without a line end, bytes below 0x20, 8 bytes and more). The other port of
a stream is one of HTTP's, a free one, or one that belongs to another dissector. Every stream has
its own port pair.
Usage: gen_hart.py <outdir> <seed>
"""

import os
import random
import struct
import sys

from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import PcapWriter

STREAMS = 400
OTHER = [80, 8080, 1900, 12345, 23456, 3128, 22]  # not 443: TLS, see #90
TEXT = [
    b"cde",
    b"Host: a\r\n\r\n",
    b"GET /q HTTP/1.1\r\nHost: b\r\n\r\n",
    b"abcdefghij",
    b"abcdefg",
    b"\x01cde",
    b"\x80\x81\x82\x83\x84\x85\x86\x87\x88",
    b"cde\r\n",
    b"POST /p HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
]


def header(rnd, length, kind=None, mid=None):
    kind = rnd.choice([0, 1, 2, 3, 15]) if kind is None else kind
    mid = rnd.randrange(4) if mid is None else mid
    return struct.pack(">BBBBHH", 0, kind, mid, 0, rnd.randrange(65536), length)


def message(rnd):
    """One HART-IP message (header and body bytes) and the way it is cut into segments."""
    length = rnd.choice([8, 12, 14, 20, 30, 60])
    m = header(rnd, length) + bytes(rnd.randrange(256) for _ in range(length - 8))
    return m


def segments(rnd):
    out = []
    for _ in range(rnd.randrange(1, 5)):
        r = rnd.random()
        if r < 0.15:
            out.append(
                rnd.choice([b"GET /p HTTP/1.1\r\n\r\n", b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n"])
            )
        elif r < 0.75:
            m = message(rnd)
            # Cut inside the header (3 or 5 bytes, joined with the next segment) or after it. Text
            # after the end of a message is only tried when the header was whole: a text that
            # follows a joined header ends up as a header of its own, which is not modelled.
            cut = rnd.choice([len(m), len(m), rnd.randrange(8, len(m) + 1), 3, 5, 8])
            out.append(m[:cut])
            rest = m[cut:]
            # the end of the message in the next segment, with a rest that may start no message
            if rest:
                tails = [b"", header(rnd, 8), bytes([0, 1, 2])]
                if cut >= 8:
                    tails += [rnd.choice(TEXT)] * 3
                out.append(rest + rnd.choice(tails))
        elif r < 0.85:
            out.append(header(rnd, 0) + rnd.choice([b"", b"abc"]))
        else:
            out.append(rnd.choice(TEXT))
    return out


def generate(outdir, seed):
    os.makedirs(outdir, exist_ok=True)
    rnd = random.Random(seed * 104729 + 209)
    w = PcapWriter(f"{outdir}/hart_seed{seed}.pcap", linktype=1)
    t = 1_700_000_000.0
    used = set()
    for n in range(STREAMS):
        other = rnd.choice(OTHER) if rnd.random() < 0.85 else rnd.randrange(1024, 60000)
        client = rnd.randrange(1024, 60000)
        # 3689 (DAAP) is a port tshark hands to another dissector that the port scan of
        # `OTHER_PORTS` does not show; HART-IP is never reached there.
        while client in used or client in (other, 3689):
            client = rnd.randrange(1024, 60000)
        used.add(client)
        hart_is_server = rnd.random() < 0.5
        sport, dport = (client, 5094) if hart_is_server else (5094, other)
        if not hart_is_server and rnd.random() < 0.5:
            sport, dport = other, 5094
        src, dst = f"10.{n // 250}.{n % 250}.1", f"10.{n // 250}.{n % 250}.2"
        seq = rnd.randrange(1, 2**31)
        for pl in segments(rnd):
            ip = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, ack=1, flags="PA")
            p = Ether() / ip / Raw(pl)
            p.time = t
            t += 0.001
            w.write(p)
            seq += len(pl)
    w.close()


if __name__ == "__main__":
    generate(sys.argv[1], int(sys.argv[2]))
