#!/usr/bin/env python3
"""Fast deterministic generator of large pcap files for the benchmark (no scapy).

A pool of mixed packets (TCP/UDP/ICMP/ARP/IPv6) is built once and cycled with a
varying timestamp, so the file is large but cheap to produce. Because the pool repeats,
this is a benchmark of throughput, not of dissection variety. Output goes to a git-ignored
directory (default bench-data/).

usage: gen.py <out.pcap> <frames> [seed]
"""

import random
import struct
import sys

POOL = 4096


def ip4(r, proto, payload):
    src = bytes([10, r.randrange(256), r.randrange(256), r.randrange(1, 255)])
    dst = bytes([192, 168, r.randrange(256), r.randrange(1, 255)])
    total = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total, r.randrange(65536), 0x4000, 64, proto, 0, src, dst
    )
    return hdr + payload


def eth(r, etype, payload):
    mac = lambda: bytes([r.randrange(256) & 0xFE] + [r.randrange(256) for _ in range(5)])  # noqa: E731
    return mac() + mac() + struct.pack("!H", etype) + payload


def tcp(r, size):
    flags = r.choice([0x10, 0x18, 0x18, 0x18, 0x02, 0x12, 0x11])
    hdr = struct.pack(
        "!HHIIBBHHH",
        r.choice([80, 443, 22, 8080, r.randrange(1024, 65536)]),
        r.randrange(1024, 65536),
        r.getrandbits(32),
        r.getrandbits(32),
        5 << 4,
        flags,
        r.randrange(65536),
        0,
        0,
    )
    return hdr + bytes(r.getrandbits(8) for _ in range(size))


def make_pool(seed):
    r = random.Random(seed)
    pool = []
    for _ in range(POOL):
        k = r.random()
        if k < 0.60:
            size = r.choice([0, 0, 20, 100, 536, 1000, 1400, r.randrange(1400)])
            f = eth(r, 0x0800, ip4(r, 6, tcp(r, size)))
        elif k < 0.80:
            n = r.choice([12, 40, 120, 512])
            udp = struct.pack(
                "!HHHH", r.randrange(1024, 65536), r.choice([53, 123, 5353]), 8 + n, 0
            )
            f = eth(r, 0x0800, ip4(r, 17, udp + bytes(r.getrandbits(8) for _ in range(n))))
        elif k < 0.85:
            icmp = struct.pack("!BBHHH", 8, 0, 0, r.randrange(65536), r.randrange(65536)) + bytes(
                56
            )
            f = eth(r, 0x0800, ip4(r, 1, icmp))
        elif k < 0.90:
            arp = struct.pack(
                "!HHBBH6s4s6s4s",
                1,
                0x0800,
                6,
                4,
                r.choice([1, 2]),
                bytes(6),
                bytes(4),
                bytes(6),
                bytes(4),
            )
            f = eth(r, 0x0806, arp)
        else:
            body = tcp(r, r.choice([0, 100, 800]))
            v6 = struct.pack(
                "!IHBB16s16s", 0x60000000, len(body), 6, 64, r.randbytes(16), r.randbytes(16)
            )
            f = eth(r, 0x86DD, v6 + body)
        pool.append(f)
    return pool


def main():
    out, frames = sys.argv[1], int(sys.argv[2])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    pool = make_pool(seed)
    recs = [struct.pack("<II", len(f), len(f)) + f for f in pool]
    with open(out, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        ts = 1700000000
        batch = []
        for i in range(frames):
            batch.append(struct.pack("<II", ts + i // 1000, (i % 1000) * 1000) + recs[i % POOL])
            if len(batch) == 50000:
                fh.write(b"".join(batch))
                batch = []
        fh.write(b"".join(batch))


if __name__ == "__main__":
    main()
