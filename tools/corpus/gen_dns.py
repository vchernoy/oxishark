#!/usr/bin/env python3
"""Seeded DNS captures built byte by byte, so names can be compressed, looped, oversized or full of
odd bytes, and counts can disagree with the records that follow. Transport: UDP over IPv4/IPv6 on
the DNS-like ports, TCP/53; some frames cut short (snaplen style) or with one damaged byte.
Usage: gen_dns.py <outdir> <seed>
"""

import os
import random
import struct
import sys

from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw

N = 1500


def generate(out_dir, seed):
    rnd = random.Random(f"dns{seed}")
    words = [
        w.encode()
        for w in [
            "example",
            "com",
            "www",
            "a",
            "b-c",
            "mail",
            "x1",
            "local",
            "org",
            "_tcp",
            "UPPER",
        ]
        + ["caf\u00e9", "it\u2019s", "\u00ad", "\U0001f600"]  # valid UTF-8, some not printable
    ]

    def label():
        r = rnd.random()
        if r < 0.85:
            return rnd.choice(words)
        if r < 0.92:
            # control bytes and lone high bytes: never a valid multi-byte UTF-8 character
            pool = list(range(32)) + list(range(0x80, 0xC0)) + list(range(0xF8, 256))
            return bytes(rnd.choice(pool) for _ in range(rnd.randrange(1, 8)))
        if r < 0.96:
            return b"a.b"  # a dot inside a label
        return bytes(rnd.randrange(32, 127) for _ in range(rnd.randrange(1, 63)))

    def name(msg, known):
        """Encode a name at the end of `msg` (bytes so far), maybe compressing."""
        r = rnd.random()
        if r < 0.04:
            return b"\x00"  # root
        if known and r < 0.40:
            ptr = rnd.choice(known)
            labels = [label() for _ in range(rnd.randrange(0, 3))]
            return b"".join(bytes([len(x)]) + x for x in labels) + struct.pack(">H", 0xC000 | ptr)
        labels = [label() for _ in range(rnd.randrange(1, 5))]
        return b"".join(bytes([len(x)]) + x for x in labels) + b"\x00"

    def message():
        qd = rnd.choice([0, 1, 1, 1, 2])
        an = rnd.choice([0, 0, 1, 2, 4])
        ns = rnd.choice([0, 0, 0, 1])
        ar = rnd.choice([0, 0, 1, 2])
        flags = rnd.choice([0x0100, 0x8180, 0x8183, 0x0120, 0x8400, rnd.randrange(65536)])
        hdr_counts = [qd, an, ns, ar]
        if rnd.random() < 0.06:  # counts that lie
            hdr_counts[rnd.randrange(4)] = rnd.choice([0, 1, 3, 50, 65535])
        msg = struct.pack(">HHHHHH", rnd.randrange(65536), flags, *hdr_counts)
        known = []
        for _ in range(qd):
            at = len(msg)
            msg += name(msg, known) + struct.pack(
                ">HH", rnd.choice([1, 1, 28, 15, 16, 255, 12, 33, rnd.randrange(65536)]), 1
            )
            known.append(at)
        for _ in range(an + ns + ar):
            at = len(msg)
            msg += name(msg, known)
            known.append(at)
            typ = rnd.choice([1, 1, 1, 5, 2, 28, 15, 16, 6, 41, 12, rnd.randrange(65536)])
            junk = rnd.random() < 0.03  # a few records get random bytes whatever their type
            if junk:
                rdata = bytes(rnd.randrange(256) for _ in range(rnd.choice([0, 2, 6, 20])))
            elif typ == 1:
                rdata = bytes(rnd.randrange(256) for _ in range(rnd.choice([4, 4, 4, 4, 4, 3, 5])))
            elif typ == 28:
                rdata = bytes(rnd.randrange(256) for _ in range(16))
            elif typ in (5, 2, 12):
                rdata = name(msg, known)
            elif typ == 6:
                rdata = name(msg, known) + name(msg, known) + struct.pack(">IIIII", 1, 2, 3, 4, 5)
            elif typ == 15:
                rdata = struct.pack(">H", 10) + name(msg, known)
            elif typ == 33:
                rdata = struct.pack(">HHH", 1, 2, 80) + name(msg, known)
            elif typ == 41:
                rdata = rnd.choice([b"", struct.pack(">HH", 10, 8) + bytes(8)])
            elif typ == 16:
                rdata = b"".join(bytes([len(x)]) + x for x in (b"v=spf1", b"abc"))
            else:
                rdata = bytes(rnd.randrange(256) for _ in range(rnd.choice([0, 2, 6, 20])))
            rdlen = len(rdata) if rnd.random() < 0.99 else rnd.randrange(0, 40)
            msg += struct.pack(">HHIH", typ, 1, rnd.randrange(2**32), rdlen) + rdata
        if rnd.random() < 0.05:
            msg += bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 10)))  # trailing junk
        return msg

    def packet():
        msg = message()
        v6 = rnd.random() < 0.2
        eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02", type=0x86DD if v6 else 0x800)
        ip = (
            IPv6(src="2001:db8::1", dst="2001:db8::2")
            if v6
            else IP(src="10.0.0.1", dst="10.0.0.2", id=rnd.randrange(65536))
        )
        sport, dport = rnd.randrange(1024, 65536), 53
        r = rnd.random()
        if r < 0.2:
            sport, dport = 53, sport
        elif r < 0.3:
            sport = dport = 5353
        elif r < 0.38:
            dport = rnd.choice([5355, 5353])
        if rnd.random() < 0.15:  # TCP/53: length prefix
            body = struct.pack(">H", len(msg) if rnd.random() < 0.9 else rnd.randrange(65536)) + msg
            l4 = TCP(sport=sport, dport=dport, flags="PA", seq=1, ack=1)
            return bytes(eth / ip / l4 / Raw(body))
        return bytes(eth / ip / UDP(sport=sport, dport=dport) / Raw(msg))

    records = []
    for i in range(N):
        raw = bytes(packet())
        orig = len(raw)
        r = rnd.random()
        if r < 0.15:
            raw = raw[: rnd.randrange(14, orig + 1)]  # snaplen: orig_len stays
        elif r < 0.25:
            raw = raw[: rnd.randrange(14, orig + 1)]
            orig = len(raw)  # a genuinely short packet
        elif r < 0.33:
            b = bytearray(raw)
            b[rnd.randrange(54 if len(b) > 54 else 0, len(b))] = rnd.randrange(256)
            raw = bytes(b)
        records.append((1700000000 + i, raw, orig))
    path = os.path.join(out_dir, f"dns_seed{seed}.pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for sec, raw, orig in records:
            f.write(struct.pack("<IIII", sec, 0, len(raw), orig) + raw)
    print("ok", len(records), path)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/generated"
    os.makedirs(out, exist_ok=True)
    generate(out, int(sys.argv[2]) if len(sys.argv) > 2 else 1)
