#!/usr/bin/env python3
"""Seeded captures of ICMP/ICMPv6 error messages that quote another packet.

tshark dissects the quoted packet (IPv4/IPv6 plus TCP/UDP/ICMP) and fields repeat: `ip.version`
becomes `4|4`. The random set in `gen_random.py` hits this only by accident (random payload), so
here the quoted packet is usually well formed and then cut at a random length, which is how real
routers quote and how tshark's per-field truncation rules get exercised.
Usage: gen_nested.py <outdir> <seed>
"""

import os
import random
import struct
import sys

from scapy.all import (
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    ICMPv6DestUnreach,
    ICMPv6EchoRequest,
    ICMPv6PacketTooBig,
    ICMPv6ParamProblem,
    ICMPv6TimeExceeded,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrHopByHop,
    Raw,
)

N = 1200
# Types 13 and 14: Scapy would fill in the time of day, and the file would differ on every run.
ICMP_TIMES = {"ts_ori": 36_000_000, "ts_rx": 36_000_020, "ts_tx": 36_000_021}


def generate(out_dir, seed):
    rnd = random.Random(f"nested{seed}")

    def rb(n):
        return bytes(rnd.randrange(256) for _ in range(n))

    def ip4():
        return ".".join(str(rnd.randrange(256)) for _ in range(4))

    def ip6():
        return ":".join(f"{rnd.choice([0, 0, rnd.randrange(65536)]):x}" for _ in range(8))

    def inner_l4(v6):
        k = rnd.choice(["tcp", "tcp", "udp", "icmp"])
        if k == "tcp":
            return TCP(
                sport=rnd.randrange(65536),
                dport=rnd.randrange(65536),
                seq=rnd.randrange(2**32),
                ack=rnd.randrange(2**32),
                flags=rnd.randrange(0x200),
                window=rnd.randrange(65536),
                options=[("MSS", 1460), ("NOP", None), ("WScale", 7)] if rnd.random() < 0.3 else [],
            ) / Raw(rb(rnd.choice([0, 0, 4, 30])))
        if k == "udp":
            return UDP(sport=rnd.randrange(65536), dport=rnd.randrange(65536)) / Raw(
                rb(rnd.choice([0, 8, 40]))
            )
        if v6:
            return ICMPv6EchoRequest(id=rnd.randrange(65536), seq=rnd.randrange(65536))
        if rnd.random() < 0.3:  # an ICMP error quoted inside an ICMP error
            return ICMP(type=3, code=rnd.randrange(4)) / Raw(rb(rnd.choice([0, 8, 28])))
        return ICMP(type=8, code=0, id=rnd.randrange(65536), seq=rnd.randrange(65536)) / Raw(
            rb(rnd.choice([0, 8, 32]))
        )

    def inner_packet():
        r = rnd.random()
        if r < 0.08:
            return rb(rnd.randrange(0, 70))
        if r < 0.45:
            ip = IPv6(src=ip6(), dst=ip6(), hlim=rnd.randrange(256), tc=rnd.randrange(256))
            for _ in range(rnd.choice([0, 0, 0, 1, 2])):
                ip = ip / rnd.choice([IPv6ExtHdrHopByHop, IPv6ExtHdrDestOpt])()
            raw = bytes(ip / inner_l4(True))
        else:
            ip = IP(
                src=ip4(),
                dst=ip4(),
                ttl=rnd.randrange(256),
                id=rnd.randrange(65536),
                flags=rnd.choice([0, "DF", "MF"]),
                frag=rnd.choice([0, 0, 0, 5]),
            )
            raw = bytes(ip / inner_l4(False))
        if rnd.random() < 0.1:  # one damaged byte
            b = bytearray(raw)
            b[rnd.randrange(len(b))] = rnd.randrange(256)
            raw = bytes(b)
        cut = rnd.choice([None, None, rnd.randrange(0, len(raw) + 1), rnd.randrange(0, 48)])
        return raw if cut is None else raw[:cut]

    def packet():
        eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        quoted = Raw(inner_packet())
        if rnd.random() < 0.55:
            typ = rnd.choice([3, 3, 4, 5, 11, 12, 12, 0, 8, 9, 13, 31, 40])
            return (
                eth
                / IP(src=ip4(), dst=ip4(), ttl=rnd.randrange(1, 256), id=rnd.randrange(65536))
                / (ICMP(type=typ, code=rnd.randrange(4), **ICMP_TIMES) / quoted)
            )
        msg = rnd.choice(
            [
                ICMPv6DestUnreach(code=rnd.randrange(7)),
                ICMPv6PacketTooBig(mtu=rnd.randrange(1280, 9000)),
                ICMPv6TimeExceeded(code=rnd.randrange(2)),
                ICMPv6ParamProblem(code=rnd.randrange(3), ptr=rnd.randrange(60)),
            ]
        )
        return eth / IPv6(src=ip6(), dst=ip6(), hlim=rnd.randrange(256)) / (msg / quoted)

    records = []
    for i in range(N):
        raw = bytes(packet())
        orig = len(raw)
        if rnd.random() < 0.1:  # snaplen-style capture: shorter than the wire length
            raw = raw[: rnd.randrange(14, orig + 1)]
        records.append((1700000000 + i, raw, orig))
    path = os.path.join(out_dir, f"nested_seed{seed}.pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for sec, raw, orig in records:
            f.write(struct.pack("<IIII", sec, 0, len(raw), orig) + raw)
    print("ok", len(records), path)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/generated"
    os.makedirs(out, exist_ok=True)
    generate(out, int(sys.argv[2]) if len(sys.argv) > 2 else 1)
