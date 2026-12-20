#!/usr/bin/env python3
"""TCP captures whose timestamps go backwards (issue #125): a segment stamped before the previous
segment, and a retransmission stamped before the duplicate ACKs that precede it.
Usage: gen_backts.py <outdir>
"""

import os
import sys

from scapy.all import IP, TCP, Ether, Raw, wrpcap

C, S, CP, SP, IC, IS = "10.0.0.1", "10.0.0.2", 40000, 80, 1000, 5000


def pkt(t, d, flags, seq, ack, n=0):
    a, b, sp, dp = (C, S, CP, SP) if d == "c" else (S, C, SP, CP)
    m1, m2 = ("02:00:00:00:00:01", "02:00:00:00:00:02")
    if d != "c":
        m1, m2 = m2, m1
    p = (
        Ether(src=m1, dst=m2)
        / IP(src=a, dst=b, id=1)
        / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=65535)
    )
    if n:
        p = p / Raw(b"A" * n)
    p.time = t
    return p


def handshake(t):
    return [
        pkt(t, "c", "S", IC, 0),
        pkt(t + 0.0001, "s", "SA", IS, IC + 1),
        pkt(t + 0.0002, "c", "A", IC + 1, IS + 1),
    ]


def generate(out_dir):
    c1, t = IC + 1, 1700000000.0
    # (a) seq 201 (100 B) at +100 ms, then seq 101 (100 B) at +90 ms
    p = handshake(t) + [
        pkt(t + 0.100, "c", "PA", c1 + 100, IS + 1, 100),
        pkt(t + 0.090, "c", "PA", c1, IS + 1, 100),
    ]
    wrpcap(os.path.join(out_dir, "tcp_back_ooo.pcap"), p)
    # (b) four ACKs of the first segment, then a retransmission of the second stamped before them
    p = handshake(t) + [
        pkt(t + 0.010, "c", "PA", c1, IS + 1, 100),
        pkt(t + 0.011, "c", "PA", c1 + 100, IS + 1, 100),
    ]
    p += [pkt(t + x, "s", "A", IS + 1, c1 + 100) for x in (0.020, 0.021, 0.022, 0.023)]
    p += [pkt(t + 0.015, "c", "PA", c1 + 100, IS + 1, 100)]
    wrpcap(os.path.join(out_dir, "tcp_back_fast.pcap"), p)
    # (c) control: the same retransmission stamped after the ACKs
    p = p[:-1] + [pkt(t + 0.030, "c", "PA", c1 + 100, IS + 1, 100)]
    wrpcap(os.path.join(out_dir, "tcp_back_fast_fwd.pcap"), p)


if __name__ == "__main__":
    generate(sys.argv[1])
