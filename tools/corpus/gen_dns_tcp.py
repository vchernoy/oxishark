#!/usr/bin/env python3
"""Deterministic DNS over TCP captures for flagged segments (issue #245): a message that is
unfinished when a retransmission of its first bytes arrives, retransmissions that stop at, or run
past, the end of the message, and retransmissions cut short by the snapshot length.
Usage: gen_dns_tcp.py [outfile]   (default corpus/synthetic/dns_tcp_retrans.pcap)
"""

import os
import struct
import sys

from scapy.all import IP, TCP, Ether, Raw

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HEADERS = 54  # Ethernet, IPv4 and TCP without options


def message(size):
    body = struct.pack(">HHHHHH", 0x1234, 0x8183, 1, 0, 0, 0)
    body += b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"
    body += bytes(size - len(body))
    return struct.pack(">H", len(body)) + body


def segment(seq, data, port):
    ip = IP(src="10.0.0.1", dst="10.0.0.2")
    return Ether() / ip / TCP(sport=port, dport=53, seq=seq, flags="PA") / Raw(data)


def build():
    """Returns (packet, captured length or None) pairs."""
    out = []
    port = 41000
    whole = message(132)
    # A retransmission of the start of an unfinished message that ends with it or runs past it.
    for first in (2, 3, 62, 133):
        for extra in (0, 1, 2, 10):
            port += 1
            out.append((segment(1, whole[:first], port), None))
            out.append((segment(1, whole + bytes(range(extra)), port), None))
    # The message completed by the next segment, which may run past its end.
    for extra in (0, 1, 10):
        port += 1
        out.append((segment(1, whole[:62], port), None))
        out.append((segment(63, whole[62:] + bytes(range(extra)), port), None))
    # A retransmission of a whole message, cut after 14, 10, 3, 2 and 1 payload bytes.
    short = message(60)
    for cut in (None, 14, 10, 3, 2, 1):
        port += 1
        out.append((segment(1, short, port), None))
        out.append((segment(1, short, port), None if cut is None else HEADERS + cut))
    # A cut first segment, and a cut retransmission of a held start.
    port += 1
    out.append((segment(1, short, port), HEADERS + 14))
    port += 1
    out.append((segment(1, short[:20], port), None))
    out.append((segment(1, short, port), HEADERS + 14))
    return out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else f"{ROOT}/corpus/synthetic/dns_tcp_retrans.pcap"
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, (packet, cap) in enumerate(build()):
            raw = bytes(packet)
            keep = len(raw) if cap is None else cap
            f.write(struct.pack("<IIII", 1700000000 + i, 0, keep, len(raw)) + raw[:keep])


if __name__ == "__main__":
    main()
