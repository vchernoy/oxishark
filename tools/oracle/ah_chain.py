"""Compare what an IP authentication header (RFC 4302) protects, cut at every length (#1061).

Each frame is sent whole, cut by the snapshot length at every byte and cut on the wire (the IP
length shrinks with it), like `icmp.py`; tshark and oxishark must print the same `-T fields`
row for every one of them and select the same frames with a few display filters. The headers
come in several lengths (the announced size decides where the next protocol starts), one after
the other, and in front of ICMP, ICMPv6, UDP, TCP, an unknown protocol and no payload at all.
"""

import struct
import sys
from pathlib import Path

import icmp
from scapy.all import ICMP, IP, TCP, UDP, Ether, ICMPv6EchoRequest, IPv6, Raw

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/corpus"))

M1, M2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
FIELDS = [
    "ip.proto",
    "ipv6.nxt",
    "ah.next_header",
    "ah.length",
    "ah.reserved",
    "ah.spi",
    "ah.sequence",
    "ah.icv",
    "icmp.type",
    "icmpv6.type",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "tcp.srcport",
    "tcp.flags",
]
FILTERS = [
    "ah",
    "ah.icv",
    "ah.reserved",
    "icmp",
    "icmpv6",
    "udp",
    "tcp",
    "_ws.malformed",
    "_ws.short",
]


def header(proto, length=4, spi=7):
    """An authentication header of `(length + 2) * 4` bytes (at least the fixed twelve)."""
    size = max((length + 2) * 4, 12)
    return (bytes([proto, length, 0, 0]) + struct.pack(">II", spi, 9)).ljust(size, b"\xab")


def payloads(v6):
    echo = bytes(ICMPv6EchoRequest(id=1, seq=2, data=b"ping")) if v6 else bytes(ICMP(id=1, seq=2))
    return {
        58 if v6 else 1: echo + (b"" if v6 else b"ping"),
        17: bytes(UDP(sport=1000, dport=2000, len=12)) + b"abcd",
        6: bytes(TCP(sport=1000, dport=2000, flags="S")),
        99: b"unknown!",
        59: b"",
    }


def frames(v6):
    out = []

    def add(proto, data):
        if v6:
            ip = IPv6(src="2001:db8::1", dst="2001:db8::2", nh=proto, plen=len(data))
            out.append(bytes(Ether(src=M1, dst=M2, type=0x86DD) / ip / Raw(data)))
        else:
            ip = IP(src="10.0.0.1", dst="10.0.0.2", proto=proto)
            out.append(bytes(Ether(src=M1, dst=M2) / ip / Raw(data)))

    for proto, body in payloads(v6).items():
        for length in (4, 2, 7, 1):
            add(51, header(proto, length) + body)
    body = payloads(v6)[17]
    add(51, header(51) + header(17, 2) + body)
    add(51, header(51, 1) + header(51, 3) + header(99) + b"x")
    for length in (3, 255):
        add(51, header(17, length) + body)
    if v6:
        opts = bytes([17, 0, 1, 4, 0, 0, 0, 0])
        routing = bytes([17, 0, 0, 0, 0, 0, 0, 0])
        add(51, header(60) + opts + body)
        add(51, header(0) + opts + body)
        add(51, header(43) + routing + body)
        add(51, header(51, 1) + header(60, 2) + opts + body)
    return out


if __name__ == "__main__":
    for label, v6 in (("AH over IPv4", False), ("AH over IPv6", True)):
        icmp.check(label, frames(v6), v6, FIELDS, filters=FILTERS)
