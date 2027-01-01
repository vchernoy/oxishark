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
    "icmp.checksum",
    "icmp.checksum.status",
    "icmpv6.checksum",
    "icmpv6.checksum.status",
    "udp.checksum",
    "udp.checksum.status",
]
FILTERS = [
    "icmp.checksum_bad",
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


SRC4, DST4 = "10.0.0.1", "10.0.0.2"
SRC6, DST6 = "2001:db8::1", "2001:db8::2"


def ones_complement(data):
    """The Internet checksum of `data`."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def with_checksum(proto, data, v6, at, wrong=False):
    """`data` with its checksum at byte `at`: the pseudo-header holds the protocol behind the
    authentication header and the length without it (RFC 4302); `wrong` adds one to it."""
    if v6:
        pseudo = bytes(IPv6(src=SRC6, dst=DST6))[8:40] + struct.pack(">I3xB", len(data), proto)
    else:
        src, dst = (bytes(map(int, a.split("."))) for a in (SRC4, DST4))
        pseudo = src + dst + struct.pack(">BBH", 0, proto, len(data))
    body = data[:at] + bytes(2) + data[at + 2 :]
    value = ones_complement(body if proto == 1 else pseudo + body)
    value = (value + wrong) & 0xFFFF
    return body[:at] + struct.pack(">H", value) + body[at + 2 :]


def payloads(v6):
    echo = bytes(ICMPv6EchoRequest(id=1, seq=2, data=b"ping")) if v6 else bytes(ICMP(id=1, seq=2))
    echo += b"" if v6 else b"ping"
    udp = bytes(UDP(sport=1000, dport=2000, len=12)) + b"abcd"
    tcp = bytes(TCP(sport=1000, dport=2000, flags="S"))
    return {
        58 if v6 else 1: echo,
        17: udp,
        6: tcp,
        99: b"unknown!",
        59: b"",
    }


def checksummed(v6):
    """Messages behind an authentication header with a right and a wrong checksum."""
    out = {}
    for proto, body in payloads(v6).items():
        at = {58: 2, 1: 2, 17: 6, 6: 16}.get(proto)
        if at is not None:
            out[proto] = with_checksum(proto, body, v6, at)
            out[-proto] = with_checksum(proto, body, v6, at, wrong=True)
    return out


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
    for proto, body in checksummed(v6).items():
        add(51, header(abs(proto), 4) + body)
        if proto in (58, 1, 17):
            add(51, header(abs(proto), 2) + body)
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
    # An error message quotes the packet with its authentication header (#1112).
    for length in (4, 2):
        quote_udp = header(17, length) + body
        if v6:
            quote = bytes(IPv6(src="2001:db8::2", dst="2001:db8::1", nh=51, plen=len(quote_udp)))
            error = bytes([1, 4, 0, 0, 0, 0, 0, 0])
            add(58, error + quote + quote_udp)
        else:
            quote = bytes(IP(src="10.0.0.2", dst="10.0.0.1", proto=51, len=20 + len(quote_udp)))
            error = bytes([3, 3, 0, 0, 0, 0, 0, 0])
            add(1, error + quote + quote_udp)
    return out


if __name__ == "__main__":
    for label, v6 in (("AH over IPv4", False), ("AH over IPv6", True)):
        icmp.check(label, frames(v6), v6, FIELDS, filters=FILTERS)
