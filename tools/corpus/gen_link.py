#!/usr/bin/env python3
"""Link-layer field coverage captures: Ethernet II/802.3/LLC/SNAP, trailers, VLAN, ARP variants."""

import os
import struct
import sys

from scapy.all import ARP, IP, LLC, SNAP, UDP, Dot1AD, Dot1Q, Dot3, Ether, Raw, wrpcap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "synthetic")
os.makedirs(OUT, exist_ok=True)
M1, M2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
M3, M4 = "aa:bb:cc:00:00:03", "aa:bb:cc:00:00:04"
BC = "ff:ff:ff:ff:ff:ff"
A, B = "10.0.0.5", "10.0.0.1"


def udp():
    return IP(src=A, dst=B) / UDP(sport=1000, dport=2000) / Raw(b"x" * 8)


def raw_frame(dst, src, typ, payload):
    return Raw(
        bytes.fromhex(dst.replace(":", ""))
        + bytes.fromhex(src.replace(":", ""))
        + struct.pack(">H", typ)
        + payload
    )


pkts = [
    # addresses: unicast, multicast, broadcast, locally administered
    Ether(src=M1, dst=M2) / udp(),
    Ether(src=M1, dst="01:00:5e:00:00:fb") / udp(),
    Ether(src="02:00:00:00:00:09", dst=BC) / udp(),
    # padded short frame (trailer after the IP datagram)
    Ether(src=M1, dst=M2) / udp() / Raw(b"\x00" * 12),
    Ether(src=M1, dst=M2) / udp() / Raw(b"\xde\xad\xbe\xef"),
    # 802.3 with LLC, then LLC+SNAP
    Dot3(src=M1, dst=M2) / LLC(dsap=0x42, ssap=0x42, ctrl=3) / Raw(b"\x00" * 10),
    Dot3(src=M3, dst=M4) / LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0, code=0x0800) / udp(),
    Dot3(src=M1, dst=M2)
    / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
    / SNAP(OUI=0x00000C, code=0x2000)
    / Raw(b"cdp"),
    # type/length edge values on frames of various sizes
    raw_frame(M2, M1, 0x0000, b"\x00" * 46),
    raw_frame(M2, M1, 0x0000, b"\x00" * 1586),
    raw_frame(M2, M1, 1500, b"\x00" * 1500),
    raw_frame(M2, M1, 1501, b"\x00" * 100),
    raw_frame(M2, M1, 1535, b"\x00" * 100),
    raw_frame(M2, M1, 1536, b"\x00" * 100),
    Raw(bytes(1600)),
    # VLAN
    Ether(src=M1, dst=M2) / Dot1Q(vlan=100, prio=5, id=1) / udp(),
    Ether(src=M1, dst=M2) / Dot1Q(vlan=4095, prio=7, id=0) / Dot1Q(vlan=7, prio=0, id=0) / udp(),
    Ether(src=M1, dst=M2, type=0x88A8)
    / Dot1AD(vlan=200, prio=3, id=1)
    / Dot1Q(vlan=300, prio=1, id=0)
    / udp(),
    Ether(src=M1, dst=M2) / Dot1Q(vlan=10, prio=2) / ARP(op=1, hwsrc=M1, psrc=A, pdst=B),
    # ARP
    Ether(src=M1, dst=BC) / ARP(op=1, hwsrc=M1, psrc=A, pdst=B),
    Ether(src=M2, dst=M1) / ARP(op=2, hwsrc=M2, psrc=B, hwdst=M1, pdst=A),
    Ether(src=M1, dst=BC) / ARP(op=1, hwsrc=M1, psrc=A, hwdst="00:00:00:00:00:00", pdst=A),
    Ether(src=M1, dst=BC) / ARP(op=1, hwsrc=M1, psrc=A, hwdst=BC, pdst=A),
    Ether(src=M1, dst=BC) / ARP(op=2, hwsrc=M1, psrc=A, hwdst=BC, pdst=A),
    Ether(src=M1, dst=BC) / ARP(op=1, hwsrc=M1, psrc="0.0.0.0", pdst=B),
    Ether(src=M1, dst=M2) / ARP(op=3, hwsrc=M1, psrc=A, hwdst=M2, pdst=B),
    Ether(src=M1, dst=M2) / ARP(op=8, hwsrc=M1, psrc=A, hwdst=M2, pdst=B),
    Ether(src=M1, dst=M2) / ARP(op=9, hwsrc=M1, psrc=A, hwdst=M2, pdst=B),
    Ether(src=M1, dst=M2) / ARP(op=1, hwtype=6, hwlen=6, hwsrc=M1, psrc=A, hwdst=M2, pdst=B),
    Ether(src=M1, dst=M2) / ARP(op=1, ptype=0x86DD, plen=16, hwsrc=M1, psrc="::1", pdst="::2"),
    Ether(src=M1, dst=M2) / ARP(op=1, hwsrc=M1, psrc=A, hwdst=M2, pdst=B) / Raw(b"\x00" * 18),
    # ARP cut short inside the target addresses
    Ether(src=M1, dst=M2) / Raw(bytes(ARP(op=1, hwsrc=M1, psrc=A, hwdst=M2, pdst=B))[:20]),
]
pkts = [Ether(bytes(p)) for p in pkts]
for i, p in enumerate(pkts):
    p.time = 1700000000.0 + i * 0.01
wrpcap(os.path.join(OUT, "link_fields.pcap"), pkts)

# RARP frames (ethertype 0x8035) are dissected as ARP (#1452), whole, padded and cut. They have a
# capture of their own: other checks pin the counts of link_fields.pcap.
rarp = [
    Ether(src=M1, dst=BC, type=0x8035) / ARP(op=3, hwsrc=M1, psrc=A, hwdst=M1, pdst=B),
    Ether(src=M2, dst=M1, type=0x8035) / ARP(op=4, hwsrc=M2, psrc=B, hwdst=M1, pdst=A),
    Ether(src=M1, dst=BC, type=0x8035)
    / ARP(op=3, hwsrc=M1, psrc=A, hwdst=M1, pdst=B)
    / Raw(b"\x00" * 18),
    Ether(src=M1, dst=M2, type=0x8035)
    / Raw(bytes(ARP(op=3, hwsrc=M1, psrc=A, hwdst=M2, pdst=B))[:20]),
]
rarp = [Ether(bytes(p)) for p in rarp]
for i, p in enumerate(rarp):
    p.time = 1700000000.0 + i * 0.01
wrpcap(os.path.join(OUT, "link_rarp.pcap"), rarp)


# Trailer corpus: every payload kind followed by 0 to 24 extra bytes, so that the frame size
# crosses the 60 byte minimum and the 64 byte frame check sequence boundary. Raw bytes are
# built by hand so that the length fields stay exactly as written. The contents (zeros, a
# fill, zeros with a last non-zero byte) stay clear of trailer heuristics of other protocols.
def ip4(n):
    body = struct.pack(">HHHH", 1000, 2000, 8 + n, 0) + b"x" * n
    head = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, 17, 0, b"\n\0\0\5", b"\n\0\0\1"
    )
    return head + body


def ip6(n):
    body = struct.pack(">HHHH", 1000, 2000, 8 + n, 0) + b"x" * n
    return (
        struct.pack(
            ">IHBB16s16s",
            0x60000000,
            len(body),
            17,
            64,
            b"\x20\1" + bytes(13) + b"\1",
            b"\x20\1" + bytes(13) + b"\2",
        )
        + body
    )


def arp4():
    return struct.pack(
        ">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, bytes(6), bytes(4), bytes(6), b"\1\2\3\4"
    )


def tail(kind, size):
    if kind == 0:
        return bytes(size)
    if kind == 1:
        return b"\x07" * size
    return bytes(max(size - 1, 0)) + b"\x07"[: min(size, 1)]


def frame(kind, payload, tags=()):
    out = bytes.fromhex(M2.replace(":", "") + M1.replace(":", ""))
    for typ in tags:
        out += struct.pack(">HH", typ, 100)
    return out + struct.pack(">H", kind) + payload


SIZES = [*range(8), 10, 11, 14, 16, 24]
cases = []
for n in (0, 8, 14, 16, 20, 40):
    cases.append((0x0800, ip4(n), ()))
for n in (0, 8, 20):
    cases.append((0x86DD, ip6(n), ()))
cases.append((0x0806, arp4(), ()))
for n in (8, 16, 30):
    cases.append((0x0800, ip4(n), (0x8100,)))
cases.append((0x0800, ip4(8), (0x88A8,)))
cases.append((0x0800, ip4(8), (0x88A8, 0x8100)))
cases.append((0x0800, ip4(8), (0x8100, 0x8100)))
frames = []
for kind, payload, tags in cases:
    for size in SIZES:
        for content in (0, 1, 2):
            frames.append(frame(kind, payload + tail(content, size), tags))
# 802.3 length frames: LLC with a Spanning Tree DSAP, the length covering 3 + n bytes.
for n in (0, 4, 20, 40):
    for size in SIZES:
        for content in (0, 1):
            body = b"\x42\x42\x03" + bytes(n)
            out = bytes.fromhex(M2.replace(":", "") + M1.replace(":", ""))
            frames.append(out + struct.pack(">H", len(body)) + body + tail(content, size))
trailers = [Ether(f) for f in frames]
for i, p in enumerate(trailers):
    p.time = 1700000000.0 + i * 0.01
wrpcap(os.path.join(OUT, "link_trailers.pcap"), trailers)
