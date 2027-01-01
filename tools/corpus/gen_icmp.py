#!/usr/bin/env python3
"""ICMP and ICMPv6 message types with complete, well-formed headers (`icmp_types.pcap`).

Usage: gen_icmp.py [out_dir]  (default corpus/synthetic). Deterministic: fixed addresses,
identifiers, payloads and timestamps. A few frames carry a deliberately wrong checksum.
"""

import ipaddress
import itertools
import os
import struct
import sys
from pathlib import Path

from gen_rawip import pcap_bytes
from scapy.all import (
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    IPv6,
    Raw,
    fragment,
)

ROOT = Path(__file__).resolve().parents[2]
M1, M2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
A, B, G = "192.0.2.1", "192.0.2.2", "192.0.2.254"


def ping_payload(seconds, micros):
    """The payload of Linux ping: a timestamp, then an incrementing pattern."""
    return struct.pack("<II", seconds, micros) + bytes(range(0x10, 0x10 + 48))


def quoted_udp():
    return bytes(IP(src=B, dst=A, id=7, ttl=64) / UDP(sport=33434, dport=53) / Raw(b"hello"))


def quoted_tcp():
    return bytes(IP(src=B, dst=A, id=9, ttl=1) / TCP(sport=40000, dport=80, seq=1000, flags="S"))


def quoted_first_fragment(proto, cut):
    """An IPv4 first fragment (MF set) of `proto`, `cut` bytes short of its length."""
    payload = {
        17: bytes(UDP(sport=33434, dport=53, len=13)) + b"hello",
        6: bytes(TCP(sport=40000, dport=80, flags="S")) + b"abcd",
        1: bytes(ICMP(type=8, id=1, seq=1)) + b"abcd",
    }[proto]
    packet = bytes(IP(src=B, dst=A, id=7, ttl=64, proto=proto, flags="MF") / Raw(payload))
    return packet[: len(packet) - cut]


def quoted_tunnel(proto, cut):
    """A first fragment (MF set) that carries a tunnelled IP packet: IP in IP or IPv6 in IPv4."""
    if proto == 4:
        inner = IP(src="198.51.100.1", dst="198.51.100.2", id=3) / UDP(sport=1111, dport=2222)
    else:
        inner = IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=1111, dport=2222)
    packet = bytes(IP(src=B, dst=A, id=7, ttl=64, proto=proto, flags="MF") / inner / Raw(b"hello"))
    return packet[: len(packet) - cut]


def csum(data):
    """The Internet checksum of `data`."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def extension(objects, good=True):
    """An RFC 4884 extension structure; `objects` is a list of (class, ctype, data)."""
    body = b"".join(struct.pack(">HBB", 4 + len(d), c, t) + d for c, t, d in objects)
    head = struct.pack(">BBH", 0x20, 0, 0)
    sum_ = csum(head + body) if good else 0x1234
    return struct.pack(">BBH", 0x20, 0, sum_) + body


def with_extension(kind, code, ext, quote=None):
    """An error whose original datagram is padded to 128 bytes, followed by `ext`."""
    quote = (quote or quoted_udp()).ljust(128, b"\0")
    body = struct.pack(">BBHBBH", kind, code, 0, 0, len(quote) // 4, 0) + quote + ext
    return Raw(body[:2] + struct.pack(">H", csum(body)) + body[4:])


def length_errors(v6=False):
    """Errors whose length of the original datagram (RFC 4884) ends before, at and behind the end
    of the message (#1242), on both sides of the 128 bytes that decide whether there is an
    extension. For `tools/oracle/icmp.py`, in no capture of the corpus. Yields the frame and how
    many bytes of it hold the headers and the quoted packet."""
    if v6:
        head = {"src": "2001:db8:5::2", "dst": "2001:db8:5::1", "hlim": 7}
        for size in (60, 100, 228):
            units = {0, 7, 8, size // 8, size // 8 + 1, 127, 128, 200, 225, 226, 255}
            quote = bytes(IPv6(**head) / UDP(sport=40000, dport=33434) / Raw(b"hello"))
            for kind in (1, 2, 3, 4):
                for n in sorted(units):
                    body = bytes([n, 1, 2, 3]) + quote.ljust(size, b"\x5a")
                    yield v6_message(kind, body), 14 + 40 + 8 + len(quote)
        return
    datagram = IP(src=B, dst=A, id=7, ttl=1) / UDP(sport=40000, dport=33434)
    segment = IP(src=B, dst=A, id=8, ttl=1) / TCP(sport=40000, dport=80, seq=1000, flags="PA")
    quotes = [bytes(datagram / Raw(b"\x5a" * n)) for n in (4, 100, 101)]
    quotes.append(bytes(segment / Raw(b"GET / HTTP/1.1\r\n\r\n")))
    quotes.append(quoted_first_fragment(17, 0))
    # A first fragment of DNS over TCP: messages of length zero.
    fragment53 = IP(src=B, dst=A, id=9, ttl=1, flags="MF") / TCP(sport=40001, dport=53, flags="PA")
    quotes.append(bytes(fragment53 / Raw(bytes(7))))
    for quote in quotes:
        for size in (128, 129, 140, 200):
            words = {0, 1, 31, 32, size // 4, size // 4 + 1, 255}
            for kind in (3, 4, 5, 8, 11, 12):
                for n in sorted(words):
                    body = bytes([kind, 0, 0, 0, 0, n, 0, 0]) + quote.ljust(size, b"\x5a")
                    message = Raw(body[:2] + struct.pack(">H", csum(body)) + body[4:])
                    yield frame(M2, M1, message), 14 + 20 + 8 + len(quote)


def short_lengths():
    """Errors whose length of the original datagram (RFC 4884) ends inside the quoted packet, around
    the total length that this packet states (#1274). For `tools/oracle/icmp.py`, in no capture of
    the corpus."""

    def ipv4(protocol, body, options=b"", total=None):
        size = 20 + len(options) + len(body) if total is None else total
        head = struct.pack(">BBHHHBBH", 0x45 + len(options) // 4, 0, size, 1, 0, 64, protocol, 0)
        return head + bytes([10, 0, 0, 2, 10, 0, 0, 1]) + options + body

    def ipv6(protocol, body, flow=0):
        ends = bytes(15) + b"\1" + bytes(15) + b"\2"
        return struct.pack(">IHBB", (6 << 28) + flow, len(body), protocol, 64) + ends + body

    udp = struct.pack(">HHHH", 40000, 33434, 12, 0) + b"abcd"
    tcp = struct.pack(">HHIIBBHHH", 40000, 80, 1, 7, 0x50, 2, 100, 0x1234, 0) + b"abcd"
    echo = struct.pack(">BBHHH", 8, 0, 0, 1, 1) + b"abcd"
    quotes = [ipv4(17, udp), ipv4(17, udp, b"\1" * 4), ipv4(6, tcp), ipv4(6, tcp, b"\1" * 20)]
    quotes += [ipv4(1, echo), ipv4(132, struct.pack(">HHII", 1, 2, 3, 4))]
    quotes += [ipv4(6, tcp, total=n) for n in (0, 23, 24, 25, 28, 29, 1000)]
    # (IPv6 has the end of the flow label where the total length is)
    quotes += [ipv6(17, udp), *(ipv6(6, tcp, flow) for flow in (0, 4, 5, 12, 13, 44, 45))]
    quotes += [ipv4(1, struct.pack(">BBHBBH", 3, 1, 0, 0, n, 0) + ipv4(17, udp)) for n in (0, 1)]
    quotes.append(ipv4(1, struct.pack(">BBHI", 5, 1, 0, 0) + ipv4(17, udp)))
    for quote in quotes:
        for kind in (3, 4, 5, 11, 12):
            for words in range(1, 13):
                body = struct.pack(">BBHBBH", kind, 0, 0, 0, words, 0) + quote
                yield frame(M2, M1, Raw(body))


def extension_errors():
    """Errors with an extension structure whose objects end inside, at and behind their fields
    (#1387). For `tools/oracle/icmp.py`, which cuts them at every byte, in no capture of the corpus.
    Yields the frame and how many bytes of it come before the structure."""

    def item(kind, ctype, data, size=None):
        return struct.pack(">HBB", 4 + (len(data) if size is None else size), kind, ctype) + data

    index, mtu, last = struct.pack(">I", 0x13B), struct.pack(">I", 1500), item(3, 2, b"\0\0\0\t")
    ipv4 = struct.pack(">HH", 1, 0) + bytes([10, 0, 0, 9])
    ipv6 = struct.pack(">HH", 2, 0) + bytes([0x20, 1]) + bytes(13) + b"\7"
    other, name = struct.pack(">HH", 3, 0) + b"abcdefgh", b"\x08eth0\0\0\0"
    label = struct.pack(">I", (0x12345 << 12) | (5 << 9) | (1 << 8) | 1)
    bodies = [b"", last, item(1, 1, b""), item(1, 1, label * 2) + last, item(1, 1, label + b"abc")]
    bodies += [item(1, 2, b"ab") + last, item(4, 1, b"abcd"), item(0, 0, b"") + last]
    bodies += [struct.pack(">HBB", n, 1, 1) + label for n in (0, 3, 9, 12)]
    # Interface information (RFC 5837) with every set of fields, ...
    for flags in range(16):
        fields = [(8, index), (4, ipv4), (2, name), (1, mtu)]
        bodies.append(item(2, flags, b"".join(data for bit, data in fields if flags & bit)) + last)
    # ... with an object that ends before its fields do, ...
    whole = [(15, index + ipv4 + name + mtu), (7, ipv6 + name + mtu), (7, other + name + mtu)]
    whole += [(3, name + mtu), (5, ipv4 + mtu)]
    for flags, data in whole:
        bodies += [item(2, flags, data, size) for size in range(len(data) + 3)]
    bodies += [item(2, 4, ipv4[:size], n) for size in (0, 1, 2, 4) for n in (4, 5, 8)]
    # ... and with a name whose length does not fit.
    for length in (0, 1, 2, 7, 8, 9, 12, 200):
        for size in (1, 2, 8, 9):
            field = (bytes([length]) + b"abc\0defgh")[:size]
            bodies += [item(2, 2, field), item(2, 2, field) + last, item(2, 3, field) + mtu]
            bodies.append(item(2, 2, field, size + 2))
    # Interface identification: a name, an index, addresses.
    for data in (b"", b"eth0", b"eth0\0\0\0\0", b"\0abc", b"a\xc3\xa9\xff"):
        bodies += [item(3, 1, data), item(3, 1, data) + last, item(3, 1, data, len(data) + 1)]
    bodies += [item(3, 2, index[:n]) + tail for n in (0, 2, 4) for tail in (b"", last)]
    for family, width in ((1, 4), (2, 16), (3, 6), (0, 4)):
        for length in (0, width, width + 1, 2 * width, 255):
            for size in (0, width - 1, width, 2 * width):
                head = struct.pack(">HBB", family, length, 0)
                data = item(3, 3, head + bytes(range(1, size + 1)))
                bodies += [data, data + last]
    bodies += [item(3, ctype, b"abcd") + last for ctype in (0, 4)]
    for body in bodies:
        # (the objects of a structure with a checksum of zero are read before its end is captured)
        yield frame(M2, M1, with_extension(3, 1, b"\x20\0\0\0" + body)), 14 + 20 + 8 + 128
    for first in (0x10, 0x20, 0x30):
        for sum_ in (0, 1, None):
            body = struct.pack(">BBH", first, 0, sum_ or 0) + item(1, 1, label) + last
            if sum_ is None:
                body = body[:2] + struct.pack(">H", csum(body)) + body[4:]
            for kind in (3, 11, 12):
                yield frame(M2, M1, with_extension(kind, 1, body)), 14 + 20 + 8 + 128
    # Behind other quoted packets, of which the protocol hierarchy shows more, less or nothing.
    head = {"src": B, "dst": A, "ttl": 1}
    segment = IP(**head) / TCP(sport=40000, dport=80, flags="PA") / Raw(b"GET / HTTP/1.1\r\n\r\n")
    quotes = [segment, IP(**head) / UDP(sport=40000, dport=33434) / Raw(b"hello")]
    quotes += [IP(**head) / ICMP(id=1, seq=2) / Raw(b"abcd"), IP(**head, proto=253) / Raw(b"abcd")]
    quotes += [quoted_first_fragment(17, 0), IP(**head) / TCP(sport=40000, dport=80, flags="S")]
    body = b"\x20\0\0\0" + item(1, 1, label) + item(2, 6, ipv6 + name) + item(3, 1, b"a", 4)
    for quote in quotes:
        yield frame(M2, M1, with_extension(11, 0, body, bytes(quote))), 14 + 20 + 8 + 128


def type_messages():
    """A message of every type but the extended echo (42 and 43, RFC 8335), and router
    advertisements with lists of addresses (#1389). For `tools/oracle/icmp.py`, which cuts them at
    every length, in no capture of the corpus."""
    for kind in range(256):
        if kind not in (9, 42, 43):
            yield bytes([kind, 0, 0, 0]) + b"\x11" * 20
    for count in (0, 1, 2, 3, 255):
        for size in range(4):
            entries = bytes(range(1, 8 * min(count, 3) + 1))
            yield bytes([9, 0, 0, 0, count, size, 7, 8]) + entries


def nested_errors(v6=False):
    """Errors that quote errors, two and three deep, ICMP and ICMPv6 mixed (#1273). The outermost
    is ICMPv6 with `v6`, the innermost quotes a DNS query."""
    query = struct.pack(">HHHHHH", 1, 256, 1, 0, 0, 0) + b"\1a\0\0\1\0\1"
    udp = struct.pack(">HHHH", 1000, 53, 8 + len(query), 0) + query

    def packet(version, protocol, body):
        if version == 6:
            ends = bytes(15) + b"\1" + bytes(15) + b"\2"
            return struct.pack(">IHBB", 6 << 28, len(body), protocol, 64) + ends + body
        header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, protocol, 0)
        return header + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + body

    out = []
    for depth in (2, 3):
        for versions in itertools.product((4, 6), repeat=depth - 1):
            data = packet(versions[-1], 17, udp)
            for version in (*reversed(versions), 6 if v6 else 4):
                kind, protocol = (1, 58) if version == 6 else (3, 1)
                data = packet(version, protocol, bytes([kind]) + bytes(7) + data)
            out.append(bytes(12) + (b"\x86\xdd" if v6 else b"\x08\0") + data)
    return out


def frame(src, dst, icmp, ttl=64, ip_id=1):
    return bytes(
        Ether(src=src, dst=dst)
        / IP(src=A if src == M1 else B, dst=B if src == M1 else A, id=ip_id, ttl=ttl, proto=1)
        / icmp
    )


def v4():
    out = []
    n = [0]

    def add(src, icmp, **kw):
        n[0] += 1
        dst = M2 if src == M1 else M1
        out.append(frame(src, dst, icmp, ip_id=n[0], **kw))

    # Echo exchanges: the second request has no reply, the third reply is a duplicate.
    for seq, (a, b) in enumerate([(1, 100), (2, 200), (3, 300)], 1):
        add(M1, ICMP(type=8, id=0x1234, seq=seq) / Raw(ping_payload(1700000000 + a, b)))
        if seq != 2:
            add(M2, ICMP(type=0, id=0x1234, seq=seq) / Raw(ping_payload(1700000000 + a, b)))
    add(M2, ICMP(type=0, id=0x1234, seq=3) / Raw(ping_payload(1700000003, 300)))
    add(M1, ICMP(type=8, id=0x0102, seq=0x0304) / Raw(b"plain data"))
    add(M2, ICMP(type=0, id=0x0102, seq=0x0304) / Raw(b"plain data"))
    add(M1, ICMP(type=8, id=1, seq=1))
    add(M1, ICMP(type=8, id=2, seq=2, chksum=0xBEEF) / Raw(b"bad checksum"))
    # Destination unreachable: every code, the quote is a UDP datagram.
    for code in range(16):
        extra = {"nexthopmtu": 1400} if code == 4 else {}
        add(M2, ICMP(type=3, code=code, **extra) / Raw(quoted_udp()))
    add(M2, ICMP(type=3, code=1) / Raw(quoted_tcp()))
    add(M2, ICMP(type=11, code=0) / Raw(quoted_tcp()))
    add(M2, ICMP(type=11, code=1) / Raw(quoted_udp()))
    add(M2, ICMP(type=4, code=0) / Raw(quoted_udp()))
    for code in range(4):
        add(M2, ICMP(type=5, code=code, gw=G) / Raw(quoted_udp()[:28]))
    add(M2, ICMP(type=12, code=0, ptr=1) / Raw(quoted_udp()))
    add(M2, ICMP(type=12, code=1, ptr=20) / Raw(quoted_udp()))
    add(M2, ICMP(type=12, code=2, ptr=0) / Raw(quoted_udp()))
    # Timestamp and address mask.
    add(M1, ICMP(type=13, id=5, seq=6, ts_ori=1000, ts_rx=0, ts_tx=0))
    add(M2, ICMP(type=14, id=5, seq=6, ts_ori=1000, ts_rx=1100, ts_tx=1200))
    add(M1, ICMP(type=17, id=7, seq=8, addr_mask="0.0.0.0"))
    add(M2, ICMP(type=18, id=7, seq=8, addr_mask="255.255.255.0"))
    # Router discovery: two entries, then a solicitation.
    entries = b""
    for addr, pref in ((G, 0), ("192.0.2.253", -1)):
        entries += bytes(map(int, addr.split("."))) + struct.pack(">i", pref)
    add(M2, ICMP(type=9, code=0, unused=(2 << 24) | (2 << 16) | 1800) / Raw(entries))
    add(M1, ICMP(type=10, code=0))
    # RFC 4884 extensions: an MPLS label stack, interface information and a bad checksum.
    mpls = struct.pack(">I", (0x12345 << 12) | (5 << 9) | (1 << 8) | 1) + struct.pack(
        ">I", (0x00010 << 12) | (0 << 9) | 0x40
    )
    add(M2, with_extension(11, 0, extension([(1, 1, mpls)])))
    ifidx, mtu = struct.pack(">I", 7), struct.pack(">I", 1500)
    ip4 = struct.pack(">HH4s", 1, 0, bytes([10, 1, 2, 3]))
    ip6 = struct.pack(">HH16s", 2, 0, bytes(range(1, 17)))

    def name(text):
        size = (1 + len(text) + 3) // 4 * 4
        return bytes([size]) + text.ljust(size - 1, b"\0")

    ifinfo = [
        (2, 0x0F, ifidx + ip4 + name(b"eth0") + mtu),
        (2, 0x44, ip6),
        (2, 0x82, name(b"lo")),
        (2, 0xC9, ifidx + mtu),
        (3, 1, b"eth0"),
        (3, 2, ifidx),
        (3, 3, struct.pack(">HBB4s", 1, 4, 0, bytes([198, 51, 100, 1]))),
        (3, 3, struct.pack(">HBB16s", 2, 16, 0, bytes(range(16)))),
        (4, 1, b"opaque"),
    ]
    add(M2, with_extension(3, 1, extension(ifinfo)))
    add(M2, with_extension(3, 1, extension(ifinfo, good=False)))
    add(M2, with_extension(12, 0, extension([(1, 1, mpls)])))
    # Quoted copies of a first fragment (MF set, offset 0, #888 and #693): tshark shows plain data
    # when the whole fragment is quoted and the transport header once the quote is cut.
    for proto, cut in ((17, 0), (17, 4), (17, 20), (6, 0), (6, 4), (1, 0), (1, 4)):
        add(M2, ICMP(type=3, code=3) / Raw(quoted_first_fragment(proto, cut)))
    # The same for a tunnelled quote (IP in IP, IPv6 in IPv4): the layers inside go as well.
    for proto, cut in ((4, 0), (4, 4), (41, 0), (41, 4)):
        add(M2, ICMP(type=3, code=3) / Raw(quoted_tunnel(proto, cut)))
    # An ICMP error that quotes a whole first fragment and is itself split in two fragments.
    error = (
        IP(src=G, dst=A, id=900, ttl=64, proto=1)
        / ICMP(type=3, code=3)
        / Raw(quoted_first_fragment(17, 0))
    )
    for piece in fragment(error, fragsize=40):
        out.append(bytes(Ether(src=M2, dst=M1) / piece))
    # An unassigned type, with data after the header word.
    add(M1, ICMP(type=200, code=7) / Raw(b"\x01\x02\x03\x04rest"))
    return out


def v6_message(kind, body, src="fe80::1", dst="ff02::1", code=0):
    """An ICMPv6 message with a valid checksum, inside an Ethernet and IPv6 header."""
    msg = bytes([kind, code, 0, 0]) + body
    pseudo = addr(src) + addr(dst) + struct.pack(">I", len(msg)) + b"\0\0\0\x3a"
    msg = msg[:2] + struct.pack(">H", csum(pseudo + msg)) + msg[4:]
    return bytes(
        Ether(src=M1, dst=M2, type=0x86DD)
        / IPv6(src=src, dst=dst, hlim=255, nh=58, plen=len(msg))
        / Raw(msg)
    )


def option(kind, body):
    """A neighbor discovery option: type, length in units of 8 bytes, then the body padded."""
    body = body + bytes(-(len(body) + 2) % 8)
    return bytes([kind, (len(body) + 2) // 8]) + body


def addr(text):
    return ipaddress.ip_address(text).packed


def neighbor_discovery():
    """Neighbor and router discovery messages (RFC 4861) with the common options."""
    lla = bytes.fromhex("020000000001")
    target = addr("2001:db8::1")
    prefix = option(
        3,
        bytes([64, 0xC0]) + struct.pack(">II", 2592000, 604800) + bytes(4) + addr("2001:db8:1::"),
    )
    return [
        v6_message(135, bytes(4) + target + option(1, lla)),
        v6_message(135, bytes(4) + target),
        v6_message(136, struct.pack(">I", 0xE0000000) + target + option(2, lla), dst="fe80::2"),
        v6_message(136, struct.pack(">I", 0x20000000) + target),
        v6_message(133, bytes(4) + option(1, lla)),
        v6_message(133, bytes(4)),
        v6_message(
            134,
            bytes([64, 0x88])
            + struct.pack(">HII", 1800, 30000, 1000)
            + option(1, lla)
            + option(5, bytes(2) + struct.pack(">I", 1500))
            + prefix
            + option(24, bytes([48, 0x08]) + struct.pack(">I", 3600) + addr("2001:db8:2::")[:6])
            + option(25, bytes(2) + struct.pack(">I", 600) + addr("2001:db8::53"))
            + option(7, bytes(2) + struct.pack(">I", 60000)),
        ),
        v6_message(134, bytes([0, 0x10]) + struct.pack(">HII", 0, 0, 0)),
        v6_message(
            134,
            bytes([32, 0xFF])
            + struct.pack(">HII", 65535, 4294967295, 4294967295)
            + option(
                25, bytes(2) + struct.pack(">I", 4294967295) + addr("2001:db8::53") + addr("::1")
            )
            + option(24, bytes([0, 0x18]) + struct.pack(">I", 0))
            + option(
                24, bytes([128, 0x10]) + struct.pack(">I", 7) + addr("2001:db8:3::") + bytes(8)
            )
            + option(99, bytes(6)),
        ),
        v6_message(
            134,
            bytes(12)
            + option(5, bytes(2) + struct.pack(">I", 1280) + bytes(8))
            + option(1, lla + bytes(8))
            + option(25, bytes(2) + struct.pack(">I", 5) + addr("2001:db8::53") + bytes(8))
            + bytes([99, 0, 0, 0, 0, 0, 0, 0]),
        ),
        v6_message(135, bytes(4) + target + option(14, bytes(6)) + option(1, lla)),
        v6_message(
            135,
            bytes(4) + target + option(22, bytes(6)) + option(77, bytes(14)),
        ),
        v6_message(137, bytes(4) + target + addr("2001:db8:9::9") + option(2, lla), dst="fe80::2"),
    ]


def v6_errors():
    """ICMPv6 errors with a word after the checksum (reserved, path MTU, pointer)."""
    quote = bytes(
        IPv6(src="2001:db8:5::2", dst="2001:db8:5::1", hlim=7)
        / UDP(sport=33434, dport=53)
        / Raw(b"hello")
    )
    return [
        v6_message(2, struct.pack(">I", 1280) + quote),
        v6_message(4, struct.pack(">I", 6) + quote, code=1),
        v6_message(1, bytes(4) + quote, code=4),
        v6_message(3, bytes(4) + quote),
    ]


def router_options():
    """A router advertisement with the interval, captive portal and PREF64 options."""
    return [
        v6_message(
            134,
            bytes(12)
            + option(8, struct.pack(">HHH", 0, 10, 3600))
            + option(37, b"https://example.com/portal")
            + b"".join(
                option(38, struct.pack(">H", (100 << 3) | code) + addr("64:ff9b::1:2:3")[:12])
                for code in range(8)
            )
            + option(8, struct.pack(">HHH", 0, 1, 2) + bytes(8))
            + bytes([37, 1])
            + bytes(6)
            + option(37, "caf\u00e9".encode() + bytes(1)),
        ),
    ]


def multicast_listener():
    """Multicast listener discovery (RFC 2710 and 3810)."""
    group = addr("ff02::1:ff00:1")
    src = addr("2001:db8::1")

    def record(kind, sources, aux=b""):
        body = bytes([kind, len(aux) // 4]) + struct.pack(">H", len(sources)) + group
        return body + b"".join(addr(a) for a in sources) + aux

    return [
        v6_message(130, struct.pack(">H", 10000) + bytes(2) + bytes(16)),
        v6_message(130, struct.pack(">H", 1000) + bytes(2) + group, dst="ff02::1:ff00:1"),
        v6_message(131, bytes(4) + group, dst="ff02::1:ff00:1"),
        v6_message(132, bytes(4) + group, dst="ff02::2"),
        v6_message(130, struct.pack(">H", 0x8005) + bytes(2) + group + bytes([0x0A, 0x7D, 0, 0])),
        v6_message(
            130,
            struct.pack(">H", 1000)
            + bytes(2)
            + bytes(16)
            + bytes([0xFA, 0x7D, 0, 2])
            + src
            + addr("2001:db8::9"),
        ),
        v6_message(
            143,
            bytes(2)
            + struct.pack(">H", 2)
            + record(4, ["2001:db8::1", "2001:db8::2"])
            + record(2, [], b"\x01\x02\x03\x04"),
            dst="ff02::16",
        ),
        # Interval codes from 128 are floating point; a report shows its records past the count.
        *(
            v6_message(130, bytes([0, 100, 0, 0]) + group + bytes([2, qqic, 0, 0]))
            for qqic in (0x80, 0x81, 0x90, 0xFF)
        ),
        v6_message(143, bytes(2) + struct.pack(">H", 1) + record(4, []) + record(3, [])),
        v6_message(143, bytes(4) + b"z" * 12),
    ]


def labels(name):
    """A domain name as length-prefixed labels."""
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".") if x) + b"\0"


def dnssl(units, *names, tail=b""):
    """A DNS search list option (RFC 8106) of `units` units: the names cut or padded to fit."""
    body = bytes([31, units, 0, 0]) + struct.pack(">I", 3600) + b"".join(labels(n) for n in names)
    return body.ljust(units * 8, b"\0")[: units * 8] + tail


def dnssl_options():
    """Type 31 options (#1008): padded, cut inside a name, run on into the next bytes."""
    lla = option(1, bytes.fromhex("020000000001"))
    ra = bytes([64, 0x88]) + struct.pack(">HII", 1800, 30000, 1000)
    one = [
        dnssl(3, "example.com"),
        dnssl(4, "a.b", "example.org"),
        dnssl(1),
        dnssl(2),
        dnssl(2, "example.com", tail=lla),
        dnssl(3, "a.b", "example.org", tail=lla),
        dnssl(2, "a.b", "example.org"),
        dnssl(2, "a.b") + bytes([0, 5, 1, 2, 3]),
        dnssl(6, "x" * 30 + ".com", "y.net", tail=lla),
        dnssl(3, "\x01ab.c", tail=lla),
    ]
    out = [v6_message(134, ra + o) for o in one]
    # Cut by the end of the message: inside the fixed part, the names, or the option.
    whole = dnssl(3, "example.com", "a.b")
    out += [v6_message(134, ra + whole[:n]) for n in (2, 3, 4, 7, 8, 9, 14, 20)]
    out.append(v6_message(134, ra + dnssl(2, "a.b")[:12]))
    # A label byte of 0x80 to 0xbf is malformed as soon as it is captured, also in a frame cut
    # by the snapshot length (#1103).
    for label in (0x3F, 0x41, 0x80, 0xBF):
        body = bytes([31, 3, 0, 0]) + struct.pack(">I", 3600) + bytes([label]) + b"abc"
        out.append(v6_message(134, ra + body.ljust(24, b"\0")))
    out.append(v6_message(134, ra + dnssl(3, "a") + bytes([0x80]) + b"xyz"))
    return out


def edge_options():
    """Options that end a message badly, or sit inside the quote of an error (#834)."""
    lla = bytes.fromhex("020000000001")
    ra = bytes([64, 0x88]) + struct.pack(">HII", 1800, 30000, 1000)
    quote = bytes(
        IPv6(src="fe80::2", dst="fe80::1", hlim=255, nh=58, plen=32)
        / Raw(bytes([135, 0, 0, 0]) + bytes(4) + addr("2001:db8::1") + option(1, lla))
    )
    return [
        v6_message(134, ra + option(1, lla) + bytes([1, 0])),
        v6_message(134, ra + bytes([1, 4]) + bytes(6)),
        v6_message(134, ra + bytes([1, 0]) + bytes(6)),
        v6_message(1, bytes(4) + quote),
        # Options whose fixed layout is longer than the announced length (#1008).
        v6_message(134, ra + bytes([3, 1]) + bytes(6) + bytes([1, 1]) + bytes(6)),
        v6_message(134, ra + bytes([3, 2]) + bytes(14) + bytes([1, 0])),
        v6_message(134, ra + bytes([3, 3]) + bytes(22) + bytes([1, 0])),
        v6_message(134, ra + bytes([38, 1, 0, 0]) + bytes(4) + bytes([1, 0])),
        v6_message(134, ra + bytes([38, 1, 0, 1]) + bytes(4) + bytes([1, 1]) + bytes(6)),
        v6_message(134, ra + bytes([38, 2, 0, 2]) + bytes(12) + bytes([1, 0])),
        # PREF64 reads 16 bytes; the rest of a longer option is unknown data (#1008).
        v6_message(134, ra + bytes([38, 3, 0, 0]) + bytes(20) + bytes([1, 0])),
        v6_message(134, ra + bytes([38, 4, 0, 1]) + bytes(28)),
        # Options that show only reserved bytes, with zero and with other content (#1105).
        *(
            v6_message(134, ra + bytes([ty, units]) + fill[: units * 8 - 2])
            for ty in (4, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)
            for units in (1, 2, 3)
            # Option 16 holds a length of a certificate: its layout depends on the content.
            for fill in ((bytes(24),) if ty == 16 else (bytes(24), bytes(range(1, 25))))
        ),
    ]


def v6_options():
    """Frames of `icmpv6_mld.pcap`: later router options and multicast listener discovery."""
    return router_options() + multicast_listener() + edge_options() + dnssl_options()


def v6():
    """ICMPv6 echo messages, one with a wrong checksum, and neighbor discovery."""
    a, b = "2001:db8::1", "2001:db8::2"
    out = []
    for seq, kind in enumerate([ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6EchoRequest], 1):
        src, dst = (a, b) if kind is ICMPv6EchoRequest else (b, a)
        out.append(
            bytes(
                Ether(src=M1, dst=M2, type=0x86DD)
                / IPv6(src=src, dst=dst)
                / kind(id=0x1234, seq=seq, data=b"ping")
            )
        )
    bad = bytearray(out[0])
    bad[56:58] = b"\xbe\xef"
    out.append(bytes(bad))
    return out + neighbor_discovery() + v6_errors()


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "corpus" / "synthetic"
    os.makedirs(out, exist_ok=True)
    (out / "icmp_types.pcap").write_bytes(pcap_bytes(1, v4(), t0=1700000000))
    (out / "icmpv6_types.pcap").write_bytes(pcap_bytes(1, v6(), t0=1700000000))
    (out / "icmpv6_mld.pcap").write_bytes(pcap_bytes(1, v6_options(), t0=1700000000))
