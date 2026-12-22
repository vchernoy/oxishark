#!/usr/bin/env python3
"""Deterministic DNS captures for the record fields: a response with A, AAAA, CNAME, MX, TXT,
NS, PTR, SOA and OPT records, SRV owners of every shape, TXT strings with odd bytes, names of one
character and names with invalid UTF-8, a dynamic update, and the same response on the mDNS and
LLMNR ports and over TCP.
Usage: gen_dns_records.py [outfile]   (default corpus/synthetic/dns_records.pcap)
"""

import os
import struct
import sys

from scapy.all import IP, TCP, UDP, Ether, Raw
from scapy.utils import wrpcap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def name(text):
    if not text:
        return b"\0"
    return b"".join(bytes([len(label)]) + label.encode() for label in text.split(".")) + b"\0"


def label(raw):
    return bytes([len(raw)]) + raw


def record(owner, rtype, rclass, ttl, data):
    return owner + struct.pack(">HHIH", rtype, rclass, ttl, len(data)) + data


def header(ident, flags, *counts):
    return struct.pack(">6H", ident, flags, *counts)


def response():
    own = b"\xc0\x0c"
    body = header(2, 0x8580, 1, 7, 1, 1) + name("www.example.com") + struct.pack(">HH", 255, 1)
    body += record(own, 1, 1, 300, bytes([1, 2, 3, 4]))
    body += record(own, 28, 1, 60, bytes.fromhex("20010db8000000000000000000000001"))
    body += record(own, 5, 1, 5, name("a.example.com"))
    body += record(b"\xc0\x10", 15, 1, 5, b"\x00\x0a\x04mail\xc0\x10")
    body += record(b"\xc0\x10", 16, 1, 5, b"\x05hello\x03abc")
    body += record(b"\xc0\x10", 2, 1, 5, b"\x03ns1\xc0\x10")
    body += record(name("4.3.2.1.in-addr.arpa"), 12, 1, 5, b"\x04host\xc0\x10")
    soa = b"\x03ns1\xc0\x10\x05admin\xc0\x10" + struct.pack(">IIIII", 1, 2, 3, 4, 5)
    body += record(b"\xc0\x10", 6, 1, 5, soa)
    body += record(b"\0", 41, 4096, 0x00008000, b"")
    return body


def datagram(payload, sport=53, dport=40000, tcp=False):
    ip = Ether() / IP(src="10.0.0.2", dst="10.0.0.1")
    if tcp:
        data = struct.pack(">H", len(payload)) + payload
        return ip / TCP(sport=sport, dport=dport, seq=1, flags="PA") / Raw(data)
    return ip / UDP(sport=sport, dport=dport) / Raw(payload)


def build():
    out = []
    query = header(1, 0x0100, 1, 0, 0, 0) + name("www.example.com") + struct.pack(">HH", 1, 1)
    out.append(datagram(query, 40000, 53))
    body = response()
    out.extend(datagram(body, sport) for sport in (53, 5353, 5355))
    out.append(datagram(body, 53, tcp=True))
    # SRV owners of every shape.
    srv_data = struct.pack(">HHH", 1, 2, 3) + name("t.example.com")
    owners = ["a", "a.b", "a.b.c", "a.b.c.d", "_x._tcp.example.com", "inst._x._tcp.example.com"]
    owners += ["i._x._tcp", "_i._x._tcp.e", "i.x._tcp.e", "i._x.tcp.e", "a._tcp.c.d", ""]
    for owner in owners:
        msg = (
            header(1, 0x8100, 0, 1, 0, 0)
            + name(owner)
            + struct.pack(">HHIH", 33, 1, 5, len(srv_data))
            + srv_data
        )
        out.append(datagram(msg))
    # URI records: a target, none, a cut priority, empty data, and targets that are not plain ASCII.
    uri_data = [struct.pack(">HH", 1, 2) + b"https://example.com/", struct.pack(">HH", 1, 2)]
    uri_data += [struct.pack(">H", 7), b"", struct.pack(">HH", 3, 4) + b"a\x01\xff"]
    uri_data += [struct.pack(">HH", 3, 4) + b"a\tb", struct.pack(">HH", 3, 4) + b"x" * 300]
    for data in uri_data:
        msg = header(1, 0x8100, 0, 1, 0, 0) + name("a.b")
        out.append(datagram(msg + struct.pack(">HHIH", 256, 1, 5, len(data)) + data))
    # TXT strings with odd bytes.
    for text in (
        b'\x01\x08\\"',
        b"\xc3\xa9",
        b"\xf0\x9f\x98\x80",
        b"\xff\xfe",
        b"a\0b",
        b"\x7f\x80\x9f",
    ):
        data = label(text)
        msg = (
            header(1, 0x8100, 0, 1, 0, 0)
            + name("a")
            + struct.pack(">HHIH", 16, 1, 5, len(data))
            + data
        )
        out.append(datagram(msg))
    # Questions: names of one character, the root, invalid and overlong UTF-8.
    for owner in (
        b"a",
        b"abc",
        b"a.b",
        b"",
        b"\xf4\xad",
        b"\xe0\x80",
        b"\xc0\xaf",
        b"\xf0\x80\x80\x80",
        b"\xed\xa0\x80",
    ):
        if owner in (b"abc", b"a.b", b"a"):
            qname = name(owner.decode())
        else:
            qname = (label(owner) if owner else b"") + b"\x01a\0" if owner else b"\0"
        out.append(
            datagram(header(1, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1), 40000, 53)
        )
    # A dynamic update and flag combinations.
    out.append(datagram(header(1, 0x2800, 1, 2, 3, 4) + b"\x01a\0\0\6\0\1", 40000, 53))
    for flags in (0x0070, 0x8070, 0x0040, 0x8040, 0x0010, 0x8010):
        out.append(datagram(header(1, flags, 1, 0, 0, 0) + b"\x01x\0\0\1\0\1", 40000, 53))
        out.append(datagram(header(1, flags, 1, 0, 0, 0) + b"\x01x\0\0\1\0\1", 40000, 5355))
    return out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else f"{ROOT}/corpus/synthetic/dns_records.pcap"
    packets = build()
    for i, packet in enumerate(packets):
        packet.time = 1700000000 + i
    wrpcap(path, packets)


if __name__ == "__main__":
    main()
