#!/usr/bin/env python3
"""Deterministic DNS captures for EDNS(0): the OPT record header (extended RCODE, version, flags),
each option code with well formed, odd and cut data, several options in one record, and data
lengths that do not fit the options.
Writes corpus/synthetic/dns_edns.pcap
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_dns_records import ROOT, datagram, header, name, record, wrpcap  # noqa: E402


def option(code, data):
    return struct.pack(">HH", code, len(data)) + data


def opt(options=b"", size=4096, ext=0, version=0, flags=0, owner=b"\0"):
    ttl = (ext << 24) | (version << 16) | flags
    return record(owner, 41, size, ttl, options)


def response(additional=b"", answers=0, extra=0, question=True):
    body = header(7, 0x8180, 1 if question else 0, answers, 0, 1 + extra)
    if question:
        body += name("www.example.com") + struct.pack(">HH", 1, 1)
    return body + additional


def subnet(family, netmask, scope, addr):
    return struct.pack(">HBB", family, netmask, scope) + addr


def cases():
    out = []
    # The header fields of the record.
    for ext, version, flags, size in (
        (0, 0, 0, 4096),
        (0, 0, 0x8000, 512),
        (1, 0, 0, 1232),
        (255, 1, 0x7FFF, 0),
        (16, 255, 0xFFFF, 65535),
        (0, 0, 0x0001, 4096),
    ):
        out.append(response(opt(b"", size, ext, version, flags)))
    # Well formed and odd options, one in each record.
    data = {
        0: [b"", b"\x01\x02"],
        1: [bytes(range(18)), b"\x00\x01"],
        2: [b"\x00\x00\x00\x3c", b"\x00"],
        3: [b"ns1.example.net", b"", b"\xff\x00a"],
        4: [b"\x00\x01"],
        5: [
            bytes([8, 13, 15]),
            b"",
            bytes([1, 2, 3, 4, 5, 6, 7, 10, 12, 13, 14, 15, 16, 157, 252]),
            b"\x00\xff",
        ],
        6: [bytes([1, 2, 4]), b"", b"\x00\x09"],
        7: [bytes([1]), b"", b"\x00\x02"],
        8: [
            subnet(1, 24, 0, bytes([192, 0, 2])),
            subnet(1, 32, 24, bytes([192, 0, 2, 1])),
            subnet(1, 0, 0, b""),
            subnet(1, 20, 0, bytes([192, 0, 0xF0])),
            subnet(1, 24, 0, bytes([192, 0])),
            subnet(1, 24, 0, bytes([192, 0, 2, 1, 5])),
            subnet(2, 56, 0, bytes([0x20, 1, 0xD, 0xB8, 0, 0, 0])),
            subnet(2, 128, 0, bytes(range(16))),
            subnet(2, 0, 0, b""),
            subnet(2, 64, 0, bytes(20)),
            subnet(3, 8, 0, b"\x01"),
            subnet(0, 0, 0, b""),
            subnet(1, 24, 0, b"")[:3],
            b"\x00",
            b"",
        ],
        9: [b"\x00\x00\x0e\x10", b"", b"\x01"],
        10: [
            bytes(range(8)),
            bytes(range(16)),
            bytes(range(24)),
            bytes(range(40)),
            bytes(7),
            bytes(9),
            b"",
            bytes(range(32)),
            bytes(range(8)) + bytes(7),
        ],
        11: [b"", b"\x00\x64", b"\x01", b"\x00\x01\x02"],
        12: [b"", bytes(5), bytes(range(1, 20))],
        13: [name("example.com"), name("a.b.c.d"), b"\0", b"\x03abc", b"\xc0\x0c", b""],
        14: [b"\x12\x34\x56\x78", b"\x12", b""],
        15: [
            b"\x00\x00",
            b"\x00\x12example text",
            b"\x00",
            b"",
            b"\x00\x06",
            b"\x00\x18" + b"a\xc3\xa9\xff",
            b"\x01\x00abc\x00def",
            b"\xff\xff",
        ],
        16: [b"\x01"],
        17: [b"\x01"],
        18: [name("agent.example.net"), b"\0", b"\x03ab", b""],
        19: [
            b"\x02\x00\x00\x00\x00\x2a",
            b"\x02\x00",
            b"\x00\x01\x00\x00\x00\x01\x05\x06",
            b"\x01\x00\x00\x00\x00\x07abc",
            b"",
        ],
        20: [b"\x01"],
        26946: [b"\x01\x02"],
        20730: [subnet(1, 24, 0, bytes([192, 0, 2])), b"\x01"],
        65001: [b"private", b""],
        65535: [b""],
    }
    for code, items in data.items():
        for item in items:
            out.append(response(opt(option(code, item))))
    # Every size of data for the kinds that read fixed layouts, last in the message and followed by
    # another option.
    for code in (8, 10, 11, 12, 13, 15, 18, 19):
        for size in range(0, 14):
            item = option(code, bytes((i * 37 + 3) % 256 for i in range(1, size + 1)))
            out.append(response(opt(item)))
            out.append(response(opt(item + option(65001, b"zz"))))
    for rest in range(0, 9):
        item = option(19, b"\x03\x00" + bytes(range(1, rest + 1)))
        out.append(response(opt(item)))
        out.append(response(opt(item + option(65001, b"zz"))))
    # Several options in one record, repeated codes, an option after a cut one.
    out.append(response(opt(option(3, b"ns") + option(10, bytes(8)) + option(12, bytes(3)))))
    out.append(response(opt(option(5, b"\x08") + option(5, b"\x0d") + option(6, b"\x02"))))
    out.append(
        response(opt(option(8, subnet(1, 24, 0, bytes([10, 0, 0]))) + option(10, bytes(16))))
    )
    out.append(response(opt(option(15, b"\x00\x01") + option(15, b"\x00\x02ab"))))
    out.append(response(opt(option(65001, b"x") + option(8, subnet(1, 8, 0, b"\x0a")))))
    out.append(response(opt(option(0, b"") * 5)))
    # An option that runs past the data of the record and past the message.
    options = option(10, bytes(8)) + option(12, bytes(8))
    for size in range(0, len(options) + 1):
        body = response(b"") + b"\0" + struct.pack(">HHIH", 41, 4096, 0, size) + options
        out.append(body)
    for extra in (1, 2, 100):
        body = (
            response(b"")
            + b"\0"
            + struct.pack(">HHIH", 41, 4096, 0, len(options) + extra)
            + options
        )
        out.append(body)
    body = response(b"") + b"\0" + struct.pack(">HHIH", 41, 4096, 0, 12) + option(10, bytes(8))[:6]
    out.append(body)
    body = response(b"") + b"\0" + struct.pack(">HHIH", 41, 4096, 0, 4) + struct.pack(">HH", 10, 50)
    out.append(body)
    # OPT records elsewhere: in the answers, with a name, twice, in a query, in TCP.
    out.append(response(b"", 1) + opt(option(3, b"ns")))
    out.append(response(opt(option(3, b"ns"), owner=name("a.example.com"))))
    out.append(response(opt(option(3, b"a"), 512) + opt(option(3, b"b"), 1232), extra=1))
    query = header(7, 0x0100, 1, 0, 0, 1) + name("www.example.com") + struct.pack(">HH", 1, 1)
    out.append(query + opt(option(10, bytes(8)), 1232, flags=0x8000))
    out.append(query + opt(option(8, subnet(1, 24, 0, bytes([192, 0, 2]))) + option(12, bytes(10))))
    return out


def main():
    packets = [datagram(body) for body in cases()]
    packets.append(datagram(response(opt(option(15, b"\x00\x0bstale"))), tcp=True))
    packets.append(
        datagram(response(opt(option(10, bytes(8)) + option(3, b"ns1"))), 53, 40000, tcp=True)
    )
    for i, packet in enumerate(packets):
        packet.time = 1700000000 + i
    wrpcap(f"{ROOT}/corpus/synthetic/dns_edns.pcap", packets)


if __name__ == "__main__":
    main()
