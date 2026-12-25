#!/usr/bin/env python3
"""Deterministic DNS captures for the less common record types: NAPTR, the DNSSEC records (RRSIG,
DNSKEY, DS, NSEC, NSEC3), SVCB and HTTPS, HINFO, WKS, MINFO, NULL and CAA, each in a well formed
shape, in odd shapes (empty strings, unknown values, many type bitmap windows) and cut short.
Usage: gen_dns_types.py [group...]   (groups: types, dnssec, svcb; default all; each writes
corpus/synthetic/dns_<group>.pcap)
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_dns_records import ROOT, datagram, header, name, record, wrpcap  # noqa: E402


def chars(*texts):
    """Length-prefixed character strings."""
    return b"".join(bytes([len(t)]) + t for t in texts)


def bitmap(*windows):
    """NSEC type bit map: `(window, [bytes...])` pairs."""
    return b"".join(bytes([w, len(b)]) + bytes(b) for w, b in windows)


def naptr(order, pref, flags, service, regex, repl):
    return struct.pack(">HH", order, pref) + chars(flags, service, regex) + repl


def rrsig(covered, alg, labels, ttl, exp, inc, tag, signer, sig):
    return struct.pack(">HBBIIIH", covered, alg, labels, ttl, exp, inc, tag) + signer + sig


def nsec3(alg, flags, iters, salt, nxt, bits):
    data = struct.pack(">BBHB", alg, flags, iters, len(salt)) + salt
    return data + bytes([len(nxt)]) + nxt + bits


def svcb(prio, target, *params):
    data = struct.pack(">H", prio) + target
    for key, value in params:
        data += struct.pack(">HH", key, len(value)) + value
    return data


def caa(flags, tag, value):
    return bytes([flags, len(tag)]) + tag + value


def message(rtype, data, rclass=1, extra=b""):
    """A response with one question and one answer of type `rtype`."""
    body = header(7, 0x8180, 1, 1, 0, 0) + name("www.example.com") + struct.pack(">HH", rtype, 1)
    return body + record(b"\xc0\x0c", rtype, rclass, 300, data) + extra


def cases_all():
    sig = bytes(range(64))
    key = bytes(range(32, 96))
    cases = {
        35: [
            naptr(100, 50, b"s", b"SIP+D2U", b"", name("_sip._udp.example.com")),
            naptr(1, 2, b"u", b"E2U+sip", b"!^.*$!sip:info@example.com!", b"\0"),
            naptr(0, 0, b"", b"", b"", b"\xc0\x0c"),
            naptr(5, 6, b"abc", b"x" * 20, b"y" * 40, name("r.example.org")),
            struct.pack(">HH", 1, 2),
            struct.pack(">HH", 1, 2) + b"\x01s\x04SIP+",
            struct.pack(">HH", 1, 2) + b"\x05s",
            struct.pack(">HH", 1, 2) + chars(b"s", b"x", b"y"),
            b"",
        ],
        46: [
            rrsig(1, 8, 3, 3600, 2000000000, 1900000000, 12345, name("example.com"), sig),
            rrsig(48, 13, 2, 0, 0, 0, 0, b"\0", b""),
            rrsig(46, 253, 0, 86400, 4294967295, 1, 65535, b"\xc0\x10", sig[:5]),
            rrsig(99, 15, 1, 1, 2, 3, 4, name("a.b"), b"\0\1\2"),
            rrsig(65, 16, 2, 7, 1700000000, 1699999999, 9, name("sig.example.com"), sig[:20]),
            rrsig(1, 8, 3, 3600, 2, 1, 5, name("e.com"), sig)[:-70],
            struct.pack(">HBB", 1, 8, 3),
            b"",
        ],
        48: [
            struct.pack(">HBB", 257, 3, 8) + key,
            struct.pack(">HBB", 256, 3, 13) + key[:32],
            struct.pack(">HBB", 0x0080, 3, 5) + key[:10],
            struct.pack(">HBB", 0xFE7E, 4, 99) + key[:6],
            struct.pack(">HBB", 0xFFFF, 255, 255),
            struct.pack(">HBB", 0x0101, 3, 15) + key[:32],
            struct.pack(">HBB", 0x0100, 3, 16) + key[:57],
            struct.pack(">HBB", 257, 3, 1) + key[:30],
            struct.pack(">HBB", 256, 3, 1) + key[:2],
            struct.pack(">HBB", 256, 3, 1),
            struct.pack(">HB", 257, 3),
            b"\x01",
            b"",
        ],
        43: [
            struct.pack(">HBB", 12345, 8, 2) + bytes(range(32)),
            struct.pack(">HBB", 1, 13, 1) + bytes(20),
            struct.pack(">HBB", 65535, 15, 4) + bytes(48),
            struct.pack(">HBB", 0, 5, 3) + bytes(32),
            struct.pack(">HBB", 7, 99, 99) + bytes(3),
            struct.pack(">HBB", 7, 8, 2),
            struct.pack(">HB", 7, 8),
            b"",
        ],
        47: [
            name("next.example.com") + bitmap((0, [0x40, 0x01, 0, 0, 0, 3])),
            name("a.example.com") + bitmap((0, [0x62, 0x01, 0, 0, 0x80]), (1, [0x40]), (255, [1])),
            b"\0" + bitmap((0, [0xFF, 0xFF, 0xFF])),
            b"\xc0\x0c" + bitmap(),
            name("n.example.com") + bitmap((0, [])),
            name("n.example.com") + bitmap((0, [0x40]))[:-1],
            name("n.example.com") + bitmap((0, [0xFF] * 33), (2, [1])),
            name("n.example.com") + bitmap((1, [0x80]), (0, [0x40]), (0, [1])),
            name("n.example.com") + b"\x00",
            name("n.example.com"),
            b"",
        ],
        50: [
            nsec3(1, 0, 10, b"\xaa\xbb\xcc\xdd", bytes(range(20)), bitmap((0, [0x62, 1]))),
            nsec3(1, 1, 0, b"", bytes(range(20)), bitmap((0, [0x40]), (1, [0x20]))),
            nsec3(2, 254, 65535, b"\x01", b"\x01\x02\x03", bitmap()),
            nsec3(99, 0, 1, bytes(255), bytes(32), bitmap((0, [0xFF] * 32))),
            nsec3(1, 0, 10, b"\xaa", b"", bitmap((0, [0x62]))),
            nsec3(1, 0, 10, b"\xaa", bytes(20), bitmap((0, [0x62])))[:-2],
            struct.pack(">BBHB", 1, 0, 10, 4) + b"\xaa",
            struct.pack(">BBH", 1, 0, 10),
            b"",
        ],
    }
    for rtype in (64, 65):
        cases[rtype] = [
            svcb(1, name("svc.example.com"), (1, chars(b"h2", b"h3")), (3, b"\x01\xbb")),
            svcb(0, name("alias.example.com")),
            svcb(0, b"\0"),
            svcb(
                1, b"\0", (0, b"\x00\x01\x00\x03"), (2, b""), (4, bytes([1, 2, 3, 4, 5, 6, 7, 8]))
            ),
            svcb(2, b"\xc0\x0c", (6, bytes(range(16))), (65280, b"\1\2")),
            svcb(1, b"\0", (1, b""), (3, b"\x00")),
            svcb(1, b"\0", (1, b"\x05h2")),
            svcb(1, name("x.y"))[:-2],
            struct.pack(">H", 1),
            b"",
            svcb(1, b"\0", (0, b"\x00\x01\x00")),
            svcb(1, b"\0", (0, b"")),
            svcb(1, b"\0", (1, chars(b"h2", b"", b"http/1.1"))),
            svcb(1, b"\0", (1, b"\x02h2\x05h3")),
            svcb(1, b"\0", (1, b"\x00")),
            svcb(1, b"\0", (1, b"\x01\xc3")),
            svcb(1, b"\0", (3, b"")),
            svcb(1, b"\0", (3, b"\x01")),
            svcb(1, b"\0", (3, b"\x00\x50\x00\x51")),
            svcb(1, b"\0", (4, b"")),
            svcb(1, b"\0", (4, bytes([192, 0, 2, 1]))),
            svcb(1, b"\0", (4, bytes([192, 0, 2, 1, 5]))),
            svcb(1, b"\0", (4, bytes([192, 0, 2, 1, 5, 6, 7]))),
            svcb(1, b"\0", (6, bytes(15))),
            svcb(1, b"\0", (6, b"\x20\x01\x0d\xb8" + bytes(11) + b"\x01" + bytes(16))),
            svcb(1, b"\0", (7, b"/dns-query{?dns}")),
            svcb(1, b"\0", (7, b"")),
            svcb(1, b"\0", (7, b"a\x00b\xc3")),
            svcb(1, b"\0", (32769, b"odoh")),
            svcb(1, b"\0", (32769, b"")),
            svcb(1, b"\0", (2, b"\x01\x02\x03")),
            svcb(1, b"\0", (65535, b"")),
            svcb(1, b"\0", (0, b"\x00\x01"), (1, chars(b"h2")), (3, b"\x00\x50")),
            svcb(1, b"\0", (1, chars(b"h2")), (0, b"\x00\x01")),
            svcb(1, b"\0", (3, b"\x00\x50")) + b"\x00",
            svcb(1, b"\0", (3, b"\x00\x50")) + b"\x00\x01",
            svcb(1, b"\0", (3, b"\x00\x50")) + b"\x00\x03\x00\x09ab",
            svcb(1, b"\0", (3, b"\x00\x50"))[:-1],
            svcb(1, b"\0", (1, chars(b"h2", b"h3")))[:-2],
            svcb(1, b"\0", (4, bytes(range(1, 9))))[:-3],
            svcb(1, name("a.b"), (3, b"\x00\x50")),
            svcb(1, b"\xc0\x0c", (3, b"\x00\x50")),
            svcb(1, b"\xc0", (3, b"\x00\x50")),
        ]
    cases[99] = [
        chars(b"v=spf1 -all"),
        chars(b"v=spf1", b"mx", b"-all"),
        chars(b""),
        b"\x05ab",
        b"\x03abc\x05ab",
        chars(b"\xc3\xa9", b"a b"),
        b"",
    ]
    cases[13] = [
        chars(b"AMD64", b"Linux"),
        chars(b"", b""),
        chars(b"cpu"),
        chars(b"cpu") + b"\x09os",
        b"\x05ab",
        chars(b"\xc3\xa9", b"a b"),
        b"",
    ]
    cases[11] = [
        bytes([1, 2, 3, 4, 6]) + b"\x00\x80",
        bytes([10, 0, 0, 1, 17]) + bytes([0x80, 0x01, 0x40]),
        bytes([1, 2, 3, 4, 99]),
        bytes([1, 2, 3, 4]),
        bytes([1, 2, 3]),
        bytes([1, 2, 3, 4, 6]) + bytes(40),
        bytes([1, 2, 3, 4, 1]) + b"\xff" * 4,
        b"",
    ]
    cases[14] = [
        name("rm.example.com") + name("em.example.com"),
        b"\xc0\x0c\xc0\x0c",
        b"\0\0",
        name("rm.example.com"),
        name("rm.example.com") + b"\x03em",
        b"",
    ]
    cases[10] = [b"\x01\x02\x03", b"\0", bytes(range(200)), b""]
    cases[257] = [
        caa(0, b"issue", b"letsencrypt.org"),
        caa(128, b"issue", b"letsencrypt.org"),
        caa(0, b"iodef", b"mailto:sec@example.com"),
        caa(0, b"issuewild", b";"),
        caa(1, b"unknown", b"\x01\xff"),
        caa(255, b"", b"value"),
        caa(0, b"issue", b""),
        caa(0, b"issue", b"x" * 100),
        bytes([0, 9]) + b"issue",
        bytes([0]),
        b"",
    ]
    # URI: priority, weight and a target; the target is shown when printable, and six bytes of
    # the message have to follow the weight.
    cases[256] = [struct.pack(">HH", 1, 2) + b"https://example.com/"]
    cases[256] += [struct.pack(">HH", 3, 4) + b"a" * n for n in range(0, 10)]
    cases[256] += [
        struct.pack(">HH", 5, 6) + target for target in (b"\xff", b"a\xffb", b"\x7f", b" ", b"a\0b")
    ]
    cases[256] += [b"", b"\0", b"\0\1", b"\0\1\0", b"\0\1\0\2"]
    # The child copies of DS and DNSKEY have the same layout.
    cases[59] = cases[43]
    cases[60] = cases[48]
    return cases


GROUPS = {
    "types": (35, 13, 11, 14, 10, 257, 99),
    "dnssec": (46, 48, 43, 47, 50, 59, 60),
    "svcb": (64, 65),
    "uri": (256,),
    "aclass": (1,),
}


def odd(group):
    """Records with odd bytes in their strings, repeated records, a data length that runs past
    the message and bytes after the last record."""
    out = []
    if group == "types":
        strings = [
            b"a\0b",
            b"\x01\x7f",
            b"\xc3\xa9",
            b"\xff",
            b"a b\\c",
            b"a\tb\\c",
            b"\t",
            b"\x1b\x01",
            b"\0",
            b"",
        ]
        for text in strings:
            out.append(message(13, chars(text, text)))
            out.append(message(35, naptr(1, 2, text, text, text, b"\0")))
            out.append(message(257, caa(0, b"issue", text)))
        for tag in (b"", b"i", b"iss", b"issue", b"issuex", b"issuew", b"issuewild", b"issuewilds"):
            out.append(message(257, caa(0, tag, b"v")))
        for tag in (b"iod", b"iodef", b"iodefx", b"ISSUE", b"a\0b", b"issue\0", b"\0"):
            out.append(message(257, caa(0, tag, b"v")))
        for bits in ([0, 0x80, 0, 1], [0, 0, 0], [0x80] + [0] * 200 + [1]):
            out.append(message(11, bytes([1, 2, 3, 4, 6]) + bytes(bits)))
        # Two records of a type, the first with empty strings.
        for rtype, first, second in (
            (13, chars(b"", b""), chars(b"x", b"y")),
            (35, naptr(1, 2, b"", b"", b"", b"\0"), naptr(3, 4, b"s", b"t", b"u", b"\0")),
            (257, caa(0, b"issue", b""), caa(0, b"issue", b"x")),
        ):
            body = header(7, 0x8180, 0, 2, 0, 0) + record(name("a.example.com"), rtype, 1, 5, first)
            out.append(body + record(name("b.example.com"), rtype, 1, 5, second))
    # A data length that runs past the end of the message.
    for rtype, items in cases_all().items():
        if rtype in GROUPS[group]:
            data = items[0]
            for extra in (1, 2, 5, 100, 65535 - len(data)):
                body = header(7, 0x8180, 1, 1, 0, 0) + name("www.example.com")
                body += struct.pack(">HH", rtype, 1) + b"\xc0\x0c"
                body += struct.pack(">HHIH", rtype, 1, 300, len(data) + extra) + data
                out.append(body)
    return [datagram(body) if isinstance(body, bytes) else body for body in out]


def a_classes():
    """An `A` record of every kind of class: Internet (an address), CHAOS (a domain and an octal
    address) and the others (undecoded), with data of every shape, on the DNS and mDNS ports."""
    out = []
    host = b"\x04host\x05local\x00"
    datas = [
        bytes([1, 2, 3, 4]),
        host + b"\x01\x02",
        host + b"\x01\x02zz",
        host,
        host + b"\x01",
        b"\x00\x00\x08",
        name("a.b") + b"\x00\x40",
        b"\xc0\x0c\x01\x02",
        b"\xc0\x0c\x01",
        b"\x01\x02",
        b"",
    ]
    classes = (0, 1, 2, 3, 4, 254, 255, 256, 0x8001, 0x8003, 0xFFFF)
    for port in (53, 5353):
        for rclass in classes:
            for data in datas:
                body = header(1, 0x8400, 0, 1, 0, 0) + record(host, 1, rclass, 120, data)
                out.append(datagram(body, port, 40000))
    return out


def build(group):
    if group == "aclass":
        return a_classes()
    out = []
    cases = {t: v for t, v in cases_all().items() if t in GROUPS[group]}
    for rtype, items in cases.items():
        for data in items:
            out.append(datagram(message(rtype, data)))
    # A data length that is shorter than the data that follows it in the message.
    for rtype, items in cases.items():
        data = items[0]
        for size in range(min(len(data), 100)):
            body = header(7, 0x8180, 1, 1, 0, 0) + name("www.example.com")
            body += struct.pack(">HH", rtype, 1) + b"\xc0\x0c"
            body += struct.pack(">HHIH", rtype, 1, 300, size) + data
            out.append(datagram(body))
    # The same record in another class, and as authority and additional records.
    for rtype in cases:
        data = cases[rtype][0]
        out.append(datagram(message(rtype, data, rclass=3)))
        body = header(7, 0x8180, 0, 0, 1, 1) + record(name("a.example.com"), rtype, 1, 5, data)
        out.append(datagram(body + record(name("b.example.com"), rtype, 1, 5, data)))
    out.extend(odd(group))
    if group == "types":
        # Bytes after the last record, with and without records.
        query = header(1, 0x0100, 1, 0, 0, 0) + name("a.b") + struct.pack(">HH", 1, 1)
        for tail in (b"\0", b"abcdef", bytes(40)):
            out.append(datagram(query + tail, 40000, 53))
            out.append(datagram(header(1, 0x8100, 0, 0, 0, 0) + tail, 53))
            out.append(datagram(message(1, bytes([1, 2, 3, 4])) + tail))
    if group == "uri":
        # The six bytes after the weight may be the next message bytes.
        for data in cases_all()[256][:6]:
            for tail in (b"zz", b"zzzzzzzz", b"\xffzzzzzzz"):
                out.append(datagram(message(256, data) + tail))
    return out


def main():
    groups = sys.argv[1:] or list(GROUPS)
    for group in groups:
        packets = build(group)
        for i, packet in enumerate(packets):
            packet.time = 1700000000 + i
        wrpcap(f"{ROOT}/corpus/synthetic/dns_{group}.pcap", packets)


if __name__ == "__main__":
    main()
