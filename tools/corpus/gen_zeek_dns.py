#!/usr/bin/env python3
"""DNS conversations for comparing oxiwatch's dns.log with Zeek's, built byte by byte (stdlib only).

Each scenario uses its own client port, so it is its own connection: answers of many record types,
NXDOMAIN with and without an authority record, replies without records, queries without replies,
replies without queries, a reply before its query, repeated transaction ids, DNS over TCP (one
message per segment, two messages in one segment, a message split over segments), names with odd
bytes and compression, other opcodes, multicast DNS, NetBIOS name queries, EDNS, truncated and
malformed records.
Usage: gen_zeek_dns.py <outdir>
         (writes zeek_dns_udp.pcap, zeek_dns_records.pcap and zeek_dns_tcp.pcap)
       gen_zeek_dns.py <outdir> --random <seed>  (writes zeek_dns_random_<seed>.pcap)
"""

from __future__ import annotations

import ipaddress
import os
import random
import struct
import sys

T0 = 1_700_100_000

A, NS, CNAME, SOA, PTR, HINFO, MX, TXT, AAAA, SRV, OPT = 1, 2, 5, 6, 12, 13, 15, 16, 28, 33, 41


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip_packet(src: str, dst: str, proto: int, l4: bytes) -> tuple[bytes, int, bytes]:
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s.version == 4:
        pseudo = s.packed + d.packed + struct.pack(">BBH", 0, proto, len(l4))
        hdr = struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, s.packed, d.packed
        )
        hdr = hdr[:10] + struct.pack(">H", checksum(hdr)) + hdr[12:]
        return hdr, 0x0800, pseudo
    pseudo = s.packed + d.packed + struct.pack(">IxxxB", len(l4), proto)
    hdr = struct.pack(">IHBB16s16s", 0x60000000, len(l4), proto, 64, s.packed, d.packed)
    return hdr, 0x86DD, pseudo


def with_checksum(l4: bytes, at: int, pseudo: bytes) -> bytes:
    c = checksum(pseudo + l4) or 0xFFFF
    return l4[:at] + struct.pack(">H", c) + l4[at + 2 :]


def ether(ethertype: int, payload: bytes) -> bytes:
    return (
        b"\x02\x00\x00\x00\x00\x02"
        + b"\x02\x00\x00\x00\x00\x01"
        + struct.pack(">H", ethertype)
        + payload
    )


def udp(src: str, sport: int, dst: str, dport: int, data: bytes) -> bytes:
    l4 = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
    hdr, et, pseudo = ip_packet(src, dst, 17, l4)
    return ether(et, hdr + with_checksum(l4, 6, pseudo))


def tcp(
    src: str, sport: int, dst: str, dport: int, seq: int, ack: int, flags: int, data: bytes = b""
) -> bytes:
    l4 = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + data
    hdr, et, pseudo = ip_packet(src, dst, 6, l4)
    return ether(et, hdr + with_checksum(l4, 16, pseudo))


def name(n: str | bytes) -> bytes:
    if isinstance(n, str):
        n = n.encode()
    if n in (b"", b"."):
        return b"\x00"
    return b"".join(bytes([len(p)]) + p for p in n.split(b".")) + b"\x00"


def labels(*parts: bytes) -> bytes:
    """A name from raw labels (a label may hold a dot or any byte)."""
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def rr(owner: bytes, rtype: int, rdata: bytes, ttl: int = 300, rclass: int = 1) -> bytes:
    return owner + struct.pack(">HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def msg(
    tid: int,
    flags: int,
    questions: list[tuple[bytes, int]] | None = None,
    an: list[bytes] | None = None,
    ns: list[bytes] | None = None,
    ar: list[bytes] | None = None,
    qclass: int = 1,
) -> bytes:
    questions, an, ns, ar = questions or [], an or [], ns or [], ar or []
    out = struct.pack(">HHHHHH", tid, flags, len(questions), len(an), len(ns), len(ar))
    for q, t in questions:
        out += q + struct.pack(">HH", t, qclass)
    return out + b"".join(an) + b"".join(ns) + b"".join(ar)


QUERY = 0x0100  # RD
REPLY = 0x8180  # QR RD RA
NXDOMAIN = 0x8183


def a(ip: str) -> bytes:
    return ipaddress.ip_address(ip).packed


def soa(mname: str) -> bytes:
    return (
        name(mname)
        + name("hostmaster." + mname)
        + struct.pack(">IIIII", 1, 7200, 3600, 1209600, 300)
    )


def txt(*strings: bytes) -> bytes:
    return b"".join(bytes([len(s)]) + s for s in strings)


def netbios(n: str) -> bytes:
    raw = n.upper().ljust(15).encode()[:15] + b"\x00"
    enc = bytes(c for b in raw for c in (0x41 + (b >> 4), 0x41 + (b & 0xF)))
    return bytes([32]) + enc + b"\x00"


class Pcap:
    def __init__(self) -> None:
        self.frames: list[tuple[float, bytes]] = []

    def add(self, t: float, frame: bytes) -> None:
        self.frames.append((t, frame))

    def write(self, path: str) -> None:
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, fr in sorted(self.frames, key=lambda x: x[0]):
                sec = int(t)
                usec = round((t - sec) * 1_000_000)
                f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)) + fr)


C4, S4 = "10.1.0.5", "10.1.0.1"
C6, S6 = "2001:db8:1::5", "2001:db8:1::1"


def udp_scenarios(p: Pcap) -> None:
    t = T0
    port = 40000

    def conv(
        *steps: tuple[float, bool, bytes], client: str = C4, server: str = S4, sport: int = 53
    ) -> None:
        """Steps: (seconds after start, from client, message)."""
        nonlocal t, port
        port += 1
        for dt, from_client, m in steps:
            if from_client:
                p.add(t + dt, udp(client, port, server, sport, m))
            else:
                p.add(t + dt, udp(server, sport, client, port, m))
        t += 2

    www = name("www.example.com")
    ptr = b"\xc0\x0c"  # the question's name
    # 1. A with a CNAME chain and two addresses.
    conv(
        (0, True, msg(0x1001, QUERY, [(www, A)])),
        (
            0.0123,
            False,
            msg(
                0x1001,
                REPLY,
                [(www, A)],
                an=[
                    rr(ptr, CNAME, name("edge.example.net"), 3600),
                    rr(name("edge.example.net"), A, a("192.0.2.10"), 60),
                    rr(name("edge.example.net"), A, a("192.0.2.11"), 61),
                ],
            ),
        ),
    )
    # 2. AAAA over IPv6.
    conv(
        (0, True, msg(0x1002, QUERY, [(www, AAAA)])),
        (
            0.004,
            False,
            msg(0x1002, REPLY, [(www, AAAA)], an=[rr(ptr, AAAA, a("2001:db8::10"), 120)]),
        ),
        client=C6,
        server=S6,
    )
    # 3. NXDOMAIN with an SOA in the authority section.
    nx = name("nosuch.example.com")
    conv(
        (0, True, msg(0x1003, QUERY, [(nx, A)])),
        (
            0.002,
            False,
            msg(
                0x1003,
                NXDOMAIN,
                [(nx, A)],
                ns=[rr(name("example.com"), SOA, soa("ns.example.com"))],
            ),
        ),
    )
    # 4. NXDOMAIN without any record.
    conv((0, True, msg(0x1004, QUERY, [(nx, A)])), (0.002, False, msg(0x1004, NXDOMAIN, [(nx, A)])))
    # 5. NOERROR without any record (NODATA).
    conv(
        (0, True, msg(0x1005, QUERY, [(www, MX)])), (0.002, False, msg(0x1005, REPLY, [(www, MX)]))
    )
    # 6. A query without a reply.
    conv((0, True, msg(0x1006, QUERY, [(www, A)])))
    # 7. A reply without a query (sent from the server port).
    conv((0, False, msg(0x1007, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.7"))])))
    # 8. A reply without a query, sent to the server port.
    conv((0, True, msg(0x1008, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.8"))])))
    # 9. The reply captured before the query.
    conv(
        (0, False, msg(0x1009, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.9"))])),
        (0.001, True, msg(0x1009, QUERY, [(www, A)])),
    )
    # 10. The same transaction id twice; two replies; then a reply for an unknown id.
    conv(
        (0, True, msg(0x100A, QUERY, [(www, A)])),
        (0.001, True, msg(0x100A, QUERY, [(www, AAAA)])),
        (0.002, False, msg(0x100A, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.1"))])),
        (0.003, False, msg(0x100A, REPLY, [(www, AAAA)], an=[rr(ptr, AAAA, a("2001:db8::1"))])),
        (0.004, False, msg(0x100B, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.2"))])),
    )
    # 11. Interleaved ids: two queries, replies in the other order.
    conv(
        (0, True, msg(0x2001, QUERY, [(name("a.example"), A)])),
        (0.001, True, msg(0x2002, QUERY, [(name("b.example"), A)])),
        (0.002, True, msg(0x2003, QUERY, [(name("c.example"), A)])),
        (
            0.003,
            False,
            msg(0x2002, REPLY, [(name("b.example"), A)], an=[rr(ptr, A, a("192.0.2.22"))]),
        ),
        (
            0.004,
            False,
            msg(0x2003, REPLY, [(name("c.example"), A)], an=[rr(ptr, A, a("192.0.2.23"))]),
        ),
        (
            0.005,
            False,
            msg(0x2001, REPLY, [(name("a.example"), A)], an=[rr(ptr, A, a("192.0.2.21"))]),
        ),
    )
    # 12. Many record types in one answer.
    q = name("types.example")
    conv(
        (0, True, msg(0x3001, QUERY, [(q, 255)])),
        (
            0.01,
            False,
            msg(
                0x3001,
                REPLY,
                [(q, 255)],
                an=[
                    rr(ptr, NS, name("ns1.example")),
                    rr(ptr, MX, struct.pack(">H", 10) + name("mail.example")),
                    rr(ptr, TXT, txt(b"v=spf1 -all", b"second, string")),
                    rr(ptr, SOA, soa("ns1.example")),
                    rr(ptr, PTR, name("host.example")),
                    rr(ptr, SRV, struct.pack(">HHH", 1, 2, 5060) + name("sip.example")),
                    rr(ptr, HINFO, txt(b"x86", b"Linux")),
                    rr(ptr, 99, txt(b"spf text")),
                    rr(ptr, 1000, b"\x01\x02\x03"),
                    rr(ptr, 257, b"\x00\x05issue" + b"ca.example"),
                    rr(ptr, 10, b"\xde\xad"),
                ],
            ),
        ),
    )
    # 13. Odd names: upper case, a dot inside a label, control and high bytes, a backslash, root.
    for i, qn in enumerate(
        [
            name("MiXeD.Example.COM"),
            labels(b"a.b", b"example"),
            labels(b"tab\there", b"x\x01y", b"caf\xc3\xa9", b"hi\xffgh"),
            labels(b"back\\slash", b"com"),
            labels(b"comma,here", b"sp ace"),
            b"\x00",
        ]
    ):
        conv(
            (0, True, msg(0x4000 + i, QUERY, [(qn, A)])),
            (
                0.001,
                False,
                msg(0x4000 + i, REPLY, [(qn, A)], an=[rr(b"\xc0\x0c", A, a("192.0.2.40"))]),
            ),
        )
    # 14. Compression in answers pointing into earlier answers.
    conv(
        (0, True, msg(0x5001, QUERY, [(www, CNAME)])),
        (
            0.001,
            False,
            msg(
                0x5001,
                REPLY,
                [(www, CNAME)],
                an=[rr(ptr, CNAME, b"\x05alias\xc0\x10"), rr(b"\xc0\x2d", A, a("192.0.2.50"))],
            ),
        ),
    )
    # 15. Other opcodes: notify (4), server status (2), inverse query (1), dynamic update (5).
    conv(
        (0, True, msg(0x6001, 0x2000, [(name("example.com"), SOA)])),
        (0.001, False, msg(0x6001, 0xA400, [(name("example.com"), SOA)])),
    )
    conv(
        (0, True, msg(0x6002, 0x1000, [(www, A)])), (0.001, False, msg(0x6002, 0x9000, [(www, A)]))
    )
    conv(
        (0, True, msg(0x6003, 0x0800, [(www, A)])), (0.001, False, msg(0x6003, 0x8800, [(www, A)]))
    )
    conv(
        (
            0,
            True,
            msg(0x6004, 0x2800, [(name("example.com"), SOA)], ns=[rr(www, A, a("192.0.2.60"))]),
        ),
        (0.001, False, msg(0x6004, 0xA800, [(name("example.com"), SOA)])),
    )
    # 16. Multicast DNS: a query to the group and a reply to the group.
    mq = name("printer.local")
    p.add(t, udp("10.1.0.20", 5353, "224.0.0.251", 5353, msg(0, 0, [(mq, A)])))
    p.add(
        t + 0.01,
        udp(
            "10.1.0.21",
            5353,
            "224.0.0.251",
            5353,
            msg(0, 0x8400, [], an=[rr(mq, A, a("10.1.0.21"), 120)]),
        ),
    )
    p.add(t + 0.02, udp("fe80::20", 5353, "ff02::fb", 5353, msg(0, 0, [(mq, AAAA)])))
    t += 2
    # 17. LLMNR (5355) and NetBIOS name service (137).
    conv(
        (0, True, msg(0x7001, 0, [(name("host1"), A)])),
        (
            0.001,
            False,
            msg(0x7001, 0x8000, [(name("host1"), A)], an=[rr(ptr, A, a("10.1.0.30"), 30)]),
        ),
        sport=5355,
    )
    nb = netbios("WORKGROUP")
    conv(
        (0, True, msg(0x7002, 0x0110, [(nb, 0x20)])),
        (
            0.001,
            False,
            msg(0x7002, 0x8500, [], an=[rr(nb, 0x20, b"\x00\x00" + a("10.1.0.31"), 300000)]),
        ),
        sport=137,
    )
    conv(
        (0, True, msg(0x7003, 0x0000, [(nb, 0x21)])),
        sport=137,
    )
    # 18. EDNS: OPT records in the query and the reply; a reply with the TC bit.
    opt = b"\x00" + struct.pack(">HHIH", OPT, 1232, 0, 0)
    conv(
        (0, True, msg(0x8001, QUERY, [(www, A)], ar=[opt])),
        (
            0.002,
            False,
            msg(0x8001, REPLY | 0x0200, [(www, A)], an=[rr(ptr, A, a("192.0.2.80"))], ar=[opt]),
        ),
    )
    # 19. Z bit (and AD/CD) set; SERVFAIL; REFUSED without a question.
    conv(
        (0, True, msg(0x8002, QUERY | 0x0070, [(www, A)])),
        (0.002, False, msg(0x8002, 0x8182 | 0x0030, [(www, A)])),
    )
    conv((0, True, msg(0x8003, QUERY, [(www, A)])), (0.002, False, msg(0x8003, 0x8185)))
    # 20. Malformed: answer rdlength past the end; header only; a question cut short; a name loop.
    conv(
        (0, True, msg(0x9001, QUERY, [(www, A)])),
        (
            0.002,
            False,
            msg(0x9001, REPLY, [(www, A)])[:4]
            + b"\x00\x01\x00\x01\x00\x00\x00\x00"
            + www
            + b"\x00\x01\x00\x01"
            + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x10\x01\x02",
        ),
    )
    conv((0, True, struct.pack(">HHHHHH", 0x9002, QUERY, 1, 0, 0, 0)))
    conv((0, True, msg(0x9003, QUERY, [(www, A)])[:-3]))
    conv((0, True, struct.pack(">HHHHHH", 0x9004, QUERY, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"))
    conv((0, True, b"\x90\x05\x01"))
    # 21. Two questions in one query.
    conv(
        (0, True, msg(0x9006, QUERY, [(name("one.example"), A), (name("two.example"), AAAA)])),
        (
            0.002,
            False,
            msg(
                0x9006,
                REPLY,
                [(name("one.example"), A), (name("two.example"), AAAA)],
                an=[rr(b"\xc0\x0c", A, a("192.0.2.96"))],
            ),
        ),
    )
    # 22. Query from the server port to a high port (the roles reversed by port).
    p.add(t, udp(S4, 53, C4, 50001, msg(0x9007, QUERY, [(www, A)])))
    p.add(
        t + 0.001,
        udp(C4, 50001, S4, 53, msg(0x9007, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.97"))])),
    )
    t += 2
    # 23. Same client port again after the UDP timeout: a new connection.
    p.add(t, udp(C4, 40001, S4, 53, msg(0x1001, QUERY, [(www, A)])))
    p.add(
        t + 0.5,
        udp(S4, 53, C4, 40001, msg(0x1001, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.12"))])),
    )
    t += 2
    # 24. A query on a port that is not DNS's.
    conv(
        (0, True, msg(0x9008, QUERY, [(www, A)])),
        (0.001, False, msg(0x9008, REPLY, [(www, A)])),
        sport=5300,
    )
    # 25. Reply with zero rtt (same timestamp as the query).
    conv(
        (0, True, msg(0x9009, QUERY, [(www, A)])),
        (0, False, msg(0x9009, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.99"))])),
    )
    # 26. A long TXT and an empty TXT string.
    conv(
        (0, True, msg(0x900A, QUERY, [(www, TXT)])),
        (
            0.001,
            False,
            msg(
                0x900A,
                REPLY,
                [(www, TXT)],
                an=[rr(ptr, TXT, txt(b"x" * 200, b"")), rr(ptr, TXT, b"")],
            ),
        ),
    )

    # 27. Opcodes 3, 6 and 15.
    for op in (3, 6, 15):
        conv(
            (0, True, msg(0x9100 + op, QUERY | op << 11, [(www, A)])),
            (0.001, False, msg(0x9100 + op, REPLY | op << 11, [(www, A)])),
        )
    # 28. A name that points back into itself; a label length with the reserved bits.
    conv(
        (
            0,
            True,
            struct.pack(">HHHHHH", 0x9201, QUERY, 1, 0, 0, 0) + b"\x01a\xc0\x0c\x00\x01\x00\x01",
        )
    )
    conv(
        (0, True, struct.pack(">HHHHHH", 0x9202, QUERY, 1, 0, 0, 0) + b"\x41a\x00\x00\x01\x00\x01")
    )
    # 29. Upper case in answers; a class other than IN; a TC bit in the query.
    conv(
        (0, True, msg(0x9301, QUERY | 0x0200, [(name("version.bind"), TXT)], qclass=3)),
        (
            0.001,
            False,
            msg(
                0x9301,
                REPLY,
                [(name("version.bind"), TXT)],
                an=[
                    rr(name("Version.BIND"), CNAME, name("Other.Example.NET"), rclass=3),
                    rr(name("OTHER.example.net"), TXT, txt(b"BIND 9.X"), rclass=3),
                ],
                qclass=3,
            ),
        ),
    )
    # 30. DNSSEC and newer record types.
    q = name("sec.example")
    rrsig = (
        struct.pack(">HBBIIIH", A, 13, 2, 3600, 1700200000, 1700000000, 4242)
        + name("example")
        + b"\x11" * 64
    )
    conv(
        (0, True, msg(0x9401, QUERY, [(q, 255)])),
        (
            0.001,
            False,
            msg(
                0x9401,
                REPLY,
                [(q, 255)],
                an=[
                    rr(ptr, 46, rrsig),
                    rr(
                        ptr,
                        46,
                        struct.pack(">HBBIIIH", 28, 8, 2, 60, 1, 1, 1) + b"\x00" + b"\x22" * 32,
                    ),
                    rr(ptr, 48, struct.pack(">HBB", 257, 3, 13) + b"\x33" * 64),
                    rr(ptr, 43, struct.pack(">HBB", 4242, 13, 2) + b"\x44" * 32),
                    rr(ptr, 47, name("next.example") + b"\x00\x06\x40\x01\x00\x00\x00\x03"),
                    rr(ptr, 50, b"\x01\x00\x00\x0a\x04abcd\x05" + b"\x55" * 5 + b"\x00\x01\x40"),
                    rr(ptr, 51, b"\x01\x00\x00\x0a\x04abcd"),
                    rr(ptr, 44, b"\x04\x02" + bytes(range(32))),
                    rr(
                        ptr,
                        64,
                        struct.pack(">H", 1) + name("svc.example") + b"\x00\x01\x00\x03\x02h2",
                    ),
                    rr(ptr, 65, struct.pack(">H", 0) + name("alias.example")),
                    rr(
                        ptr,
                        35,
                        struct.pack(">HH", 100, 10)
                        + txt(b"S", b"SIP+D2U", b"")
                        + name("_sip._udp.example"),
                    ),
                    rr(ptr, 39, name("dname.example")),
                    rr(ptr, 29, b"\x00\x12\x16\x13" + struct.pack(">III", 0x89, 0x80, 0x99)),
                    rr(ptr, 11, a("192.0.2.1") + b"\x06\x00\x00\x00\x01"),
                    rr(ptr, 38, b"\x00" + a("2001:db8::38")),
                    rr(ptr, 52, b"\x03\x01\x01" + b"\x66" * 32),
                    rr(ptr, 256, struct.pack(">HH", 10, 1) + b"https://example/"),
                    rr(ptr, 41, b""),
                    rr(ptr, 250, name("hmac-sha256") + b"\x00" * 16),
                ],
            ),
        ),
    )
    # 31. Bad record lengths: an A of 5 bytes, an AAAA of 4 bytes, a bad authority after a good
    # answer.
    conv(
        (0, True, msg(0x9501, QUERY, [(www, A)])),
        (0.001, False, msg(0x9501, REPLY, [(www, A)], an=[rr(ptr, A, b"\x01\x02\x03\x04\x05")])),
    )
    conv(
        (0, True, msg(0x9502, QUERY, [(www, AAAA)])),
        (0.001, False, msg(0x9502, REPLY, [(www, AAAA)], an=[rr(ptr, AAAA, a("192.0.2.1"))])),
    )
    conv(
        (0, True, msg(0x9503, QUERY, [(www, A)])),
        (
            0.001,
            False,
            msg(
                0x9503,
                REPLY,
                [(www, A)],
                an=[rr(ptr, A, a("192.0.2.53"))],
                ns=[rr(ptr, NS, b"\x05abc")],
            ),
        ),
    )
    # 32. NXDOMAIN without a question but with an answer; a query that carries an answer; a query
    # without a question.
    conv(
        (0, True, msg(0x9601, QUERY, [(www, A)])),
        (0.001, False, msg(0x9601, NXDOMAIN, [], an=[rr(www, A, a("192.0.2.61"))])),
    )
    conv(
        (0, True, msg(0x9602, QUERY, [(www, A)], an=[rr(ptr, A, a("192.0.2.62"))])),
        (0.001, False, msg(0x9602, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.63"))])),
    )
    conv((0, True, msg(0x9603, QUERY)), (0.001, False, msg(0x9603, REPLY)))
    # 33. NetBIOS: a reply with a question and an NBSTAT answer.
    nb2 = netbios("HOST2")
    conv(
        (0, True, msg(0x9701, 0x0010, [(nb2, 0x21)])),
        (
            0.001,
            False,
            msg(
                0x9701,
                0x8400,
                [(nb2, 0x21)],
                an=[
                    rr(nb2, 0x21, b"\x01" + b"HOST2".ljust(15) + b"\x00\x04\x00" + b"\x00" * 46, 0)
                ],
            ),
        ),
        sport=137,
    )
    # 34. Port 53 on both sides: a reply first, from the sender.
    p.add(
        t,
        udp(
            "10.1.0.40",
            53,
            "10.1.0.41",
            53,
            msg(0x9801, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.98"))]),
        ),
    )
    t += 2


class Conversations:
    """Each conversation on its own client port, two seconds apart."""

    def __init__(self, p: Pcap, t: float, port: int) -> None:
        self.p, self.t, self.port = p, t, port

    def __call__(
        self, *steps: tuple[float, bool, bytes], sport: int = 53, client: str = C4, server: str = S4
    ) -> None:
        self.port += 1
        for dt, from_client, m in steps:
            if from_client:
                self.p.add(self.t + dt, udp(client, self.port, server, sport, m))
            else:
                self.p.add(self.t + dt, udp(server, sport, client, self.port, m))
        self.t += 2


def update(tid: int, flags: int, zones: list[bytes], pre=(), upd=(), ztype: int = SOA) -> bytes:
    out = struct.pack(">HHHHHH", tid, flags, len(zones), len(pre), len(upd), 0)
    for z in zones:
        out += z + struct.pack(">HH", ztype, 1)
    return out + b"".join(pre) + b"".join(upd)


def record_scenarios(p: Pcap) -> None:
    """Record types one by one, records whose length is wrong, dynamic updates, limits."""
    conv = Conversations(p, T0 + 5000, 45000)
    www = name("www.example.com")
    ptr = b"\xc0\x0c"
    # 1. Records with odd data: one between two A records, so what follows shows whether the
    # rest of the message was still read.
    cases = [
        (41, b""),
        (41, b"\x00\x0a\x00\x02ab"),
        (41, b"\x00\x0a\x00\x09ab"),
        (
            250,
            name("hmac-sha256")
            + b"\x00\x00\x65\x5e\x00\x00\x01\x2c\x00\x02ab\x12\x34\x00\x00\x00\x00",
        ),
        (250, name("hmac") + b"\x00\x01"),
        (64, b"\x00\x01\x00"),
        (65, b"\x00\x01" + name("t.example") + b"\x00\x01\x00\x03\x02h2"),
        (64, b"\x00"),
        (MX, b"\x00\x0a\x00"),
        (CNAME, b"\x00"),
        (65534, b"\x01\x02\x03\x04\x05"),
        (249, b"\x00"),
        (255, b""),
        (10, b""),
        (A, b""),
        (TXT, b""),
        (AAAA, b""),
        (CNAME, b""),
        (HINFO, b"\x03x86"),
        (HINFO, b"\x03x86\x00"),
        (HINFO, txt(b"cpu", b"os") + b"\x03xyz"),
        (257, b"\x00\x09is"),
        (257, b"\x00\x00"),
        (257, b"\x00\x05issue"),
        (257, b"\x00\x05issueca.example"),
        (35, b"\x00\x01\x00\x02\x05S"),
        (35, struct.pack(">HH", 100, 10) + txt(b"S", b"SIP+D2U", b"") + name("_sip._udp.example")),
        (SRV, b"\x00\x01"),
        (SRV, b"\x00\x01\x00\x02\x13\xc4\x00"),
        (SOA, name("ns.example") + b"\x00\x01"),
        (46, b"\x00\x01\x08"),
        (46, b"\x00\x01" + b"\x00" * 16 + b"\x00"),
        (
            46,
            struct.pack(">HBBIIIH", A, 13, 2, 3600, 1700200000, 1700000000, 4242)
            + name("example")
            + b"\x11" * 64,
        ),
        (48, b"\x01\x01"),
        (48, b"\x01\x01\x03\x08"),
        (43, b"\x01"),
        (43, b"\x01\x01\x03\x08"),
        (44, b"\x01"),
        (44, b"\x01\x02"),
        (44, b"\x04\x02" + bytes(range(32))),
        (47, b"\x05abc"),
        (47, name("next.example") + b"\x00\x06\x40\x01\x00\x00\x00\x03"),
        (50, b"\x01"),
        (50, b"\x01\x00\x00\x0a\x00\x00"),
        (50, b"\x01\x00\x00\x0a\x04abcd\x05" + b"\x55" * 5 + b"\x00\x01\x40"),
        (51, b"\x01"),
        (51, b"\x01\x00\x00\x0a\x04abcd"),
        (29, b"\x00" * 15),
        (29, b"\x00" * 17),
        (29, b"\x00\x12\x16\x13" + struct.pack(">III", 0x89, 0x80, 0x99)),
        (11, b""),
        (11, b"\x01"),
        (11, a("192.0.2.1") + b"\x06\x00\x00\x00\x01"),
        (38, b"\x00\x01"),
        (38, a("2001:db8::8")),
        (38, b"\x40" + b"\x00" * 7 + b"\x01" + name("pfx.example")),
        (AAAA, b"\x01" * 20),
        (AAAA, a("192.0.2.1")),
        (A, b"\x01" * 5),
        (TXT, b"\x02ab\x01"),
        (TXT, b"\x05ab"),
        (CNAME, name("x.example") + b"\xff\xff"),
        (39, b"\x00"),
        (32, b""),
        (52, b"\x03\x01\x01" + b"\x66" * 32),
        (256, struct.pack(">HH", 10, 1) + b"https://example/"),
        (1000, b"\x01\x02\x03"),
    ]
    for rtype, body in cases:
        tid = conv.port + 1
        reply = msg(
            tid,
            REPLY,
            [(www, A)],
            an=[rr(ptr, A, a("192.0.2.1")), rr(ptr, rtype, body), rr(ptr, A, a("192.0.2.2"))],
        )
        conv((0, True, msg(tid, QUERY, [(www, A)])), (0.001, False, reply))
    # 2. The same records last in the message: nothing follows them.
    for rtype, body in [
        (AAAA, b""),
        (AAAA, a("192.0.2.1")),
        (10, b""),
        (TXT, b""),
        (51, b"\x01"),
        (50, b"\x01\x02"),
        (A, b""),
    ]:
        tid = conv.port + 1
        conv(
            (0, True, msg(tid, QUERY, [(www, A)])),
            (0.001, False, msg(tid, REPLY, [(www, A)], an=[rr(ptr, rtype, body)])),
        )
    # 3. A record cut after its class, and after part of its TTL.
    q1 = www + b"\x00\x01\x00\x01"
    for cut in (4, 6, 8):
        tid = conv.port + 1
        reply = (
            struct.pack(">HHHHHH", tid, REPLY, 1, 1, 0, 0)
            + q1
            + ptr
            + struct.pack(">HHIH", 52, 1, 86400, 4)[:cut]
        )
        conv((0, True, msg(tid, QUERY, [(www, A)])), (0.001, False, reply))
    # 4. More questions than Zeek accepts (it then stops decoding the connection), and the limit.
    for count in (30, 26, 25):
        conv(
            (0, True, struct.pack(">HHHHHH", count, QUERY, count, 0, 0, 0) + q1 * count),
            (0.001, True, msg(count + 100, QUERY, [(www, A)])),
        )
    # 5. More answers announced than present; the same answer 26 times.
    conv(
        (0, True, msg(1, QUERY, [(www, A)])),
        (
            0.001,
            False,
            struct.pack(">HHHHHH", 1, REPLY, 1, 30, 0, 0) + q1 + rr(ptr, A, a("192.0.2.4")),
        ),
    )
    conv(
        (0, True, msg(2, QUERY, [(www, A)])),
        (
            0.001,
            False,
            struct.pack(">HHHHHH", 2, REPLY, 1, 26, 0, 0) + q1 + rr(ptr, A, a("192.0.2.6")) * 26,
        ),
    )
    # 6. More than 50 transaction ids waiting, then their replies; 53 queries with one id.
    steps = [
        (i * 0.001, True, msg(0x100 + i, QUERY, [(name(f"q{i}.example"), A)])) for i in range(53)
    ]
    steps += [
        (
            0.1 + i * 0.001,
            False,
            msg(0x100 + i, REPLY, [(name(f"q{i}.example"), A)], an=[rr(ptr, A, a("192.0.2.9"))]),
        )
        for i in range(53)
    ]
    conv(*steps)
    steps = [(i * 0.001, True, msg(0x200, QUERY, [(name(f"s{i}.example"), A)])) for i in range(53)]
    conv(*steps, (0.1, False, msg(0x200, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.10"))])))
    # 7. Dynamic updates: prerequisites, updates, a zone that is not SOA, a wrong zone count.
    zone, host = name("example.com"), name("host.example.com")
    uq, ur = 0x2800, 0xA800
    pre = [
        rr(host, A, a("192.0.2.1"), 0),
        rr(host, 255, b"", 0, 255),
        rr(host, 255, b"", 0, 254),
        rr(host, A, b"", 0, 254),
        rr(host, A, b"", 0, 255),
        rr(host, TXT, txt(b"hi"), 0),
    ]
    ups = [
        rr(host, A, a("192.0.2.2"), 300),
        rr(host, AAAA, a("2001:db8::2"), 300),
        rr(host, TXT, txt(b"x"), 300),
        rr(host, 255, b"", 0, 255),
        rr(host, A, b"", 0, 254),
        rr(host, A, b"", 0, 255),
        rr(host, CNAME, name("c.example"), 60),
        rr(host, A, a("192.0.2.3"), 300, 3),
    ]
    conv((0, True, update(1, uq, [zone])), (0.001, False, update(1, ur, [zone], pre=pre)))
    conv((0, True, update(2, uq, [zone])), (0.001, False, update(2, ur, [zone], upd=ups)))
    for r in pre:
        conv(
            (0, True, update(3, uq, [zone])),
            (0.001, False, update(3, ur, [zone], pre=[r, rr(host, A, a("192.0.2.9"))])),
        )
    for r in ups:
        conv(
            (0, True, update(4, uq, [zone])),
            (0.001, False, update(4, ur, [zone], upd=[r, rr(host, A, a("192.0.2.9"))])),
        )
    conv(
        (0, True, update(5, uq, [zone])),
        (0.001, False, update(5, ur, [zone], pre=[rr(host, A, a("192.0.2.5"))], ztype=A)),
    )
    conv(
        (0, True, update(6, uq, [zone])),
        (0.001, False, update(6, ur, [zone, zone], pre=[rr(host, A, a("192.0.2.6"))])),
    )
    conv(
        (0, True, update(7, uq, [zone])),
        (0.001, False, update(7, ur, [], pre=[rr(host, A, a("192.0.2.7"))])),
    )
    conv((0, True, update(8, uq, [zone], upd=ups[:2])), (0.001, False, update(8, ur | 0x5, [zone])))
    conv((0, False, update(9, ur, [zone], ztype=A)))
    conv((0, True, msg(10, QUERY, [(www, A)])), (0.001, False, update(10, ur, [zone], ztype=A)))
    conv((0, True, update(11, uq, [zone], ztype=A)), (0.001, False, update(11, ur, [zone])))
    # 8. NetBIOS opcodes Zeek's script does not follow; one whose reply rejects the last query.
    nb = netbios("HOST")
    for op in (1, 2, 3, 9, 15):
        conv(
            (0, True, msg(10 + op, op << 11, [(nb, 0x20)])),
            (
                0.001,
                False,
                msg(
                    10 + op,
                    0x8000 | op << 11,
                    [(nb, 0x20)],
                    an=[rr(nb, 0x20, b"\x00\x00" + a("10.0.0.1"))],
                ),
            ),
            sport=137,
        )
    conv(
        (0, True, msg(30, 0, [(nb, 0x20)])),
        (0.001, False, msg(31, 0x8000 | 2 << 11, [(nb, 0x20)])),
        sport=137,
    )
    # 9. Names and strings that are UTF-8, partly UTF-8, or hold control bytes.
    for i, n in enumerate(
        [
            labels(b"caf\xc3\xa9", b"example"),
            labels(b"caf\xc3\xa9\xff", b"x"),
            labels(b"x\x01\xc3\xa9"),
            labels(b"\xc2\xad\xc2\x85y"),
            labels(b"\xe2\x80\x99s", b"a\\b"),
            labels(b"\xf0\x9f\x98\x80"),
        ]
    ):
        conv(
            (0, True, msg(i, QUERY, [(n, TXT)])),
            (
                0.001,
                False,
                msg(
                    i,
                    REPLY,
                    [(n, TXT)],
                    an=[rr(ptr, TXT, txt(b"na\xc3\xafve, ok", b"\xff\xc3\xa9"))],
                ),
            ),
        )
    for i, an in enumerate(
        [
            [rr(ptr, CNAME, labels(b"caf\xc3\xa9\xff", b"x"))],
            [rr(ptr, CNAME, labels(b"caf\xc3\xa9", b"x")), rr(ptr, CNAME, labels(b"\xff"))],
            [rr(ptr, TXT, txt(b"na\xc3\xafve \xff"))],
            [rr(ptr, TXT, txt(b"\xff", b"na\xc3\xafve"))],
            [rr(ptr, TXT, txt(b"na\xc3\xafve", b"x\x01"))],
            [rr(ptr, HINFO, txt(b"na\xc3\xafve", b"\xff"))],
            [rr(ptr, TXT, txt(b"a\\b", b"na\xc3\xafve"))],
        ]
    ):
        conv(
            (0, True, msg(20 + i, QUERY, [(www, TXT)])),
            (0.001, False, msg(20 + i, REPLY, [(www, TXT)], an=an)),
        )
    # 10. A name whose last label ends in a dot, reached through a pointer; pointer to pointer.
    q = labels(b"x", b"y.")
    conv(
        (0, True, msg(40, QUERY, [(q, A), (b"\x01a\xc0\x0c", A)])),
        (0.001, False, msg(40, REPLY, [(q, A)], an=[rr(ptr, CNAME, b"\x01b\xc0\x0c")])),
    )
    m = msg(
        41,
        REPLY,
        [(www, A)],
        an=[rr(ptr, A, a("192.0.2.9")), rr(b"\x03sub\xc0\x21", A, a("192.0.2.10"))],
    )
    conv((0, True, msg(41, QUERY, [(www, A)])), (0.001, False, m))


def random_scenarios(p: Pcap, seed: int) -> None:
    """Random messages (seeded): names with pointers and odd labels, every record type with good
    or random data, counts that lie, cut messages. Not kept in the repository; used to measure
    agreement with Zeek (docs/oxiwatch.md)."""
    rnd = random.Random(seed)
    words = [b"www", b"example", b"com", b"Mail", b"a", b"x-y", b"_tcp", b"org", b"UP"]
    odd = [b"\x01\xff", b"a.b", b"comma,", b"back\\s"]

    def label() -> bytes:
        if rnd.random() < 0.85:
            return rnd.choice(words)
        return rnd.choice(odd + [bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 6)))])

    def encoded(msg_so_far: bytes, known: list[int]) -> bytes:
        r = rnd.random()
        if r < 0.05:
            return b"\x00"
        if r < 0.08:
            return bytes([rnd.choice([0x40, 0x80, 0x3F, 0x41])]) + b"abc\x00"
        if known and r < 0.45:
            target = rnd.choice(known)
            if rnd.random() < 0.05:
                target = len(msg_so_far) + rnd.randrange(0, 40)
            labs = [label() for _ in range(rnd.randrange(0, 3))]
            return b"".join(bytes([len(x)]) + x for x in labs) + struct.pack(">H", 0xC000 | target)
        labs = [label() for _ in range(rnd.randrange(1, 5))]
        return b"".join(bytes([len(x)]) + x for x in labs) + b"\x00"

    types = [
        1,
        1,
        1,
        28,
        28,
        5,
        2,
        12,
        15,
        6,
        16,
        16,
        33,
        13,
        99,
        257,
        11,
        35,
        46,
        48,
        43,
        47,
        50,
        51,
        44,
        29,
        64,
        65,
        41,
        250,
        38,
        10,
        39,
        52,
        1000,
        32,
    ]

    def rdata(so_far: bytes, rtype: int, known: list[int]) -> bytes:  # noqa: PLR0911
        rand = lambda n: bytes(rnd.randrange(256) for _ in range(n))  # noqa: E731
        if rnd.random() < 0.08:
            return rand(rnd.randrange(0, 20))
        if rtype in (1, 28):
            return rand(4 if rtype == 1 else 16)
        if rtype in (2, 5, 12, 39):
            return encoded(so_far, known)
        if rtype == 15:
            return b"\x00\x0a" + encoded(so_far + b"xx", known)
        if rtype == 33:
            return b"\x00\x01\x00\x02\x13\xc4" + encoded(so_far + b"x" * 6, known)
        if rtype == 6:
            return name("ns.example") + name("h.example") + b"\x00" * 20
        if rtype in (16, 99, 13):
            return txt(
                *[
                    rnd.choice([b"hello", b"v=spf1", b"", b"a,b", b"x\ty"])
                    for _ in range(rnd.randrange(1, 4))
                ]
            )
        if rtype == 257:
            return b"\x80\x05issueca.example"
        if rtype == 35:
            return b"\x00\x01\x00\x02\x01S\x07SIP+D2U\x00" + name("_sip.example")
        if rtype == 46:
            return (
                struct.pack(">HBBIIIH", 1, 8, 2, 1, 2, 3, 4)
                + rnd.choice([name("example"), b"\x00"])
                + b"\x11" * 8
            )
        if rtype in (48, 43):
            return b"\x01\x01\x03\x08" + b"\x22" * 8
        if rtype == 47:
            return name("next.example") + b"\x00\x01\x40"
        if rtype in (64, 65):
            return b"\x00\x01" + name("t.example")
        if rtype == 38:
            return rand(rnd.choice([16, 17, 9]))
        return rand(rnd.randrange(0, 12))

    def message(tid: int, qr: bool) -> bytes:
        qd = rnd.choice([0, 1, 1, 1, 1, 2])
        an = rnd.choice([0, 0, 1, 2, 3]) if qr else rnd.choice([0, 0, 0, 0, 1])
        ns, ar = rnd.choice([0, 0, 0, 1]), rnd.choice([0, 0, 1])
        op = rnd.choice([0] * 12 + [4, 5, 2, 1])
        flags = (
            (0x8000 if qr else 0)
            | op << 11
            | rnd.choice([0, 0x100, 0x180, 0x500, 0x200])
            | rnd.choice([0] * 5 + [0x10, 0x40])
        )
        flags |= rnd.choice([0, 0, 0, 3, 2, 5]) if qr else 0
        counts = [qd, an, ns, ar]
        if rnd.random() < 0.06:
            counts[rnd.randrange(4)] = rnd.choice([0, 1, 3, 30])
        m = struct.pack(">HHHHHH", tid, flags, *counts)
        known: list[int] = []
        for _ in range(qd):
            at = len(m)
            m += encoded(m, known) + struct.pack(
                ">HH", rnd.choice([1, 28, 15, 16, 255, 33, 12, 1234]), rnd.choice([1, 1, 1, 3, 255])
            )
            known.append(at)
        for _ in range(an + ns + ar):
            at = len(m)
            owner = (
                rnd.choice([b"\xc0\x0c"] * 3 + [encoded(m, known)]) if known else encoded(m, known)
            )
            rtype = rnd.choice(types)
            body = rdata(m + owner + b"\x00" * 10, rtype, known)
            m += (
                owner
                + struct.pack(">HHIH", rtype, 1, rnd.choice([0, 60, 300, 86400]), len(body))
                + body
            )
            known.append(at)
        if rnd.random() < 0.05:
            m = m[: rnd.randrange(0, len(m) + 1)]
        return m

    t = T0 + 100000 * seed
    port = 20000
    for _ in range(600):
        port += 1
        srv = rnd.choice([53, 53, 53, 5353, 5355, 137])
        client, server = (C4, S4) if rnd.random() < 0.7 else (C6, S6)
        if rnd.random() < 0.05:
            server = "224.0.0.251" if client == C4 else "ff02::fb"
        dt = 0.0
        tids = [rnd.randrange(65536) for _ in range(3)]
        for _ in range(rnd.randrange(1, 6)):
            tid, qr = rnd.choice(tids), rnd.random() < 0.5
            from_client = (not qr) if rnd.random() < 0.9 else qr
            m = message(tid, qr)
            dt += rnd.choice([0.0001, 0.001, 0.0005, 0.02])
            if from_client:
                p.add(t + dt, udp(client, port, server, srv, m))
            else:
                p.add(t + dt, udp(server, srv, client, port, m))
        t += 3


def tcp_scenarios(p: Pcap) -> None:
    t = T0 + 1000
    port = 41000
    www = name("www.example.com")
    ptr = b"\xc0\x0c"

    def framed(m: bytes) -> bytes:
        return struct.pack(">H", len(m)) + m

    def conv(
        segments: list[tuple[bool, bytes]], handshake: bool = True, close: bool = True
    ) -> None:
        nonlocal t, port
        port += 1
        cs, ss = 1000, 5000
        dt = 0.0
        if handshake:
            p.add(t, tcp(C4, port, S4, 53, cs, 0, 0x02))
            p.add(t + 0.001, tcp(S4, 53, C4, port, ss, cs + 1, 0x12))
            p.add(t + 0.002, tcp(C4, port, S4, 53, cs + 1, ss + 1, 0x10))
            dt = 0.003
        cs += 1
        ss += 1
        for from_client, data in segments:
            if from_client:
                p.add(t + dt, tcp(C4, port, S4, 53, cs, ss, 0x18, data))
                cs += len(data)
            else:
                p.add(t + dt, tcp(S4, 53, C4, port, ss, cs, 0x18, data))
                ss += len(data)
            dt += 0.001
        if close:
            p.add(t + dt, tcp(C4, port, S4, 53, cs, ss, 0x11))
            p.add(t + dt + 0.001, tcp(S4, 53, C4, port, ss, cs + 1, 0x11))
            p.add(t + dt + 0.002, tcp(C4, port, S4, 53, cs + 1, ss + 1, 0x10))
        t += 2

    q1 = framed(msg(0xA001, QUERY, [(www, A)]))
    r1 = framed(msg(0xA001, REPLY, [(www, A)], an=[rr(ptr, A, a("192.0.2.101"))]))
    # 1. One message per segment.
    conv([(True, q1), (False, r1)])
    # 2. Two queries in one segment, two replies in one segment.
    q2 = framed(msg(0xA002, QUERY, [(www, AAAA)]))
    r2 = framed(msg(0xA002, REPLY, [(www, AAAA)], an=[rr(ptr, AAAA, a("2001:db8::102"))]))
    conv([(True, q1 + q2), (False, r1 + r2)])
    # 3. A message split over three segments (the length prefix split too).
    conv([(True, q1[:1]), (True, q1[1:10]), (True, q1[10:]), (False, r1[:20]), (False, r1[20:])])
    # 4. A zone transfer style reply: many answers.
    big = framed(
        msg(
            0xA004,
            0x8400,
            [(name("example.com"), 252)],
            an=[rr(name("example.com"), SOA, soa("ns.example.com"))]
            + [rr(name(f"h{i}.example.com"), A, a(f"192.0.2.{i}")) for i in range(1, 40)],
        )
    )
    conv(
        [
            (True, framed(msg(0xA004, 0, [(name("example.com"), 252)]))),
            (False, big[:700]),
            (False, big[700:]),
        ]
    )
    # 5. No handshake seen (capture started mid-connection).
    conv([(True, q1), (False, r1)], handshake=False)
    # 6. A query and no reply, connection left open.
    conv([(True, q1)], close=False)


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    if len(sys.argv) > 3 and sys.argv[2] == "--random":
        seed = int(sys.argv[3])
        p = Pcap()
        random_scenarios(p, seed)
        p.write(os.path.join(out, f"zeek_dns_random_{seed}.pcap"))
        return 0
    for fname, fill in [
        ("zeek_dns_udp.pcap", udp_scenarios),
        ("zeek_dns_records.pcap", record_scenarios),
        ("zeek_dns_tcp.pcap", tcp_scenarios),
    ]:
        p = Pcap()
        fill(p)
        p.write(os.path.join(out, fname))
    return 0


if __name__ == "__main__":
    sys.exit(main())
