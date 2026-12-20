#!/usr/bin/env python3
"""Edge cases found by reading tshark's sources and sweeping its behaviour, built byte by byte.

Each family targets one rule of docs/tshark-behaviour.md:
  ipopt   IPv4 options: source routes with valid and invalid pointers, other options, cut anywhere
  frag6   IPv6 fragment headers: first fragment with and without "more fragments"
  udplen  UDP length below 8, above the packet, zero (IPv6 jumbogram), with DNS / SSDP payloads
  tcpcut  TCP headers cut at every length from 0 to 24 bytes, plain and quoted in ICMP errors
Usage: gen_edge.py <outdir> <seed>
"""

import os
import random
import struct
import sys

ETH = bytes(12) + b"\x08\x00"
ETH6 = bytes(12) + b"\x86\xdd"


def ipv4(proto, payload, options=b"", ident=1, total=None):
    hl = 20 + len(options)
    total = hl + len(payload) if total is None else total
    h = struct.pack(
        ">BBHHHBBH4s4s",
        0x40 | hl // 4,
        0,
        total,
        ident,
        0,
        64,
        proto,
        0,
        bytes([10, 0, 0, 1]),
        bytes([10, 0, 0, 2]),
    )
    return h + options + payload


def ipv6(nxt, payload):
    src, dst = (
        bytes([0x20, 1, 0xD, 0xB8] + [0] * 11 + [1]),
        bytes([0x20, 1, 0xD, 0xB8] + [0] * 11 + [2]),
    )
    return struct.pack(">IHBB", 0x60000000, len(payload), nxt, 64) + src + dst + payload


def udp(sport, dport, length, payload):
    return struct.pack(">HHHH", sport, dport, length, 0x1234) + payload


def tcp(payload=b"", hl=20, flags=0x18):
    return (
        struct.pack(">HHIIBBHHH", 1234, 80, 5, 6, (hl // 4) << 4, flags, 100, 0xBEEF, 0)
        + bytes(range(1, hl - 19))[: hl - 20]
        + payload
    )


def dns_query(name=b"\x03www\x07example\x03com\x00"):
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + b"\x00\x01\x00\x01"


def options(rnd, hl):
    """Random IPv4 options filling `hl - 20` bytes; source routes are often well formed."""
    kinds = [0, 1, 2, 3, 7, 68, 130, 131, 137, 148, 25, 82, 0x5C]
    out = bytearray()
    while len(out) < hl - 20:
        k = rnd.choice(kinds)
        if k in (0, 1):
            out.append(k)
            continue
        ln = rnd.choice(
            [0, 1, 2, 3, 4, 5, 7, 8, 11, 15, rnd.randint(0, 60), 3 + 4 * rnd.randint(0, 8)]
        )
        body = bytearray(rnd.randrange(256) for _ in range(max(0, min(ln, hl) - 2)))
        if k in (131, 137) and body and rnd.random() < 0.8:
            body[0] = rnd.choice([4, 8, 12, 16, 5, 6, 3, 0, 20])
        out += bytes([k, ln]) + bytes(body)
    return bytes(out[: hl - 20])


def link_header_cuts(packet, header_length):
    """Every prefix through the complete link header, preserving reported size."""
    return [(packet[:i], len(packet)) for i in range(header_length + 1)]


def generate(out_dir, seed, scale=1.0):
    rnd = random.Random(f"edge{seed}")
    frames = []  # (frame bytes, reported length)

    def add(raw, cut=True):
        orig = len(raw)
        if cut and rnd.random() < 0.5:
            raw = raw[: rnd.randint(14, orig)]
            if rnd.random() < 0.3:
                orig = len(raw)
        frames.append((raw, orig))

    for _ in range(int(900 * scale)):  # ipopt
        hl = rnd.choice([24, 28, 32, 40, 60])
        opts = options(rnd, hl)
        add(ETH + ipv4(17, udp(1, 2, 8, b""), opts, total=hl + 8))
    for _ in range(int(150 * scale)):  # frag6
        nxt = rnd.choice([17, 6, 58, 17])
        inner = {
            17: udp(1, 2, 12, b"abcd"),
            6: tcp(b"abcd"),
            58: b"\x80\x00\x00\x00\x00\x01\x00\x01",
        }[nxt]
        off, more = rnd.choice([(0, 0), (0, 1), (0, 1), (8, 0), (8, 1)])
        word = (off << 3) | more | rnd.choice([0, 0, 2, 4])
        add(ETH6 + ipv6(44, struct.pack(">BBHI", nxt, 0, word, 7) + inner))
    for i in range(int(400 * scale)):  # udplen
        length = rnd.choice([0, 1, 2, 5, 7, 8, 9, 12, 20, 30, 40, 100, 65535])
        port = rnd.choice([53, 1900, 5353, 5355])
        body = dns_query() if port != 1900 else b"M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n"
        u = udp(rnd.randrange(1024, 65536), port, length, body)
        if i % 2:
            add(ETH6 + ipv6(17, u))
        else:
            add(ETH + ipv4(17, u))
    for _ in range(int(300 * scale)):  # tcpcut
        seg = tcp(b"GET / HTTP/1.1\r\n\r\n", hl=rnd.choice([20, 24, 28, 40]))
        seg = seg[: rnd.randint(0, 26)]
        kind = rnd.choice(["v4", "v6", "icmp4", "icmp6"])
        if kind == "v4":
            add(ETH + ipv4(6, seg, total=20 + 40), cut=False)
        elif kind == "v6":
            add(ETH6 + ipv6(6, seg), cut=False)
        elif kind == "icmp4":
            inner = ipv4(6, seg, total=60)
            add(ETH + ipv4(1, b"\x03\x01\x00\x00\x00\x00\x00\x00" + inner), cut=False)
        else:
            inner = ipv6(6, seg)
            add(ETH6 + ipv6(58, b"\x01\x00\x00\x00\x00\x00\x00\x00" + inner), cut=False)

    for _ in range(int(300 * scale)):  # tcphl: header length nibble below 20, and cut ones
        seg = tcp(b"GET / HTTP/1.1\r\n\r\n", hl=rnd.choice([0, 4, 8, 12, 16, 20]))
        raw = bytearray(seg)
        raw[12] = (raw[12] & 0x0F) | (rnd.choice([0, 1, 2, 3, 4, 5, 8]) << 4)
        if rnd.random() < 0.3:
            del raw[rnd.randint(8, 24) :]
        if rnd.random() < 0.5:
            add(ETH + ipv4(6, bytes(raw), total=20 + len(seg)), cut=False)
        else:
            add(ETH6 + ipv6(6, bytes(raw)), cut=False)
    for _ in range(int(600 * scale)):  # dnsheur: DNS-shaped datagrams on assorted ports
        sport = rnd.choice([rnd.randrange(1, 65536), rnd.randrange(1024, 65536)])
        dport = rnd.choice(
            [rnd.randrange(1, 65536), 53, 5353, 5355, 1194, 123, 443, 1900, 853, 502]
        )
        qd, an, ns, ar = rnd.choice(
            [(1, 0, 0, 0), (1, 1, 0, 0), (0, 2, 1, 1), (2, 0, 0, 0), (1, 0, 1, 0)]
        )
        flags = rnd.choice([0x0100, 0x8180, 0x8583, 0x2800, 0x0120, 0x8000])
        body = struct.pack(">HHHHHH", rnd.randrange(65536), flags, qd, an, ns, ar)
        body += b"\x03www\x07example\x03com\x00\x00\x01\x00\x01" * qd
        body += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04" * (an + ns + ar)
        if rnd.random() < 0.2:
            body = body[: rnd.randint(12, len(body))]
        u = udp(sport, dport, 8 + len(body), body)
        add(ETH6 + ipv6(17, u) if rnd.random() < 0.5 else ETH + ipv4(17, u))
    for _ in range(int(300 * scale)):  # dnsname: extended labels, bad pointers, odd records
        label = rnd.choice(
            [
                b"\x40\x00",
                b"\x41\x09\xff\x80",
                b"\x42",
                b"\x80",
                b"\xc0\x0c",
                b"\xc0\x20",
                b"\xff\xff",
                b"\x03abc",
            ]
        )
        qname = rnd.choice([b"", b"\x03www"]) + label + rnd.choice([b"", b"\x00", b"\x03com\x00"])
        rtype = rnd.choice([1, 1, 16, 16, 28, 6, 5, 99, 4660])
        rdata = rnd.choice(
            [b"\x01\x02\x03\x04", b"\x03abc", b"\x01a\x01b", b"", b"\x05ab", bytes(16)]
        )
        rdlen = rnd.choice([len(rdata), len(rdata), rnd.randrange(0, 40)])
        body = struct.pack(">HHHHHH", 7, 0x8180, 1, 1, 0, 0) + qname + b"\x00\x01\x00\x01"
        body += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 60, rdlen) + rdata
        if rnd.random() < 0.2:
            body = body[: rnd.randint(12, len(body))]
        u = udp(rnd.randrange(1024, 65536), 53, 8 + len(body), body)
        add(ETH + ipv4(17, u))

    # sweep: every capture length of some well-formed packets (per-field truncation thresholds)
    echo4 = b"\x08\x00\x00\x00\x00\x01\x00\x01" + bytes(range(16))
    echo6 = b"\x80\x00\x00\x00\x00\x01\x00\x01" + bytes(range(16))
    ns6 = (
        b"\x87\x00\x00\x00\x00\x00\x00\x00"
        + bytes([0x20, 1, 0xD, 0xB8])
        + bytes(11)
        + b"\x02\x01\x01\x02\x00\x00\x00\x00\x00\x01"
    )
    base_packets = [
        ETH + ipv4(1, echo4),
        ETH6 + ipv6(58, echo6),
        ETH6 + ipv6(58, ns6),
        ETH + ipv4(17, udp(5, 6, 20, b"abcdefghijkl")),
        ETH6 + ipv6(17, udp(5, 6, 20, b"abcdefghijkl")),
        ETH + ipv4(17, udp(33001, 53, 8 + len(dns_query()), dns_query())),
        ETH6 + ipv6(17, udp(33001, 5353, 8 + len(dns_query()), dns_query())),
        ETH + ipv4(6, tcp(b"GET / HTTP/1.1\r\n\r\n", hl=32)),
        ETH6 + ipv6(6, tcp(b"GET / HTTP/1.1\r\n\r\n", hl=24)),
        ETH + ipv4(17, udp(1, 2, 8, b""), b"\x83\x07\x04\x0a\x00\x00\x09\x01"),
        ETH + ipv4(17, udp(1, 2, 8, b""), b"\x07\x0b\x04\x0a\x00\x00\x09\x0a\x00\x00\x08\x01"),
        ETH + ipv4(17, udp(1, 2, 8, b""), b"\x01\x01\x01\x00"),
        ETH + ipv4(1, b"\x03\x01\x00\x00\x00\x00\x00\x00" + ipv4(17, udp(1, 2, 8, b""))),
        ETH6 + ipv6(58, b"\x01\x04\x00\x00\x00\x00\x00\x00" + ipv6(17, udp(1, 2, 8, b""))),
        ETH6 + ipv6(44, struct.pack(">BBHI", 17, 0, 0, 7) + udp(1, 2, 8, b"")),
    ]
    for raw in base_packets:
        for n in range(14, len(raw)):
            frames.append((raw[:n], len(raw)))

    for _ in range(int(500 * scale)):  # tcpopt: option kinds and lengths, valid or not
        hl = rnd.choice([24, 28, 32, 40, 60])
        area = bytearray()
        while len(area) < hl - 20:
            kind = rnd.choice(
                [0, 1, 2, 3, 4, 5, 8, 19, 21, 28, 29, 30, 34, 69, 78, 254, rnd.randrange(256)]
            )
            if kind in (0, 1):
                area.append(kind)
                continue
            ln = rnd.choice([2, 3, 4, 5, 6, 8, 10, 16, rnd.randrange(0, 14), rnd.randrange(0, 40)])
            data = bytes(rnd.randrange(256) if rnd.random() < 0.3 else 0 for _ in range(40))
            if kind == 30:
                # MP_JOIN (subtype 2), length 4+, throws depending on data: not modelled
                data = bytes([rnd.choice([0, 1, 3, 4, 5, 6, 7, 8, 9, 10]) << 4]) + data[1:]
            area += bytes([kind, ln]) + data[: max(ln - 2, 0)]
        seg = bytearray(tcp(b"GET / HTTP/1.1\r\n\r\n", hl=hl))
        seg[20:hl] = area[: hl - 20]
        seg[0:2] = struct.pack(">H", rnd.randrange(1024, 65535))
        add(ETH + ipv4(6, bytes(seg)))
    path = os.path.join(out_dir, f"edge_seed{seed}.pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, (raw, orig) in enumerate(frames):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(raw), orig) + raw)
    print("ok", len(frames), path)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/generated"
    os.makedirs(out, exist_ok=True)
    generate(out, int(sys.argv[2]) if len(sys.argv) > 2 else 1)
