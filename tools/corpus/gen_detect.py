#!/usr/bin/env python3
"""Seeded captures for the application-protocol detection check (#32): where tshark picks HTTP or
DNS without a fixed port. TCP streams on random ports (owned by other dissectors or free) whose
first segment is a good, borderline or bad HTTP line, a stream that turns into HTTP only in a later
segment, a stream that stops being HTTP after the first segment; UDP datagrams on random ports with
DNS-like headers (queries and responses, odd counts, odd opcodes) and with HTTP; DNS and HTTP in
the other transport; IPv4 and IPv6. Every stream has its own port pair, as tshark's conversation
is per port pair.
Usage: gen_detect.py <outdir> <seed>
"""

import os
import random
import struct
import sys

from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw
from scapy.utils import PcapWriter

STREAMS = 500
# Ports of dissectors that are not implemented here. Dissectors that reassemble on their own
# (SMTP, IMAP, POP, SMB, SIP, X11, TLS on 443 ...) are left out: with TCP reassembly on, what
# they join is theirs, not a detection question.
OWNED = [22, 53, 80, 123, 1900, 5353, 5355, 8080, 9000, 111, 389, 502, 5094, 9955]


def _text(rnd, n):
    """Plain text with no line end: random bytes would now and then look like the start of some
    other protocol, whose own heuristic then takes the conversation."""
    return b"? " + bytes(rnd.choice(b"abcdefghij klmnop") for _ in range(rnd.randrange(1, n)))


def _http_first(rnd):  # noqa: PLR0911
    """The first segment of a stream: good, borderline and bad HTTP lines."""
    kind = rnd.choice(
        ["req", "req", "req", "resp", "resp", "bad_method", "no_ver", "http2", "icy", "cr_only",
         "no_lf", "lower", "space", "partial", "junk", "headers_only", "m_search", "dav"]
    )  # fmt: skip
    ver = rnd.choice([b"1.1", b"1.0", b"1.1", b"0.9", b"2.0", b"1.x"])
    uri = b"/p%d" % rnd.randrange(99)
    if kind == "req":
        m = rnd.choice(
            [
                b"GET",
                b"POST",
                b"HEAD",
                b"PUT",
                b"DELETE",
                b"OPTIONS",
                b"PATCH",
                b"CONNECT",
                b"TRACE",
            ]
        )
        return m + b" " + uri + b" HTTP/" + ver + b"\r\nHost: a.test\r\n\r\n"
    if kind == "dav":
        m = rnd.choice(
            [
                b"PROPFIND",
                b"MKCOL",
                b"LOCK",
                b"NOTIFY",
                b"SUBSCRIBE",
                b"M-SEARCH",
                b"SEARCH",
                b"UPDATE",
            ]
        )
        return m + b" " + uri + b" HTTP/1.1\r\nHost: a.test\r\n\r\n"
    if kind == "m_search":
        return b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\n\r\n'
    if kind == "resp":
        code = rnd.choice(
            [b"200 OK", b"404 Not Found", b"301 Moved", b"204 No Content", b"abc X", b"20 "]
        )
        return b"HTTP/" + ver + b" " + code + b"\r\nContent-Length: 0\r\n\r\n"
    if kind == "bad_method":
        return rnd.choice([b"get", b"FETCH", b"Get", b"GETX"]) + b" " + uri + b" HTTP/1.1\r\n\r\n"
    if kind == "no_ver":
        return b"GET " + uri + b"\r\nHost: a\r\n\r\n"
    if kind == "http2":
        return rnd.choice(
            [
                b"HTTP/2 200\r\n\r\n",
                b"HTTP/2 200 OK HTTP/1.1\r\n\r\n",
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            ]
        )
    if kind == "icy":
        return rnd.choice([b"ICY 200 OK\r\n\r\n", b"ICY 200 OK HTTP/1.0\r\n\r\n"])
    if kind == "cr_only":
        return b"GET / HTTP/1.1\r"
    if kind == "no_lf":
        return b"GET / HTTP/1.1"
    if kind == "lower":
        return b"GET / http/1.1\r\n\r\n"
    if kind == "space":
        return b" GET / HTTP/1.1\r\n\r\n"
    if kind == "partial":
        return (b"GET /long/path/that/goes/on HTTP/1.1\r\nHost: a.test\r\n\r\n")[
            : rnd.randrange(1, 40)
        ]
    if kind == "headers_only":
        return b"Host: a.test\r\nUser-Agent: x\r\n\r\n"
    return _text(rnd, 60)


def _dns_msg(rnd):
    counts = [(1, 0, 0, 0)] * 2 + [(1, 1, 0, 0), (0, 1, 0, 0), (1, 0, 1, 0), (2, 0, 0, 0)]
    counts += [(0, 0, 0, 0), (1, 1, 1, 1), (0, 0, 0, 1), (1, 0, 0, 1)]
    qd, an, ns, ar = rnd.choice(counts)
    resp = rnd.random() < 0.5
    opcode = rnd.choice([0, 0, 0, 0, 1, 2, 4, 5])
    flags = (
        (resp << 15)
        | (opcode << 11)
        | rnd.choice([0, 0x0100, 0x0180, 0x0400, 0x0020, 0x0040, 0x0010])
    )
    if rnd.random() < 0.1:
        flags ^= 1 << rnd.randrange(16)
    out = struct.pack(">HHHHHH", rnd.randrange(65536), flags, qd, an, ns, ar)
    name = b"\x03www\x07example\x03com\x00"
    for _ in range(qd):
        out += name + struct.pack(">HH", rnd.choice([1, 28, 15, 255]), 1)
    for _ in range(an + ns + ar):
        out += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(4)
    if rnd.random() < 0.15:
        out = out[: rnd.randrange(1, len(out) + 1)]
    if rnd.random() < 0.1:
        out += bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 20)))
    return out


def generate(out_dir, seed):
    rnd = random.Random(f"detect{seed}")
    os.makedirs(out_dir, exist_ok=True)
    w = PcapWriter(os.path.join(out_dir, f"detect_seed{seed}.pcap"), linktype=1)
    t = [1_700_000_000.0]
    used = set()

    def emit(pkt):
        pkt.time = t[0]
        t[0] += 0.001
        w.write(pkt)

    def l3(v6, a, b):
        if v6:
            return Ether() / IPv6(src=f"2001:db8::{a:x}", dst=f"2001:db8::{b:x}")
        return Ether() / IP(src=f"10.0.0.{a}", dst=f"10.0.1.{b}")

    def port(avoid):
        while True:
            p = rnd.choice(OWNED + [rnd.randrange(1, 65536)] * 6 + [rnd.randrange(1024, 10000)] * 3)
            if p not in avoid:
                return p

    for _ in range(STREAMS):
        v6 = rnd.random() < 0.2
        client = rnd.randrange(1024, 65536)
        while client in used or 6000 <= client <= 6063:  # X11 reassembles on its own
            client = rnd.randrange(1024, 65536)
        used.add(client)
        a, b = rnd.randrange(1, 250), rnd.randrange(1, 250)
        kind = rnd.choice(
            ["tcp_http"] * 5
            + ["tcp_late", "tcp_stop", "tcp_dns", "udp_dns", "udp_dns", "udp_http", "tcp_http_srv"]
        )
        # Known differences stay out of the corpus (see docs/tshark-behaviour.md); there are none
        # left for TCP. UDP 9955 is AllJoyn's (ARDP) port in tshark, a rule of its own that is
        # not modelled.
        udp_avoid = {9955} if kind.startswith("udp") else set()
        server = rnd.choice([53, 5353]) if kind == "tcp_dns" else port(udp_avoid)
        swap = rnd.random() < 0.3  # the server port is the lower one or the higher one
        cp, sp = (server, client) if swap else (client, server)
        if kind.startswith("tcp"):
            seq = rnd.randrange(1, 2**31)
            (v6_, a_, b_) = (v6, a, b)

            def seg(
                payload, to_server=True, flags="PA", seq_off=0, ends=(cp, sp, seq, v6_, a_, b_)
            ):
                cport, sport, seq0, six, ca, sa = ends
                if to_server:
                    p = l3(six, ca, sa) / TCP(
                        sport=cport, dport=sport, seq=seq0 + seq_off, ack=1, flags=flags
                    )
                else:
                    p = l3(six, sa, ca) / TCP(
                        sport=sport, dport=cport, seq=seq0 + seq_off, ack=1, flags=flags
                    )
                return p / Raw(payload) if payload else p

            if kind == "tcp_http":
                first = _http_first(rnd)
                emit(seg(first))
                off = len(first)
                for _ in range(rnd.randrange(0, 3)):
                    more = rnd.choice(
                        [
                            b"GET /x HTTP/1.1\r\n\r\n",
                            b"rest of the body",
                            b"\x00\x01\x02",
                            b"Host: a\r\n\r\n",
                        ]
                    )
                    emit(seg(more, seq_off=off))
                    off += len(more)
                emit(
                    seg(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
                        to_server=False,
                        seq_off=0,
                    )
                )
            elif kind == "tcp_http_srv":
                first = _http_first(rnd)
                emit(seg(first, to_server=False))
                emit(seg(b"GET / HTTP/1.1\r\n\r\n"))
            elif kind == "tcp_late":
                # not HTTP at first (the guess fails per segment), then a request
                junk = _text(rnd, 30)
                emit(seg(junk))
                emit(seg(_http_first(rnd), seq_off=len(junk)))
                emit(seg(b"POST /a HTTP/1.1\r\nContent-Length: 0\r\n\r\n", seq_off=len(junk) + 40))
            elif kind == "tcp_stop":
                # a good request binds the conversation; the next segments are no longer HTTP-shaped
                first = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
                emit(seg(first))
                tail = rnd.choice(
                    [
                        b"\x16\x03\x01\x00\x05hello",
                        b"Host: a.test\r\n\r\n",
                        b"not http at all\n",
                        b"HTTP/1.1 200 OK\r\n\r\n",
                    ]
                )
                emit(seg(tail, seq_off=len(first)))
            else:  # tcp_dns: DNS over TCP, a length prefix and a message
                first = b""
                for _ in range(rnd.randrange(1, 4)):  # a segment can carry several messages
                    m = _dns_msg(rnd)
                    first += struct.pack(">H", len(m)) + m
                if rnd.random() < 0.25:  # a length that announces more than the segment carries
                    m = _dns_msg(rnd)
                    first += struct.pack(">H", len(m) + rnd.randrange(1, 80)) + m
                emit(seg(first))
                off = len(first)
                for _ in range(rnd.randrange(0, 3)):  # more segments: the rest, or new messages
                    m = _dns_msg(rnd)
                    more = rnd.choice([m, struct.pack(">H", len(m)) + m, _text(rnd, 20)])
                    emit(seg(more, seq_off=off))
                    off += len(more)
                m = _dns_msg(rnd)
                emit(seg(struct.pack(">H", len(m)) + m, to_server=False))
        elif kind == "udp_dns":
            m = _dns_msg(rnd)
            base = l3(v6, a, b)
            emit(base / UDP(sport=cp, dport=sp) / Raw(m))
            m2 = _dns_msg(rnd)
            emit(l3(v6, b, a) / UDP(sport=sp, dport=cp) / Raw(m2))
        else:  # udp_http
            base = l3(v6, a, b)
            first = _http_first(rnd)
            if first.startswith(b"PRI "):  # tshark counts a TCP stream for it, see #NNN
                first = b"GET / HTTP/1.1\r\n\r\n"
            emit(base / UDP(sport=cp, dport=sp) / Raw(first))
    w.close()


if __name__ == "__main__":
    generate(sys.argv[1], int(sys.argv[2]))
