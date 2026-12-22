#!/usr/bin/env python3
"""Captures for the conn.log details oxiwatch matches against Zeek (issue #565), built byte by byte.

  conn_tcp_history.pcap  retransmissions (T/t, counted logarithmically), zero windows (W/w),
                         content gaps (G/g, missed_bytes), SYN+FIN (Q), FIN+RST (I), repeated
                         SYN/FIN/RST with the same or another sequence number, FIN with data
  conn_flip.pcap         who is the originator: SYN-ACK first, likely server ports (TCP and UDP),
                         a DNS response seen first
  conn_fragments.pcap    IPv4 and IPv6 fragments: in order, out of order, duplicated, incomplete
  conn_checksums.pcap    bad TCP and UDP checksums (letter C when checksums are checked)
  conn_timers.pcap       when Zeek's TCP timers end a connection, so that a later packet on the
                         same endpoints starts a new one; DNS sessions; a gap on an unusual port

Usage: gen_conn_gaps.py <outdir>
Every capture is Ethernet; checksums are correct unless the case is about them.
"""

from __future__ import annotations

import ipaddress
import os
import struct
import sys

T0 = 1700000000.0


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def addr(a: str) -> bytes:
    return ipaddress.ip_address(a).packed


def pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    if ":" in src:
        return addr(src) + addr(dst) + struct.pack(">IxxxB", length, proto)
    return addr(src) + addr(dst) + struct.pack(">xBH", proto, length)


def tcp(src, dst, sport, dport, seq, ack, flags, win=8192, data=b"", bad=False) -> bytes:
    h = struct.pack(
        ">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, win, 0, 0
    )
    seg = h + data
    c = csum(pseudo(src, dst, 6, len(seg)) + seg) ^ (0x5555 if bad else 0)
    return seg[:16] + struct.pack(">H", c) + seg[18:]


def udp(src, dst, sport, dport, data, bad=False, zero=False) -> bytes:
    seg = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
    c = 0 if zero else csum(pseudo(src, dst, 17, len(seg)) + seg) ^ (0x5555 if bad else 0)
    if c == 0 and not zero:
        c = 0xFFFF
    return seg[:6] + struct.pack(">H", c) + seg[8:]


def ip4(src, dst, proto, payload, ident=1, offset=0, more=False, total=None) -> bytes:
    total = 20 + len(payload) if total is None else total
    word = (offset // 8) | (0x2000 if more else 0)
    h = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, total, ident, word, 64, proto, 0, addr(src), addr(dst)
    )
    return h[:10] + struct.pack(">H", csum(h)) + h[12:] + payload


def ip6(src, dst, nxt, payload) -> bytes:
    return struct.pack(">IHBB", 0x60000000, len(payload), nxt, 64) + addr(src) + addr(dst) + payload


def frag6(nxt, ident, offset, more, data) -> bytes:
    return struct.pack(">BBHI", nxt, 0, offset | (1 if more else 0), ident) + data


def eth(ip: bytes) -> bytes:
    kind = b"\x86\xdd" if ip[0] >> 4 == 6 else b"\x08\x00"
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01" + kind + ip


def write(path: str, frames: list[tuple[float, bytes]]) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, data in sorted(frames, key=lambda x: x[0]):
            sec = int(t)
            usec = round((t - sec) * 1e6)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)


class Tcp:
    """One TCP connection: client `c` (port `cport`) talks to server `s` (port `sport`)."""

    def __init__(self, out, t, c, s, cport, sport, isn=(1000, 5000)):
        self.out, self.t = out, t
        self.ends = {"c": (c, cport), "s": (s, sport)}
        self.seq = {"c": isn[0], "s": isn[1]}

    def send(self, who, flags, data=b"", seq=None, ack=None, win=8192, bad=False, dt=0.01):
        peer = "s" if who == "c" else "c"
        (a, ap), (b, bp) = self.ends[who], self.ends[peer]
        s = self.seq[who] if seq is None else seq
        k = self.seq[peer] if ack is None else ack
        seg = tcp(a, b, ap, bp, s, k, flags, win, data, bad)
        ip = ip6(a, b, 6, seg) if ":" in a else ip4(a, b, 6, seg)
        self.t += dt
        self.out.append((self.t, eth(ip)))
        if seq is None:
            self.seq[who] += len(data) + (1 if flags & (SYN | FIN) else 0)

    def handshake(self):
        self.send("c", SYN)
        self.send("s", SYN | ACK)
        self.send("c", ACK)

    def close(self):
        self.send("c", FIN | ACK)
        self.send("s", FIN | ACK)
        self.send("c", ACK)


FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
C4, S4 = "10.1.0.1", "10.1.0.2"


def tcp_history(path):
    out: list[tuple[float, bytes]] = []
    t = T0

    def conn(port, server_port=80, c=C4, s=S4):
        nonlocal t
        t += 10
        return Tcp(out, t, c, s, port, server_port)

    # Retransmissions: one, then thirteen of the same segment (T, then TT at the tenth); one by
    # the responder (t).
    k = conn(40001)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 100)
    first = k.seq["c"]
    k.send("c", PSH | ACK, b"b" * 100)
    k.send("c", PSH | ACK, b"b" * 100, seq=first)
    k.send("s", PSH | ACK, b"r" * 50)
    k.send("s", PSH | ACK, b"r" * 50, seq=k.seq["s"] - 50)
    for _ in range(12):
        k.send("c", PSH | ACK, b"b" * 100, seq=first)
    k.send("s", ACK)
    k.close()
    # A hundred and one retransmissions (TTT).
    k = conn(40002)
    k.handshake()
    k.send("c", PSH | ACK, b"x" * 10)
    for _ in range(101):
        k.send("c", PSH | ACK, b"x" * 10, seq=k.seq["c"] - 10, dt=0.001)
    k.close()
    # A retransmission that only partly overlaps (its end is new data: not a retransmission).
    k = conn(40003)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 100)
    k.send("c", PSH | ACK, b"b" * 100, seq=k.seq["c"] - 50)
    k.seq["c"] += 50
    k.close()
    # Zero windows: the responder twice (one w), then after the originator's FIN (not counted),
    # and with a RST (not counted).
    k = conn(40004)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 100)
    k.send("s", ACK, win=0)
    k.send("s", ACK, win=0)
    k.send("s", ACK, win=4096)
    k.send("c", PSH | ACK, b"a" * 100, win=0)
    k.send("c", FIN | ACK)
    k.send("s", ACK, win=0)
    k.send("s", RST | ACK, win=0)
    # Zero window advertised by the originator eleven times (W, then WW).
    k = conn(40005)
    k.handshake()
    k.send("s", PSH | ACK, b"r" * 20)
    for _ in range(11):
        k.send("c", ACK, win=0)
    k.close()
    # Content gap: the second segment is missing and the responder acknowledges past it.
    k = conn(40006)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 100)
    k.seq["c"] += 100
    k.send("c", PSH | ACK, b"c" * 100)
    k.send("s", ACK)
    k.send("s", PSH | ACK, b"r" * 30)
    k.seq["s"] += 70
    k.send("s", PSH | ACK, b"t" * 30)
    k.send("c", ACK)
    k.close()
    # A gap acknowledged only by the FIN or RST at the end (Zeek does not flag those).
    k = conn(40007)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 100)
    k.seq["c"] += 100
    k.send("s", FIN | ACK)
    k.send("c", FIN | ACK)
    k.send("s", ACK)
    # SYN+FIN (Q), and SYN+RST (Q).
    k = conn(40008)
    k.send("c", SYN | FIN)
    k = conn(40009)
    k.send("c", SYN)
    k.send("s", SYN | RST | ACK)
    # FIN+RST (I) after a handshake.
    k = conn(40010)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 10)
    k.send("s", FIN | RST | ACK)
    # Repeated SYN with the same sequence number (one S) and with another one (two S).
    k = conn(40011)
    k.send("c", SYN)
    k.send("c", SYN, seq=k.seq["c"] - 1)
    k.send("c", SYN, seq=77777)
    k.seq["c"] = 77778
    k.send("s", SYN | ACK)
    k.send("c", ACK)
    k.close()
    # FIN with data (F, no D); the FIN repeated (one F); a FIN at another sequence number (two F).
    k = conn(40012)
    k.handshake()
    k.send("c", FIN | PSH | ACK, b"bye" * 10)
    k.send("c", FIN | PSH | ACK, b"bye" * 10, seq=k.seq["c"] - 31)
    k.send("s", ACK)
    k.send("c", FIN | ACK, seq=k.seq["c"] + 5)
    k.send("s", FIN | ACK)
    k.send("c", ACK)
    # RSTs with different sequence numbers (two R) and the same one (one R).
    k = conn(40013)
    k.handshake()
    k.send("s", RST | ACK)
    k.send("s", RST | ACK)
    k.send("s", RST | ACK, seq=k.seq["s"] + 1000)
    # Data without a handshake (partial connection), with a retransmission.
    k = conn(40014)
    k.send("c", PSH | ACK, b"p" * 40)
    k.send("s", ACK)
    k.send("c", PSH | ACK, b"p" * 40, seq=k.seq["c"] - 40)
    k.send("c", PSH | ACK, b"q" * 40)
    # Data with the SYN (SYN carries data: S only), then a retransmission of that data.
    k = conn(40015)
    k.send("c", SYN, b"early")
    k.send("s", SYN | ACK)
    k.send("c", ACK)
    k.send("c", PSH | ACK, b"early", seq=k.seq["c"] - 5)
    k.close()
    # IPv6 with a retransmission and a zero window.
    k = conn(40016, c="2001:db8::1", s="2001:db8::2")
    k.handshake()
    k.send("c", PSH | ACK, b"6" * 60)
    k.send("c", PSH | ACK, b"6" * 60, seq=k.seq["c"] - 60)
    k.send("s", ACK, win=0)
    k.close()
    # Retransmission after the connection closed.
    k = conn(40017)
    k.handshake()
    k.send("c", PSH | ACK, b"z" * 20)
    k.close()
    k.send("c", PSH | ACK, b"z" * 20, seq=k.seq["c"] - 21)
    write(path, out)


def flip(path):
    out: list[tuple[float, bytes]] = []
    t = T0
    c, s = "10.2.0.1", "10.2.0.2"

    def conn(cport, sport):
        nonlocal t
        t += 10
        return Tcp(out, t, c, s, cport, sport)

    # A lone SYN-ACK from a likely server port (flipped when the connection starts).
    conn(40001, 80).send("s", SYN | ACK)
    # A lone SYN-ACK between two ports that are not likely server ports (not flipped).
    conn(40002, 40003).send("s", SYN | ACK)
    # SYN-ACK first between unlikely ports, then the ACK (flipped at the ACK: ^h).
    k = conn(40004, 40005)
    k.send("s", SYN | ACK)
    k.send("c", ACK)
    k.send("c", PSH | ACK, b"hello")
    # SYN-ACK first between unlikely ports, then data from the SYN-ACK's sender.
    k = conn(40006, 40007)
    k.send("s", SYN | ACK)
    k.send("s", PSH | ACK, b"hello")
    # Data first from a likely server port to an unlikely one.
    k = conn(40008, 80)
    k.send("s", PSH | ACK, b"response")
    k.send("c", ACK)
    # Data first between two likely server ports: from the higher one and from the lower one.
    k = conn(8080, 443)
    k.send("c", PSH | ACK, b"x" * 10)
    k = conn(443, 8080)
    k.send("c", PSH | ACK, b"x" * 10)
    # A SYN-ACK between two likely server ports.
    conn(443, 8080).send("s", SYN | ACK)
    # A RST first from a likely server port.
    conn(40009, 80).send("s", RST | ACK)
    # A pure ACK first from a likely server port.
    conn(40010, 22).send("s", ACK)

    def u(t_, a, b, sp, dp, data):
        seg = udp(a, b, sp, dp, data)
        out.append((t_, eth(ip6(a, b, 17, seg) if ":" in a else ip4(a, b, 17, seg))))

    query = bytes.fromhex("12340100000100000000000003777777076578616d706c6503636f6d0000010001")
    answer = (
        bytes.fromhex("1234818000010001000000000377777707")
        + query[17:]
        + bytes.fromhex("c00c000100010000003c00045db8d822")
    )
    t += 10
    # UDP from a likely server port to an unlikely one (flipped when it starts).
    u(t, c, s, 53, 40020, b"not dns at all")
    t += 10
    u(t, c, s, 123, 40021, b"\x24" + bytes(47))
    u(t + 0.01, s, c, 40021, 123, b"\x23" + bytes(47))
    t += 10
    # UDP between two likely server ports (not flipped).
    u(t, c, s, 123, 53, query)
    t += 10
    # A DNS response sent to port 53 first (flipped by the DNS analyzer): alone, then followed
    # by more messages each way.
    u(t, c, s, 40022, 53, answer)
    t += 10
    u(t, c, s, 40023, 53, answer)
    u(t + 0.01, s, c, 53, 40023, query)
    u(t + 0.02, c, s, 40023, 53, answer)
    u(t + 0.03, s, c, 53, 40023, query)
    t += 10
    # A query, then a response (ordinary).
    u(t, c, s, 40024, 53, query)
    u(t + 0.01, s, c, 53, 40024, answer)
    t += 10
    # A response first to a multicast address (not flipped).
    u(t, c, "224.0.0.251", 40025, 5353, answer)
    t += 10
    # A response first that is only a DNS header (flipped), and one shorter than a header (not).
    u(t, c, s, 40026, 53, answer[:12])
    t += 10
    u(t, c, s, 40027, 53, answer[:11])
    t += 10
    # A response first on mDNS and LLMNR ports, and on an unrelated port.
    u(t, c, s, 40028, 5353, answer)
    t += 10
    u(t, c, s, 40029, 5355, answer)
    t += 10
    u(t, c, s, 40030, 9999, answer)
    t += 10
    # A response first over IPv6.
    u(t, "2001:db8::1", "2001:db8::2", 40031, 53, answer)
    write(path, out)


def fragments(path):
    out: list[tuple[float, bytes]] = []
    t = T0
    c, s = "10.3.0.1", "10.3.0.2"

    def frags(t_, ident, seg, sizes, order=None, proto=17, dup=None):
        pieces, off = [], 0
        for n in sizes:
            part = seg[off : off + n]
            pieces.append(ip4(c, s, proto, part, ident, off, off + n < len(seg)))
            off += n
        idx = list(range(len(pieces))) if order is None else order
        for j, i in enumerate(idx):
            out.append((t_ + 0.01 * j, eth(pieces[i])))
        if dup is not None:
            out.append((t_ + 0.01 * len(idx), eth(pieces[dup])))

    big = udp(c, s, 5000, 6000, bytes(range(256)) * 12)
    # In order, out of order, with a duplicate.
    frags(t + 10, 1, big, [1480, 1480, 1120])
    frags(t + 20, 2, udp(c, s, 5001, 6000, bytes(3000)), [1480, 1480, 1048], order=[2, 0, 1])
    frags(t + 30, 3, udp(c, s, 5002, 6000, bytes(2000)), [1000, 1008], dup=0)
    # Incomplete (the middle fragment never comes).
    seg = udp(c, s, 5003, 6000, bytes(3000))
    out.append((t + 40, eth(ip4(c, s, 17, seg[:1480], 4, 0, True))))
    out.append((t + 40.01, eth(ip4(c, s, 17, seg[2960:], 4, 2960, False))))
    # A fragmented TCP segment inside a connection.
    t += 50
    k = Tcp(out, t, c, s, 40001, 80)
    k.handshake()
    seg = tcp(c, s, 40001, 80, k.seq["c"], k.seq["s"], PSH | ACK, 8192, b"D" * 2000)
    k.seq["c"] += 2000
    out.append((k.t + 0.01, eth(ip4(c, s, 6, seg[:1480], 9, 0, True))))
    out.append((k.t + 0.02, eth(ip4(c, s, 6, seg[1480:], 9, 1480, False))))
    k.t += 0.02
    k.send("s", ACK)
    k.close()
    # A fragmented ICMP echo and its reply.
    t += 10
    body = bytes(1600)
    echo = struct.pack(">BBHHH", 8, 0, 0, 7, 1) + body
    echo = echo[:2] + struct.pack(">H", csum(echo)) + echo[4:]
    out.append((t, eth(ip4(c, s, 1, echo[:1480], 11, 0, True))))
    out.append((t + 0.01, eth(ip4(c, s, 1, echo[1480:], 11, 1480, False))))
    rep = struct.pack(">BBHHH", 0, 0, 0, 7, 1) + body
    rep = rep[:2] + struct.pack(">H", csum(rep)) + rep[4:]
    out.append((t + 0.02, eth(ip4(s, c, 1, rep[:1480], 12, 0, True))))
    out.append((t + 0.03, eth(ip4(s, c, 1, rep[1480:], 12, 1480, False))))
    # IPv6 fragments of one UDP datagram, out of order.
    t += 10
    a, b = "2001:db8::1", "2001:db8::2"
    seg = udp(a, b, 5004, 6000, bytes(2500))
    first = frag6(17, 99, 0, True, seg[:1448])
    second = frag6(17, 99, 1448, False, seg[1448:])
    out.append((t, eth(ip6(a, b, 44, second))))
    out.append((t + 0.01, eth(ip6(a, b, 44, first))))
    # Two datagrams with the same identification one after the other.
    t += 10
    frags(t, 20, udp(c, s, 5005, 6000, bytes(1600)), [1480, 128])
    frags(t + 1, 20, udp(c, s, 5005, 6000, bytes(1700)), [1480, 228])
    write(path, out)


def checksums(path):
    out: list[tuple[float, bytes]] = []
    t = T0 + 10
    c, s = "10.4.0.1", "10.4.0.2"
    k = Tcp(out, t, c, s, 40001, 80)
    k.handshake()
    k.send("c", PSH | ACK, b"good" * 10)
    k.send("c", PSH | ACK, b"bad!" * 10, bad=True)
    k.send("s", PSH | ACK, b"bad" * 10, bad=True)
    k.close()

    def u(t_, a, b, sp, dp, data, **kw):
        seg = udp(a, b, sp, dp, data, **kw)
        out.append((t_, eth(ip6(a, b, 17, seg) if ":" in a else ip4(a, b, 17, seg))))

    u(t + 10, c, s, 5000, 6000, b"bad", bad=True)
    u(t + 10.01, s, c, 6000, 5000, b"good")
    u(t + 20, c, s, 5001, 6000, b"zero", zero=True)
    u(t + 20.01, s, c, 6000, 5001, b"bad", bad=True)
    u(t + 30, "2001:db8::1", "2001:db8::2", 5002, 6000, b"bad6", bad=True)
    u(t + 40, "2001:db8::1", "2001:db8::2", 5003, 6000, b"zero6", zero=True)
    # Eleven bad TCP segments (C, then CC).
    k = Tcp(out, t + 50, c, s, 40002, 80)
    k.handshake()
    for _ in range(11):
        k.send("c", PSH | ACK, b"x" * 5, bad=True)
    k.close()
    write(path, out)


def timers(path):
    out: list[tuple[float, bytes]] = []
    c, s = "10.5.0.1", "10.5.0.2"
    t = T0

    def conn(port, sport=80):
        nonlocal t
        t += 100
        return Tcp(out, t, c, s, port, sport)

    # Data 4 s and 6 s after a complete close (removed 5 s after the last packet).
    k = conn(40001)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 10)
    k.close()
    k.send("c", PSH | ACK, b"late", dt=4)
    k.send("c", PSH | ACK, b"later", dt=6)
    # A SYN repeated with the same sequence number 4 s and then 7 s later (attempt timer).
    k = conn(40002)
    k.send("c", SYN)
    k.send("c", SYN, seq=k.seq["c"] - 1, dt=4)
    k.send("c", SYN, seq=k.seq["c"] - 1, dt=7)
    # A FIN with no answer, then data 20 s later (expire timer, half closed, peer silent).
    k = conn(40003)
    k.send("c", SYN)
    k.send("c", FIN, seq=k.seq["c"])
    k.send("c", PSH | ACK, b"x", dt=20)
    # Established, the originator closes, then silence for 20 s, then the responder's data.
    k = conn(40004)
    k.handshake()
    k.send("c", FIN | ACK)
    k.send("s", PSH | ACK, b"y" * 5, dt=20)
    # A RST then data 3 s and 9 s later.
    k = conn(40005)
    k.handshake()
    k.send("s", RST | ACK)
    k.send("c", PSH | ACK, b"z", dt=3)
    k.send("c", PSH | ACK, b"z", dt=6)
    # Data only, one way, with gaps of 30 s (no timer ends it).
    k = conn(40006)
    for _ in range(4):
        k.send("c", PSH | ACK, b"w" * 3, dt=30)
    # A gap on a port with no analyzer.
    k = conn(40007, 7777)
    k.handshake()
    k.send("c", PSH | ACK, b"a" * 10)
    k.seq["c"] += 10
    k.send("c", PSH | ACK, b"b" * 10)
    k.send("s", ACK)
    k.close()

    def u(t_, a, b, sp, dp, data):
        out.append((t_, eth(ip4(a, b, 17, udp(a, b, sp, dp, data)))))

    query = bytes.fromhex("12340100000100000000000003777777076578616d706c6503636f6d0000010001")
    # DNS on port 53: queries 5 s, 12 s and 25 s apart.
    t += 100
    for dt in (0, 5, 17, 42):
        u(t + dt, c, s, 40008, 53, query)
    # The same on a port without the DNS analyzer.
    t += 100
    for dt in (0, 5, 17, 42):
        u(t + dt, c, s, 40009, 9999, query)
    write(path, out)


def main() -> None:
    d = sys.argv[1]
    tcp_history(os.path.join(d, "conn_tcp_history.pcap"))
    flip(os.path.join(d, "conn_flip.pcap"))
    fragments(os.path.join(d, "conn_fragments.pcap"))
    checksums(os.path.join(d, "conn_checksums.pcap"))
    timers(os.path.join(d, "conn_timers.pcap"))


if __name__ == "__main__":
    main()
