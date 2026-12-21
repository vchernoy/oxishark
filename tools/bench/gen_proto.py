#!/usr/bin/env python3
"""Seeded generator of well-formed HTTP, DNS, ICMP and ARP traffic of a chosen size (no scapy).

usage: gen_proto.py <out.pcap> <size MB> [seed]

Conversations are complete and valid: TCP handshake, a request, a response split into 1448-byte
segments with an ACK for every second one, FIN exchange; DNS query and response; ICMP echo and
reply; ARP request and reply. Several conversations overlap in time (about 40 are active at once)
and packets are written in timestamp order. Addresses are 10.0.0.0/16 clients and 192.0.2.0/24
servers, ports are ephemeral. TCP and UDP checksums are left 0 (as with checksum offload; neither
tshark nor oxishark checks them by default), the IPv4 header checksum is computed. The same
arguments always give the same bytes. Output goes to a git-ignored directory (bench-data/).

Mix by bytes is roughly 95% HTTP, the rest DNS, ICMP and ARP; by packets about 80% HTTP.
"""

import heapq
import random
import struct
import sys

MSS = 1448
HOSTS = ["www.example.com", "api.example.net", "static.example.org", "cdn.example.com", "shop.test"]
PATHS = ["/", "/index.html", "/api/v1/items", "/img/logo.png", "/static/app.js", "/search?q=a&b=2"]
NAMES = [f"host{i}.example.{t}" for i in range(200) for t in ("com", "net", "org")]


def csum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip4(src, dst, proto, payload, ident):
    hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, src, dst
    )
    return hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:] + payload


def eth(src, dst, etype, payload):
    return dst + src + struct.pack("!H", etype) + payload


def mac(n):
    return b"\x02\x00\x00\x00" + struct.pack("!H", n & 0xFFFF)


class Gen:
    def __init__(self, seed):
        self.r = random.Random(seed)
        self.ident = 0

    def tcp(self, c, s, sport, dport, seq, ack, flags, data=b"", rev=False):
        (a, b, ma, mb) = c
        if rev:
            a, b, ma, mb, sport, dport = b, a, mb, ma, dport, sport
        hdr = struct.pack(
            "!HHIIBBHHH",
            sport,
            dport,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            5 << 4,
            flags,
            65535,
            0,
            0,
        )
        self.ident = (self.ident + 1) & 0xFFFF
        return eth(ma, mb, 0x0800, ip4(a, b, 6, hdr + data, self.ident))

    def http(self, t0):
        r = self.r
        cn = r.randrange(1, 60000)
        sn = r.randrange(1, 200)
        c = (bytes([10, 0, cn >> 8, cn & 255]), bytes([192, 0, 2, sn]), mac(cn), mac(0x8000 + sn))
        sport, dport = r.randrange(32768, 61000), 80
        isn, ssn = r.getrandbits(32), r.getrandbits(32)
        host, path = r.choice(HOSTS), r.choice(PATHS)
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: bench/1\r\nAccept: */*\r\n\r\n"
        ).encode()
        n = r.choice([0, 300, 1200, 5000, 20000, 60000, 150000])
        body = r.randbytes(n)
        resp = (
            f"HTTP/1.1 200 OK\r\nServer: bench\r\nContent-Type: application/octet-stream\r\n"
            f"Content-Length: {n}\r\n\r\n"
        ).encode() + body
        out = []
        t = t0
        rtt = 0.0002 + r.random() * 0.002

        def add(frame):
            out.append((t, frame))

        add(self.tcp(c, 0, sport, dport, isn, 0, 0x02))
        t += rtt
        add(self.tcp(c, 0, sport, dport, ssn, isn + 1, 0x12, rev=True))
        t += rtt
        add(self.tcp(c, 0, sport, dport, isn + 1, ssn + 1, 0x10))
        cseq, sseq = isn + 1, ssn + 1
        add(self.tcp(c, 0, sport, dport, cseq, sseq, 0x18, req))
        cseq += len(req)
        t += rtt
        add(self.tcp(c, 0, sport, dport, sseq, cseq, 0x10, rev=True))
        t += rtt / 2
        segs = [resp[i : i + MSS] for i in range(0, len(resp), MSS)]
        for i, seg in enumerate(segs):
            last = i == len(segs) - 1
            add(self.tcp(c, 0, sport, dport, sseq, cseq, 0x18 if last else 0x10, seg, rev=True))
            sseq += len(seg)
            t += 0.00002
            if i % 2 == 1 or last:
                t += rtt / 2
                add(self.tcp(c, 0, sport, dport, cseq, sseq, 0x10))
        t += rtt
        add(self.tcp(c, 0, sport, dport, cseq, sseq, 0x11))
        t += rtt
        add(self.tcp(c, 0, sport, dport, sseq, cseq + 1, 0x11, rev=True))
        t += rtt
        add(self.tcp(c, 0, sport, dport, cseq + 1, sseq + 1, 0x10))
        return out

    def dns(self, t0):
        r = self.r
        cn = r.randrange(1, 60000)
        cip, sip = bytes([10, 0, cn >> 8, cn & 255]), bytes([192, 0, 2, 53])
        name = r.choice(NAMES)
        q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"
        tid, sport = r.getrandbits(16), r.randrange(32768, 61000)
        qry = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)
        addrs = [bytes([203, 0, 113, r.randrange(1, 255)]) for _ in range(r.randrange(1, 4))]
        ans = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + a for a in addrs)
        rsp = (
            struct.pack("!HHHHHH", tid, 0x8180, 1, len(addrs), 0, 0)
            + q
            + struct.pack("!HH", 1, 1)
            + ans
        )
        out = []
        for i, (a, b, sp, dp, d) in enumerate(
            ((cip, sip, sport, 53, qry), (sip, cip, 53, sport, rsp))
        ):
            self.ident = (self.ident + 1) & 0xFFFF
            udp = struct.pack("!HHHH", sp, dp, 8 + len(d), 0) + d
            ma, mb = (mac(cn), mac(0x8000 + 53)) if i == 0 else (mac(0x8000 + 53), mac(cn))
            out.append((t0 + i * 0.0004, eth(ma, mb, 0x0800, ip4(a, b, 17, udp, self.ident))))
        return out

    def icmp(self, t0):
        r = self.r
        cn, sn = r.randrange(1, 60000), r.randrange(1, 200)
        a, b = bytes([10, 0, cn >> 8, cn & 255]), bytes([192, 0, 2, sn])
        ident, seq = r.getrandbits(16), r.randrange(1000)
        data = r.randbytes(56)
        out = []
        for i, (src, dst, ty) in enumerate(((a, b, 8), (b, a, 0))):
            m = struct.pack("!BBHHH", ty, 0, 0, ident, seq) + data
            m = m[:2] + struct.pack("!H", csum(m)) + m[4:]
            self.ident = (self.ident + 1) & 0xFFFF
            ma, mb = (mac(cn), mac(0x8000 + sn)) if i == 0 else (mac(0x8000 + sn), mac(cn))
            out.append((t0 + i * 0.0003, eth(ma, mb, 0x0800, ip4(src, dst, 1, m, self.ident))))
        return out

    def arp(self, t0):
        r = self.r
        cn, sn = r.randrange(1, 60000), r.randrange(1, 200)
        a, b = bytes([10, 0, cn >> 8, cn & 255]), bytes([10, 0, 255, sn])
        req = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac(cn), a, bytes(6), b)
        rep = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, mac(0x9000 + sn), b, mac(cn), a)
        return [
            (t0, eth(mac(cn), b"\xff" * 6, 0x0806, req)),
            (t0 + 0.0002, eth(mac(0x9000 + sn), mac(cn), 0x0806, rep)),
        ]

    def conversation(self, t0):
        x = self.r.random()
        if x < 0.30:
            return self.http(t0)
        if x < 0.60:
            return self.dns(t0)
        if x < 0.80:
            return self.icmp(t0)
        return self.arp(t0)


def main():
    path, mb = sys.argv[1], float(sys.argv[2])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    target = int(mb * 1_000_000)
    g = Gen(seed)
    size = 24
    t_base = 1_700_000_000.0
    window = 1.0
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        while size < target:
            heap = []
            n = 0
            for _ in range(80):
                for pkt in g.conversation(t_base + g.r.random() * window * 0.5):
                    heapq.heappush(heap, (pkt[0], n, pkt[1]))
                    n += 1
            while heap:
                ts, _, frame = heapq.heappop(heap)
                sec = int(ts)
                f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(frame), len(frame)))
                f.write(frame)
                size += 16 + len(frame)
            t_base += window


if __name__ == "__main__":
    main()
