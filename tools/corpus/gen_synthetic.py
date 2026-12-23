#!/usr/bin/env python3
"""Synthetic pcaps: full control over the bytes, including "bad" cases."""

import os
import sys

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Dot1Q,
    Ether,
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrFragment,
    Raw,
    fragment,
    fragment6,
    wrpcap,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "synthetic")
os.makedirs(OUT, exist_ok=True)
M1, M2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
C, S, D = "10.0.0.5", "93.184.216.34", "10.0.0.1"
E, R = Ether(src=M1, dst=M2), Ether(src=M2, dst=M1)


def save(name, pkts, t0=1700000000.0, folder=OUT):
    for i, p in enumerate(pkts):
        p.time = t0 + i * 0.01
    wrpcap(os.path.join(folder, name + ".pcap"), pkts)


# 1. DNS: query/response
save(
    "dns_basic",
    [
        E
        / IP(src=C, dst=D)
        / UDP(sport=53124, dport=53)
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com")),
        R
        / IP(src=D, dst=C)
        / UDP(sport=53, dport=53124)
        / DNS(
            id=0x1234,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname="example.com"),
            an=DNSRR(rrname="example.com", ttl=300, rdata=S),
        ),
    ],
)

# 2. TCP + HTTP (handshake, GET, 200)
req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
body = b"<html>hi</html>"
resp = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body
)
sp, dp = 40000, 80
save(
    "tcp_http",
    [
        E / IP(src=C, dst=S) / TCP(sport=sp, dport=dp, flags="S", seq=1000),
        R / IP(src=S, dst=C) / TCP(sport=dp, dport=sp, flags="SA", seq=5000, ack=1001),
        E / IP(src=C, dst=S) / TCP(sport=sp, dport=dp, flags="A", seq=1001, ack=5001),
        E / IP(src=C, dst=S) / TCP(sport=sp, dport=dp, flags="PA", seq=1001, ack=5001) / Raw(req),
        R
        / IP(src=S, dst=C)
        / TCP(sport=dp, dport=sp, flags="PA", seq=5001, ack=1001 + len(req))
        / Raw(resp),
    ],
)

# 3. TCP with options (MSS, WScale, SACK, Timestamp)
save(
    "tcp_options",
    [
        E
        / IP(src=C, dst=S)
        / TCP(
            sport=41000,
            dport=443,
            flags="S",
            seq=1,
            options=[
                ("MSS", 1460),
                ("SAckOK", b""),
                ("Timestamp", (111, 0)),
                ("NOP", None),
                ("WScale", 7),
            ],
        ),
    ],
)

# 4. ARP, ICMP, ICMPv6
save(
    "arp_icmp",
    [
        Ether(src=M1, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=C, pdst=D, hwsrc=M1),
        Ether(src=M2, dst=M1) / ARP(op=2, psrc=D, pdst=C, hwsrc=M2, hwdst=M1),
        E / IP(src=C, dst=D) / ICMP(type=8, code=0) / Raw(b"ping"),
        E / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest(),
    ],
)

# 5. VLAN (802.1Q)
save("vlan", [E / Dot1Q(vlan=100) / IP(src=C, dst=D) / UDP(sport=1000, dport=2000) / Raw(b"vlan")])

# 6. IPv4 fragmentation (UDP 3000 bytes -> 3 fragments)
frags = fragment(
    E / IP(src=C, dst=D, id=777) / UDP(sport=5000, dport=6000) / Raw(b"A" * 3000), fragsize=1000
)
save("ipv4_fragments", list(frags))

# 6b. IPv6 fragmentation (UDP 3000 bytes, the last fragment arriving before the middle ones). Not in
# the corpus until the statistics tables count such datagrams (#800).
frags6 = fragment6(
    E
    / IPv6(src="2001:db8::1", dst="2001:db8::2")
    / IPv6ExtHdrFragment(id=777)
    / UDP(sport=5000, dport=6000)
    / Raw(b"A" * 3000),
    1000,
)
save(
    "ipv6_fragments",
    [frags6[0], frags6[-1], *frags6[1:-1]],
    folder=os.path.join(ROOT, "crates/oxishark-core/tests/data"),
)

# 7. Corrupted/truncated frames -- the parser must not panic
good = bytes(E / IP(src=C, dst=D) / TCP(sport=1, dport=2, flags="S"))
trunc = [Ether(good[:n]) if n >= 14 else Raw(good[:n]) for n in (13, 20, 34, 40)]
bad_ihl = bytearray(good)
bad_ihl[14] = 0x42  # IHL=2 (< 5): invalid
bad_len = bytearray(good)
bad_len[16:18] = b"\xff\xff"  # IP total length larger than the frame
save(
    "malformed",
    [
        Raw(good[:13]),
        Raw(good[:20]),
        Raw(good[:34]),
        Raw(good[:40]),
        Raw(bytes(bad_ihl)),
        Raw(bytes(bad_len)),
    ],
)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_rawip  # noqa: E402

gen_rawip.synthetic(OUT)
import gen_cooked  # noqa: E402

gen_cooked.synthetic(OUT)
import gen_loop  # noqa: E402

gen_loop.synthetic(OUT)
import gen_ipfields  # noqa: E402

gen_ipfields.synthetic(OUT)
import gen_radio  # noqa: E402

gen_radio.synthetic(OUT)
# A small, committed sample of the rules found against tshark: IPv4 options, IPv6 fragments, UDP
# lengths, short TCP headers, DNS heuristics and names (the big random set is in gen_random.py).
import gen_edge  # noqa: E402

gen_edge.generate(OUT, 100, scale=0.07)
# Timestamps that go backwards in TCP analysis (issue #125).
import gen_backts  # noqa: E402

gen_backts.generate(OUT)
print("ok:", sorted(os.listdir(OUT)))
