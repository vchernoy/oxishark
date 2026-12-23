#!/usr/bin/env python3
"""Deterministic DNS captures for the request and response bookkeeping: `dns.length` of DNS over
TCP, `dns.unsolicited`, `dns.response_to` with `dns.time`, and the retransmission fields.
The scenarios are separate conversations on separate addresses, so a scenario does not see the
transactions of another.
Usage: gen_dns_match.py [outfile]   (default corpus/synthetic/dns_match.pcap)
"""

import os
import struct
import sys

from scapy.all import IP, TCP, UDP, Ether, Raw
from scapy.utils import wrpcap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_dns_records import header, name, record  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CLIENT = "10.1.0.1"
SERVER = "10.1.0.2"


def query(ident, flags=0x0100, qname="a.example.com", qtype=1, qclass=1, questions=1):
    body = header(ident, flags, questions, 0, 0, 0)
    for _ in range(questions):
        body += name(qname) + struct.pack(">HH", qtype, qclass)
    return body


def answer(ident, flags=0x8180, qname="a.example.com", qtype=1, addr=(1, 2, 3, 4), answers=1):
    body = header(ident, flags, 1, answers, 0, 0) + name(qname) + struct.pack(">HH", qtype, 1)
    for _ in range(answers):
        body += record(b"\xc0\x0c", 1, 1, 60, bytes(addr))
    return body


class Writer:
    """Packets with a clock; every scenario gets its own client address."""

    def __init__(self):
        self.packets = []
        self.clock = 100.0
        self.scenario = 0

    def start(self):
        self.scenario += 1
        self.clock += 10.0
        return f"10.{self.scenario // 200 + 1}.{self.scenario % 200}.1"

    def udp(self, payload, src, dst, ports, wait=0.25):
        self.clock += wait
        pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=ports[0], dport=ports[1]) / Raw(payload)
        pkt.time = self.clock
        self.packets.append(pkt)

    def tcp(self, payload, src, dst, ports, seq=1, wait=0.25, flags="PA", prefix=True):
        self.clock += wait
        data = struct.pack(">H", len(payload)) + payload if prefix else payload
        pkt = (
            Ether()
            / IP(src=src, dst=dst)
            / TCP(sport=ports[0], dport=ports[1], seq=seq, flags=flags)
            / Raw(data)
        )
        pkt.time = self.clock
        self.packets.append(pkt)


def server_of(client):
    return client.rsplit(".", 1)[0] + ".2"


def scenarios(w):
    # A matched pair and an answer nobody asked for.
    c = w.start()
    s = server_of(c)
    w.udp(query(1), c, s, (40000, 53))
    w.udp(answer(1), s, c, (53, 40000))
    w.udp(answer(2), s, c, (53, 40000))
    # Retransmitted requests and responses, identical and not.
    c = w.start()
    s = server_of(c)
    for _ in range(3):
        w.udp(query(7), c, s, (40000, 53), wait=1.0)
    w.udp(answer(7), s, c, (53, 40000))
    w.udp(answer(7), s, c, (53, 40000))
    w.udp(answer(7, addr=(9, 9, 9, 9)), s, c, (53, 40000))
    w.udp(query(7), c, s, (40000, 53))
    w.udp(answer(7), s, c, (53, 40000))
    # The response fits only when addresses and ports match.
    c = w.start()
    s = server_of(c)
    other = c.rsplit(".", 1)[0] + ".3"
    w.udp(query(9), c, s, (40000, 53))
    w.udp(answer(9), other, c, (53, 40000))
    w.udp(answer(9), s, c, (53, 40001))
    w.udp(answer(9), s, other, (53, 40000))
    w.udp(answer(9), s, c, (5300, 40000))
    w.udp(answer(9), s, c, (53, 40000))
    # Queries that differ in the question or the flags are not retransmissions of each other.
    c = w.start()
    s = server_of(c)
    w.udp(query(11), c, s, (40000, 53))
    w.udp(query(11, qname="b.example.com"), c, s, (40000, 53))
    w.udp(query(11, qtype=28), c, s, (40000, 53))
    w.udp(query(11, flags=0x0000), c, s, (40000, 53))
    w.udp(query(11, qclass=3), c, s, (40000, 53))
    w.udp(query(11, questions=2), c, s, (40000, 53))
    w.udp(query(11, flags=0x2800), c, s, (40000, 53))
    w.udp(answer(11, qname="b.example.com"), s, c, (53, 40000))
    w.udp(answer(11, qname="a.example.com", qtype=28), s, c, (53, 40000))
    # Two transactions in flight on one conversation.
    c = w.start()
    s = server_of(c)
    w.udp(query(21), c, s, (40000, 53))
    w.udp(query(22), c, s, (40000, 53))
    w.udp(answer(22), s, c, (53, 40000))
    w.udp(answer(21), s, c, (53, 40000))
    # A response that comes before its query.
    c = w.start()
    s = server_of(c)
    w.udp(answer(31), s, c, (53, 40000))
    w.udp(query(31), c, s, (40000, 53))
    w.udp(answer(31), s, c, (53, 40000))
    # The same id on different client ports.
    c = w.start()
    s = server_of(c)
    w.udp(query(41), c, s, (40000, 53))
    w.udp(query(41), c, s, (40001, 53))
    w.udp(answer(41), s, c, (53, 40001))
    w.udp(answer(41), s, c, (53, 40000))
    # Opcodes, response codes, and a response flag set on a query.
    c = w.start()
    s = server_of(c)
    for ident, flags in ((51, 0x2800), (52, 0x2000), (53, 0x1000), (54, 0x0103)):
        w.udp(query(ident, flags=flags), c, s, (40000, 53))
        w.udp(answer(ident, flags=flags | 0x8000), s, c, (53, 40000))
    w.udp(query(55, flags=0x8100), c, s, (40000, 53))
    w.udp(query(55, flags=0x8100), c, s, (40000, 53))
    # A query without questions and a response without them.
    c = w.start()
    s = server_of(c)
    w.udp(query(61, questions=0), c, s, (40000, 53))
    w.udp(header(61, 0x8180, 0, 0, 0, 0), s, c, (53, 40000))
    w.udp(header(62, 0x8180, 0, 1, 0, 0) + record(b"\0", 1, 1, 60, bytes(4)), s, c, (53, 40000))
    # Cut and malformed messages.
    c = w.start()
    s = server_of(c)
    full = query(71)
    w.udp(full, c, s, (40000, 53))
    w.udp(answer(71)[:20], s, c, (53, 40000))
    w.udp(answer(71)[:30], s, c, (53, 40000))
    w.udp(full[:11], c, s, (40000, 53))
    w.udp(full[:12], c, s, (40000, 53))
    w.udp(answer(71), s, c, (53, 40000))
    # The mDNS and LLMNR ports.
    for port in (5353, 5355):
        c = w.start()
        s = server_of(c)
        w.udp(query(81), c, s, (40000, port))
        w.udp(answer(81), s, c, (port, 40000))
        w.udp(answer(82), s, c, (port, 40000))
        w.udp(query(83), c, s, (port, port))
        w.udp(answer(83), s, c, (port, port))
        w.udp(query(83), c, s, (port, port))
    # DNS over TCP: the length, matching, and a length that does not fit.
    c = w.start()
    s = server_of(c)
    w.tcp(query(91), c, s, (40000, 53), seq=1)
    w.tcp(answer(91), s, c, (53, 40000), seq=1)
    w.tcp(answer(92), s, c, (53, 40000), seq=100)
    w.tcp(query(93), c, s, (40000, 53), seq=100)
    w.tcp(query(93), c, s, (40000, 53), seq=200)
    w.tcp(answer(93), s, c, (53, 40000), seq=200)
    w.tcp(answer(93), s, c, (53, 40000), seq=300)
    c = w.start()
    s = server_of(c)
    # Lengths below 5 and 11 are left out: tshark's protocol hierarchy differs there (#738).
    for length in (5, 12, 13, 100, 65535):
        pkt = struct.pack(">H", length) + query(95)
        w.clock += 0.25
        packet = (
            Ether()
            / IP(src=c, dst=s)
            / TCP(sport=40000 + length % 1000, dport=53, seq=1, flags="PA")
            / Raw(pkt)
        )
        packet.time = w.clock
        w.packets.append(packet)
    # Two messages in one segment, and one message in two segments.
    c = w.start()
    s = server_of(c)
    two = (
        struct.pack(">H", len(query(97)))
        + query(97)
        + struct.pack(">H", len(query(98)))
        + query(98)
    )
    w.tcp(two, c, s, (40000, 53), prefix=False)
    msg = struct.pack(">H", len(query(99))) + query(99)
    w.tcp(msg[:7], c, s, (40001, 53), seq=1, prefix=False)
    w.tcp(msg[7:], c, s, (40001, 53), seq=8, prefix=False)
    # A request repeated after a wait: within five seconds of the first it is a retransmission
    # (responses are repeats whenever they come).
    for gap in (0.0, 0.001, 1.0, 4.5, 4.999999, 5.0, 5.000001, 6.0, 3600.0):
        c = w.start()
        s = server_of(c)
        w.udp(query(1), c, s, (40000, 53))
        w.udp(query(1), c, s, (40000, 53), wait=gap)
        w.udp(answer(1), s, c, (53, 40000), wait=gap)
        w.udp(answer(1), s, c, (53, 40000), wait=gap)
    # Time differences: a response after a long wait and one after no time at all.
    c = w.start()
    s = server_of(c)
    w.udp(query(101), c, s, (40000, 53))
    w.udp(answer(101), s, c, (53, 40000), wait=0.0)
    w.udp(query(102), c, s, (40000, 53))
    w.udp(answer(102), s, c, (53, 40000), wait=3600.123456789)
    w.udp(query(103), c, s, (40000, 53))
    w.udp(answer(103), s, c, (53, 40000), wait=0.000001)


def multicast(w):
    """mDNS and LLMNR: the query goes to the group, the answer to the group or to the asker."""
    for group, port in (("224.0.0.251", 5353), ("224.0.0.252", 5355), ("224.0.0.251", 5355)):
        # Answer to the group from another host, same id: not the same conversation.
        c = w.start()
        s = server_of(c)
        w.udp(query(7, 0x0000), c, group, (port, port))
        w.udp(answer(7, 0x8400), s, group, (port, port))
        w.udp(answer(7, 0x8400), s, group, (port, port))
        # Answer unicast to the asker.
        c = w.start()
        s = server_of(c)
        w.udp(query(8, 0x0000), c, group, (port, port))
        w.udp(answer(8, 0x8400), s, c, (port, port))
        w.udp(answer(8, 0x8400), s, c, (port, 40000))
        # Query and answer both from the asker's port, to the group.
        c = w.start()
        w.udp(query(9, 0x0000), c, group, (port, port))
        w.udp(answer(9, 0x8400), c, group, (port, port))
        w.udp(query(9, 0x0000), c, group, (port, port))


def build():
    w = Writer()
    scenarios(w)
    multicast(w)
    return w.packets


def main():
    default = os.path.join(ROOT, "corpus", "synthetic", "dns_match.pcap")
    path = sys.argv[1] if len(sys.argv) > 1 else default
    wrpcap(path, build())


if __name__ == "__main__":
    main()
