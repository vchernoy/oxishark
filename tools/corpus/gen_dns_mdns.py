#!/usr/bin/env python3
"""Deterministic DNS captures for the multicast DNS bits: the top bit of the question class
(`dns.qry.qu`) and of the record class (`dns.resp.cache_flush`), and the header flags `conflict`
and `tentative`, on the mDNS, LLMNR and plain DNS ports, over UDP and TCP, with every single
header flag bit set and with the class bit set in questions and in each record section.
Usage: gen_dns_mdns.py [outfile]   (default corpus/synthetic/dns_mdns.pcap)
"""

import os
import struct
import sys

from scapy.utils import wrpcap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_dns_records import datagram, header, name, record  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PORTS = (53, 5353, 5355, 40000)


def question(qclass, qname="host.local"):
    return name(qname) + struct.pack(">HH", 1, qclass)


def build():
    out = []
    # Every single flag bit, and a few combinations, as a query and as a response, per port.
    flags = [1 << bit for bit in range(16)]
    flags += [
        0x0000,
        0x8000,
        0x8400,
        0x0400,
        0x0100,
        0x8500,
        0x0500,
        0x0C00,
        0x8C00,
        0xFFFF,
        0x7FFF,
        0x0500 | 0x0020,
        0x0410,
    ]
    for port in PORTS:
        for fl in flags:
            body = header(1, fl, 1, 0, 0, 0) + question(1)
            out.append(datagram(body, 40000 if port != 40000 else 5353, port))
            body = (
                header(1, fl, 1, 1, 0, 0)
                + question(1)
                + record(b"\xc0\x0c", 1, 1, 120, bytes([1, 2, 3, 4]))
            )
            out.append(datagram(body, port, 40000 if port != 40000 else 5353))
    # The class bit in questions and in records of every section, per port, UDP and TCP.
    # Class 3 is left out: tshark reads an A record of that class as a CHAOS address (#736).
    classes = (0x0001, 0x8001, 0x8000, 0x0000, 0xFFFF, 0x00FF, 0x8004, 0x8255, 0x7FFF)
    for port in (53, 5353, 5355):
        for qclass in classes:
            for fl in (0x0000, 0x8400):
                body = header(1, fl, 1, 0, 0, 0) + question(qclass)
                out.append(datagram(body, 40000, port))
                out.append(datagram(body, port, 40000))
                if port != 5355:
                    out.append(datagram(body, 40000, port, tcp=True))
                    out.append(datagram(body, port, 40000, tcp=True))
            for sections in ((1, 0, 0), (0, 1, 0), (0, 0, 1), (2, 1, 1)):
                body = header(1, 0x8400, 1, *sections) + question(1)
                for count in sections:
                    for _ in range(count):
                        body += record(b"\xc0\x0c", 1, qclass, 120, bytes([1, 2, 3, 4]))
                out.append(datagram(body, port, 40000))
                out.append(datagram(body, 40000, port))
                if port != 5355:
                    out.append(datagram(body, port, 40000, tcp=True))
        # An OPT record has no class bit: its class is the payload size.
        body = (
            header(1, 0x8400, 1, 0, 0, 1)
            + question(0x8001)
            + record(b"\0", 41, 0x8000 | 4096, 0, b"")
        )
        out.append(datagram(body, port, 40000))
        # A record cut at its class, and a question cut at its class.
        full = (
            header(1, 0x8400, 1, 1, 0, 0)
            + question(0x8001)
            + record(b"\xc0\x0c", 1, 0x8001, 120, bytes([1, 2, 3, 4]))
        )
        for cut in (len(full) - 11, len(full) - 9, len(full) - 8, len(full) - 6):
            out.append(datagram(full[:cut], port, 40000))
        out.append(datagram(full[: 12 + len(name("host.local")) + 3], port, 40000))
    # The same on a query whose destination is the mDNS group address port with another source port.
    for sport, dport in (
        (5353, 5353),
        (5355, 5355),
        (5353, 5355),
        (5355, 5353),
        (53, 5353),
        (5353, 53),
    ):
        for fl in (0x0000, 0x8400, 0x0400, 0x0100, 0x8000):
            body = (
                header(1, fl, 1, 1, 0, 0)
                + question(0x8001)
                + record(b"\xc0\x0c", 1, 0x8001, 120, bytes([1, 2, 3, 4]))
            )
            out.append(datagram(body, sport, dport))
    return out


def main():
    path = (
        sys.argv[1]
        if len(sys.argv) > 1
        else os.path.join(ROOT, "corpus", "synthetic", "dns_mdns.pcap")
    )
    packets = build()
    for i, packet in enumerate(packets):
        packet.time = 1700000000 + i
    wrpcap(path, packets)


if __name__ == "__main__":
    main()
