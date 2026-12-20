"""BSD null and network-order loopback plus PPP with header compression."""

import struct
from pathlib import Path

from gen_edge import link_header_cuts
from gen_rawip import pcap_bytes
from scapy.all import ICMP, IP, ICMPv6EchoRequest, IPv6


def synthetic(out):
    ip = bytes(IP(src="192.0.2.1", dst="192.0.2.2") / ICMP())
    ip6 = bytes(IPv6() / ICMPv6EchoRequest())
    for linktype, name in [(0, "null"), (108, "loop")]:
        packets = []
        for order in (">", "<"):
            for family in (2, 10, 24, 28, 30, 1500, 1501, 0x0800, 0x86DD):
                data = ip6 if family in (10, 24, 28, 30, 0x86DD) else ip
                packets.append(struct.pack(order + "I", family) + data)
        packets.extend(link_header_cuts(packets[0], 4))
        (Path(out) / f"{name}.pcap").write_bytes(pcap_bytes(linktype, packets))

    packets = []
    for prefix in (b"\xff\x03", b""):
        for pad in (b"\0", b""):
            packets.append(prefix + pad + b"\x21" + ip)
            packets.append(prefix + pad + b"\x57" + ip6)
    packets.extend(link_header_cuts(packets[0], 4))
    (Path(out) / "ppp.pcap").write_bytes(pcap_bytes(9, packets))
