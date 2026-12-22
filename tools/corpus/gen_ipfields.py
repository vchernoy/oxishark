"""IPv4 DSCP/ECN, IPv6 traffic class, flow label, extension headers and options, UDP checksums.

Deterministic: fixed values only. Written to corpus/synthetic/ip_fields.pcap.
"""

from pathlib import Path

from gen_rawip import pcap_bytes
from scapy.all import IP as IPv4
from scapy.all import (
    UDP,
    Ether,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    Jumbo,
    PadN,
    Raw,
    RouterAlert,
)


def synthetic(out):
    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    body = UDP(sport=1000, dport=2000) / Raw(b"hello")
    v6 = IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=64)
    packets = []
    for tos in (0x00, 0x01, 0x02, 0x03, 0x28, 0xB9, 0xFC, 0xFF):
        packets.append(eth / IPv4(src="192.0.2.1", dst="192.0.2.2", tos=tos, id=tos) / body)
    for tc, fl in ((0, 0), (0xB9, 0x12345), (0x03, 0xFFFFF), (0xFC, 1)):
        packets.append(eth / IPv6(src="2001:db8::1", dst="2001:db8::2", tc=tc, fl=fl) / body)
    packets.append(
        eth / v6 / IPv6ExtHdrHopByHop(options=[RouterAlert(value=0), PadN(optdata=b"\0\0")]) / body
    )
    packets.append(eth / v6 / IPv6ExtHdrHopByHop(options=[Jumbo(jumboplen=70000)]) / body)
    packets.append(eth / v6 / IPv6ExtHdrDestOpt(options=[PadN(optdata=b"")]) / body)
    packets.append(
        eth / v6 / IPv6ExtHdrRouting(addresses=["2001:db8::3"], type=2, segleft=1) / body
    )
    packets.append(eth / v6 / IPv6ExtHdrFragment(offset=0, m=1, id=0x1234, nh=17) / bytes(body))
    packets.append(eth / v6 / IPv6ExtHdrFragment(offset=5, m=0, id=0x1234, nh=17) / Raw(b"tail"))
    frames = [bytes(p) for p in packets]
    # Header cuts: every length that ends inside an extension header or its options.
    cut = bytes(
        eth / v6 / IPv6ExtHdrHopByHop(options=[RouterAlert(value=0), PadN(optdata=b"\0\0")]) / body
    )
    for n in range(14 + 40, 14 + 40 + 12):
        frames.append((cut[:n], len(cut)))
    (Path(out) / "ip_fields.pcap").write_bytes(pcap_bytes(1, frames))
