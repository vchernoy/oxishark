"""Linux cooked headers, including every capture cut within the link layer."""

import struct
from pathlib import Path

from gen_edge import link_header_cuts
from gen_rawip import pcap_bytes
from scapy.all import ARP, ICMP, IP, UDP, ICMPv6EchoRequest, IPv6


def cooked(v2, kind=0x0800, length=6):
    addr = bytes.fromhex("10 20 30 40 50 60 70 80")
    if v2:
        return struct.pack("!HHIHBB8s", kind, 0, 61, 1, 4, length, addr)
    return struct.pack("!HHH8sH", 4, 1, length, addr, kind)


def synthetic(out):
    ip = bytes(IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=12345, dport=12346))
    for linktype, name in [(113, "sll"), (276, "sll2")]:
        v2 = linktype == 276
        full = cooked(v2) + ip
        frames = [full, cooked(v2) + bytes(IP() / ICMP())]
        frames.append(cooked(v2, 0x86DD) + bytes(IPv6() / ICMPv6EchoRequest()))
        frames.append(cooked(v2, 0x0806) + bytes(ARP(hwsrc="00:01:02:03:04:05")))
        frames.extend(cooked(v2, length=n) + ip for n in (0, 1, 4, 8, 9))
        frames.extend(cooked(v2, n) for n in (4, 0x600, 0x601))
        frames.extend(link_header_cuts(full, len(cooked(v2))))
        (Path(out) / f"{name}.pcap").write_bytes(pcap_bytes(linktype, frames))
