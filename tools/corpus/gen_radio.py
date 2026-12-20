"""Radiotap and IEEE 802.11 frames with controlled address roles and header cuts."""

from pathlib import Path

from gen_edge import link_header_cuts
from gen_rawip import pcap_bytes
from scapy.all import IP, UDP


def synthetic(out):
    radio = bytes.fromhex("00 00 0800 00000000")
    addresses = bytes.fromhex("021122334455 0266778899aa 02bbccddeeff")
    snap = bytes.fromhex("aaaa03 000000 0800")
    ip = bytes(IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=10500, dport=10501))

    def data(flags, qos=False):
        header = bytes([0x88 if qos else 8, flags, 0, 0]) + addresses + b"\x10\x00"
        if flags & 3 == 3:
            header += bytes.fromhex("027777777777")
        if qos:
            header += bytes(2)
        return header + snap + ip

    frames = [radio + data(flags, qos) for flags in (0, 1, 2, 3, 64) for qos in (False, True)]
    frames.append(bytes.fromhex("00000900 02000000 10") + data(0) + bytes(4))
    frames.append(radio + bytes.fromhex("80000000") + addresses + bytes(14))
    frames.append(radio + bytes.fromhex("d4000000") + addresses[:6])
    frames.append(radio + bytes.fromhex("b4000000") + addresses[:12])
    frames.extend(link_header_cuts(frames[0], 32))
    frames.extend(bytes([0, 0, n, 0]) + bytes(4) for n in (0, 4, 7, 255))
    (Path(out) / "radiotap.pcap").write_bytes(pcap_bytes(127, frames))
