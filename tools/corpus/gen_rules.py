#!/usr/bin/env python3
"""Traffic for oxiwatch's threshold rules (`--rules`), built byte by byte (stdlib only).

Each scenario has its own hosts, so each example rule in crates/oxiwatch/rules/examples.rules
fires on exactly one of them, and some scenarios stay just under a threshold:

- a fast port scan (60 ports in 30 s, every attempt rejected): Scan::Port_Scan, Conn::Many_Rejected
- a slow port scan (60 ports, one every 3 s, unanswered): under every threshold
- a SYN flood (120 spoofed sources to one server in 6 s): Flood::S0_Storm
- an address scan (port 445 on 30 hosts, one per second, unanswered): Scan::Address_Scan
- NXDOMAIN answers for 25 different names, and for one name 30 times: DNS::NXDOMAIN_Storm once
- 25 short SSH sessions to one server, 2 s apart: SSH::Many_Connections
- a few normal HTTPS-port connections (handshake, data, close)

Usage: gen_rules.py <outdir>   (writes rules_events.pcap)
"""

from __future__ import annotations

import ipaddress
import os
import struct
import sys

T0 = 1_700_200_000

SYN, FIN, RST, PSH, ACK = 0x02, 0x01, 0x04, 0x08, 0x10


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src: str, dst: str, proto: int, l4: bytes, csum_at: int) -> bytes:
    s, d = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
    pseudo = s + d + struct.pack(">BBH", 0, proto, len(l4))
    c = checksum(pseudo + l4) or 0xFFFF
    l4 = l4[:csum_at] + struct.pack(">H", c) + l4[csum_at + 2 :]
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, s, d)
    hdr = hdr[:10] + struct.pack(">H", checksum(hdr)) + hdr[12:]
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    return eth + hdr + l4


def tcp(src, sport, dst, dport, seq, ack, flags, data=b""):
    l4 = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + data
    return ipv4(src, dst, 6, l4, 16)


def udp(src, sport, dst, dport, data):
    l4 = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
    return ipv4(src, dst, 17, l4, 6)


def dns(txid: int, qname: str, response: bool) -> bytes:
    flags = 0x8183 if response else 0x0100  # response: RD, RA, NXDOMAIN
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


class Capture:
    def __init__(self) -> None:
        self.packets: list[tuple[float, bytes]] = []

    def add(self, t: float, frame: bytes) -> None:
        self.packets.append((t, frame))

    def write(self, path: str) -> None:
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, frame in sorted(self.packets, key=lambda p: p[0]):
                us = round(t * 1_000_000)
                f.write(
                    struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(frame), len(frame))
                )
                f.write(frame)


def session(
    cap: Capture, t: float, cli: str, cport: int, srv: str, sport: int, data: bytes
) -> None:
    """A complete TCP connection: handshake, one request and answer, FIN both ways."""
    c, s = 1000, 5000
    cap.add(t, tcp(cli, cport, srv, sport, c, 0, SYN))
    cap.add(t + 0.001, tcp(srv, sport, cli, cport, s, c + 1, SYN | ACK))
    cap.add(t + 0.002, tcp(cli, cport, srv, sport, c + 1, s + 1, ACK))
    cap.add(t + 0.003, tcp(cli, cport, srv, sport, c + 1, s + 1, PSH | ACK, data))
    cap.add(t + 0.004, tcp(srv, sport, cli, cport, s + 1, c + 1 + len(data), PSH | ACK, data))
    c2, s2 = c + 1 + len(data), s + 1 + len(data)
    cap.add(t + 0.005, tcp(cli, cport, srv, sport, c2, s2, FIN | ACK))
    cap.add(t + 0.006, tcp(srv, sport, cli, cport, s2, c2 + 1, FIN | ACK))
    cap.add(t + 0.007, tcp(cli, cport, srv, sport, c2 + 1, s2 + 1, ACK))


def build() -> Capture:
    cap = Capture()
    # Fast port scan: 60 ports, every 0.5 s, each answered with RST-ACK (REJ).
    for i in range(60):
        t = T0 + i * 0.5
        port = 1 + i
        cap.add(t, tcp("10.9.0.66", 41000 + i, "10.9.0.10", port, 100 + i, 0, SYN))
        cap.add(t + 0.0005, tcp("10.9.0.10", port, "10.9.0.66", 41000 + i, 0, 101 + i, RST | ACK))
    # Slow port scan: 60 ports, one every 3 s, no answer (S0): 20 per minute at most.
    for i in range(60):
        cap.add(T0 + i * 3.0, tcp("10.9.0.67", 42000 + i, "10.9.0.10", 1001 + i, 7, 0, SYN))
    # SYN flood: 120 spoofed sources to 10.9.0.11:80 within 6 s, no answer.
    for i in range(120):
        src = f"198.51.100.{1 + i}"
        cap.add(T0 + 40 + i * 0.05, tcp(src, 30000 + i, "10.9.0.11", 80, 9000 + i, 0, SYN))
    # Address scan: port 445 on 30 hosts, one per second, no answer.
    for i in range(30):
        cap.add(T0 + 50 + i, tcp("10.9.0.68", 43000 + i, f"10.9.1.{1 + i}", 445, 3, 0, SYN))
    # NXDOMAIN for 25 different names from 10.9.0.80, one per second.
    for i in range(25):
        t = T0 + 10 + i
        cap.add(t, udp("10.9.0.80", 50000 + i, "10.9.0.53", 53, dns(i, f"nx{i}.example", False)))
        cap.add(
            t + 0.002, udp("10.9.0.53", 53, "10.9.0.80", 50000 + i, dns(i, f"nx{i}.example", True))
        )
    # NXDOMAIN for the same name 30 times from 10.9.0.81: one distinct name, no notice.
    for i in range(30):
        t = T0 + 10.5 + i
        cap.add(
            t, udp("10.9.0.81", 51000 + i, "10.9.0.53", 53, dns(100 + i, "typo.example", False))
        )
        cap.add(
            t + 0.002,
            udp("10.9.0.53", 53, "10.9.0.81", 51000 + i, dns(100 + i, "typo.example", True)),
        )
    # 25 short SSH sessions from 10.9.0.90 to 10.9.0.22, 2 s apart.
    for i in range(25):
        session(cap, T0 + 5 + 2 * i, "10.9.0.90", 44000 + i, "10.9.0.22", 22, b"SSH-2.0-x\r\n")
    # Normal traffic.
    for i in range(5):
        session(cap, T0 + 3 + 7 * i, "10.9.0.20", 45000 + i, "10.9.0.10", 443, b"hello")
    return cap


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    build().write(os.path.join(out, "rules_events.pcap"))


if __name__ == "__main__":
    main()
