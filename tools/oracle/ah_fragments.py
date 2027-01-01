"""Fragmented datagrams behind an authentication header in the tables (#1114).

A UDP datagram and an echo request with its reply, each behind an AH and split into two
fragments (IPv4 and IPv6): tshark and oxishark must print the same `-z conv,udp` and
`-z conv,ip` tables, the same `-z follow,udp` and the same `-T fields` rows. (`-z icmp,srt` over
IPv4 fragments is not compared: #1502.)
"""

import os
import struct
import subprocess
import sys
from pathlib import Path

import tshark_table
from ah_chain import header
from scapy.all import ICMP, UDP, ICMPv6EchoReply, ICMPv6EchoRequest

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
M1, M2 = "020000000001", "020000000002"
A6 = [bytes.fromhex(f"20010db800000000000000000000000{n}") for n in (1, 2)]
A4 = [bytes([10, 0, 0, n]) for n in (1, 2)]
TABLES = [["-q", "-z", name] for name in ("conv,udp", "conv,ip", "follow,udp,raw,0")]
FIELDS = [
    "frame.number",
    "udp.srcport",
    "icmp.type",
    "icmpv6.type",
    "icmp.resp_to",
    "icmpv6.resp_to",
]


def fragments(v6, proto, inner, ident, reverse=False):
    """The two fragments of `inner` behind an authentication header."""
    payload = header(proto, 4) + inner
    cut = 1440
    src, dst = (A6[::-1], A4[::-1])[not v6] if reverse else (A6, A4)[not v6]
    out = []
    for i, part in enumerate((payload[:cut], payload[cut:])):
        more = i == 0
        if v6:
            frag = struct.pack(">BBHI", 51, 0, (0 if more else cut) | more, ident)
            ip = struct.pack(">IHBB", 0x60000000, len(frag) + len(part), 44, 64) + src + dst
            out.append(bytes.fromhex(M2 + M1) + b"\x86\xdd" + ip + frag + part)
        else:
            flags = (0 if more else cut // 8) | (0x2000 if more else 0)
            ip = struct.pack(
                ">BBHHHBBH4s4s", 0x45, 0, 20 + len(part), ident, flags, 64, 51, 0, src, dst
            )
            total = sum(struct.unpack(">10H", ip))
            total = (total & 0xFFFF) + (total >> 16)
            total = (total & 0xFFFF) + (total >> 16)
            ip = ip[:10] + struct.pack(">H", ~total & 0xFFFF) + ip[12:]
            out.append(bytes.fromhex(M2 + M1) + b"\x08\x00" + ip + part)
    return out


def capture(v6):
    frames = []
    udp = bytes(UDP(sport=1000, dport=2000, len=8 + 3000)) + bytes(range(256)) * 12
    frames += fragments(v6, 17, udp, 1)
    if v6:
        request = bytes(ICMPv6EchoRequest(id=1, seq=1, data=bytes(2992)))
        reply = bytes(ICMPv6EchoReply(id=1, seq=1, data=bytes(2992)))
        proto = 58
    else:
        request = bytes(ICMP(type=8, id=1, seq=1)) + bytes(2992)
        reply = bytes(ICMP(type=0, id=1, seq=1)) + bytes(2992)
        proto = 1
    frames += fragments(v6, proto, request, 2)
    frames += fragments(v6, proto, reply, 3, reverse=True)
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate(frames):
        data += struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame
    return bytes(data)


def check():
    env = tshark_table.our_env()
    fields = ["-Tfields", *(f"-e{n}" for n in FIELDS)]
    for v6 in (False, True):
        data = capture(v6)
        for args in (*TABLES, fields):
            ref, got = (
                subprocess.run(
                    [tool, "-nr", "-", *args], input=data, env=env, capture_output=True, check=False
                ).stdout
                for tool in ("tshark", CLI)
            )
            if ref != got:
                sys.exit(f"AH fragments over IPv{6 if v6 else 4} differ for {args}")
    version = env["OXISHARK_COMPAT"]
    print(f"AH fragments: 2 captures, {len(TABLES) + 1} outputs each, identical on {version}")


if __name__ == "__main__":
    check()
