#!/usr/bin/env python3
"""Writes synthetic TLS handshakes that sweep one numeric field, to read Zeek's names for it.

Each TCP connection (10.H.L.1:40000 -> 10.0.0.1:443, where H.L is the swept value) holds a
three-way handshake, a TLS 1.2 ClientHello and the server's answer:

  cipher   a ServerHello choosing cipher suite N
  curve    a TLS 1.3 ServerHello whose key_share names group N
  version  a ServerHello whose supported_versions extension names version N
  alert    an alert record (fatal, description N) instead of a ServerHello

Run Zeek on the result and turn its ssl.log into oxiwatch's name tables with
tools/zeek/ssl_names.py. Stdlib only.

    python3 tools/corpus/gen_tls_sweep.py MODE OUT.pcap [FIRST LAST]
"""

from __future__ import annotations

import struct
import sys

RANGES = {
    "cipher": [(0, 0xFFFF)],
    "curve": [(0, 0x02FF), (0x1100, 0x12FF), (0x6300, 0x64FF), (0xFE00, 0xFFFF)],
    "version": [(0, 0x04FF), (0x7E00, 0x7FFF), (0xFA00, 0xFFFF)],
    "alert": [(0, 255)],
}


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def packet(src: bytes, dst: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, data):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + data
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\0" * 12 + b"\x08\x00" + ip + tcp


def record(ctype: int, body: bytes) -> bytes:
    return struct.pack("!BHH", ctype, 0x0303, len(body)) + body


def handshake(kind: int, body: bytes) -> bytes:
    return record(22, struct.pack("!B", kind) + len(body).to_bytes(3, "big") + body)


def ext(code: int, body: bytes) -> bytes:
    return struct.pack("!HH", code, len(body)) + body


def client_hello() -> bytes:
    ciphers = struct.pack("!HHH", 4, 0x1301, 0xC02F)
    exts = ext(43, b"\x04\x03\x04\x03\x03") + ext(10, b"\x00\x02\x00\x1d")
    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x00"
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    return handshake(1, body)


def server_hello(cipher: int, exts: bytes) -> bytes:
    body = b"\x03\x03" + b"\x22" * 32 + b"\x00" + struct.pack("!HB", cipher, 0)
    body += struct.pack("!H", len(exts)) + exts
    return handshake(2, body)


def answer(mode: str, n: int) -> bytes:
    if mode == "cipher":
        return server_hello(n, b"")
    if mode == "curve":
        share = ext(51, struct.pack("!HH", n, 32) + b"\x33" * 32)
        return server_hello(0x1301, ext(43, b"\x03\x04") + share)
    if mode == "version":
        return server_hello(0xC02F, ext(43, struct.pack("!H", n)))
    return record(21, struct.pack("!BB", 2, n))


def main() -> int:
    mode, out = sys.argv[1], sys.argv[2]
    ranges = RANGES[mode]
    if len(sys.argv) > 4:
        ranges = [(int(sys.argv[3], 0), int(sys.argv[4], 0))]
    server = bytes([10, 0, 0, 1])
    hello = client_hello()
    t = 1_700_000_000
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

        def write(frame: bytes) -> None:
            nonlocal t
            t += 1
            f.write(struct.pack("<IIII", t // 1000, (t % 1000) * 1000, len(frame), len(frame)))
            f.write(frame)

        for first, last in ranges:
            for n in range(first, last + 1):
                client = bytes([10, n >> 8, n & 0xFF, 1])
                c, s = 1000, 5000
                resp = answer(mode, n)
                write(packet(client, server, 40000, 443, c, 0, 0x02, b""))
                write(packet(server, client, 443, 40000, s, c + 1, 0x12, b""))
                write(packet(client, server, 40000, 443, c + 1, s + 1, 0x10, b""))
                write(packet(client, server, 40000, 443, c + 1, s + 1, 0x18, hello))
                write(packet(server, client, 443, 40000, s + 1, c + 1 + len(hello), 0x18, resp))
                write(packet(client, server, 40000, 443, c + 1 + len(hello), 0, 0x04, b""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
