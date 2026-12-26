#!/usr/bin/env python3
"""TLS and SSH clients for the fingerprint columns of oxiwatch (`--fingerprints`), stdlib only.

All go to 10.9.0.1. The TLS clients:

- 10.9.1.1: hello A, in one segment
- 10.9.1.2: hello B (one suite less)
- 10.9.1.3: hello A in three segments, the last two swapped
- 10.9.1.4: hello A in two segments, the first one sent twice
- 10.9.1.5: hello A in two TLS records
- 10.9.1.6: hello A in two segments of which the first is lost (and acknowledged)
- 10.9.1.7: hello A, a HelloRetryRequest and hello A with a cookie

The SSH client 10.9.2.1 and its server offer different algorithms in each direction.

Usage: gen_fingerprints.py <outdir>
Writes fingerprints.pcap and prints the fingerprints, hashed here from the lists sent.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

from gen_rules import ACK, FIN, PSH, SYN, Capture, tcp

T0 = 1_700_300_000
SERVER = "10.9.0.1"
SUITES_A = [0x0A0A, 0x1301, 0x1302, 0xC02B, 0xC02F]
SUITES_B = [0x0A0A, 0x1301, 0x1302, 0xC02B]
GROUPS = [0x1A1A, 29, 23]
SIGNATURES = [0x0403, 0x0804]
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def u16s(values: list[int]) -> bytes:
    return b"".join(struct.pack(">H", v) for v in values)


def block(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def message(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + struct.pack(">I", len(body))[1:] + body


def record(data: bytes) -> bytes:
    return b"\x16\x03\x01" + block(data)


def extensions(items: list[tuple[int, bytes]]) -> bytes:
    return block(b"".join(struct.pack(">H", t) + block(b) for t, b in items))


def client_extensions(cookie: bytes) -> list[tuple[int, bytes]]:
    name = b"fingerprint.example"
    out = [
        (0x2A2A, b""),
        (0, block(b"\x00" + block(name))),
        (10, block(u16s(GROUPS))),
        (11, b"\x01\x00"),
        (13, block(u16s(SIGNATURES))),
        (16, block(b"\x02h2")),
        (43, b"\x04" + u16s([0x0304, 0x0303])),
    ]
    return out + ([(44, block(cookie))] if cookie else [])


def client_hello(suites: list[int], cookie: bytes = b"") -> bytes:
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + block(u16s(suites)) + b"\x01\x00"
    return message(1, body + extensions(client_extensions(cookie)))


def server_hello(random: bytes) -> bytes:
    body = b"\x03\x03" + random + b"\x00\x13\x01\x00"
    return message(2, body + extensions([(43, u16s([0x0304]))]))


def md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def ja3(suites: list[int]) -> str:
    def join(v: list[int]) -> str:
        return "-".join(str(x) for x in v if x & 0x0F0F != 0x0A0A)

    kinds = [t for t, _ in client_extensions(b"")]
    return md5(f"771,{join(suites)},{join(kinds)},{join(GROUPS)},0")


def ja4(suites: list[int]) -> str:
    def text(v: list[int]) -> str:
        return ",".join(f"{x:04x}" for x in v)

    used = sorted(s for s in suites if s & 0x0F0F != 0x0A0A)
    kinds = sorted(t for t, _ in client_extensions(b"") if t & 0x0F0F != 0x0A0A)
    rest = text([t for t in kinds if t not in (0, 16)])
    head = f"t13d{len(used):02}{len(kinds):02}h2"
    return f"{head}_{sha(text(used))}_{sha(f'{rest}_{text(SIGNATURES)}')}"


class Connection:
    """A TCP connection with one packet every 10 ms."""

    def __init__(self, cap: Capture, at: float, client: str, port: int) -> None:
        self.cap, self.at, self.client, self.port = cap, at, client, port
        self.seq = [1000, 5000]
        self.send(0, SYN)
        self.send(1, SYN | ACK)
        self.send(0, ACK)

    def raw(self, side: int, flags: int, seq: int, data: bytes = b"") -> None:
        ends = [(self.client, 40000), (SERVER, self.port)]
        ack = self.seq[1 - side] if flags & ACK else 0
        frame = tcp(*ends[side], *ends[1 - side], seq, ack, flags, data)
        self.cap.add(self.at, frame)
        self.at += 0.01

    def send(self, side: int, flags: int, data: bytes = b"") -> None:
        self.raw(side, flags, self.seq[side], data)
        self.seq[side] += len(data) + (1 if flags & (SYN | FIN) else 0)

    def data(self, side: int, data: bytes) -> None:
        self.send(side, PSH | ACK, data)

    def pieces(self, data: bytes, cuts: list[int], order: list[int]) -> None:
        """Data of the client cut at `cuts`; only the pieces in `order` are sent."""
        ends = [0, *cuts, len(data)]
        for k in order:
            self.raw(0, PSH | ACK, self.seq[0] + ends[k], data[ends[k] : ends[k + 1]])
        self.seq[0] += len(data)
        self.send(1, ACK)

    def close(self) -> None:
        self.send(0, FIN | ACK)
        self.send(1, FIN | ACK)
        self.send(0, ACK)


def tls(cap: Capture) -> None:
    a, b = client_hello(SUITES_A), client_hello(SUITES_B)
    answer = record(server_hello(bytes(range(100, 132))))

    def start(k: int) -> Connection:
        return Connection(cap, T0 + k, f"10.9.1.{k}", 443)

    def end(c: Connection) -> None:
        c.data(1, answer)
        c.close()

    for k, hello in [(1, a), (2, b)]:
        c = start(k)
        c.data(0, record(hello))
        end(c)
    for k, cuts, order in [(3, [40, 90], [0, 2, 1]), (4, [70], [0, 0, 1]), (6, [70], [1])]:
        c = start(k)
        c.pieces(record(a), cuts, order)
        end(c)
    c = start(5)
    c.data(0, record(a[:50]) + record(a[50:]))
    end(c)
    c = start(7)
    c.data(0, record(a))
    c.data(1, record(server_hello(RETRY)))
    c.data(0, record(client_hello(SUITES_A, b"cookie")))
    end(c)


KEX = ["curve25519-sha256,ecdh-sha2-nistp256", "ecdh-sha2-nistp256,curve25519-sha256,ext-info-s"]
# Encryption, authentication and compression, each to the server and to the client.
LISTS = [
    ["aes128-ctr", "aes256-ctr,aes128-ctr", "hmac-sha1", "hmac-sha2-256,hmac-sha1", "none", "zlib"],
    ["aes128-ctr,x", "aes256-ctr", "hmac-sha1,y", "hmac-sha2-256", "none,zlib", "none"],
]


def kexinit(side: int) -> bytes:
    lists = [KEX[side], "ssh-ed25519", *LISTS[side], "", ""]
    body = b"".join(struct.pack(">I", len(x)) + x.encode() for x in lists)
    payload = b"\x14" + bytes(16) + body + bytes(5)
    pad = 8 - (len(payload) + 5) % 8 + 4
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + bytes(pad)


def ssh(cap: Capture) -> None:
    c = Connection(cap, T0 + 20, "10.9.2.1", 22)
    c.data(1, b"SSH-2.0-server\r\n")
    c.data(0, b"SSH-2.0-client\r\n")
    hello = kexinit(0)
    c.pieces(hello, [100], [1, 0, 1])
    c.data(1, kexinit(1))
    c.close()


def main(out: str) -> None:
    cap = Capture()
    tls(cap)
    ssh(cap)
    cap.write(os.path.join(out, "fingerprints.pcap"))
    for name, suites in [("A", SUITES_A), ("B", SUITES_B)]:
        print(name, "ja3", ja3(suites), "ja4", ja4(suites))
    print("server ja3s", md5("771,4865,43"))
    print("hassh", md5(";".join([KEX[0], *LISTS[0][0::2]])))
    print("hasshServer", md5(";".join([KEX[1], *LISTS[1][1::2]])))


if __name__ == "__main__":
    main(sys.argv[1])
