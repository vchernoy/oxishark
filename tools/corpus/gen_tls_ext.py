#!/usr/bin/env python3
"""Hand-built TLS hellos and handshake messages that openssl does not send (issue #567).

One conversation on port 443 per capture: `tls_ext.pcap` has one ClientHello per extension (with
real-looking values and, for each, the ways it can be cut or wrong), `tls_ext_server.pcap` the
same for the ServerHello and `tls_messages.pcap` the other cleartext handshake messages. Written
to corpus/synthetic; stdlib and scapy only, the same bytes on every run.

  gen_tls_ext.py [OUTDIR]     default corpus/synthetic
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_tls_dissect import conversation, rec  # noqa: E402
from gen_tls_ja import (  # noqa: E402
    alpn,
    client_hello,
    ext,
    groups,
    lst16,
    sigalgs,
    sni,
    u16,
    versions,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "synthetic")


def v8(b):
    return bytes([len(b)]) + b


def v16(b):
    return u16(len(b)) + b


def v24(b):
    return len(b).to_bytes(3, "big") + b


def message(t, body):
    return bytes([t]) + v24(body)


def hs(t, body, version=0x0303):
    return rec(22, version, message(t, body))


def server_hello(exts, suite=0xC02F, version=0x0303, random=None):
    e = b"".join(exts)
    body = u16(version) + (random or bytes(range(32, 64))) + b"\x00" + u16(suite) + b"\x00"
    return hs(2, body + v16(e))


SCT = (
    b"\x00"
    + bytes(range(100, 132))
    + (1700000000123).to_bytes(8, "big")
    + v16(b"")
    + b"\x04\x03"
    + v16(b"\x30\x06\x02\x01\x01\x02\x01\x02")
)
# CN=CA-Name1
NAME = b"\x30\x13" + b"\x31\x11" + b"\x30\x0f" + bytes.fromhex("0603550403") + b"\x13\x08CA-Name1"
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
ECH_OUTER = b"\x00" + u16(1) + u16(1) + b"\x2a" + v16(bytes(range(32))) + v16(bytes(range(64)))
KEY_CONFIG = b"\x07" + u16(0x20) + v16(bytes(range(32))) + v16(u16(1) + u16(1) + u16(1) + u16(3))
ECH_CONFIG = u16(0xFE0D) + v16(KEY_CONFIG + b"\x20" + v8(b"public.example") + v16(b""))

IDENTITIES = v16(b"ident-1") + bytes(4) + v16(b"i2") + b"\0\0\1\0"
SHARES = u16(0x0A0A) + v16(b"\0") + u16(29) + v16(bytes(range(32))) + u16(0x11EC) + v16(bytes(1216))

# name: the extension body in a ClientHello (type, bytes)
CLIENT = [
    (0, v16(b"\x00" + v16(b"a.example") + b"\x00" + v16(b"b.example"))),
    (1, b"\x02"),
    (1, b"\x09"),
    (2, b""),
    (3, v16(b"\x00" + b"\x01" + bytes(20) + b"\x02" + v16(NAME) + b"\x03" + bytes(range(20)))),
    (4, b""),
    (5, b"\x01" + v16(b"") + v16(b"")),
    (5, b"\x01" + v16(v16(b"\xa2\x16\x04\x14" + bytes(20))) + v16(b"\x30\x00")),
    (5, b"\x02" + v16(b"") + v16(b"")),
    (5, b""),
    (9, v8(b"\x01\x00")),
    (12, v8(b"user1")),
    (13, lst16([0x0403, 0x0804, 0x0A0A, 0x0905])),
    (14, v16(u16(1) + u16(2)) + v8(b"")),
    (15, b"\x01"),
    (15, b"\x02"),
    (17, v16(b"\x02" + v16(v16(b"") + v16(b"")) + b"\x01" + v16(v16(b"") + v16(b"")))),
    (18, b""),
    (19, v8(b"\x02\x00")),
    (20, v8(b"\x02")),
    (21, bytes(16)),
    (21, b"\x00\x01\x02"),
    (21, b""),
    (22, b""),
    (23, b""),
    (24, b"\x01\x00" + v8(b"\x02\x01\x00")),
    (25, b"\x01\x02"),
    (27, v8(u16(2) + u16(1) + u16(3))),
    (28, u16(16385)),
    (34, lst16([0x0403, 0x0503])),
    (35, bytes(range(40))),
    (41, v16(IDENTITIES) + v16(v8(bytes(32)) + v8(bytes(48)))),
    (42, b""),
    (44, v16(b"cookie-value")),
    (45, v8(b"\x01\x00\x05")),
    (47, v16(v16(NAME) + v16(NAME))),
    (49, b""),
    (50, lst16([0x0403, 0x0804])),
    (51, v16(SHARES)),
    (52, v16(b"abc")),
    (55, b""),
    (13172, b""),
    (17513, v16(v8(b"h2"))),
    (17613, v16(v8(b"h2"))),
    (0x0A0A, b""),
    (0xFAFA, b"\x00"),
    (0x1234, b"\x01\x02\x03\x04"),
    (30031, b""),
    (30032, b"\x01\x02"),
    (62208, v8(b"\x00")),
    (64768, v8(b"\x02" + b"h2")),
    (0xFD00, u16(3) + b"abc"),
    (65037, ECH_OUTER),
    (65037, b"\x01"),
    (65037, b"\x02\x03"),
    (0xFF01, v8(b"\x01" * 12)),
    (0xFFCE, u16(0x1301) + u16(29) + v16(bytes(32)) + v16(bytes(range(32))) + v16(bytes(80))),
    (0xFF03, b"\x01\x02"),
    (0xFFFF, b"\x01"),
]  # fmt: skip

SERVER = [
    (0, b""),
    (1, b"\x02"),
    (5, b""),
    (9, b"\x01"),
    (10, lst16([29, 23])),
    (11, v8(b"\x00\x01")),
    (12, b""),
    (15, b"\x01"),
    (16, v16(v8(b"http/1.1"))),
    (16, v16(v8(b"h3") + v8(b"h2"))),
    (17, b""),
    (18, v16(v16(SCT) + v16(SCT))),
    (18, v16(b"")),
    (19, b"\x02"),
    (20, b"\x02"),
    (21, bytes(3)),
    (22, b""),
    (23, b""),
    (24, b"\x01\x00" + v8(b"\x02")),
    (27, u16(2)),
    (28, u16(1024)),
    (35, b""),
    (43, u16(0x0303)),
    (44, v16(b"cookie")),
    (45, v8(b"\x01")),
    (51, u16(29) + v16(bytes(range(32)))),
    (41, u16(1)),
    (13172, v8(b"spdy/3") + v8(b"http/1.1")),
    (17513, v16(v8(b"h2"))),
    (17513, b"\x01\x02\x03"),
    (17613, b"\x01\x02\x03"),
    (0x0A0A, b""),
    (0x1234, b"\x01\x02"),
    (65037, v16(ECH_CONFIG)),
    (65037, v16(ECH_CONFIG + u16(0xFE0C) + v16(b"abc"))),
    (0xFF01, v8(b"")),
    (0xFF01, v8(b"\x02" * 24)),
]


def hello_one(t, body):
    return client_hello(0x0303, [0x1301, 0xC02F], [ext(t, body)])


def messages():
    """The other cleartext messages, in an order a server and a client could use."""
    ocsp = bytes.fromhex("30030a0101")
    sh = server_hello([], suite=0xC02F)
    return [
        (1, hs(0, b"")),
        (0, hello_one(5, b"\x01" + v16(b"") + v16(b""))),
        (1, sh),
        (1, hs(22, b"\x01" + v24(ocsp))),
        (1, hs(22, b"\x02" + v24(v24(ocsp) + v24(b"") + v24(ocsp)))),
        (1, hs(22, b"\x05" + v24(ocsp))),
        (0, hs(21, b"\x00" + v16(v16(b"http://a/") + b"\x01" + v16(b"http://b/") + b"\x00"))),
        (0, hs(21, b"\x00" + v16(v16(b"http://a/") + b"\x01" + bytes(20)))),
        (0, hs(23, v24(b"\x00\x00\x02ab"))),
        (0, hs(24, b"\x00")),
        (0, hs(24, b"\x01")),
        (0, hs(5, b"")),
        (1, hs(8, v16(ext(16, v16(v8(b"h2"))) + ext(0, b"")))),
        (0, hs(67, v8(b"http/1.1") + v8(bytes(21)))),
        (0, hs(20, bytes(range(12)))),
        (1, hs(25, u16(2) + v24(b"")[:0] + (100).to_bytes(3, "big") + v24(bytes(range(20))))),
        (1, hs(3, u16(0xFEFF) + v8(b"cookie"))),
        (1, hs(6, v16(ext(44, v16(b"cookie"))))),
        (1, hs(99, b"abc")),
        (0, hs(254, b"abc")),
        (1, hs(4, (7200).to_bytes(4, "big") + v16(b""))),
        (1, rec(24, 0x0303, b"\x01" + v16(b"hello") + bytes(16))),
        (0, rec(24, 0x0303, b"\x02" + v16(b"hello") + bytes(16))),
        (0, rec(24, 0x0303, b"\x01" + u16(200) + b"abcdef" + bytes(16))),
        (0, rec(24, 0x0303, b"\x07" + u16(2) + b"abcdef" + bytes(16))),
        (0, rec(25, 0x0303, b"\x01abcdef")),
        # A ServerHello of TLS 1.2 whose certificate request names two CAs.
        (1, hs(13, v8(b"\x01\x40\x02\x80") + lst16([0x0403, 0x0401]) + v16(v16(NAME) + v16(NAME)))),
    ]  # fmt: skip


def tlcp_messages():
    """A TLCP conversation: hello, hello, certificates, done, key exchange, change cipher spec."""

    def tl(t, body, version=0x0101):
        return rec(22, version, message(t, body))

    hello = u16(0x0101) + bytes(range(32)) + b"\x00" + lst16([0xE013, 0xE011]) + b"\x01\x00"
    server = u16(0x0101) + bytes(range(32, 64)) + b"\x00" + u16(0xE013) + b"\x00"
    return [
        (0, tl(1, hello)),
        (1, tl(2, server)),
        (1, tl(11, v24(v24(b"\x30\x03\x02\x01\x01")))),
        (1, tl(12, v16(bytes(16)))),
        (1, tl(14, b"")),
        (0, tl(16, v16(bytes(16)))),
        (0, rec(20, 0x0101, b"\x01")),
        (0, rec(22, 0x0101, bytes(40))),
        (1, rec(21, 0x0101, b"\x02\x28")),
        (0, rec(23, 0x0101, bytes(20))),
        (1, rec(23, 0x0303, bytes(20))),
    ]


def main():
    os.makedirs(OUT, exist_ok=True)
    hellos = [(0, hello_one(t, b)) for t, b in CLIENT]
    hellos.append(
        (
            0,
            client_hello(
                0x0303,
                [0x3A3A, 0x1301, 0x1302, 0xC02B],
                [ext(0x2A2A, b""), sni(), groups(0x4A4A, 0x11EC, 29), alpn(b"h2", b"http/1.1")]
                + [ext(5, b"\x01" + bytes(4)), sigalgs(0x0403, 0x0804), ext(18, b"")]
                + [ext(51, v16(u16(0x4A4A) + v16(b"\0") + u16(29) + v16(bytes(32))))]
                + [ext(45, b"\x01\x01"), versions(0x6A6A, 0x0304, 0x0303), ext(27, v8(u16(2)))]
                + [ext(17613, v16(v8(b"h2"))), ext(65037, ECH_OUTER), ext(0x8A8A, b"\0")],
            ),
        )
    )
    conversation(os.path.join(OUT, "tls_ext.pcap"), 51240, 443, hellos)
    replies = [(1, server_hello([ext(t, b)])) for t, b in SERVER]
    conversation(os.path.join(OUT, "tls_ext_server.pcap"), 51241, 443, replies)
    conversation(os.path.join(OUT, "tls_messages.pcap"), 51242, 443, messages())
    # A HelloRetryRequest with a cookie and ECH's confirmation, then the second ClientHello.
    hrr = [
        (0, client_hello(0x0303, [0x1301], [versions(0x0304), ext(65037, ECH_OUTER)])),
        (
            1,
            server_hello(
                [ext(43, u16(0x0304)), ext(44, v16(b"cookie")), ext(51, u16(23))]
                + [ext(65037, bytes(range(8)))],
                0x1301,
                random=HRR_RANDOM,
            ),
        ),
        (0, client_hello(0x0303, [0x1301], [versions(0x0304), ext(44, v16(b"cookie"))])),
        (1, server_hello([ext(43, u16(0x0304)), ext(51, u16(23) + v16(bytes(65)))], 0x1301)),
        (1, rec(20, 0x0303, b"\x01") + rec(23, 0x0303, bytes(40))),
    ]  # fmt: skip
    conversation(os.path.join(OUT, "tls_hrr_ech.pcap"), 51243, 443, hrr)
    # TLCP (GB/T 38636) records: the TLS record format with version 0x0101 (#1317), on a TLS port
    # and on one that no TLS dissector owns.
    tlcp = tlcp_messages()
    conversation(os.path.join(OUT, "tls_tlcp.pcap"), 51244, 443, tlcp)
    conversation(os.path.join(OUT, "tls_tlcp_port.pcap"), 51245, 5001, tlcp)
    print(len(hellos), len(replies), "hellos")


if __name__ == "__main__":
    main()
