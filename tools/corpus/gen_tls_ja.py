#!/usr/bin/env python3
"""Hand-built TLS hellos for the JA3, JA3S and JA4 fields (issue #732).

openssl never sends GREASE values, an empty extension list, odd ALPN names or a `supported_versions`
list in any order, so the edge cases are built here with scapy (nothing third-party is used)
and written to corpus/synthetic/tls_ja.pcap as one conversation on port 443.

  gen_tls_ja.py [OUTDIR]     default corpus/synthetic
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_tls_dissect import conversation, rec  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "synthetic")


def u16(v):
    return v.to_bytes(2, "big")


def ext(t, data):
    return u16(t) + u16(len(data)) + data


def lst16(items):
    body = b"".join(u16(i) for i in items)
    return u16(len(body)) + body


def sni(name=b"example.org"):
    entry = b"\x00" + u16(len(name)) + name
    return ext(0, u16(len(entry)) + entry)


def alpn(*names):
    body = b"".join(bytes([len(n)]) + n for n in names)
    return ext(16, u16(len(body)) + body)


def groups(*g):
    return ext(10, lst16(g))


def points(*p):
    return ext(11, bytes([len(p), *p]))


def sigalgs(*s):
    return ext(13, lst16(s))


def versions(*v):
    return ext(43, bytes([2 * len(v)]) + b"".join(u16(x) for x in v))


def client_hello(version, ciphers, exts, extlist=True):
    body = u16(version) + bytes(range(32)) + b"\x00" + lst16(ciphers) + b"\x01\x00"
    if extlist:
        e = b"".join(exts)
        body += u16(len(e)) + e
    return rec(22, 0x0301, b"\x01" + len(body).to_bytes(3, "big") + body)


def server_hello(version, cipher, exts, extlist=True):
    body = u16(version) + bytes(range(32, 64)) + b"\x00" + u16(cipher) + b"\x00"
    if extlist:
        e = b"".join(exts)
        body += u16(len(e)) + e
    return rec(22, 0x0303, b"\x02" + len(body).to_bytes(3, "big") + body)


def main():
    os.makedirs(OUT, exist_ok=True)
    suites = [0xC02F, 0xC030, 0x009C, 0x002F, 0x00FF]
    msgs = []
    # GREASE in the cipher suites, extension types, groups, versions and signature algorithms.
    msgs.append(
        (
            0,
            client_hello(
                0x0303,
                [0x0A0A, 0x1301, 0xC02B, 0xFAFA],
                [
                    ext(0x1A1A, b""),
                    sni(),
                    groups(0x2A2A, 29, 23),
                    points(0),
                    sigalgs(0x0403, 0x4A4A, 0x0804),
                    alpn(b"h2", b"http/1.1"),
                    versions(0x3A3A, 0x0304, 0x0303),
                    ext(0x5A5A, b"\x00"),
                ],
            ),
        )
    )
    # No extensions at all, then an empty extension list, with an old hello version.
    msgs.append((0, client_hello(0x0301, suites, [], extlist=False)))
    msgs.append((0, client_hello(0x0300, suites, [])))
    # No signature algorithms: the extension hash has nothing to append.
    msgs.append((0, client_hello(0x0303, suites, [sni(), groups(23), alpn(b"http/1.1")])))
    # No SNI and no ALPN: an IP address, "00" for the ALPN.
    msgs.append((0, client_hello(0x0303, suites, [groups(23), sigalgs(0x0401)])))
    # ALPN values: one byte, non-alphanumeric ends, a long name.
    for name in (b"x", b"\xffab", b"a\xfe", b"a-b", b"\x01", b"0z"):
        msgs.append((0, client_hello(0x0303, suites, [sni(), alpn(name, b"h2"), sigalgs(0x0401)])))
    # Supported versions in descending, ascending order and without 1.3; an unknown version.
    msgs.append(
        (0, client_hello(0x0303, suites, [versions(0x0303, 0x0304, 0x0302), sigalgs(0x0804)]))
    )
    msgs.append((0, client_hello(0x0303, suites, [versions(0x0302, 0x0301)])))
    msgs.append((0, client_hello(0x0303, suites, [versions(0x7F1C, 0x0303)])))
    msgs.append((0, client_hello(0x0305, suites, [])))
    # Signature algorithms that are only GREASE, GREASE among others, upper-case ALPN, no ciphers,
    # the same extension twice.
    msgs.append((0, client_hello(0x0303, suites, [sni(), sigalgs(0x0A0A)])))
    msgs.append((0, client_hello(0x0303, suites, [sni(), sigalgs(0x0A0A, 0x0403, 0xFAFA, 0x0804)])))
    msgs.append((0, client_hello(0x0303, suites, [sni(), alpn(b"H2")])))
    msgs.append((0, client_hello(0x0303, [], [sni(), sigalgs(0x0403)])))
    msgs.append((0, client_hello(0x0303, [0x0A0A], [sni(), sigalgs(0x0403)])))
    msgs.append(
        (
            0,
            client_hello(
                0x0303, suites, [groups(23), groups(24), points(0), points(1, 2), sigalgs(0x0401)]
            ),
        )
    )
    # Server hellos: with GREASE, with no extensions, with an empty list.
    msgs.append(
        (
            1,
            server_hello(
                0x0303, 0xC02F, [ext(0x0A0A, b""), ext(0xFF01, b"\x00"), ext(11, b"\x01\x00")]
            ),
        )
    )
    msgs.append((1, server_hello(0x0303, 0x1A1A, [], extlist=False)))
    msgs.append((1, server_hello(0x0301, 0x002F, [])))
    msgs.append(
        (
            1,
            server_hello(
                0x0303,
                0x1301,
                [versions(0x0304)][:0] + [ext(43, u16(0x0304)), ext(51, u16(29) + u16(0))],
            ),
        )
    )
    conversation(os.path.join(OUT, "tls_ja.pcap"), 51234, 443, msgs)
    print("tls_ja", len(msgs), "hellos")


if __name__ == "__main__":
    main()
