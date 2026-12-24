#!/usr/bin/env python3
"""Hand-built certificates for the fields of the certificate tree (issue #733).

One TLS 1.2 conversation on port 443 per certificate message, so an error in one certificate says
nothing about the next: `tls_x509.pcap` has the key algorithms, the attribute and string types of
names, the forms of the dates and every extension with fields, `tls_x509_bad.pcap` certificates
that are cut or damaged in ways tshark's output was observed for. Written to corpus/synthetic;
stdlib only, the same bytes on every run.

  gen_tls_x509.py [OUTDIR]     default corpus/synthetic
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_tls_ext import SCT, u16, v8, v16, v24  # noqa: E402
from gen_tls_sweep import handshake  # noqa: E402
from gen_x509 import (  # noqa: E402
    BMP,
    CN,
    CRITICAL,
    DC,
    EMAIL,
    GENERALIZED,
    IA5,
    KEYS,
    ORG,
    PRINTABLE,
    SERIAL,
    SHA256_RSA,
    T61,
    UNIVERSAL,
    UTF8,
    VISIBLE,
    C,
    Writer,
    attr,
    cert,
    chain,
    cn,
    der,
    dns,
    email,
    ext,
    integer,
    ip,
    name,
    oid,
    seq,
    time,
    uri,
)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "corpus", "synthetic")

SET, BITS, OCTETS, NULL = 0x31, 0x03, 0x04, b"\x05\0"
CA = name(attr(C, "US", PRINTABLE), attr(ORG, "Org"), attr(CN, "Dir Name"))
SHA256 = seq(oid("2.16.840.1.101.3.4.2.1"), NULL)
PSS = seq(
    oid("1.2.840.113549.1.1.10"),
    seq(
        der(0xA0, SHA256),
        der(0xA1, seq(oid("1.2.840.113549.1.1.8"), SHA256)),
        der(0xA2, integer(32)),
        der(0xA3, integer(1)),
    ),
)


def key(algorithm, bits):
    return seq(algorithm, der(BITS, b"\0", bits))


def rsa(exponent):
    return key(seq(oid("1.2.840.113549.1.1.1"), NULL), seq(integer(0xC001), exponent))


EC = "1.2.840.10045.2.1"
SPECIFIED = seq(
    integer(1),
    seq(oid("1.2.840.10045.1.1"), integer(151)),
    seq(der(OCTETS, b"aa"), der(OCTETS, b"bb"), der(BITS, b"\0ss")),
    der(OCTETS, b"gg"),
    integer(149),
    integer(1),
)
KEYS_MORE = [
    key(seq(oid(EC), oid("1.2.840.10045.3.1.7")), b"\x04" + b"x" * 8),
    key(seq(oid(EC), SPECIFIED), b"\x04" + b"x" * 8),
    key(seq(oid(EC), NULL), b"\x04"),
    key(seq(oid("1.3.101.112")), b"k" * 32),
    key(seq(oid("1.2.840.10040.4.1"), seq(integer(23), integer(5), integer(2))), integer(153)),
    key(PSS, seq(integer(0xC001), integer(65537))),
    rsa(der(2, b"\0\x80\0\0\x01")),
    rsa(der(2, b"\x01" * 9)),
    rsa(der(2, b"\x80")),
]

NAMES = [
    name(attr(CN, b"a\xe9z", T61), attr(CN, bytes(range(32, 127)), T61)),
    name(attr(CN, bytes([*range(0x80, 0xC1), *range(0xD0, 0x100)]), T61)),
    name(attr(CN, b"".join(bytes([a]) + b"e" for a in range(0xC0, 0xD0)) + b"\xc2 x\xc2", T61)),
    name(attr(CN, b"a\xe9\x01z", PRINTABLE), attr(CN, b"a\xc3\xa9\xffz"), attr(CN, b"a\0b")),
    name(attr(CN, "aé€".encode("utf-16-be") + b"\xd8\x3dz", BMP), attr(CN, b"\0a\0\0\0b", BMP)),
    name(attr(CN, "a\U0001f600".encode("utf-32-be") + b"\0\x11\0\0", UNIVERSAL), attr(CN, b"")),
    name(attr(EMAIL, "a@b.c", IA5), attr(DC, "example", IA5), attr(DC, "wrong")),
    name(attr(C, "USA", PRINTABLE), attr(C, "US"), attr(SERIAL, "A 1", PRINTABLE)),
    name([attr(CN, "one"), attr(ORG, "two")], attr("2.5.4.45", b"\0ab", BITS)),
    name(attr("0.9.2342.19200300.100.1.1", "me"), attr("2.5.4.20", "+1", PRINTABLE)),
    name(attr("2.5.4.97", "VAT-1"), attr("2.5.4.15", "Org"), attr("1.2.3.4", "none")),
    name(attr("1.3.6.1.4.1.311.60.2.1.3", "US", PRINTABLE), attr("2.5.4.27", "x", PRINTABLE)),
    name(),
]

TIMES = [
    time("2501010000Z"),
    time("250101000000+0130"),
    time("500101000000Z"),
    time("491231235959Z"),
    time("2501xx000000Z"),
    time("19500101000000Z", GENERALIZED),
    time("20250101000000", GENERALIZED),
    time("202501010000Z", GENERALIZED),
    time("20250101000000+0130", GENERALIZED),
    time("20250101000000.123456Z", GENERALIZED),
    time("99991231235959Z", GENERALIZED),
    time("20251301000000Z", GENERALIZED),
]


def other(kind, value):
    return der(0xA0, oid(kind), der(0xA0, value))


NOTICE = seq(
    seq(der(VISIBLE, b"Org Name"), seq(integer(1), integer(2))), der(VISIBLE, b"Explicit Text")
)
QUALIFIERS = seq(
    seq(oid("1.3.6.1.5.5.7.2.1"), der(IA5, b"http://cps/")),
    seq(oid("1.3.6.1.5.5.7.2.2"), NOTICE),
    seq(oid("1.3.6.1.5.5.7.2.2"), seq(der(UTF8, b"txt"))),
    seq(oid("1.3.6.1.5.5.7.2.2"), seq(der(BMP, b"\0b"))),
    seq(oid("1.3.6.1.5.5.7.2.2"), seq(der(IA5, b"ia5"))),
    seq(oid("1.2.3"), integer(1)),
)
CRL = der(0xA0, der(0xA0, uri("http://crl/")))
NS = "2.16.840.1.113730.1."
MS = "1.3.6.1.4.1.311."
EXTENSIONS = [
    ext(
        "2.5.29.17",
        seq(
            dns("a.example"),
            email("a@b.c"),
            uri("http://u/"),
            ip(b"\1\2\3\4"),
            ip(bytes(15) + b"\1"),
            der(0x88, b"\x2a\x86\x48"),
            other(MS + "20.2.3", der(UTF8, b"upn@x")),
            other("1.3.6.1.5.5.7.8.5", der(UTF8, b"xmpp")),
            other("1.3.6.1.5.5.7.8.7", der(IA5, b"_x.example")),
            der(0xA4, CA),
            der(0xA5, der(0xA1, der(UTF8, b"x")))[:0],
        ),
    ),
    ext("2.5.29.18", seq(dns(""), dns(b"a\xe9\0b"), uri("a,b"))),
    ext("2.5.29.15", der(BITS, b"\7\xff\x80"), CRITICAL),
    ext("2.5.29.15", der(BITS, b"\5\xa0")),
    ext("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.1"), oid("2.5.29.37.0"))),
    ext("2.5.29.19", seq(der(1, b"\xff"), integer(3)), CRITICAL),
    ext("2.5.29.19", seq(der(1, b"\0")), b"\x01\x01\0"),
    ext("2.5.29.19", seq()),
    ext("2.5.29.14", der(OCTETS, bytes(range(20)))),
    ext(
        "2.5.29.35",
        seq(der(0x80, bytes(range(20))), der(0xA1, der(0xA4, CA)), der(0x82, b"\x37\x9d")),
    ),
    ext("2.5.29.31", seq(seq(CRL, der(0x81, b"\5\x60"), der(0xA2, der(0xA4, CA))), seq(CRL))),
    ext("2.5.29.31", seq(seq(der(0xA0, der(0xA1, attr(CN, "relative")))))),
    ext("2.5.29.46", seq(seq(CRL))),
    ext(
        "1.3.6.1.5.5.7.1.1",
        seq(
            seq(oid("1.3.6.1.5.5.7.48.1"), uri("http://o/")),
            seq(oid("1.3.6.1.5.5.7.48.2"), der(0xA4, CA)),
        ),
    ),
    ext("2.5.29.32", seq(seq(oid("1.2.3.4"), QUALIFIERS), seq(oid("2.5.29.32.0")))),
    ext(MS + "21.10", seq(seq(oid("1.2.3")))),
    ext("2.5.29.36", seq(der(0x80, b"\3"), der(0x81, b"\0"))),
    ext("2.5.29.33", seq(seq(oid("1.2.3"), oid("1.2.4")))),
    ext("2.5.29.54", integer(2)),
    ext(
        "2.5.29.30",
        seq(
            der(0xA0, seq(dns(".example"), der(0x80, b"\1")), seq(ip(b"\x0a\0\0\0\xff\0\0\0"))),
            der(0xA1, seq(email("bad")), seq(der(0xA4, CA)), seq(ip(bytes(32))), seq(ip(b"abc"))),
        ),
    ),
    ext(NS + "1", der(BITS, b"\6\xc0")),
    *(ext(NS + n, der(IA5, b"http://" + n.encode())) for n in ("2", "3", "4", "7", "8", "12")),
    ext(NS + "13", der(IA5, b"a comment")),
    ext("1.3.6.1.5.5.7.1.24", seq(integer(5), integer(17))),
    ext("1.3.6.1.4.1.11129.2.4.3", NULL, CRITICAL),
    ext("1.3.6.1.4.1.11129.2.4.2", der(OCTETS, v16(v16(SCT) + v16(SCT)))),
    ext("2.5.29.16", seq(der(0x80, b"20250101000000Z"), der(0x81, b"20260101000000Z"))),
    ext("2.5.29.9", seq(seq(oid(C), der(SET, der(PRINTABLE, b"US"), der(PRINTABLE, b"CA"))))),
    ext(MS + "20.2", der(BMP, "Web".encode("utf-16-be"))),
    ext(MS + "21.1", integer(3)),
    ext(MS + "21.7", seq(oid("1.2.3.4"), integer(1), integer(2))),
    ext("1.2.3.4.5", b"abc"),
    # A name of a type without fields (as in certificates of domain controllers) in front of others.
    ext("2.5.29.17", seq(other(MS + "25.1", der(OCTETS, bytes(16))), dns("dc.example"))),
    ext(
        "1.3.6.1.5.5.7.1.1",
        seq(
            seq(oid("1.3.6.1.5.5.7.48.2"), other("1.2.3.4", NULL)),
            seq(oid("1.3.6.1.5.5.7.48.1"), uri("http://ocsp/")),
        ),
    ),
]


def good():
    yield cert()
    yield cert(version=b"")
    yield cert(version=der(0xA0, integer(256)), serial=der(2, b"\xff\1"), exts=[])
    yield cert(inner=PSS)
    yield cert(extra=der(0x81, b"\0ab") + der(0x82, b"\0cd"))
    for k in [*KEYS.values(), *KEYS_MORE]:
        yield cert(key=k)
    for n in NAMES:
        yield cert(subject=n, issuer=n)
    for t in TIMES:
        yield cert(before=t)
    yield cert(exts=EXTENSIONS)
    for e in EXTENSIONS:
        yield cert(exts=[e])


def bad():
    whole = cert(exts=[ext("2.5.29.17", seq(dns("a.example")))])
    # An extension, and a key, that end inside an element, and one longer than its sequence.
    yield cert(exts=[ext("2.5.29.17", b"\x30\x05\x82\x01a"), EXTENSIONS[3]])
    yield cert(exts=[ext("2.5.29.19", b"\x30\x02\x01\x01"), EXTENSIONS[3]])
    yield cert(exts=[ext(MS + "21.7", b"\x30\x0a" + oid("1.2.3.4") + integer(1) + integer(2))])
    yield cert(exts=[ext(MS + "20.2", b"\x1e\x06\0W\0e")])
    yield cert(exts=[ext("2.5.29.15", der(BITS, b"\0"))])
    yield cert(key=key(seq(oid("1.2.840.113549.1.1.1"), NULL), b"\1"))
    yield cert(serial=der(2, b""))
    yield cert(serial=der(4, b"\1"))
    yield cert(subject=cn("USA", 0x16))
    # The bytes shown are those of the element, whatever the length in front of it says.
    yield whole + b"\0\0"
    yield whole[:40]
    yield b"hello"


HASH = seq(oid("1.3.14.3.2.26"), NULL)
CERT_ID = seq(HASH, der(OCTETS, b"N" * 4), der(OCTETS, b"K" * 4), integer(0x1234))
NOW = time("20250102030405Z", GENERALIZED)
KEY_HASH = der(0xA2, der(OCTETS, b"H" * 4))
GOOD = seq(CERT_ID, der(0x80), NOW)


def basic(responder=KEY_HASH, singles=(GOOD,), version=b"", extensions=b"", certs=b""):
    data = seq(version, responder, NOW, seq(*singles), extensions)
    return seq(data, SHA256_RSA, der(BITS, b"\0sig"), certs)


def answer(body=None, status=0, kind="1.3.6.1.5.5.7.48.1.1"):
    parts = [der(0x0A, bytes([status]))]
    if body is not None:
        parts.append(der(0xA0, seq(oid(kind), der(OCTETS, body))))
    return seq(*parts)


def answers():
    """OCSP responses (RFC 6960)."""
    nonce = "1.3.6.1.5.5.7.48.1.2"
    yield answer(basic())
    yield answer(basic(der(0xA1, CA), version=der(0xA0, integer(0))))
    yield answer(status=3)
    revoked = der(0xA1, NOW, der(0xA0, der(0x0A, b"\1")))
    yield answer(
        basic(
            singles=[
                seq(CERT_ID, revoked, NOW, der(0xA0, NOW)),
                seq(CERT_ID, der(0xA1, NOW), NOW),
                seq(CERT_ID, der(0x82), NOW),
            ]
        )
    )
    sct = ext("1.3.6.1.4.1.11129.2.4.5", der(OCTETS, v16(v16(SCT))))
    more = der(0xA1, seq(sct, ext("1.2.3.4", b"ab", CRITICAL), ext("2.5.29.21", der(0x0A, b"\1"))))
    yield answer(basic(singles=[seq(CERT_ID, der(0x80), NOW, der(0xA0, NOW), more)]))
    yield answer(basic(extensions=der(0xA1, seq(ext(nonce, der(OCTETS, b"nonce"))))))
    yield answer(basic(extensions=der(0xA1, seq(ext(nonce, b"rawno")))))
    yield answer(basic(certs=der(0xA0, seq(cert(), cert(key=KEYS_MORE[0])))))
    yield answer(b"abc", kind="1.2.3")
    yield answer(basic(singles=[]))
    yield b"hello"
    yield b""


def requests():
    """The names of certificate authorities in a CertificateRequest."""
    for names in ([CA, cn("two")], [name()]):
        yield v8(b"\1\x40") + v16(u16(0x0403)) + v16(b"".join(v16(n) for n in names))


def main():
    os.makedirs(OUT, exist_ok=True)
    for file, certs in [("tls_x509.pcap", good()), ("tls_x509_bad.pcap", bad())]:
        w = Writer(os.path.join(OUT, file))
        n = 0
        for c in certs:
            w.conn(chain(c))
            n += 1
        w.conn(chain(cert(), cert(subject=cn("second"))))
        w.raw.close()
        print(file, n + 1, "certificate messages")
    w = Writer(os.path.join(OUT, "tls_ocsp.pcap"))
    done = handshake(14, b"")
    for a in answers():
        w.conn(handshake(22, b"\1" + v24(a)) + done)
    for q in requests():
        w.conn(handshake(13, q) + done)
    w.raw.close()


if __name__ == "__main__":
    main()
