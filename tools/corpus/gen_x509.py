#!/usr/bin/env python3
"""Writes TLS 1.2 handshakes with made-up certificates, to compare oxiwatch's x509.log with Zeek's.

Each connection (10.H.L.1:40000 -> 10.0.0.1:443) holds a three-way handshake, a ClientHello and a
server flight whose Certificate message carries one case: names with every string type and escape,
serial numbers, times, key types, signature algorithms, alternative names, basic constraints,
damaged certificates, chains, client certificates and repeats. Certificates are built here byte by
byte (their signatures are filler: neither Zeek nor oxiwatch checks them), with public keys made
once by OpenSSL (KEYS), so the capture is the same on every run. Stdlib only.

    python3 tools/corpus/gen_x509.py [OUT.pcap[.gz]] [--random SEED [--count N]] [--oids FILE]

`--random` writes seeded random certificates instead, for a wider comparison that is not kept in
the repository. `--oids` writes one certificate per dotted object identifier of FILE, used as its
signature algorithm and as a name attribute, to read the names Zeek prints for them.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_tls_sweep as tls  # noqa: E402  (the packet and TLS record helpers)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_OUT = os.path.join(ROOT, "crates", "oxiwatch", "tests", "data", "tls", "x509_cases.pcap.gz")

# Public keys (SubjectPublicKeyInfo) made with OpenSSL 3.5, base64.
KEYS = {
    name: base64.b64decode(text)
    for name, text in {
        "rsa512": (
            "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMM6sYCr2HYsEWp1NQ8lo9s1wss4KmzR0X7sLAUZBwk7a868"
            "w6EycwhiFfuNwPJflIFsGDddfOzwojlBP10hJV0CAwEAAQ=="
        ),
        "rsa1024": (
            "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDAHZUtRJWdzytOupXaIJDDJF7HrS9FtHJP6bQmjKsS"
            "OVfrLITf4PPVSw4OjHbiVE1GfxYwJm8C/xIKdKY11oAP6wOKNbiX63WQuLAy68RhCGjZ9yu0U+0K7tHI"
            "/QaZijUabW1Gy/IhshjqrhA/cRb2/crZSbXTBDeaY8JpJ4Ps7wIDAQAB"
        ),
        "rsa2047": (
            "MIIBITANBgkqhkiG9w0BAQEFAAOCAQ4AMIIBCQKCAQBdwpEYy0I2gLUiavHY2x2ZiCfj1pw1kpKROH9G"
            "knLYomEAWjf4KZIaC/N97+LpMwRv5Z9MGQQR7FLd6YPKC0eTbYqDAbarOtGacHt5inLPeOSc9Fcp/fx/"
            "kXdqTHRcK+FSg4uOxLWENjE+2+8eaEmVBdkaIhArHUDsKBGjglzJYsdbWgmQJ1GQeANJXOr+okTYwnmk"
            "pgLBz7y7HCn9UL3LOfUzm1I37h80S0sclt6GkKHRfYmO8TEm5MzovbGzzrhhzah9XbBE/k3qbg41cXZW"
            "5dPP9vg4+AN9NhTiFo6JM/ps7/N5v5u11ZG4FkJKNmqirEFNM8V1CQDS8Y6iz/AXAgMBAAE="
        ),
        "rsa_e3": (
            "MIGdMA0GCSqGSIb3DQEBAQUAA4GLADCBhwKBgQDjO952CNlS2HRBXoGHpEL3+HOE+1DrzzSVGQXd8BPc"
            "KQQ4icPWjFBBmqqcToTY9ARSHn89mK2cL3gB562rK6j2QFAvJotNjhaREyBnwU7flFcj81Pf/h5Ao0nE"
            "kH65YPAfAj9ZwkyVHo1R7mo6bLszEU9d3CS96r5LASlO95CoKwIBAw=="
        ),
        "rsapss": (
            "MIGdMAsGCSqGSIb3DQEBCgOBjQAwgYkCgYEAvQgFRPsNQYkgZ/FY1Wde04g3Km94WPnN0aiZLZ+vHqLS"
            "CL+oi25t0K5lBj/gJbeLhahISRZDeMjJ9quWqibr272NAQ06NDhwZ+W8ioUm1Wgi9nW7BdhOd7llax0e"
            "qlOXf4hsMCSrxDCFSY9TinoYui836R16lBj7+a33/JzSSGcCAwEAAQ=="
        ),
        "dsa1024": (
            "MIIBvzCCATMGByqGSM44BAEwggEmAoGBAKqbK1NXoK0/cBjXK1fF4ST3vLswCGtlsidaYobrhr2I801L"
            "lDAWodf1Q68ruuE+vwGLS8wd4XdwVj9JxCfWVazUgYApXjcBw8P2la6Dg2ueOABCVmD7kGQz0DtiZCTN"
            "i68p6uCxGJmqhiCBNUz+vEwK9rqPmSVeDLyTIPsH2eXbAh0AjHWzmj6PBZeP+TR5kkM1IwyYgVdfSBvC"
            "w2kg4QKBgDzG4PeNOlM2Dx0SspS1aS00gdMHPngWY59f6v11kpgTht/iDOHi/pXZfPOiklQ+fRc7WEHS"
            "8mHRmUMsgk0O+HuuHiQDUW7+ZcraYrXgmxTywSQke1UXStyM+t6PL6KXpwtKU5nIeWE2u+AiW8cOiraZ"
            "4v5Q8fiXzrD721ivN1dnA4GFAAKBgQCLmUg4BFOvFApfGylBn2B7ryYMDp0/McmGu5yd2IjNfKXP8O0v"
            "8YN3mLnK6TGPgOg0up8e6WeCa+x9Doy5rHTivyw+ONlG32EQcasqok7HEEdx4Wj+3PkMzfyGzQnUI/7W"
            "Pdar9JQb9tPo7ln/g59lOWIJQC6m3Yfl4SdBTFv1SQ=="
        ),
        "ec_prime256v1": (
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwT0eKsqkTubH+WnY7dFLyyDkMh/3hjt38qblS7EV19Wk"
            "7RN5UZFBnGoeSYQTsqgjBXeW1ZRR8XKEnLeMitHIjg=="
        ),
        "ec_secp384r1": (
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE73pk6Av9Hs0suQY3EctcwR5pYR7aOLV4zdb2P8HmxjD8JO4j"
            "+8QNOoaf+Qxo/0EnC11aHtp1lhESRaw8uFpGc2GkZuaEfDnHRn8yq1XQdMy5CqAoESMGVy0c3Rk9V4d6"
        ),
        "ec_secp521r1": (
            "MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQBmv+REuBf+Vrm63oZcQ1hCs16cGgyXQtshj8eosnN2lBn"
            "3IH0in9Lldy/Ua/KP4jtCIkoMjd0qyEV5KbBLoJMu0MAvAoYZpDY/nlMQhRHHzGByPSrd1dCRgyFRac4"
            "LyonCSN4LxdXbGYc/Led5dV8fIJTDy0K501vgUxtljpL8biwvSY="
        ),
        "ec_secp256k1": (
            "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEutJkb913UWzj27r6ScQY42LPJIUyRjausmdxmbGMOTOAcaMV"
            "9Zu0Y+nGnlsc444gwEWoUZscutqa/cH+I0SPtw=="
        ),
        "ec_sect233k1": (
            "MFIwEAYHKoZIzj0CAQYFK4EEABoDPgAEAbrZS9etwCTP0/HDnaLhN8Es8ZH2iRoIcGfOGhwNABoAW49C"
            "L6XKlOGkav98O9MVVJy1lr8RdN96awzm"
        ),
        "ec_brainpoolP256r1": (
            "MFowFAYHKoZIzj0CAQYJKyQDAwIIAQEHA0IABFxFs/NgRZTQ1rhUV3tGmMFqbdjZ4IvW4dDD+qLhDZpq"
            "BtwSY0KDYSk8+oT/h36qO9ftj5ikrLOdKr03v8LTl1Y="
        ),
        "ecx_prime256v1": (
            "MIIBSzCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////"
            "////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57PrvVV2"
            "mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA"
            "8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA"
            "//////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABH5u792jUKaSthcTpj9MGKOI39MYO92HK/oHcnP+"
            "kmKhKMdcm11wkqtgtEYq8B1Ddh5LAxF7mv5V2Mplxp5Glyw="
        ),
        "alg_ED25519": "MCowBQYDK2VwAyEA6UioxeLiBh/D4rsj2+qQvAwuvsgbYmsY3vYKPlUq0/s=",
        "alg_ED448": (
            "MEMwBQYDK2VxAzoA5Zesun8dO/jb02+DSu+trz74VFYHSInD/JYqNP3iRogtT9ZXss5ysPZXNEdRI5un"
            "sV1WEKHY/yyA"
        ),
        "alg_X25519": "MCowBQYDK2VuAyEASLHncqU9U1jYE7VVGzhL//Yr3oV9U/7X1xHfHOAkQBI=",
        "alg_SM2": (
            "MFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAE3xPSnLbjzwR/hVUpJShP+yutoFF1rwjie8RubToYqssU"
            "Dpry9B2SiXlC2fjI/R3vlMUFL8d06Menc8oKr7wv2g=="
        ),
    }.items()
}


# DER.


def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + n.to_bytes(size, "big") + body


def seq(*parts: bytes) -> bytes:
    return der(0x30, *parts)


def oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = b""
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        n = arc
        digits = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            digits.append(0x80 | (n & 0x7F))
        out += bytes(reversed(digits))
    return der(6, out)


def integer(n: int) -> bytes:
    return der(2, n.to_bytes((n if n >= 0 else ~n).bit_length() // 8 + 1, "big", signed=True))


UTF8, NUMERIC, PRINTABLE, T61, VIDEOTEX, IA5 = 0x0C, 0x12, 0x13, 0x14, 0x15, 0x16
GRAPHIC, VISIBLE, GENERAL, UNIVERSAL, BMP = 0x19, 0x1A, 0x1B, 0x1C, 0x1E
UTC, GENERALIZED = 0x17, 0x18

C, ST, L, ORG, OU, CN = "2.5.4.6", "2.5.4.8", "2.5.4.7", "2.5.4.10", "2.5.4.11", "2.5.4.3"
EMAIL, DC, SERIAL = "1.2.840.113549.1.9.1", "0.9.2342.19200300.100.1.25", "2.5.4.5"


def attr(kind: str, value: bytes | str, tag: int = UTF8) -> bytes:
    return seq(oid(kind), der(tag, value.encode() if isinstance(value, str) else value))


def name(*rdns: bytes | list[bytes]) -> bytes:
    """A Name; a list among the arguments is one multi-valued RDN."""
    return seq(*(der(0x31, *(r if isinstance(r, list) else [r])) for r in rdns))


def cn(value: bytes | str, tag: int = UTF8) -> bytes:
    return name(attr(CN, value, tag))


def time(value: str, tag: int = UTC) -> bytes:
    return der(tag, value.encode("latin-1"))


NOT_BEFORE, NOT_AFTER = time("250101000000Z"), time("350101000000Z")
SHA256_RSA = seq(oid("1.2.840.113549.1.1.11"), b"\x05\x00")
SAN, BASIC, KEY_USAGE = "2.5.29.17", "2.5.29.19", "2.5.29.15"


def ext(kind: str, value: bytes, critical: bytes = b"") -> bytes:
    return seq(oid(kind), critical, der(4, value))


CRITICAL = b"\x01\x01\xff"


def san(*names: bytes, critical: bytes = b"") -> bytes:
    return ext(SAN, seq(*names), critical)


def dns(value: str | bytes) -> bytes:
    return der(0x82, value.encode() if isinstance(value, str) else value)


def email(value: str) -> bytes:
    return der(0x81, value.encode())


def uri(value: str | bytes) -> bytes:
    return der(0x86, value.encode() if isinstance(value, str) else value)


def ip(value: bytes) -> bytes:
    return der(0x87, value)


def cert(
    subject: bytes | None = None,
    issuer: bytes | None = None,
    serial: bytes | None = None,
    version: bytes | None = None,
    before: bytes = NOT_BEFORE,
    after: bytes = NOT_AFTER,
    key: bytes | None = None,
    inner: bytes = SHA256_RSA,
    outer: bytes | None = None,
    exts: list[bytes] | None = None,
    extra: bytes = b"",
) -> bytes:
    if version is None:
        version = der(0xA0, integer(2))
    parts = [
        version,
        integer(4096) if serial is None else serial,
        inner,
        issuer or cn("Test CA"),
        seq(before, after),
        subject or cn("example.test"),
        KEYS["rsa1024"] if key is None else key,
    ]
    if exts is not None:
        parts.append(der(0xA3, seq(*exts)))
    tbs = seq(*parts, extra)
    return seq(tbs, inner if outer is None else outer, der(3, b"\0" + b"\x5a" * 16))


# TLS.


def chain(*certs: bytes) -> bytes:
    body = b"".join(len(c).to_bytes(3, "big") + c for c in certs)
    return tls.handshake(11, len(body).to_bytes(3, "big") + body)


class Writer:
    def __init__(self, path: str) -> None:
        # No file name and time in a compressed capture, so it is the same on every run.
        self.raw = open(path, "wb")  # noqa: SIM115
        gz = path.endswith(".gz")
        self.f = gzip.GzipFile("", "wb", 9, self.raw, mtime=0) if gz else self.raw
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.t = 1_760_000_000_000
        self.n = 0

    def packet(self, frame: bytes) -> None:
        self.t += 1
        sec, ms = divmod(self.t, 1000)
        self.f.write(struct.pack("<IIII", sec, ms * 1000, len(frame), len(frame)) + frame)

    def conn(self, server_flight: bytes, client_flight: bytes = b"") -> None:
        """One connection; the flights are cut into segments of 1400 bytes."""
        self.n += 1
        client, server = bytes([10, self.n >> 8 & 0xFF, self.n & 0xFF, 1]), bytes([10, 0, 0, 1])
        seqs = [1001, 5001]

        def send(side: int, flags: int, data: bytes = b"") -> None:
            ends = [(client, 40000), (server, 443)]
            (src, sport), (dst, dport) = ends[side], ends[1 - side]
            ack = seqs[1 - side]
            self.packet(tls.packet(src, dst, sport, dport, seqs[side], ack, flags, data))
            seqs[side] += len(data)

        self.packet(tls.packet(client, server, 40000, 443, 1000, 0, 0x02, b""))
        self.packet(tls.packet(server, client, 443, 40000, 5000, 1001, 0x12, b""))
        send(0, 0x10)
        send(0, 0x18, tls.client_hello())
        flight = tls.server_hello(0xC02F, b"") + server_flight
        for i in range(0, len(flight), 1400):
            send(1, 0x18, flight[i : i + 1400])
        for i in range(0, len(client_flight), 1400):
            send(0, 0x18, client_flight[i : i + 1400])
        send(0, 0x14)


def cases(w: Writer) -> None:
    """The cases kept in the repository. Left out because oxiwatch differs: a curve point that is
    not on its curve (Zeek shows no key type), indefinite lengths (Zeek reads them) and a single
    empty name (the JSON log shows an empty list)."""

    def one(**kw) -> None:
        w.conn(chain(cert(**kw)))

    # Names: every attribute in common use, then string types and escapes.
    one(
        subject=name(
            attr(C, "US", PRINTABLE),
            attr(ST, "California"),
            attr(L, "San Francisco"),
            attr("2.5.4.9", "1 Main Street"),
            attr("2.5.4.17", "94105"),
            attr(ORG, "Example, Inc."),
            attr(OU, "R&D"),
            attr(CN, "www.example.test"),
            attr(EMAIL, "admin@example.test", IA5),
        ),
        issuer=name(attr(DC, "test", IA5), attr(DC, "example", IA5), attr(CN, "Example CA")),
        exts=[san(dns("www.example.test"), dns("example.test"))],
    )
    one(
        subject=name(
            attr("1.3.6.1.4.1.311.60.2.1.3", "US", PRINTABLE),
            attr("1.3.6.1.4.1.311.60.2.1.2", "Delaware"),
            attr("1.3.6.1.4.1.311.60.2.1.1", "Dover"),
            attr("2.5.4.15", "Private Organization"),
            attr(SERIAL, "5157550", PRINTABLE),
            attr("2.5.4.4", "Doe"),
            attr("2.5.4.42", "Jo"),
            attr("2.5.4.43", "JD"),
            attr("2.5.4.12", "Dr"),
            attr("2.5.4.13", "text"),
            attr("2.5.4.46", "q", PRINTABLE),
            attr("2.5.4.65", "p"),
            attr("2.5.4.97", "VATDE-1"),
            attr("0.9.2342.19200300.100.1.1", "uid1"),
            attr("1.2.840.113549.1.9.2", "un"),
            attr("1.2.840.113549.1.9.8", "ua"),
            attr("1.2.3.4.5", "unknown"),
            attr("1.2.3.4.5", b"\x01", 0x02),
            attr("2.5.4.45", b"\0\x0f", 0x03),
        )
    )
    for value in [
        'a,b+c"d\\e<f>g;h=i#j/k',
        "#lead",
        " lead",
        "trail ",
        " ",
        "",
        "a\tb\nc\x7fd\x01e",
        "na\u00efve \u20ac \U0001f600 \u65e5\u672c",
        "-",
        "(empty)",
        "a\0b",
        "x" * 70,
    ]:
        one(subject=cn(value), issuer=cn(value))
    for tag, raw in [
        (PRINTABLE, b"print*able@"),
        (T61, b"caf\xe9 \xff"),
        (IA5, b"ia5 \xe9"),
        (VISIBLE, b"visible"),
        (NUMERIC, b"123 4"),
        (GENERAL, b"general"),
        (GRAPHIC, b"graphic"),
        (VIDEOTEX, b"videotex"),
        (BMP, "caf\u00e9 \u65e5".encode("utf-16-be")),
        (BMP, b"\0a\0"),
        (BMP, b"\xd8\x3d\xde\x00"),
        (UNIVERSAL, "u\u00e9\U0001f600".encode("utf-32-be")),
        (UNIVERSAL, b"\0\0\0"),
        (UTF8, b"bad \xff\xfe utf8"),
        (UTF8, b"\xed\xa0\x80"),
        (0x04, b"octets"),
        (0x02, b"\x05"),
        (0x01, b"\xff"),
        (0x05, b""),
        (0x30, b"\x02\x01\x05"),
        (UTC, b"250101000000Z"),
    ]:
        one(subject=cn(raw, tag))
    one(subject=name([attr(CN, "multi"), attr(OU, "valued")], attr(ORG, "last")))
    one(subject=name([attr(OU, "valued"), attr(CN, "multi"), attr(CN, "a")], attr(ORG, "last")))
    one(subject=seq(), issuer=seq())
    one(subject=seq(der(0x31)))
    # Versions and serial numbers.
    one(version=b"")
    for v in (0, 1, 3, 255, 2**33, -1):
        one(version=der(0xA0, integer(v)))
    for n in (0, 1, 127, 128, 255, 0x123, -1, -128, -4096, 2**64, 2**160 - 1, 2**300 + 7):
        one(serial=integer(n))
    for raw in (b"\0\0\x05", b"\xff\xff", b"", b"\0\x80", b"\0"):
        one(serial=der(2, raw))
    # Times.
    for tag, text in [
        (UTC, "491231235959Z"),
        (UTC, "500101000000Z"),
        (UTC, "700101000000Z"),
        (UTC, "691231235959Z"),
        (UTC, "240229120000Z"),
        (UTC, "230229120000Z"),
        (UTC, "2501010000Z"),
        (UTC, "250101000000"),
        (UTC, "250101000000+0130"),
        (UTC, "250101000000-0800"),
        (UTC, "250101000060Z"),
        (UTC, "251301000000Z"),
        (UTC, "250100000000Z"),
        (UTC, "250101240000Z"),
        (UTC, "2501010000000Z"),
        (UTC, "garbage"),
        (UTC, ""),
        (GENERALIZED, "20500101000000Z"),
        (GENERALIZED, "99991231235959Z"),
        (GENERALIZED, "19500101000000Z"),
        (GENERALIZED, "00000101000000Z"),
        (GENERALIZED, "19000228000000Z"),
        (GENERALIZED, "20240101000000.5Z"),
        (GENERALIZED, "202401010000Z"),
        (GENERALIZED, "20240101000000"),
        (GENERALIZED, "20240101000000+0100"),
        (GENERALIZED, "2024010100Z"),
        (UTF8, "250101000000Z"),
    ]:
        one(before=time(text, tag), after=time(text, tag))
    # Keys.
    for key in KEYS.values():
        one(key=key)
    rsa = "1.2.840.113549.1.1.1"
    for n, e in [
        (2**1023 + 1, 3),
        (2**1022 + 1, 65537),
        (2**2047 + 1, 2**64 + 1),
        (2**1023 + 1, 1),
        (0, 0),
        (2**1023 + 1, -3),
        (5, 3),
    ]:
        body = seq(integer(n), integer(e))
        one(key=seq(seq(oid(rsa), b"\x05\x00"), der(3, b"\0" + body)))
    one(key=seq(seq(oid(rsa), b"\x05\x00"), der(3, b"\0\x30\x03\x02\x01")))
    one(key=seq(seq(oid(rsa)), der(3, b"\0" + seq(integer(2**1023 + 1), integer(3)))))
    one(key=seq(seq(oid("1.2.3.4")), der(3, b"\0abc")))
    p256 = "1.2.840.10045.3.1.7"
    ec = "1.2.840.10045.2.1"
    point = KEYS["ec_prime256v1"][-64:]
    one(key=seq(seq(oid(ec), oid(p256)), der(3, b"\0\x02" + point[:32])))
    one(key=seq(seq(oid(ec), oid(p256)), der(3, b"\0\x04" + point[:32])))
    # The curve spelled out with another generator (CVE-2020-0601): the key itself.
    explicit = KEYS["ecx_prime256v1"]
    generator = bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
    generator += bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    one(key=explicit.replace(generator, explicit[-65:]))
    one(key=seq(seq(oid(ec), oid("1.2.3.4")), der(3, b"\0\x04" + b"\1" * 64)))
    one(key=seq(seq(oid(ec)), der(3, b"\0\x04" + b"\1" * 64)))
    one(key=seq(seq(oid(rsa), b"\5\0"), der(3, b"\0" + seq(der(2, b"\0\0\5"), integer(3)))))
    one(key=seq(seq(oid(rsa), b"\5\0"), der(3, b"\0" + seq(integer(5), integer(2**14000)))))
    empty = der(2)
    for n, e in [(integer(5), empty), (empty, integer(3))]:
        one(key=seq(seq(oid(rsa), b"\5\0"), der(3, b"\0" + seq(n, e))))
    pss = seq(oid("1.2.840.113549.1.1.10"), b"\5\0")
    one(key=seq(pss, der(3, b"\0" + seq(integer(2**1023 + 1), integer(3)))))
    # A DSA public value with a redundant zero byte.
    dsa_key = KEYS["dsa1024"]
    start = dsa_key.index(oid("1.2.840.10040.4.1")) - 4
    parameters = dsa_key[start : start + 4 + int.from_bytes(dsa_key[start + 2 : start + 4], "big")]
    one(key=seq(parameters, der(3, b"\0" + der(2, b"\0\0\5"))))
    # Long identifiers and numbers, cut or not converted.
    long_oid = "1.2." + ".".join(str(n) for n in range(200, 300))
    one(subject=name(attr(long_oid, "x")), key=seq(seq(oid(long_oid)), der(3, b"\0abc")))
    for size in (586, 587):
        arc = der(6, b"\x2a" + b"\x81" * (size - 2) + b"\1")
        one(subject=name(seq(arc, der(UTF8, b"x"))))
        one(inner=seq(arc))
        one(key=seq(seq(arc), der(3, b"\0abc")))
    one(serial=integer(2**9000))
    # Unused bits that are set in the signature.
    dirty = bytearray(cert(subject=cn("dirty bits")))
    dirty[-17] = 3
    w.conn(chain(bytes(dirty)))
    # Signature algorithms: the outer one against the inner one, unknown and without parameters.
    one(outer=seq(oid("1.2.840.10045.4.3.2")))
    for a in (
        "1.2.840.113549.1.1.5",
        "1.2.840.113549.1.1.4",
        "1.2.840.113549.1.1.10",
        "1.2.840.10045.4.3.3",
        "1.3.101.112",
        "2.16.840.1.101.3.4.3.18",
        "1.2.3.4.5.6",
    ):
        one(inner=seq(oid(a)))
    # Alternative names.
    v4, v6 = bytes([192, 0, 2, 1]), bytes.fromhex("20010db8000000000000000000000001")
    other = der(0xA0, oid("1.3.6.1.4.1.311.20.2.3"), der(0xA0, der(UTF8, b"upn@example.test")))
    directory = der(0xA4, cn("dir"))
    for e in [
        san(dns("a.test"), uri("https://a.test/x?y,z"), email("a@a.test"), ip(v4), ip(v6)),
        san(ip(v4), ip(b"\1\2\3"), ip(v6 + v6)),
        san(ip(b"\1\2\3")),
        san(other, directory, der(0x88, oid("1.2.3")[2:])),
        san(dns("only.test"), other, critical=CRITICAL),
        san(),
        san(dns("a,b.test"), dns("tab\there"), dns(b"nul\0.test"), dns(b"high\xe9.test")),
        san(dns("caf\u00e9.test"), dns("-"), dns("(empty)"), dns("*.wild.test")),
        san(uri("ldap://x/,\\y"), uri("")),
        ext(SAN, b"\x30\x05\x82\x01"),
        ext(SAN, b"junk"),
    ]:
        one(exts=[e])
    one(exts=[san(dns("first.test")), san(dns("second.test"), ip(v4))])
    one(exts=[san(*(dns(f"n{i}.test") for i in range(120)))])
    # Basic constraints.
    for body in [
        seq(),
        seq(CRITICAL),
        seq(CRITICAL, integer(0)),
        seq(CRITICAL, integer(3)),
        seq(integer(2)),
        seq(b"\x01\x01\x00", integer(2)),
        seq(b"\x01\x01\x01"),
        seq(CRITICAL, integer(-1)),
        seq(CRITICAL, integer(2**40)),
        seq(CRITICAL, integer(2**70)),
        b"junk",
        b"",
    ]:
        one(exts=[ext(BASIC, body, CRITICAL)])
    one(exts=[ext(BASIC, seq(CRITICAL)), ext(BASIC, seq(CRITICAL, integer(1)))])
    one(exts=[ext(KEY_USAGE, b"\x03\x02\x05\xa0"), ext("1.2.3.4", b"x"), ext(BASIC, seq())])
    one(exts=[])
    # Damaged certificates: junk after it, inside it, cut short, not DER at all.
    good = cert(exts=[san(dns("damage.test"))])
    for bad in [
        good + b"\0\0",
        good[:-1],
        good[:40],
        b"\x31" + good[1:],
        b"hello",
        b"",
        cert(extra=b"\x02\x01\x05"),
        cert(serial=der(4, b"\1")),
        b"\x30\x83\0" + good[2:],
    ]:
        w.conn(chain(bad))
    w.conn(chain(good, b"junk", cert(subject=cn("after junk"))))
    # Chains, client certificates, and certificates seen before.
    leaf, inter, root = (cert(subject=cn(n)) for n in ("leaf", "intermediate", "root"))
    w.conn(chain(leaf, inter, root))
    w.conn(chain(leaf, inter, root))
    w.conn(chain(inter, leaf, leaf))
    w.conn(chain(root), chain(leaf, inter))
    w.conn(chain(root), chain(leaf, inter))
    w.conn(chain(leaf) + chain(inter))
    w.conn(chain())
    for _ in range(12):
        w.conn(chain(root, inter))
    # The same certificates a little less and a little more than a day later.
    w.t += 86_300_000
    w.conn(chain(leaf, inter, root))
    w.t += 200_000
    w.conn(chain(leaf, inter, root))


ATTRIBUTES = [C, ST, L, ORG, OU, CN, EMAIL, DC, SERIAL, "2.5.4.9", "2.5.4.17", "1.2.3.4"]


def random_cert(rnd: random.Random) -> bytes:
    def text() -> bytes:
        n = rnd.choice([0, 1, 2, 5, 12, 40])
        pool = rnd.choice(
            ["abcXYZ019", 'abc ,+"\\<>;=#-.', "a\u00e9\u20ac\U0001f600", "a\t\0\x7f\x1f"]
        )
        s = "".join(rnd.choice(pool) for _ in range(n)).encode()
        if rnd.random() < 0.05:
            s += bytes([rnd.randrange(128, 256)])
        return s

    def rdn() -> bytes | list[bytes]:
        tags = [UTF8, UTF8, PRINTABLE, IA5, T61, VISIBLE]
        parts = [attr(rnd.choice(ATTRIBUTES), text(), rnd.choice(tags)) for _ in range(2)]
        return parts if rnd.random() < 0.15 else parts[0]

    def dn() -> bytes:
        return name(*(rdn() for _ in range(rnd.randrange(6))))

    def when() -> bytes:
        y = rnd.randrange(1950, 2060)
        rest = "".join(
            f"{rnd.randrange(lo, hi):02}"
            for lo, hi in [(1, 13), (1, 32), (0, 24), (0, 60), (0, 60)]
        )
        if y < 2050 and rnd.random() < 0.8:
            return time(f"{y % 100:02}{rest}Z")
        return time(f"{y}{rest}Z", GENERALIZED)

    exts = []
    if rnd.random() < 0.7:
        kinds = [
            dns,
            uri,
            lambda v: der(0x81, v),
            lambda _: ip(rnd.randbytes(4)),
            lambda _: ip(rnd.randbytes(16)),
        ]
        exts.append(san(*(rnd.choice(kinds)(text()) for _ in range(rnd.randrange(5)))))
    if rnd.random() < 0.6:
        parts = [CRITICAL] if rnd.random() < 0.6 else []
        if rnd.random() < 0.4:
            parts.append(integer(rnd.randrange(300)))
        exts.append(ext(BASIC, seq(*parts), CRITICAL))
    c = cert(
        subject=dn(),
        issuer=dn(),
        serial=integer(
            rnd.getrandbits(rnd.choice([4, 8, 64, 127, 160])) * rnd.choice([1, 1, 1, -1])
        ),
        before=when(),
        after=when(),
        key=rnd.choice(list(KEYS.values())),
        inner=seq(oid(rnd.choice(["1.2.840.113549.1.1.11", "1.2.840.10045.4.3.2", "1.3.101.112"]))),
        exts=exts or None,
    )
    if rnd.random() < 0.15:
        b = bytearray(c)
        b[rnd.randrange(len(b))] ^= 1 << rnd.randrange(8)
        c = bytes(b)
    return c


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", nargs="?", default=DEFAULT_OUT)
    ap.add_argument("--random", type=int, metavar="SEED")
    ap.add_argument("--count", type=int, default=2000)
    ap.add_argument("--oids", metavar="FILE", help="dotted object identifiers, one per line")
    args = ap.parse_args()
    w = Writer(args.out)
    if args.oids:
        with open(args.oids) as f:
            for o in f.read().split():
                w.conn(chain(cert(subject=name(attr(o, "x")), inner=seq(oid(o)))))
    elif args.random is not None:
        rnd = random.Random(args.random)
        for _ in range(args.count):
            w.conn(chain(*(random_cert(rnd) for _ in range(rnd.choice([1, 1, 2, 3])))))
    else:
        cases(w)
    w.f.close()
    w.raw.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
