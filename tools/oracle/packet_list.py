#!/usr/bin/env python3
"""The packet list (`oxishark -r file` without output options) against tshark (issue #61).

A line that is not known to be tshark's has `[oxishark] ` in front of its Info text. The check is on
the others: every line without the mark must be equal to tshark's, byte for byte, in every capture
of the corpora and in the ones built here (types of HTTP bodies, long lines, protocols that oxishark
does not dissect, data that starts like one). The share of lines without the mark must not fall
either, but 4.0 has no such limit: most of its TCP lines are marked.

  packet_list.py [name]    only captures whose name contains this
"""

import glob
import gzip
import os
import random
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import tshark_table

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLI = f"{ROOT}/target/release/oxishark"
MARK = b"[oxishark] "
# Captures of everyday traffic, whose share of equal lines is checked on its own.
ORDINARY = ("web/examples/", "docs/samples/", "corpus/loopback/")
DAMAGED = "web/examples/bad.pcap"
LEAST = {"ordinary": 90.0, "all": 50.0}


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Pcap:
    """Ethernet and IPv4 packets between a client and a server, one millisecond apart."""

    def __init__(self):
        self.out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.packets = 0

    def ip(self, proto, payload, back=False):
        ends = b"\x0a\0\0\2\x0a\0\0\1" if back else b"\x0a\0\0\1\x0a\0\0\2"
        head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0) + ends
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
        frame = bytes.fromhex("0200000000020200000000010800") + head + payload
        when = divmod(self.packets, 1000)
        self.out += struct.pack("<4I", 1 + when[0], when[1] * 1000, len(frame), len(frame)) + frame
        self.packets += 1

    def udp(self, port, data, client=None, answer=True):
        client = client or 41000 + self.packets
        for ports, back in (((client, port), False), ((port, client), True)):
            if back and not answer:
                return
            self.ip(17, struct.pack("!4H", *ports, 8 + len(data), 0) + data, back)

    def tcp(self, port, *messages, client=None):
        """A conversation: `messages` are pairs of the sender ("c" or "s") and its data."""
        client = client or 40000 + self.packets % 20000
        at = [0, 0]

        def segment(server, flags, data=b""):
            ports = (port, client) if server else (client, port)
            ack = at[not server] if flags & 0x10 else 0
            head = struct.pack("!HHIIBBHHH", *ports, at[server], ack, 0x50, flags, 8192, 0, 0)
            self.ip(6, head + data, server)
            at[server] += len(data) + (flags & 3 != 0)

        segment(False, 2)
        segment(True, 0x12)
        segment(False, 0x10)
        for who, data in messages:
            segment(who == "s", 0x18, data)
        segment(False, 0x11)


PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000002000100e221bc330000000049454e44ae426082"
)
TYPE_LIST = """
application/csp-report application/dns-message application/ecmascript application/font-woff
application/font-woff2 application/graphql application/grpc-web+proto application/gzip
application/javascript application/json application/ld+json application/manifest+json
application/msgpack application/ocsp-response application/octet-stream application/pdf
application/problem+json application/soap+xml application/vnd.api+json application/wasm
application/x-javascript application/x-ndjson application/x-protobuf application/x-tar
application/x-www-form-urlencoded application/xhtml+xml application/xml application/zip
audio/mpeg audio/ogg binary/octet-stream font/woff font/woff2 image/avif image/bmp image/gif
image/jpeg image/png image/svg+xml image/webp image/x-icon multipart/form-data;boundary=XX text
text/css text/csv text/event-stream text/html TEXT/HTML text/html;charset=utf-8 text/javascript
text/markdown text/plain text/xml video/mp2t video/mp4 video/webm
"""
TYPES = TYPE_LIST.split()


def body(kind):
    kind = kind.lower()
    if "json" in kind:
        return b'{"a": 1, "b": [true, null]}'
    if "xml" in kind:
        return b'<?xml version="1.0"?>\n<a><b>hi</b></a>\n'
    if "png" in kind:
        return PNG
    if "multipart" in kind:
        return b"--XX\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XX--\r\n"
    return (
        b"hello world\nsecond line\n" if "text" in kind or "script" in kind else bytes(range(1, 60))
    )


def http_bodies():
    pcap = Pcap()
    get = b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n"

    def message(kind, data, more=b"", line=b"HTTP/1.1 200 OK"):
        head = b"%s\r\nContent-Type: %s\r\n%s" % (line, kind.encode(), more)
        return head + b"Content-Length: %d\r\n\r\n" % len(data) + data

    def chunks(kind, data, more=b""):
        head = b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\n%s" % (kind.encode(), more)
        return head + b"Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(data), data)

    for kind in TYPES:
        pcap.tcp(80, ("c", get), ("s", message(kind, body(kind))))
    packed = b"Content-Encoding: gzip\r\n"
    for kind in ("text/html", "text/css", "application/json", "application/xml", "image/png"):
        data = body(kind)
        zipped = gzip.compress(data, mtime=0)
        whole = message(kind, data)
        head = whole[: -len(data)]
        post = message(kind, data, line=b"POST /p HTTP/1.1\r\nHost: h")
        for answer in (
            message(kind, zipped, packed),
            message(kind, data, packed),
            message(kind, data, b"Content-Encoding: br\r\n"),
            message(kind, b""),
            message(kind, b"x"),
            chunks(kind, data),
            chunks(kind, zipped, packed),
            whole + whole,
        ):
            pcap.tcp(80, ("c", get), ("s", answer))
        pcap.tcp(80, ("c", post), ("s", whole))
        pcap.tcp(80, ("c", get.replace(b"GET", b"HEAD")), ("s", head))
        # The headers alone, then the body, whole and in two parts.
        pcap.tcp(80, ("c", get), ("s", head), ("s", data))
        pcap.tcp(80, ("c", get), ("s", whole[:30]), ("s", whole[30:-5]), ("s", whole[-5:]))
        parts = chunks(kind, data).partition(b"\r\n\r\n")
        pcap.tcp(80, ("c", get), ("s", parts[0] + parts[1]), ("s", parts[2]))
        parts = chunks(kind, b"").partition(b"\r\n\r\n")
        pcap.tcp(80, ("c", get), ("s", parts[0] + parts[1]), ("s", parts[2]))
    return bytes(pcap.out)


def long_lines():
    """An Info text has an end, wherever it comes from."""
    pcap = Pcap()
    for size in (200, 4000, 4078, 4079, 4080, 4081, 4090, 9000):
        pcap.tcp(80, ("c", b"GET /" + b"a" * size + b" HTTP/1.1\r\nHost: h\r\n\r\n"))
    pcap.tcp(80, ("c", b"GET / HTTP/1.1\r\n\r\n" * 600))
    record = b"\xc0\x0c" + struct.pack("!HHIH4s", 1, 1, 5, 4, b"\x0a\0\0\x01")
    for count in (1, 200, 300, 500):
        head = struct.pack("!6H", 1, 0x8180, 1, count, 0, 0) + b"\x01a\0\0\x01\0\x01"
        pcap.udp(53, head + record * count)
    return bytes(pcap.out)


def other_protocols():
    """Protocols that oxishark does not dissect, and tshark does."""
    rng = random.Random(5)
    noise = rng.randbytes
    raw = bytes.fromhex
    pcap = Pcap()
    for port, *messages in (
        (22, b"<SSH-2.0-OpenSSH_9.6\r\n", b">SSH-2.0-OpenSSH_9.6\r\n", b"<" + noise(64)),
        (25, b"<220 mail ESMTP\r\n", b">EHLO x\r\n", b"<250-mail\r\n250 OK\r\n"),
        (21, b"<220 FTP\r\n", b">USER a\r\n"),
        (110, b"<+OK POP3\r\n", b">USER a\r\n"),
        (143, b"<* OK IMAP\r\n", b">a1 LOGIN a b\r\n"),
        (23, b"<" + raw("fffd18fffd20"), b"<login: "),
        (3306, b"<" + raw("4a0000000a382e302e333600") + noise(66), b">" + raw("0300000001 0e")),
        (5432, b">" + raw("0000000804d2162f"), b"<N", b">Q\0\0\0\x0dSELECT 1;\0"),
        (6379, b">*1\r\n$4\r\nPING\r\n", b"<+PONG\r\n"),
        (27017, b">" + raw("3a0000000100000000000000d4070000") + noise(42)),
        (1883, b">" + raw("100c00044d5154540402003c0000"), b"<" + raw("20020000")),
        (445, b">" + raw("00000040fe534d4240000000") + bytes(56)),
        (389, b">" + raw("300c020101600702010304008000")),
        (3389, b">" + raw("030000130ee000000000000100080003000000")),
        (12346, b">" + raw("030000130ee000000000000100080003000000")),
        (6667, b">NICK a\r\nUSER a 0 * :a\r\n", b"<:irc 001 a :Hi\r\n"),
        (1433, b">" + raw("1201001a00000100") + noise(18)),
        (1521, b">" + raw("003a000001000000") + noise(50)),
        (9042, b">" + raw("04000000010000001600 01000b43514c5f56455253494f4e0005332e302e30")),
        (6881, b">\x13BitTorrent protocol" + bytes(8) + noise(40)),
        (554, b">OPTIONS rtsp://x/ RTSP/1.0\r\nCSeq: 1\r\n\r\n", b"<RTSP/1.0 200 OK\r\n\r\n"),
        (5060, b">OPTIONS sip:a@b SIP/2.0\r\nVia: SIP/2.0/TCP x\r\n\r\n"),
        (179, b">" + b"\xff" * 16 + raw("001d0104fde900b40a00000100")),
        (50051, b">PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + raw("000000040000000000")),
        (7000, b">" + noise(200), b"<" + noise(20)),
        (12345, b">hello\n", b"<hi\n"),
    ):
        pcap.tcp(port, *(("c" if m[:1] == b">" else "s", m[1:]) for m in messages))
    initial = raw("c30000000108") + noise(8) + raw("0000449e") + noise(1182)
    for port, data in (
        *((port, initial) for port in (443, 4433, 12000)),
        *((port, raw("000100002112a442") + noise(12)) for port in (3478, 19302, 50000)),
        (50003, raw("80c8000612345678") + noise(20)),
        (50004, raw("16fefd00000000000000010040") + noise(64)),
        (161, raw("302902010104067075626c6963a01c0204") + noise(20)),
        (514, b"<34>Oct 11 22:14:15 host su: failed"),
        (69, b"\0\1file\0octet\0"),
        (1812, raw("01010026") + noise(34)),
        (4500, noise(80)),
        (51820, raw("01000000") + noise(144)),
        (51821, raw("04000000") + noise(92)),
        (4789, raw("0800000000006400") + noise(60)),
        (5060, b"REGISTER sip:x SIP/2.0\r\nVia: SIP/2.0/UDP x\r\nCSeq: 1 REGISTER\r\n\r\n"),
        (6881, b"d1:ad2:id20:" + noise(20) + b"e1:q4:ping1:t2:aa1:y1:qe"),
        (5351, b"\0\0"),
        (40000, b"\xff" * 6 + raw("020000000001") * 16),
        (1900, b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n"),
        (3333, b"hello"),
        (30000, noise(300)),
    ):
        pcap.udp(port, data)
    # A conversation that a protocol has taken keeps it, whatever the later packets look like.
    for data in (initial, raw("43") + b"q" * 60, raw("55") + b"q" * 30):
        pcap.udp(33333, data, client=33334)
    return bytes(pcap.out)


def first_bytes(seed):
    """Every first byte, with several fillings behind it, between ports that no protocol has."""
    rng = random.Random(seed)
    letters = b"abcdefghij klmnopqrstuvwxyz=:\n"
    fillings = (
        rng.randbytes,
        bytes,
        lambda n: b"\xff" * n,
        lambda n: bytes(rng.choice(letters) for _ in range(n)),
        lambda n: bytes(rng.choice((0, 0, 0, 0, 1, 2, rng.randrange(256))) for _ in range(n)),
    )
    pcap = Pcap()
    for first in range(256):
        for fill in fillings:
            for size in (3, 11, 19, 39, 199):
                data = bytes([first]) + fill(size)
                # (not in the tables of any release)
                ports = rng.sample(range(50100, 53500), 2)
                pcap.udp(ports[0], data, client=ports[1], answer=False)
                pcap.tcp(ports[0], ("c", data), client=ports[1])
    return bytes(pcap.out)


def captures():
    paths = [
        path
        for pattern in ("corpus/*/*.pcap*", "web/examples/*.pcap", "docs/samples/*.pcap*")
        for path in sorted(glob.glob(f"{ROOT}/{pattern}"))
    ]
    for path in paths:
        yield os.path.relpath(path, ROOT), Path(path).read_bytes
    yield "http bodies", http_bodies
    yield "long lines", long_lines
    yield "other protocols", other_protocols
    yield "first bytes", lambda: first_bytes(1)


def lines(exe, data, env, args):
    done = subprocess.run([exe, *args], input=data, env=env, capture_output=True, check=False)
    return done.stdout.split(b"\n")


def compare(name, make, env):
    data = make()
    # Without any option the output is the list, with names in place of MAC addresses. The names of
    # vendors can differ from tshark's (docs/name-resolution.md), so -n where they occur.
    names = "-r" if name.startswith(ORDINARY) else "-nr"
    for args in ([names, "-"], ["-nr", "-", "-T", "tabs"]):
        want, got = lines("tshark", data, env, args), lines(CLI, data, env, args)
        if len(want) != len(got):
            return name, 0, 0, [(len(want), len(got))]
        wrong = [(a, b) for a, b in zip(want, got, strict=True) if a != b and MARK not in b]
        if wrong:
            break
    return name, len(got) - 1, sum(MARK in b for b in got), wrong


def main():
    env = tshark_table.our_env()
    release = env["OXISHARK_COMPAT"]
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    todo = [(name, make) for name, make in captures() if only in name]
    totals = {"ordinary": [0, 0], "all": [0, 0]}
    failed = 0
    with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        for name, count, marked, wrong in pool.map(lambda c: compare(*c, env), todo):
            kinds = ["all"] + ["ordinary"] * (name.startswith(ORDINARY) and name != DAMAGED)
            for kind in kinds:
                totals[kind][0] += count
                totals[kind][1] += marked
            failed += len(wrong)
            if wrong:
                print(f"{name}: {len(wrong)} lines without the mark differ")
            for a, b in wrong[:3]:
                print(f"  tshark   {a!r}\n  oxishark {b!r}")
    for kind, (count, marked) in totals.items():
        if not count:
            continue
        share = 100 * (count - marked) / count
        print(
            f"Packet list, {kind}: {count} lines, {share:.2f}% equal, the rest marked, on {release}"
        )
        if not only and share < LEAST[kind] and not release.startswith("4.0"):
            failed += 1
            print(f"  fewer than {LEAST[kind]}%")
    if failed:
        raise SystemExit("the packet list differs from tshark's")


if __name__ == "__main__":
    main()
