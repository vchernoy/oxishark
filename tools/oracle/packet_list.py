#!/usr/bin/env python3
"""The packet list (`oxishark -r file` without output options) against tshark (issue #61).

A line that is not known to be tshark's has `[oxishark] ` in front of its Info text. The check is on
the others: every line without the mark must be equal to tshark's, byte for byte, in every capture
of the corpora and in the ones built here (types of HTTP bodies, long lines, protocols that oxishark
does not dissect, data that starts like one). The share of lines without the mark must not fall
either, but 4.0 has no such limit: most of its TCP lines are marked. The same holds for the columns
of the list as fields (`-e _ws.col.Info`, issue #1241). In a row whose Info text has the mark, an
address or a protocol without one is nearly always right too, and the check limits the rest. A
filter on columns (`-Y '_ws.col.info contains "SYN"'`) may select other packets than tshark's only
among those with the mark.

  packet_list.py [name]    only captures whose name contains this
"""

import base64
import functools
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
# Preferences other than tshark's defaults change the lines of TCP.
PREFERENCES = [
    f"tcp.{name}"
    for name in ("desegment_tcp_streams", "analyze_sequence_numbers", "relative_sequence_numbers")
]
ORDINARY_TCP = ("web/examples/tls.pcap", "web/examples/reassembly.pcap", "web/examples/varied.pcap")
# The names by title, which every release knows.
COLUMNS = ("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info")
AS_FIELDS = ["-T", "fields", *[arg for name in COLUMNS for arg in ("-e", f"_ws.col.{name}")]]
# Filters on them, by their names of 4.2 and later.
FILTERS = (
    '_ws.col.info contains "ACK" || _ws.col.info matches "[02468]$"',
    '_ws.col.protocol == "TCP" || _ws.col.protocol matches "^[A-I]"',
    '_ws.col.def_src matches "[13579]$" && _ws.col.def_dst != "10.0.0.1"',
    '_ws.col.cls_time contains "1" && !(_ws.col.number contains "2")',
    'len(_ws.col.info) > 60 || _ws.col.packet_length[0:1] == "6"',
)
FLOWS = 5
LEAST = {"ordinary": 90.0, "all": 50.0}
# Rows in a hundred with a wrong address or protocol that has no mark, next to a marked Info text.
MOST_WRONG = 0.1


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Pcap:
    """Ethernet and IPv4 packets between a client and a server, one millisecond apart."""

    def __init__(self, snaplen=65535):
        self.snaplen = snaplen
        self.out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.packets = 0

    def ip(self, proto, payload, back=False, ttl=64):
        ends = b"\x0a\0\0\2\x0a\0\0\1" if back else b"\x0a\0\0\1\x0a\0\0\2"
        head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, 0, ttl, proto, 0) + ends
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
        self.frame(bytes.fromhex("0200000000020200000000010800") + head + payload)

    def ip6(self, proto, payload):
        """From 2001:db8::1 to 2001:db8::2; the checksum is that of ICMPv6."""
        ends = bytes.fromhex("20010db8000000000000000000000001 20010db8000000000000000000000002")
        total = ends + struct.pack("!II", len(payload), proto) + payload + bytes(len(payload) % 2)
        payload = payload[:2] + struct.pack("!H", checksum(total)) + payload[4:]
        head = struct.pack("!IHBB", 6 << 28, len(payload), proto, 255) + ends
        self.frame(bytes.fromhex("02000000000202000000000186dd") + head + payload)

    def frame(self, frame):
        when = divmod(self.packets, 1000)
        kept = frame[: self.snaplen]
        self.out += struct.pack("<4I", 1 + when[0], when[1] * 1000, len(kept), len(frame)) + kept
        self.packets += 1

    def pieces(self, client, port, at, back=False, data=b"", flags=0x10):
        """A segment from `at`, a pair of its sequence and acknowledgment, in two IP fragments."""
        ports = (port, client) if back else (client, port)
        whole = struct.pack("!HHIIBBHHH", *ports, *at, 0x50, flags, 8192, 0, 0) + data
        ends = b"\x0a\0\0\2\x0a\0\0\1" if back else b"\x0a\0\0\1\x0a\0\0\2"
        for start, part, more in ((0, whole[:24], 0x2000), (3, whole[24:], 0)):
            head = (0x45, 0, 20 + len(part), 7000 + self.packets // 2, more | start, 64, 6, 0)
            head = struct.pack("!BBHHHBBH", *head) + ends
            head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
            self.frame(bytes.fromhex("0200000000020200000000010800") + head + part)

    def udp(self, port, data, client=None, answer=True):
        client = client or 41000 + self.packets
        for ports, back in (((client, port), False), ((port, client), True)):
            if back and not answer:
                return
            self.ip(17, struct.pack("!4H", *ports, 8 + len(data), 0) + data, back)

    def segment(self, client, back, flags, seq, ack, data=b"", window=8192):
        """One segment between `client` and port 80."""
        ports = (80, client) if back else (client, 80)
        flags |= 0x5000
        self.ip(6, struct.pack("!HHIIHHHH", *ports, seq, ack, flags, window, 0, 0) + data, back)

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


def telling_bodies():
    """Bodies whose bytes, and not only their type, say what is in the line."""
    pcap = Pcap()
    get = b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n"
    page = b'<?xml version="1.0"?>\n<!DOCTYPE html>\n<html><body>hi</body></html>\n'
    zipped = gzip.compress(page, mtime=0)
    bodies = {
        "": (
            b"<html></html>",
            page,
            b"  " + page,
            b"<",
            b"<a",
            b"{}",
            b"x",
            PNG,
            b"GIF89a\1\0\1\0\0\0\0;",
        )
        + (
            b"\xff\xd8\xff\xe0\0\x10JFIF\0\1\1\0\0\1\0\1\0\0\xff\xd9",
            b"%PDF-1.4\n",
            bytes(range(256)),
        )
        + (b"\0\0\0\x18ftypmp42\0\0\0\0mp42isom", b"PK\3\4" + bytes(40), page * 40)
        + (b"RIFF\x24\0\0\0WEBPVP8 " + bytes(28),),
        "gzip": (
            zipped,
            zipped[:-8],
            zipped[:20],
            gzip.compress(b"", mtime=0),
            b"\x1f\x8b\x08\0broken",
        )
        + (gzip.compress(b"plain text", mtime=0), gzip.compress(page * 90, 0, mtime=0)),
    }
    kinds = ("text/html", "text/plain", "application/json", "application/octet-stream", "video/mp4")
    kinds += ("application/xml", "application/soap+xml", "image/svg+xml", "image/jpeg", "", None)
    for coding, datas in bodies.items():
        for data in datas:
            for kind in kinds:
                head = b"HTTP/1.1 200 OK\r\n"
                head += b"" if kind is None else b"Content-Type: %s\r\n" % kind.encode()
                head += b"Content-Encoding: %s\r\n" % coding.encode() if coding else b""
                whole = head + b"Content-Length: %d\r\n\r\n%s" % (len(data), data)
                pcap.tcp(80, ("c", get), ("s", whole))
                pcap.tcp(80, ("c", get), ("s", whole[:-3]), ("s", whole[-3:]))
                chunks = b"%x\r\n%s\r\n0\r\n\r\n" % (len(data), data)
                chunked = head + b"Transfer-Encoding: chunked\r\n\r\n"
                pcap.tcp(80, ("c", get), ("s", chunked + chunks))
                pcap.tcp(80, ("c", get), ("s", chunked), ("s", chunks[:9]), ("s", chunks[9:]))
        pcap.tcp(80, ("c", get), ("s", chunked + b"0\r\n\r\n"))
        pcap.tcp(80, ("c", get), ("s", chunked), ("s", b"0\r\n\r\n"))
    return bytes(pcap.out)


def announced_ports():
    """Conversations that a protocol takes because another one told which ports they have."""
    pcap = Pcap()
    rtp = struct.pack("!BBHII", 0x80, 8, 4711, 160, 0x7F3E91AA) + b"\xd5" * 160
    pcap.udp(17000, rtp, client=16384)
    pcap.tcp(51210, ("s", b"some file\n"))
    sdp = b"v=0\r\no=a 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.%d\r\nt=0 0\r\n"
    sdp += b"m=audio %d RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
    call = b"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKx\r\nFrom: <sip:a@x>;tag=1\r\n"
    call += b"To: <sip:b@x>\r\nCall-ID: 1@x\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n"
    for line, media in (
        (b"INVITE sip:b@10.0.0.2 SIP/2.0\r\n", sdp % (1, 16384)),
        (b"SIP/2.0 200 OK\r\n", sdp % (2, 17000)),
    ):
        text = line + call + b"Content-Length: %d\r\n\r\n" % len(media) + media
        pcap.udp(5060, text, client=5060, answer=False)
    pcap.udp(17000, rtp, client=16384)
    out = bytes(pcap.out)
    pcap = Pcap()
    pcap.tcp(21, ("s", b"220 x\r\n"), ("c", b"PASV\r\n"), ("s", b"227 Ok (10,0,0,2,200,10).\r\n"))
    pcap.tcp(51210, ("s", b"some file\n"), ("s", b"abc"))
    return out + bytes(pcap.out)[24:]


def odd_records():
    """TLS: messages over several records, records without data, and data like that of SSL 2.0."""
    pcap = Pcap()
    raw = bytes.fromhex
    hello = raw("0303") + bytes(range(32)) + raw("00 0002c02f 0100")
    server = raw("0303") + bytes(range(32)) + raw("00 c02f 00")

    def record(kind, data, version=0x303):
        return struct.pack("!BHH", kind, version, len(data)) + data

    def message(kind, data):
        return bytes([kind]) + len(data).to_bytes(3, "big") + data

    start = (("c", record(22, message(1, hello), 0x301)), ("s", record(22, message(2, server))))
    done = record(20, b"\1") + record(22, bytes(8) + bytes(range(100, 132)))
    long = message(11, b"\0\x03\xe8\0\x03\xe5" + bytes(997))
    for data in (
        record(22, long[:400]) + record(22, long[400:]),
        record(22, b""),
        record(23, b""),
        done,
        done + record(23, bytes(range(200))),
        raw("802e010301000000"),
        b"hello",
    ):
        pcap.tcp(443, *start, ("s", data), ("c", done), ("s", done + record(23, b"\x99" * 90)))
        pcap.tcp(443, *start, ("s", data[:9]), ("s", data[9:] or b"\x17"), ("c", done))
        pcap.tcp(8443, ("s", data), *start)
    for kind in range(30):
        for size in (0, 36, 100, 0x3FFF, 0x10000):
            head = bytes([kind]) + size.to_bytes(3, "big")
            data = record(20, b"\1") + record(22, head + bytes(range(36)))
            pcap.tcp(443, *start, ("c", data))
    return bytes(pcap.out)


def neighbors():
    """The link-layer options of neighbor discovery, and messages that are cut."""
    pcap = Pcap()
    target = bytes.fromhex("fe800000000000000000000000000009")
    link = [bytes([kind, 1, 2, 0, 0, 0, 0, 9 + kind]) for kind in (0, 1, 2)]
    fixed = {133: bytes(4), 134: b"\x40" + bytes(11), 135: bytes(4) + target}
    fixed |= {136: b"\x60\0\0\0" + target, 137: bytes(4) + target * 2}
    for kind, data in fixed.items():
        for options in (b"", link[1], link[2], link[1] + link[2], link[2] + link[1], link[1] * 2):
            pcap.ip6(58, bytes([kind, 0, 0, 0]) + data + options)
    group = bytes.fromhex("ff020000000000000000000000000016")
    for count in (0, 1, 2):
        pcap.ip6(58, b"\x82\0\0\0" + bytes(4) + group + bytes([2, 125, 0, count]) + target)
        record = b"\4\0" + struct.pack("!H", count) + group + target
        pcap.ip6(58, b"\x8f\0\0\0\0\0\0\1" + record)
        pcap.ip6(58, b"\x8f\0\0\0\0\0" + struct.pack("!H", count) + b"\4\0\0\0" + group)
    return bytes(pcap.out)


def accurate_ecn(pcap):
    """The flags AE, CWR and ECE are a counter when both ends of a conversation agree on it."""
    client = 42000
    for offer in (7, 6, 0):
        for answer in range(8):
            client += 1
            pcap.segment(client, False, 2 | offer << 6, 100, 0)
            pcap.segment(client, True, 0x12 | answer << 6, 900, 101)
            for count in range(8):
                pcap.segment(
                    client,
                    count % 2 == 1,
                    0x10 | count << 6,
                    *((901, 101), (101, 901))[count % 2 == 0],
                )
            pcap.segment(client, False, 0x18 | 5 << 6, 101, 901, b"GET / HTTP/1.1\r\n\r\n")
            pcap.segment(client, True, 0x11 | 2 << 6, 901, 119)


def closed_windows(pcap):
    """Probes of a closed window with the first byte of a message, and with one in its middle."""
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabcdefghi"
    for client, sent in ((43001, 0), (43002, 20)):
        pcap.segment(client, False, 2, 100, 0)
        pcap.segment(client, True, 0x12, 900, 101)
        pcap.segment(client, False, 0x18, 101, 901, b"GET / HTTP/1.1\r\n\r\n")
        if sent:
            pcap.segment(client, True, 0x18, 901, 119, answer[:sent])
        for _ in range(4):
            pcap.segment(client, False, 0x10, 119, 901 + sent, window=0)
            pcap.segment(client, True, 0x10, 901 + sent, 119, answer[sent : sent + 1])
        pcap.segment(client, False, 0x10, 119, 901 + sent)
        pcap.segment(client, True, 0x18, 901 + sent, 119, answer[sent:])


def details():
    """Values that are written in another way than their fields, and layers that come twice."""
    pcap = Pcap()
    ping = b"\x08\0\0\0\0\x07\0\x01" + bytes(range(40))
    ping = ping[:2] + struct.pack("!H", checksum(ping)) + ping[4:]
    for outer, inner in ((255, 64), (64, 3)):
        inside = Pcap()
        inside.ip(1, ping, ttl=inner)
        packet = bytes(inside.out)[24 + 16 + 14 :]
        pcap.ip(4, packet, ttl=outer)
        pcap.ip(47, b"\0\0\x08\0" + packet, ttl=outer)
        guard = b"\4\0\0" + struct.pack("!II", 1, 2) + bytes(12)
        pcap.ip(51, b"\1" + guard + ping, ttl=outer)
        pcap.ip(51, b"\4" + guard + packet, ttl=outer)
    # Addresses in the extension headers of IPv6.
    hops = b"".join(bytes.fromhex("20010db80000000000000000000000") + bytes([n]) for n in (7, 8))
    datagram = struct.pack("!4H", 50100, 50101, 10, 0) + b"hi"
    for kind in (0, 2, 3, 4, 253):
        for left in range(3):
            routing = bytes([17, 4, kind, left, 1, 0, 0, 0]) + hops
            pcap.ip6(43, routing + datagram)
    pcap.ip6(60, b"\x11\2\1\2\0\0\xc9\x10" + hops[:16] + datagram)
    boot = b"\x01\x01\x06\0%s" + bytes(228) + bytes.fromhex("63825363 350103 ff")
    for transaction in (0, 1, 0xABC, 0x0A1B2C3D, 0xA1B2C3D4):
        for ports in ((68, 67), (68, 4011), (4011, 68)):
            data = boot % struct.pack("!I", transaction)
            pcap.udp(ports[1], data, client=ports[0], answer=False)
    for scheme in (b"NTLM", b"Negotiate"):
        for kind in (1, 2):
            token = base64.b64encode(b"NTLMSSP\0" + struct.pack("<I", kind) + bytes(40))
            line = (
                b"GET / HTTP/1.1\r\nAuthorization"
                if kind == 1
                else b"HTTP/1.1 401 No\r\nWWW-Authenticate"
            )
            head = b"%s: %s %s\r\nContent-Length: 0\r\n\r\n" % (line, scheme, token)
            pcap.tcp(80, ("sc"[kind == 1], head))
    question = struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0) + b"\x01a\0\0\x1c\0\x01"
    for address in ("ad000001", "0001", "ffffad000001"):
        data = bytes.fromhex(address).rjust(16, b"\0")
        pcap.udp(53, question + b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 5, 16) + data)
    get = b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n"
    chunks = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    chunks += b"2\r\n{}\r\n0\r\n\r\n"
    for cut in range(1, 9):
        pcap.tcp(80, ("c", get), ("s", chunks[:-cut]), ("s", chunks[-cut:]))
    accurate_ecn(pcap)
    closed_windows(pcap)
    return bytes(pcap.out)


def fragments():
    """Messages of HTTP, TLS and DNS in segments that came in IP fragments, and what follows."""
    pcap = Pcap()
    get = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n"
    page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 40\r\n\r\n" + b"b" * 40
    hello = b"\1\0\0\x2b\3\3" + bytes(range(32)) + b"\0\0\4\xc0\x2f\0\x2f\1\0"
    hello = b"\x16\3\1" + struct.pack("!H", len(hello)) + hello
    asked = struct.pack("!6H", 9, 0x100, 1, 0, 0, 0) + b"\3www\1a\0\0\1\0\1"
    asked = struct.pack("!H", len(asked)) + asked
    client = 45000
    for port, first, answer in (
        (80, get, page),
        (80, page, get),
        (443, hello, b"\x15\3\3\0\2\1\0"),
        (53, asked, asked),
        (50200, bytes(range(128, 200)), b"\xaa" * 50),
    ):
        for which in range(4):  # the packets that come in pieces
            client += 1
            ends = [1, 1]
            for turn in range(6):
                back = turn % 2 == 1
                data = answer if back else first
                at = (ends[back], ends[not back])
                if turn in (which, 3) and which:
                    pcap.pieces(client, port, at, back, data)
                else:
                    ports = (port, client) if back else (client, port)
                    head = struct.pack("!HHIIBBHHH", *ports, *at, 0x50, 0x18, 8192, 0, 0)
                    pcap.ip(6, head + data, back)
                ends[back] += len(data)
    return bytes(pcap.out)


def ssh_ports():
    """SSH on ports of other protocols, its first line whole and in two parts."""
    pcap = Pcap()
    line = b"SSH-2.0-OpenSSH_9.6\r\n"
    binary = struct.pack("!IBB", 60, 9, 20) + bytes(range(58))
    for port in (22, 80, 443, 2222, 5060, 50300):
        for cut in (len(line), 3, 4, 8):
            parts = [("s", part) for part in (line[:cut], line[cut:]) if part]
            pcap.tcp(port, *parts, ("c", line), ("c", binary), ("s", binary), ("c", binary[:20]))
    return bytes(pcap.out)


def cut_packets(snaplen):
    """A capture that keeps only the start of the packets."""
    pcap = Pcap(snaplen)
    raw = bytes.fromhex
    hello = raw("0303") + bytes(range(32)) + raw("00 0002c02f 0100")
    server = raw("0303") + bytes(range(32)) + raw("00 c02f 00")

    def record(kind, data, version=0x303):
        return struct.pack("!BHH", kind, version, len(data)) + data

    def message(kind, data):
        return bytes([kind]) + len(data).to_bytes(3, "big") + data

    done = record(20, b"\1") + record(22, bytes(8) + bytes(range(100, 132)))
    for port in (443, 8443, 50443):
        for size in (20, 200, 900, 2000):
            answer = record(22, message(2, server)) + record(22, message(11, bytes(size)))
            answer = [answer[at : at + 1200] for at in range(0, len(answer), 1200)]
            data = [("s", part) for part in answer]
            data += [
                ("c", done),
                ("s", done),
                ("c", record(23, bytes(size))),
                ("s", record(23, b"x")),
            ]
            pcap.tcp(port, ("c", record(22, message(1, hello), 0x301)), *data)
    get = b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n"
    for size in (5, 90, 900):
        body = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + b"a" * size
        pcap.tcp(80, ("c", get), ("s", body), ("c", get), ("s", body))
        pcap.udp(50100, b"\x99" * size)
        ping = b"\x08\0\0\0\0\x07\0\x01" + b"a" * size
        pcap.ip(1, ping[:2] + struct.pack("!H", checksum(ping + b"\0" * (size % 2))) + ping[4:])
    for size in (0, 6):
        # Padding, which can be what the capture lacks.
        inside = Pcap()
        inside.ip(17, struct.pack("!4H", 50100, 50101, 8 + size, 0) + b"\x99" * size)
        pcap.frame(bytes(inside.out)[40:].ljust(60, b"\0") + b"\1\2\3\4")
    return bytes(pcap.out)


def shortened(path, snaplen):
    """What `editcap -s` makes of a capture (little-endian pcap)."""
    data = Path(f"{ROOT}/{path}").read_bytes()
    out, at = bytearray(data[:24]), 24
    while at < len(data):
        seconds, part, kept, length = struct.unpack_from("<4I", data, at)
        out += struct.pack("<4I", seconds, part, min(kept, snaplen), length)
        out += data[at + 16 : at + 16 + min(kept, snaplen)]
        at += 16 + kept
    return bytes(out)


def many_conversations():
    """More conversations at once than `FLOWS`, so that some are forgotten and come again."""
    pcap = Pcap()
    at = {}
    for turn in range(4):
        for client in range(3 * FLOWS):
            flags = (2, 0x12, 0x10, 0x18)[turn]
            back = turn == 1
            seq, ack = (900, 101) if back else (100 + (turn > 0), 901 if turn > 1 else 0)
            seq += at.setdefault(client, 0)
            ports = (80, 40000 + client) if back else (40000 + client, 80)
            options = b"\1\3\3\7" if turn < 2 else b""
            size = (5 + len(options) // 4) << 4
            head = struct.pack("!HHIIBBHHH", *ports, seq, ack, size, flags, 8192, 0, 0) + options
            pcap.ip(6, head + (b"GET / HTTP/1.1\r\n\r\n" if turn == 3 else b""), back)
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
        (2222, b"<SSH-2.0-OpenSSH_9.6\r\n", b">SSH-2.0-OpenSSH_9.6\r\n", b"<" + noise(64)),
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


def dns_types():
    """A question for every record type and answers with and without data, in three classes, and
    every operation and response code."""
    pcap = Pcap()
    name = b"\1a\1b\0"
    datas = (b"", bytes(range(4)), name * 2 + bytes(60), b"\0\1" * 3 + name, b"\3abc" * 3 + name)
    for kind in (*range(270), 32768, 32769, *range(65280, 65284), 65422, 65535):
        question = name + struct.pack("!HH", kind, 1)
        for port in (53, 5353):
            pcap.udp(port, struct.pack("!6H", 7, 0x100, 1, 0, 0, 0) + question, answer=False)
        for data in datas:
            for port, group in ((53, 1), (53, 3), (5353, 0x8001)):
                answer = name + struct.pack("!HHIH", kind, group, 60, len(data)) + data
                head = struct.pack("!6H", 7, 0x8180, 1, 2, 0, 0)
                pcap.udp(port, head + question + answer * 2, answer=False)
    for flags in range(0, 0x10000, 0x800):
        for code in range(16):
            head = struct.pack("!6H", 7, flags | code, 1, 0, 0, 0)
            pcap.udp(53, head + name + b"\0\1\0\1", answer=False)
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
    # Segments of TCP in IP fragments, and what follows them.
    paths.append(f"{ROOT}/crates/oxiwatch/tests/data/conn_fragments.pcap")
    for path in paths:
        yield os.path.relpath(path, ROOT), Path(path).read_bytes
    yield "http bodies", http_bodies
    yield "telling bodies", telling_bodies
    yield "long lines", long_lines
    yield "announced ports", announced_ports
    yield "odd records", odd_records
    yield "neighbors", neighbors
    yield "other protocols", other_protocols
    yield "dns types", dns_types
    yield "first bytes", lambda: first_bytes(1)
    yield "details", details
    yield "fragments", fragments
    yield "ssh ports", ssh_ports
    for snaplen in (48, 60, 100, 256, 700):
        yield f"cut to {snaplen}", functools.partial(cut_packets, snaplen)
        for path in ORDINARY_TCP:
            make = functools.partial(shortened, path, snaplen)
            yield f"{os.path.basename(path)} cut to {snaplen}", make


def lines(exe, data, env, args):
    done = subprocess.run([exe, *args], input=data, env=env, capture_output=True, check=False)
    return done.stdout.split(b"\n")


def quirk(line, release):
    """4.6.4 takes many pings for those of a tool for measurements, and 4.6.10 does not."""
    return release == "4.6.4" and b"HiPerConTracer" in line


def certain(row):
    """The number, the time and the length, which are never in doubt."""
    cells = row.split(b"\t")
    return [cells[i] for i in (0, 1, 5)] if row else []


def unmarked(args, want, got):
    """Addresses and protocols that differ and have no mark, in rows whose Info text has one."""
    for a, b in zip(want, got, strict=True):
        pairs = list(zip(a.split(b"\t"), b.split(b"\t"), strict=False))[2:5]
        if MARK in b and any(x != y and not y.startswith(MARK) for x, y in pairs):
            yield args, a, b


def filtered(name, data, env, pairs):
    """What the filters on columns select besides or instead of tshark's packets, apart from the
    packets with another row (which has a mark, or `compare` reports it)."""
    doubted = {row.split(b"\t")[0] for row, other in pairs if row != other}
    # The time since the last packet that the filter let through.
    texts = [(text, "r") for text in FILTERS] + [('!(_ws.col.cls_time matches "[1-3]$")', "dd")]
    for text, time in texts:
        args = ["-nr", "-", "-t", time, "-Y", text, "-T", "fields", "-e", "frame.number"]
        want, got = lines("tshark", data, env, args), lines(CLI, data, env, args)
        other = set(want) ^ set(got)
        # Each filter takes many of the "first bytes": tshark knows it.
        if other - doubted or name == "first bytes" and len(want) < 500:
            yield args, sorted(set(want) - set(got)), sorted(set(got) - set(want))


def compare(name, make, env):
    data = make()
    # Without any option the output is the list, with names in place of MAC addresses. The names of
    # vendors can differ from tshark's (docs/name-resolution.md), so -n where they occur.
    names = "-r" if name.startswith(ORDINARY) else "-nr"
    runs = [[names, "-"], ["-nr", "-", "-T", "tabs"], ["-nr", "-", "-Y", "frame"]]
    runs.append(["-nr", "-", *AS_FIELDS])
    runs += [["-N", "t", "-r", "-"], ["-N", "t", "-r", "-", *AS_FIELDS]]
    if name.startswith("corpus/tcp_cases") or name in ORDINARY_TCP:
        runs += [["-nr", "-", "-o", f"{preference}:FALSE"] for preference in PREFERENCES]
    count = marked = 0
    doubtful = []
    for args in runs:
        want, got = lines("tshark", data, env, args), lines(CLI, data, env, args)
        if len(want) != len(got):
            return name, 0, 0, [(args, len(want), len(got))], []
        wrong = [(args, a, b) for a, b in zip(want, got, strict=True) if a != b and MARK not in b]
        wrong = [pair for pair in wrong if not quirk(pair[1], env["OXISHARK_COMPAT"])]
        if AS_FIELDS[-1] in args:
            pairs = zip(want, got, strict=True)
            wrong += [(args, a, b) for a, b in pairs if certain(a) != certain(b)]
            if "t" not in args:
                doubtful = list(unmarked(args, want, got))
                if not env["OXISHARK_COMPAT"].startswith("4.0"):
                    wrong += filtered(name, data, env, list(zip(want, got, strict=True)))
        if wrong:
            return name, 0, 0, wrong, []
        if args is runs[0]:
            count, marked = len(got) - 1, sum(MARK in b for b in got)
    # The list takes the same packets as the other outputs do.
    for text in ("http", "!http", "tls", "dns", "tcp.analysis.flags"):
        args = ["-nr", "-", "-Y", text]
        listed = [line.split(None, 1)[0] for line in lines(CLI, data, env, args) if line]
        fields = lines(CLI, data, env, [*args, "-T", "fields", "-e", "frame.number"])
        if listed != fields[:-1]:
            return name, 0, 0, [(args, len(fields) - 1, len(listed))], []
    return name, count, marked, [], doubtful


def forgotten(env):
    """Lines of conversations that had to be forgotten: tshark forgets none."""
    data = many_conversations()
    want = lines("tshark", data, env, ["-nr", "-"])
    got = lines(CLI, data, env | {"OXISHARK_MAX_FLOWS": str(FLOWS)}, ["-nr", "-"])
    wrong = [("limit", a, b) for a, b in zip(want, got, strict=True) if a != b and MARK not in b]
    return wrong or [("limit", b"no line has the mark", b"")] * all(MARK not in b for b in got)


def main():
    env = tshark_table.our_env()
    release = env["OXISHARK_COMPAT"]
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    todo = [(name, make) for name, make in captures() if only in name]
    totals = {"ordinary": [0, 0], "all": [0, 0]}
    failed = 0
    doubtful = []
    with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        for name, count, marked, wrong, rows in pool.map(lambda c: compare(*c, env), todo):
            kinds = ["all"] + ["ordinary"] * (name.startswith(ORDINARY) and name != DAMAGED)
            for kind in kinds:
                totals[kind][0] += count
                totals[kind][1] += marked
            failed += len(wrong)
            doubtful += [(name, *row) for row in rows]
            if wrong:
                print(f"{name}: {len(wrong)} lines without the mark differ")
            for args, a, b in wrong[:3]:
                print(f"  {args}\n  tshark   {a!r}\n  oxishark {b!r}")
    if not only:
        wrong = forgotten(env)
        failed += len(wrong)
        for _, a, b in wrong[:3]:
            print(f"with OXISHARK_MAX_FLOWS={FLOWS}\n  tshark   {a!r}\n  oxishark {b!r}")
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
    share = 100 * len(doubtful) / max(totals["all"][0], 1)
    print(f"Columns: {len(doubtful)} rows with a mark, {share:.3f}%, have another wrong value")
    if not only and share > MOST_WRONG and not release.startswith("4.0"):
        failed += 1
        print(f"  more than {MOST_WRONG}%, such as")
        for name, _, a, b in doubtful[:: len(doubtful) // 20 + 1]:
            print(f"  {name}\n  tshark   {a!r}\n  oxishark {b!r}")
    if failed:
        raise SystemExit("the packet list differs from tshark's")


if __name__ == "__main__":
    main()
