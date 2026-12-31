#!/usr/bin/env python3
"""The protocol chain (`io,phs`) of single frames: quoted, cut, tagged and repeated packets.

Every case is a conversation of its own, and every frame gets its own table
(`-z io,phs,frame.number==N`), so a difference names the frame. The rules were observed on the
releases in `OBSERVED` (docs/tshark-behaviour.md, "The chain of single frames"): there every table
has to be the same. On other releases the differing frames are only reported.

Issues #650, #658, #659, #1276, #1286, #1301.
"""

import itertools
import os
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
GLOBAL = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
CHUNK = 250
OBSERVED = ("4.2.2", "4.4.7", "4.6.4")
GET = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"
POST = b"POST / HTTP/1.1\r\nContent-Length: 30\r\n\r\n" + b"x" * 30
HELLO = b"\x16\x03\x01\x00\x25\x01\0\0\x21" + bytes(33)
QUERY = struct.pack(">6H", 5, 0x100, 1, 0, 0, 0) + b"\1a\7example\0" + struct.pack(">HH", 1, 1)
DNS = struct.pack(">H", len(QUERY)) + QUERY


def ip(v6, src, dst, protocol, content, length=None, flags=0):
    """`length`: of the content, as the header states it."""
    length = len(content) if length is None else length
    if v6:
        ends = b"".join(IPv6Address(f"2001:db8::{h}").packed for h in (src, dst))
        return struct.pack(">IHBB", 6 << 28, length, protocol, 64) + ends + content
    ends = b"".join(IPv4Address(f"192.0.2.{h}").packed for h in (src, dst))
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + length, 1, flags, 64, protocol, 0)
    return head + ends + content


def ethernet(packet, tags=()):
    kind = 0x86DD if packet[0] >> 4 == 6 else 0x0800
    types = b"".join(struct.pack(">HH", tag, 5) for tag in tags)
    return bytes(12) + types + struct.pack(">H", kind) + packet


def tcp(sport, dport, seq, ack, flags, payload=b"", window=9000, words=5):
    head = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, words << 4, flags, window, 0, 0)
    return head + payload


def error(v6, quote):
    """An error behind Ethernet and IP that quotes `quote`."""
    body = bytes([3 if v6 else 11]) + bytes(7) + quote
    return ethernet(ip(v6, 3, 1, 58 if v6 else 1, body))


def whole(label, frame):
    return label, frame, len(frame)


def quoted():
    """An error quotes the start of a packet: what it lacks is no exception."""
    for v6 in (False, True):
        for port in (33434, 53, 123, 1900):
            for declared in (0, 4, 8, 9, 12, 40):
                for there in (0, 1, 3, 4, 5, 8, 32):
                    content = struct.pack(">HHHH", 40100, port, declared, 0) + bytes(there)
                    quote = ip(v6, 1, 2, 17, content, max(declared, 8))
                    yield whole(f"quoted udp {port} length {declared} of {there}", error(v6, quote))
        for port, payload in (
            (80, GET),
            (443, HELLO),
            (22, b"SSH-2.0-abc\r\n"),
            (53, DNS),
            (5001, b"abcdefgh"),
            (5001, GET),
        ):
            for missing in (0, 5):
                content = tcp(40100, port, 1, 1, 0x18, payload)
                quote = ip(v6, 1, 2, 6, content[: len(content) - missing], len(content))
                yield whole(f"quoted tcp {port} {payload[:6]} -{missing}", error(v6, quote))
        # Protocols without a dissector, and ESP, in a quote the capture cut.
        for protocol in (3, 50, 63, 99, 200, 255):
            frame = error(v6, ip(v6, 1, 2, protocol, bytes(24)))
            for cut in range(len(frame) - 24, len(frame) + 1, 4):
                yield f"quoted protocol {protocol} cut {cut}", frame, cut
        yield from quoted_headers(v6)


def quoted_headers(v6):
    """Protocols whose dissector needs only a part of the quoted packet."""
    ports = struct.pack(">HH", 5000, 5001)
    chunk = struct.pack(">BBH", 11, 0, 4)
    for label, protocol, content in (
        ("dccp", 33, ports + struct.pack(">BBHBBHI", 5, 0, 0, 1, 0, 0, 9) + b"data" * 3),
        ("dccp short", 33, ports + struct.pack(">BBHBBH", 3, 0, 0, 4, 0, 9) + b"data" * 3),
        ("dccp zero", 33, bytes(24)),
        ("ospf", 89, struct.pack(">BBHIIHHQ", 2, 1, 44, 1, 0, 0, 0, 0) + bytes(20)),
        ("ospf 0", 89, bytes(44)),
        ("pim", 103, struct.pack(">BBHHHH", 0x20, 0, 0, 1, 2, 105)),
        ("pim 0", 103, bytes(12)),
        ("ipcomp", 108, bytes(12)),
        ("vrrp", 112, struct.pack(">BBBBBBHI", 0x21, 1, 100, 1, 0, 1, 0, 9) + bytes(8)),
        ("vrrp 2", 112, struct.pack(">BBBBBBHII", 0x21, 1, 100, 2, 0, 1, 0, 9, 8) + bytes(24)),
        ("l2tp data", 115, struct.pack(">I", 5) + bytes(12)),
        ("l2tp zero", 115, bytes(24)),
        ("sctp", 132, ports + bytes(8) + chunk + chunk),
        ("sctp zero", 132, ports + bytes(20)),
        ("ax4000", 173, bytes(24)),
        ("ncs", 224, bytes(24)),
    ):
        frame = error(v6, ip(v6, 1, 2, protocol, content))
        for cut in range(len(frame) - len(content), len(frame) + 1):
            yield f"quoted {label} v6 {v6} cut {cut}", frame, cut


def cuts():
    """Where a cut header or message is short, and where it is malformed."""
    port = 40000
    for words in (2, 5):
        for size in range(4, 27):
            for cut in range(4, size + 1):
                port += 1  # a repeated segment is another matter
                segment = tcp(port, 5001, 1, 0, 0x18, bytes(8), words=words)[:size]
                frame = ethernet(ip(False, 1, 2, 6, segment))
                yield f"tcp header words {words} size {size} cut {cut}", frame, 34 + cut
    port = 20000
    for payload in (GET, OK, POST, b"hello, no message\r\nx\r\n", b"\0\1\2\3\4\5"):
        for cut in range(len(payload) + 1):
            port += 1
            frame = ethernet(ip(False, 1, 2, 6, tcp(port, 80, 1, 1, 0x18, payload)))
            yield f"http {payload[:8]} cut {cut}", frame, 54 + cut
    for size in (1, 2, 3, 5, 14, len(DNS) - 1, len(DNS), len(DNS) + 1, len(DNS) + 9):
        for fragment in (0, 0x2000):
            for cut in {0, 1, 2, 3, 4, 5, 13, 14, 20, size}:
                if cut <= size:
                    port += 1
                    segment = tcp(port, 53, 1, 1, 0x18, (DNS + DNS)[:size])
                    frame = ethernet(ip(False, 1, 2, 6, segment, flags=fragment))
                    yield f"dns {size} cut {cut} fragment {fragment}", frame, 54 + cut
    # A message that is wrong in itself, whole in a segment that is not.
    for content in (
        QUERY[:12] + b"\x80" + bytes(9),
        QUERY[:12] + b"\xc0\xf0" + bytes(4),
        QUERY[:7],
    ):
        message = struct.pack(">H", len(content)) + content
        for rest in (b"", bytes(5), DNS):
            for fragment in (0, 0x2000):
                wire = len(message) + len(rest)
                for cut in {len(message) - 1, len(message), len(message) + 3, wire}:
                    if cut <= wire:
                        port += 1
                        segment = tcp(port, 53, 1, 1, 0x18, message + rest)
                        frame = ethernet(ip(False, 1, 2, 6, segment, flags=fragment))
                        yield f"dns bad {content[-6:]} +{len(rest)} cut {cut}", frame, 54 + cut
    # The fields of an NTP header.
    for first in (0x23, 0x1E, 0x1F):
        for size in (1, 3, 4, 7, 11, 12, 20, 47, 48):
            if first != 0x1E or size <= 12:
                for cut in range(1, size + 1):
                    payload = (bytes([first, 2]) + bytes(46))[:size]
                    port += 1
                    segment = tcp(port, 123, 1, 1, 0x18, payload)
                    datagram = struct.pack(">HHHH", port, 123, 8 + size, 0) + payload
                    for protocol, content in ((6, segment), (17, datagram)):
                        frame = ethernet(ip(False, 1, 2, protocol, content))
                        at = len(frame) - size + cut
                        yield f"ntp {first} over {protocol} size {size} cut {cut}", frame, at
    for kind, v6, size in ((13, 0, 20), (17, 0, 12), (131, 1, 24)):
        for wire in (8, size - 1, size, size + 4):
            message = (bytes([kind]) + bytes(40))[:wire]
            frame = ethernet(ip(v6, 1, 2, 58 if v6 else 1, message))
            for cut in {8, min(size - 1, wire), wire}:
                yield f"icmp type {kind} size {wire} cut {cut}", frame, len(frame) - wire + cut


def ports():
    """A cut payload of a protocol that only its port names (#1286)."""
    line, port = b"SSH-2.0-x a line of text\r\n", 41000
    for protocol, numbers in (
        (6, (7, 9, 13, 19, 22, 37, 70, 110, 119, 554, 873, 6379, 11211)),
        (17, (7, 9, 13, 19, 37, 69, 111, 161, 389, 500, 513, 514, 1701, 3784, 3785, 5060, 5351)),
    ):
        for number, payload in itertools.product(numbers, (bytes(24), line, b"\xff" * 24)):
            port += 1
            if protocol == 6:
                content = tcp(port, number, 1, 1, 0x18, payload)
            else:
                content = struct.pack(">HHHH", port, number, 8 + len(payload), 0) + payload
            # Where the payload matters, only one without any byte captured is the same.
            whole_read = number in (9, 19) + (
                (22, 554, 873, 11211) if protocol == 6 else (514, 3785)
            )
            # (4.6.10 shows a cut rsync in a first fragment without the exception)
            for flags in (0, 0x2000)[: 1 if number == 873 else 2]:
                frame = ethernet(ip(False, 1, 2, protocol, content, flags=flags))
                for cut in (0, 1, 5, 23, len(payload)) if whole_read else (0,):
                    at = len(frame) - len(payload) + cut
                    yield f"port {number} over {protocol} cut {cut} flags {flags}", frame, at
            if whole_read:
                for size in (len(content), len(content) - 3, len(content) - len(payload)):
                    quote = ip(False, 1, 2, protocol, content[:size], len(content))
                    yield whole(f"port {number} over {protocol} quoted {size}", error(False, quote))


def who():
    """A packet of `rwhod` that ends inside a field, on the wire or in the capture (#1301)."""
    sizes = (1, 3, 12, 30, 59, 60, 61, 68, 83, 84, 100, 108, 1067, 1068, 1069, 1100)
    for port, size in enumerate(sizes, 42000):
        payload = (b"\1\1host name " * 100)[:size]
        udp = struct.pack(">HHHH", port, 513, 8 + size, 0) + payload
        for v6 in (False, True):
            frame = ethernet(ip(v6, 1, 2, 17, udp))
            for cut in sorted({min(c, size) for c in (0, 1, 11, 12, 43, 59, 60, 67, 84, size)}):
                yield f"who {size} cut {cut} {v6=}", frame, len(frame) - size + cut


def tags():
    packet = ip(False, 1, 2, 17, struct.pack(">HHHH", 40000, 5001, 12, 0) + bytes(4))
    for stack in (
        (0x88A8,),
        (0x88A8, 0x88A8),
        (0x88A8, 0x88A8, 0x88A8),
        (0x88A8, 0x8100),
        (0x8100, 0x88A8, 0x88A8),
        (0x88A8, 0x8100, 0x88A8),
        (0x8100, 0x8100),
        (0x8100,) * 20,
        (0x8100,) * 21,
        (0x8100,) * 30,
        (0x8100, 0x88A8) * 25,
    ):
        frame = ethernet(packet, stack)
        for cut in (16, 18, 19, 20, 21, 22, 94, 95, 96, 97, 98, len(frame)):
            if cut > len(frame):
                continue
            yield f"tags {[hex(t) for t in stack]} cut {cut}", frame, cut
    # An unknown payload that was not captured at all.
    yield "unknown type", bytes(12) + b"\x12\x34" + bytes(20), 14


def fragments():
    """A first fragment ends early because the rest is in the others."""
    for flags in (0, 0x2000):
        for protocol, content in (
            (17, struct.pack(">HHHH", 40000, 53, 20, 0) + QUERY[:8]),
            (17, struct.pack(">HHHH", 40000, 123, 20, 0) + bytes(12)),
            (17, b"\1\2\3"),
            (6, tcp(40000, 5001, 1, 1, 0x18)[:16]),
            (1, b"\3\0"),
        ):
            packet = ip(False, 1, 2, protocol, content, flags=flags)
            yield whole(f"fragment {flags} protocol {protocol} {len(content)}", ethernet(packet))


def conversation(label, port, client, steps):
    """`steps`: who sends (`c` or `s`), the payload and, to repeat or skip, its offset."""
    seqs = {"c": 1, "s": 1}
    for number, (who, content, *at) in enumerate(steps):
        other = "s" if who == "c" else "c"
        window = 0 if who == "s" and content == b"stop" else 9000
        payload = b"" if content in (b"stop", b"ack") else content
        start = at[0] + 1 if at else seqs[who]
        ports = (client, port) if who == "c" else (port, client)
        ends = (1, 2) if who == "c" else (2, 1)
        flags = 0x18 if payload else 0x10
        segment = tcp(*ports, start, seqs[other], flags, payload, window)
        yield whole(f"{label} #{number} {payload[:8]}", ethernet(ip(False, *ends, 6, segment)))
        seqs[who] = max(seqs[who], start + len(payload))


def conversations():
    client = 30000
    # What follows a message of HTTP, whatever it is, is HTTP's.
    later = (b"\0", b"\0\1\2", b"abc", b"hello\r\n", b"\r\n", b"\t", b"\x80abc", b"abc\0", b"\nab")
    for port in (80, 5001):
        notify = GET.replace(b"GET", b"NOTIFY")
        for before in ([], [("c", GET)], [("c", GET), ("s", OK)], [("c", notify)]):
            for who in "cs":
                for payload in later:
                    client += 1
                    steps = [*before, (who, payload), (who, b"\1\2zz")]
                    yield from conversation(f"later {port}", port, client, steps)
    # Bytes a complete message leaves of its segment.
    for message in (GET, OK):
        for rest in (b"\n", b"\0", b"abc", b"abc\n", b"a: b\r\n", b"\r\n" + GET, b"x\r\n" + GET):
            client += 1
            yield from conversation("rest", 80, client, [("c", message + rest), ("c", b"\0")])
    # SAP HANA's ports take a payload by its size and two reserved fields.
    for payload in (bytes(13), bytes(14), bytes(15), bytes(32), bytes(28) + b"\1" * 4):
        client += 1
        yield from conversation("saphdb", 30015, client, [("c", payload)])
    # Keep-alives, window probes and repeats, inside and outside of a message of several segments.
    for port, message in ((5001, bytes(60)), (80, GET), (80, POST), (53, DNS)):
        size = len(message)
        a, b = size // 3, 2 * size // 3
        first, second = ("c", message[:a]), ("c", message[a:b])
        third, everything = ("c", message[b:]), ("c", message)

        def byte(at, message=message):
            return ("c", message[at : at + 1], at)

        for steps in (
            [everything, ("s", b"ack"), byte(size - 1)],
            [everything, ("s", b"stop"), byte(size - 1)],
            [everything, ("s", b"ack"), ("c", message, 0)],
            [first, second, ("s", b"ack"), byte(b - 1)],
            [first, second, third],
            [first, second, third, ("s", b"ack"), byte(size - 1)],
            [first, second, third, ("s", b"ack"), ("c", message[a:b], a)],
        ):
            client += 1
            yield from conversation(f"repeat {port}", port, client, steps)
    for port, message in ((5001, bytes(60)), (443, HELLO[:5])):
        client += 1
        steps = [("c", message), ("s", b"stop"), ("c", b"\0"), ("s", b"ack")]
        yield from conversation(f"probe {port}", port, client, steps)
    # NTP over TCP.
    for payload in (b"\0", bytes(47), bytes(48)):
        client += 1
        yield from conversation("ntp", 123, client, [("c", payload)])


def several():
    """DNS over TCP: messages that are too short, and more of them in one segment."""
    client = 10000
    short = [struct.pack(">H", size) + QUERY[:size] for size in (0, 1, 3, 4, 11)]
    for message in short:
        for steps in (
            [message],
            [message + DNS],
            [message * 2 + DNS + message],
            [DNS + message],
            [message[:1], message[1:]],
            [message[:1], message[1:] + DNS],
            [DNS[:9], DNS[9:] + message],
            [DNS[:9], DNS[9:] + DNS + message + DNS],
        ):
            client += 1
            packets = [("c", step) for step in steps if step]
            yield from conversation("dns in one", 53, client, packets)
    for steps in (
        [DNS[:9], DNS[9:] + DNS],
        [DNS[:9], DNS[9:] + DNS[:9], DNS[9:] + DNS],
        [DNS[:1], DNS[1:] + DNS],
        [DNS + DNS[:1], DNS[1:]],
        [DNS + b"\0"],
        [bytes(2001)],
    ):
        client += 1
        yield from conversation("dns in two", 53, client, [("c", step) for step in steps])


def probes():
    """Keep-alives and window probes on ports whose protocol waits for whole messages. Not every
    first segment is right there (the wait itself is not modelled), so only the probes count."""
    client = 60000
    hello = b"SSH-2.0-abc\r\n"
    exchange = struct.pack(">IBB", 96, 4, 20) + bytes(94)
    keys = struct.pack(">IBB", 12, 10, 21) + bytes(10)
    upgrade = b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    request = b"GET /c HTTP/1.1\r\nHost: a\r\n" + upgrade
    switch = b"HTTP/1.1 101 Switching Protocols\r\n" + upgrade
    names = struct.pack(">BBH", 0, 0, 60) + b"\xffSMB" + bytes(56)
    request3389 = struct.pack(">BBHB", 3, 0, 19, 14) + b"\xe0" + bytes(5) + b"\1\0\x08\0\3\0\0\0"
    for port, sent in (
        (25, [b"EHLO", b" a\r\n"]),
        (1883, [b"\x30\x0c\0\3a/", b"bhello12"]),
        (3389, [request3389[:9], request3389[9:]]),
        (445, [names[:9], names[9:]]),
        (22, [hello]),
        (22, [hello, exchange]),
        (22, [hello, exchange[:60]]),
        (22, [hello, exchange[:60], exchange[60:]]),
        (22, [hello, exchange[:60], exchange[60:80], exchange[80:]]),
        (22, [hello, exchange[:60], exchange[60:] + exchange]),
        (22, [hello + exchange[:60], exchange[60:]]),
        (22, [hello, exchange, keys, exchange[:60]]),
        (21, [b"USER a"]),
        (23, [b"abc"]),
        (80, [("c", request), ("s", switch), ("c", b"\x81\5he"), ("c", b"llo")]),
    ):
        steps = [step if isinstance(step, tuple) else ("c", step) for step in sent]
        last = steps[-1][1]
        size = sum(len(content) for who, content in steps if who == "c")
        client += 1
        probe = [*steps, ("s", b"ack"), ("c", last[-1:], size - 1)]
        yield list(conversation(f"keep-alive {port} {len(sent)}", port, client, probe))
        # What waits for a second byte. The others read a single one, each in its own way (#658).
        if port in (25, 1883, 80):
            client += 1
            window = [*steps, ("s", b"stop"), ("c", b"\1")]
            yield list(conversation(f"window probe {port}", port, client, window))


def spurious():
    """Data sent again after its acknowledgment."""
    client = 9000
    for port, message in ((80, GET), (5001, GET), (5001, b"abcdefgh"), (53, DNS), (80, b"\0\1")):
        for again in (message, message + message):
            client += 1
            steps = [("c", message), ("s", b"ack"), ("c", message), ("s", b"ack"), ("c", again, 0)]
            yield from conversation("spurious", port, client, steps)


def messages():
    """Data from the other side while a message waits, and messages with an error in them."""
    client = 50000
    data = b"\0\1\2"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n" + b"y" * 30
    chunks = b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\n" + chunks
    endless = b"HTTP/1.1 200 OK\r\n\r\nbody"
    lines = b"POST /a HTTP/1.1\r\n"
    for port in (80, 5001):
        for label, steps in (
            ("response waits", [("s", response[:-10]), ("c", data), ("s", response[-10:])]),
            ("request waits", [("c", POST[:-10]), ("s", data), ("c", POST[-10:])]),
            ("cut headers", [("s", response[:20]), ("c", data), ("s", response[20:-10])]),
            ("cut chunks", [("s", reply[:-20]), ("c", data), ("s", reply[-20:])]),
            ("until FIN", [("s", endless), ("c", data)]),
            ("second waits", [("s", OK + response[:-5])]),
            ("cut line", [("c", GET[:10]), ("s", data), ("c", GET[10:])]),
            ("two requests", [("c", lines + GET)]),
            ("two responses", [("s", b"HTTP/1.1 404 No\r\n" + OK)]),
            ("bad end", [("c", lines + chunks[:-1])]),
            ("bad trailer", [("c", lines + chunks[:-2] + b"A: b\r")]),
            ("negative", [("c", lines + b"Content-Length: 2\r\nContent-Length: -1\r\n\r\n")]),
        ):
            client += 1
            yield from conversation(label, port, client, [*steps, ("c", data), ("s", data)])


def tunnels():
    """Requests inside a CONNECT tunnel, whole and in two segments."""
    client = 40000
    grant = b"HTTP/1.1 200 OK\r\n\r\n"
    for port in (80, 5001):
        for to in (443, 80, 8443):
            ask = b"CONNECT h.example:%d HTTP/1.1\r\nHost: h\r\n\r\n" % to
            for message in (GET, POST):
                for cut in (len(message), 10, 18, len(message) - 1):
                    parts = [("c", part) for part in (message[:cut], message[cut:]) if part]
                    client += 1
                    steps = [("c", ask), ("s", grant), *parts]
                    yield from conversation("tunnel", port, client, steps)


def chains(command, data, numbers, options):
    """The table of every frame, as printed."""
    args = [command, "-n", "-q", "-r", "-", *options]
    for number in numbers:
        args += ["-z", f"io,phs,frame.number=={number}"]
    out = subprocess.run(
        args, input=data, capture_output=True, check=True, env=tshark_table.our_env()
    ).stdout.decode()
    tables = {}
    for table in out.split("Protocol Hierarchy Statistics")[1:]:
        number = int(table.split("frame.number==")[1].split()[0])
        names = [line.split()[0] for line in table.splitlines() if " frames:" in line]
        tables[number] = ":".join(names)
    return tables


def check(name, cases, options=(), counts=None):
    """Compares one capture; returns the number of frames that differ. `counts`: the frames that
    matter, if not all."""
    cases = list(cases)
    data = bytearray(GLOBAL)
    for second, (_, frame, cut) in enumerate(cases):
        data.extend(struct.pack("<IIII", 1000 + second, 0, cut, len(frame)) + frame[:cut])
    options = ["-o", "ip.defragment:FALSE", *options]
    ranges = [
        range(first, min(first + CHUNK, len(cases) + 1))
        for first in range(1, len(cases) + 1, CHUNK)
    ]
    with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        both = [
            {
                number: chain
                for tables in pool.map(lambda part, c=c: chains(c, data, part, options), ranges)
                for number, chain in tables.items()
            }
            for c in ("tshark", CLI)
        ]
    want, got = both
    counts = counts or range(1, len(cases) + 1)
    differ = [n for n in counts if n not in want or want[n] != got.get(n)]
    for number in differ[:10]:
        label = cases[number - 1][0]
        print(f"   {name} {label}: tshark {want.get(number)}, ours {got.get(number)}")
    print(f"Hierarchy, {name}: {len(counts) - len(differ)} of {len(counts)} frames are the same")
    return len(differ)


def main():
    differ = 0
    for part in (
        quoted,
        cuts,
        ports,
        who,
        tags,
        fragments,
        conversations,
        several,
        spurious,
        messages,
        tunnels,
    ):
        differ += check(part.__name__, part())
    talks = list(probes())
    last = list(itertools.accumulate(len(talk) for talk in talks))
    differ += check("probes", itertools.chain(*talks), counts=last)
    off = ["-o", "tcp.desegment_tcp_streams:FALSE"]
    differ += check("HTTP without reassembly", (c for c in cuts() if c[0].startswith("http")), off)
    differ += check("messages without reassembly", messages(), off)
    differ += check("DNS without reassembly", several(), off)
    differ += check("spurious without reassembly", spurious(), off)
    cut = (case for case in cuts() if case[0].startswith(("dns", "ntp")))
    differ += check("DNS and NTP without reassembly", cut, off)
    if differ and tshark_table.version() in OBSERVED:
        sys.exit(f"{differ} chains differ on {tshark_table.version()}")


if __name__ == "__main__":
    main()
