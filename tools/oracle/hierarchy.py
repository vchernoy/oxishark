#!/usr/bin/env python3
"""The protocol chain (`io,phs`) of single frames: quoted, cut, tagged and repeated packets.

Every case is a conversation of its own, and every frame gets its own table
(`-z io,phs,frame.number==N`), so a difference names the frame. The rules were observed on the
releases in `OBSERVED` (docs/tshark-behaviour.md, "The chain of single frames"): there every table
has to be the same. On other releases the differing frames are only reported.

Issues #650, #658, #659.
"""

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
    for kind, v6, size in ((13, 0, 20), (17, 0, 12), (131, 1, 24)):
        for wire in (8, size - 1, size, size + 4):
            message = (bytes([kind]) + bytes(40))[:wire]
            frame = ethernet(ip(v6, 1, 2, 58 if v6 else 1, message))
            for cut in {8, min(size - 1, wire), wire}:
                yield f"icmp type {kind} size {wire} cut {cut}", frame, len(frame) - wire + cut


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
    ):
        frame = ethernet(packet, stack)
        for cut in (16, 18, 19, 20, 21, 22, len(frame)):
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


def messages():
    """What data from the other side is while a message waits, and messages with an error in them."""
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


def check(name, cases, options=()):
    """Compares one capture; returns the number of frames that differ."""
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
    differ = [n for n in range(1, len(cases) + 1) if n not in want or want[n] != got.get(n)]
    for number in differ[:10]:
        label = cases[number - 1][0]
        print(f"   {name} {label}: tshark {want.get(number)}, ours {got.get(number)}")
    print(f"Hierarchy, {name}: {len(cases) - len(differ)} of {len(cases)} frames are the same")
    return len(differ)


def main():
    differ = 0
    for part in (quoted, cuts, tags, fragments, conversations, messages):
        differ += check(part.__name__, part())
    off = ["-o", "tcp.desegment_tcp_streams:FALSE"]
    differ += check("HTTP without reassembly", (c for c in cuts() if c[0].startswith("http")), off)
    differ += check("messages without reassembly", messages(), off)
    if differ and tshark_table.version() in OBSERVED:
        sys.exit(f"{differ} chains differ on {tshark_table.version()}")


if __name__ == "__main__":
    main()
