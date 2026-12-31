"""Which frames are `_ws.malformed` and `_ws.short`: expert items and exceptions (#726).

Generated packets, one kind of damage in each, compared with tshark: the frames that both filters
select, and the protocol hierarchy. An expert item of the group "Malformed" selects a frame
without a node in the hierarchy, so the two say different things.

- short IPv6 header: every length of it on the wire, in an ICMP or ICMPv6 error and in tunnels;
- HTTP lines: empty lines before a message, and what can stand behind them; `Content-Length` and
  `Transfer-Encoding` together; in one segment, cut into segments, and cut by the capture;
- SSDP: the same in datagrams, and the shortest ones, cut;
- TCP header: every header length, every number of bytes, cut anywhere; options of every kind
  and length; SACK options that end inside a block, also in a quoted header;
- ICMPv6: every type at every length, options of neighbor discovery with every type and length,
  MLD queries and reports with every number of bytes;
- lengths: UDP and TCP in IPv4 and IPv6 packets of a few bytes, and tunnels without a packet;
- 802.3: LLC headers, SNAP and spanning tree messages of every length, whole and cut by the
  capture, with and without VLAN tags, and lengths beyond the frame;
- Ethernet trailers: every length up to 30 bytes, whole and cut.

    malformed_items.py            the gate of `make oracle`
    malformed_items.py --show N   print N frames that differ for each part
"""

import argparse
import difflib
import itertools
import os
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
NO_REASSEMBLY = ["-o", "tcp.desegment_tcp_streams:FALSE"]
CHOSEN = ("_ws.malformed", "_ws.short")

GET = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
CHUNKS = b"5\r\nhello\r\n0\r\n\r\n"
BOTH = b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(protocol, payload, host=1, length=None):
    length = 20 + len(payload) if length is None else length
    head = struct.pack(">BBHHHBBH", 0x45, 0, length, host & 0xFFFF, 0, 64, protocol, 0)
    head += bytes([10, 1 + (host >> 16), host >> 8 & 255, host & 255, 10, 0, 0, 2])
    return head[:10] + struct.pack(">H", checksum(head)) + head[12:] + payload


def ipv6(protocol, payload, host=1, length=None):
    head = struct.pack(">IHBB", 6 << 28, len(payload) if length is None else length, protocol, 64)
    net = bytes.fromhex("20010db8") + bytes(8)
    return head + net + struct.pack(">I", host) + net + b"\0\0\0\2" + payload


def icmp(kind, code, rest):
    data = bytes([kind, code, 0, 0]) + rest
    return data[:2] + struct.pack(">H", checksum(data)) + data[4:]


def tcp(payload, options=b"", ports=(2000, 80), seq=1, words=None):
    words = 5 + len(options) // 4 if words is None else words
    head = struct.pack(">HHIIBBHHH", *ports, seq, 1, words << 4, 0x18, 8192, 0, 0)
    return head + options + payload


def udp(payload, port=40001, length=None):
    length = 8 + len(payload) if length is None else length
    return struct.pack(">HHHH", 40000, port, length, 0) + payload


class Capture:
    """A capture of raw IP packets, each from a host of its own, and what every frame is."""

    def __init__(self, link=101):
        self.packets, self.names, self.host, self.link = [], [], 0, link

    def add(self, name, wrap, protocol, payload, captured=None, **more):
        """`captured`: how many bytes of the payload the capture holds."""
        self.host += 1
        packet = wrap(protocol, payload, self.host, **more)
        size = len(packet) - len(payload) + captured if captured is not None else len(packet)
        self.packets.append((packet[:size], len(packet)))
        self.names.append(name)

    def segments(self, name, pieces, server=False):
        """Pieces of one stream, in order."""
        self.host += 1
        host, seq = self.host, 1
        for k, piece in enumerate(pieces):
            ports = (80, 2000) if server else (2000, 80)
            packet = ipv4(6, tcp(piece, ports=ports, seq=seq), host)
            self.packets.append((packet, len(packet)))
            self.names.append(f"{name}, piece {k + 1}")
            seq += len(piece)

    def ethernet(self, name, kind, payload, tags=b"", captured=None):
        """`captured`: how many bytes behind the last type or length the capture holds."""
        frame = b"\x01\x80\xc2\0\0\0\2\0\0\0\0\1" + tags + struct.pack(">H", kind) + payload
        size = len(frame) - len(payload) + captured if captured is not None else len(frame)
        self.packets.append((frame[:size], len(frame)))
        self.names.append(name + (f", {captured} captured" if captured is not None else ""))

    def data(self):
        out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, self.link))
        for k, (packet, size) in enumerate(self.packets):
            stamp = 1 + k // 1000, k % 1000 * 1000
            out += struct.pack("<4I", *stamp, len(packet), size) + packet
        return bytes(out)


def ipv6_headers():
    out, whole, word = Capture(), ipv6(17, udp(b"abcdefgh")), bytes(4)
    for n in range(len(whole) + 1):
        quote = whole[:n]
        out.add(f"ICMPv6 error quotes {n} bytes", ipv6, 58, icmp(1, 4, word + quote))
        out.add(f"ICMP error quotes {n} bytes", ipv4, 1, icmp(3, 1, word + quote))
        tunnel = ipv4(41, quote, length=80)
        out.add(f"ICMP error quotes a tunnel, {n} bytes", ipv4, 1, icmp(3, 1, word + tunnel))
        tunnel = ipv6(41, quote, length=60)
        out.add(f"ICMPv6 error quotes a tunnel, {n} bytes", ipv6, 58, icmp(1, 4, word + tunnel))
        for wrap in (ipv4, ipv6):
            out.add(f"tunnel with {n} bytes", wrap, 41, quote)
        out.add(f"GRE with {n} bytes", ipv4, 47, b"\0\0\x86\xdd" + quote)
        out.add(f"tunnel cut at {n}", ipv4, 41, whole, n)
        if n < 48:
            out.add(f"ICMPv6 error, quote cut at {n}", ipv6, 58, icmp(1, 4, word + whole), 8 + n)
    return out


def http_lines():
    out = Capture()
    behind = [
        *(GET, OK, b"", b"x", b" ", b"\r", b"\n", b"junk", b"junk\r\n\r\n", b"GET", b"GET / HTT"),
        *(b"GET / HTTP/1.1", b"GET / HTTP/1.1\r\n", b"GET /\r\n", b"FOO / HTTP/1.1\r\n\r\n"),
        *(b"HTTP/", b"HTTP/1.1", b"HTTP/1.1 200", b" " + GET, b"a: b\r\n\r\n", b"\0\1\2", CHUNKS),
        *(
            b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nab",
            GET[:-6],
            b"INVITE sip:a SIP/2.0\r\n\r\n",
        ),
    ]
    empty = (b"\r\n", b"\r\n\r\n", b"\n", b"\n\n", b"\r", b"\r\r\n", b" \r\n", b"\n\r\n", b"\r\n\n")
    for lines, rest in itertools.product(empty, behind):
        for before in (b"", GET, OK):
            data = before + lines + rest
            out.add(
                f"segment {data}",
                ipv4,
                6,
                tcp(data, ports=(80, 2000) if before == OK else (2000, 80)),
            )
        out.segments(f"{lines + rest} behind GET", [GET, lines + rest])
    values = {
        b"Content-Length": (b"0", b"5", b"100", b"", b"x", b"-1", b" 5", b"9" * 23),
        b"Transfer-Encoding": (b"chunked", b"gzip", b"identity", b"", b"gzip, chunked", b"CHUNKED"),
    }
    for one, two in itertools.product(*values.values()):
        lines = [b": ".join(line) + b"\r\n" for line in zip(values, (one, two), strict=True)]
        for start in (b"POST / HTTP/1.1\r\n", b"HTTP/1.1 200 OK\r\n"):
            for head in (lines, lines[::-1], lines[:1], lines[1:], lines[:1] * 2, lines[1:] * 2):
                data = start + b"".join(head) + b"\r\n" + CHUNKS
                ports = (80, 2000) if start.startswith(b"HTTP") else (2000, 80)
                out.add(f"segment {data}", ipv4, 6, tcp(data, ports=ports))
    return out


def http_pieces():
    """Messages over two or three segments, and segments that the capture cuts."""
    out = Capture()
    post = b"POST / HTTP/1.1\r\n"
    for data in (
        *(b"\r\n" + GET, GET + b"\r\n" + GET, b"\r\n" + OK, post + BOTH + CHUNKS),
        *(GET + post + BOTH + CHUNKS + GET, b"\r\n" + post + BOTH + CHUNKS),
        *(
            b"\r\n" + post + b"Content-Length: 5\r\n\r\nhello",
            OK + b"HTTP/1.1 200 OK\r\n" + BOTH + CHUNKS,
        ),
        post + b"Transfer-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhello",
    ):
        server = OK in data
        for k in range(1, len(data)):
            out.segments(f"{data} in two at {k}", [data[:k], data[k:]], server)
        for k in range(1, len(data) - 3, 7):
            out.segments(
                f"{data} in three at {k}", [data[:k], data[k : k + 3], data[k + 3 :]], server
            )
    for data in (b"\r\n" + GET, GET, GET + b"\r\n" + GET, b"\r\n" + OK, GET + b"\r\njunk junk\r\n"):
        for cut in range(len(data)):
            out.add(f"{data} cut at {cut}", ipv4, 6, tcp(data), 20 + cut)
    for byte in range(256):
        for rest in (b"", b"bc", b"bc\r\n\r\n"):
            data = GET + b"\r\n" + bytes([byte]) + rest
            out.add(f"segment {data}", ipv4, 6, tcp(data))
    return out


def ssdp():
    out = Capture()
    words = [
        *(
            CHUNKS,
            b"5\r\nhello",
            b"5\r\n",
            b"5",
            b"h\r\nh",
            b"FOO / HTTP/1.1\r\n\r\n",
            b"FOO /",
            b"FOO x y",
        ),
        *(
            b"/",
            b"a/b",
            b"a:b",
            b"a b c:d",
            b" a",
            b"  ",
            b"INVITE",
            b"0",
            b"a\nb",
            b"ab\r\ncd: e\r\n",
        ),
        *(
            b"\1\2",
            b"\xff\xfe\xfd",
            b"a\1b",
            b"a\x80",
            b"a-b",
            b"M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n",
        ),
        *(b"NOTIFY * HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n" + BOTH + CHUNKS, GET, GET[:-6]),
    ]
    for lines, word in itertools.product((b"", b"\r\n", b"\n"), words):
        out.add(f"datagram {lines + word}", ipv4, 17, udp(lines + word, 1900))
    for byte, lines in itertools.product(range(256), (b"", b"\r\n")):
        data = lines + bytes([byte])
        out.add(f"{data} of 20 bytes", ipv4, 17, udp(data.ljust(20), 1900), 8 + len(data))
    starts = (
        b"",
        b"G",
        b"a",
        b"\r",
        b"\1",
        b"\r\nG",
        b"\r\na",
        b"\r\n",
        b"ab\r",
        b"\r\nab\r",
        GET[:15],
    )
    for start, size in itertools.product(starts, range(40)):
        if len(start) < size:
            out.add(f"{start} of {size}", ipv4, 17, udp(start.ljust(size), 1900), 8 + len(start))
    return out


def tcp_headers():
    out = Capture()
    for words, size in itertools.product(range(16), range(33)):
        segment = tcp(b"\1" * 40, words=words, ports=(3000, 4000))[:size]
        for wrap in (ipv4, ipv6):
            out.add(f"{size} bytes, header of {4 * words}", wrap, 6, segment)
        if words in (0, 4, 5, 6, 8, 15):
            # (behind the header the bytes belong to other protocols)
            for cut in range(4, min(size, max(20, 4 * words) + 1)):
                out.add(f"{size} bytes cut at {cut}, header of {4 * words}", ipv4, 6, segment, cut)
    for kind in (*range(40), 69, 70, 76, 78, 79, 253, 254, 255):
        for size in (0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 18, 20, 40, 255):
            options = bytes([kind, size]) + b"\0" * 10
            out.add(f"option {kind} of {size}", ipv4, 6, tcp(b"", options, (3000, 4000)))
    for size in range(41):
        option = bytes([5, size]) + b"\7" * (min(size, 40) - 2)
        options = option + b"\1" * (-len(option) % 4)
        segment = tcp(b"xyz", options, (3000, 4000))
        out.add(f"SACK option of {size}", ipv4, 6, segment)
        for cut in (1, 5, 8, 13):
            out.add(f"SACK option of {size}, cut", ipv4, 6, segment, len(segment) - 3 - cut)
        for wrap, protocol, kind in ((ipv4, 1, 3), (ipv6, 58, 1)):
            quote = wrap(6, segment)[:-3]
            for part in (quote, quote[:-1]):
                error = icmp(kind, 1, bytes(4) + part)
                out.add(f"SACK option of {size} in an error", wrap, protocol, error)
    return out


def tcp_options():
    """One option that ends the header, cut at every byte: which bytes tshark reads (#1289)."""
    out = Capture()
    plain = (*range(2, 5), *range(6, 30), 34, 69, 70, 78, 172, 173, 174, 252, 253, 254, 255)
    bodies = [(kind, b"") for kind in plain]
    bodies += [(30, bytes([subtype << 4])) for subtype in range(16) if subtype != 2]
    bodies += [(30, bytes([0x20, flags])) for flags in range(32)]
    bodies += [(76, bytes([first])) for first in range(256)]
    for (kind, start), size in itertools.product(bodies, range(2, 41)):
        if size + -size % 4 > 40:
            continue
        option = (bytes([kind, size]) + start).ljust(size, b"\0")[:size]
        options = b"\1" * (-size % 4) + option
        segment = tcp(b"", options, (3000, 4000))
        # (all of the first bytes, then only around the places where fields end)
        for have in range(2, size + 1):
            if have < 5 or have >= size - 1 or have % 4 in (1, 2) or kind != 76:
                name = f"option {option.hex()}, {have} bytes captured"
                out.add(name, ipv4, 6, segment, len(segment) - size + have)
    return out


# Messages whose fields are not read here (Node Information, Inverse Neighbor Discovery, FMIPv6,
# HMIPv6, RPL, 6LoWPAN and others), and options: 11 is a certificate; 16, 20 and 21 have more rules;
# of 29 and 30 the releases say different things.
OTHER_TYPES = (*range(138, 143), 145, *range(147, 151), 154, 155, 157, 158, 159, 160)
OTHER_OPTIONS = (11, 16, 20, 21, 29, 30)


def icmpv6():
    out = Capture()
    for kind, size in itertools.product(range(256), (0, 1, 2, 4, 5, 8, 12, 16, 20, 24, 28, 40)):
        if kind not in OTHER_TYPES:
            out.add(f"type {kind}, body of {size}", ipv6, 58, icmp(kind, 0, bytes(size)))
    good, solicit = bytes([1, 1]) + bytes(6), bytes(20)
    for kind, units in itertools.product(range(256), range(6)):
        if kind in OTHER_OPTIONS:
            continue
        option = bytes([kind, units]) + bytes(max(6, 8 * units - 2))
        for rest in (b"", good, good * 3):
            data = icmp(135, 0, solicit + option + rest)
            out.add(f"option {kind} of {units} units, {len(rest)} behind", ipv6, 58, data)
    fixed = {133: 4, 134: 12, 135: 20, 136: 20, 137: 36}
    for (kind, size), units, have in itertools.product(
        fixed.items(), range(9), (0, 1, 2, 7, 8, 16)
    ):
        option = (bytes([1, units]) + b"\3" * 14)[:have]
        name = f"type {kind}, {have} bytes of an option of {units} units"
        out.add(name, ipv6, 58, icmp(kind, 0, bytes(size) + option))
    group = bytes.fromhex("ff02") + bytes(13) + b"\1"
    for kind, sources, size in itertools.product((130, 131, 132, 143), range(4), range(60)):
        body = bytes(4) + group + b"\2\x7d" + struct.pack(">H", sources) + b"\x20" * 64
        data = icmp(kind, 0, body[:size])
        out.add(f"type {kind}, {size} bytes, {sources} sources", ipv6, 58, data)
        if size in (28, 44, 56):
            for cut in (4, 8, 20, 27, size):
                out.add(f"type {kind}, {size} bytes cut at {cut}", ipv6, 58, data, cut)
    for count, sources, words, size in itertools.product((0, 1, 2), (0, 1, 2), (0, 1), range(70)):
        record = (
            bytes([4, words])
            + struct.pack(">H", sources)
            + group
            + b"\7" * (16 * sources + 4 * words)
        )
        body = struct.pack(">HH", 0, count) + (record * 4)[:size]
        out.add(f"report, {size} bytes of records", ipv6, 58, icmp(143, 0, body))
    return out


def lengths():
    out = Capture()
    for length, size in itertools.product((0, 1, 7, 8, 9, 16, 17, 20, 65535), range(18)):
        data = udp(b"abcdefghij", length=length)[:size]
        for wrap in (ipv4, ipv6):
            out.add(f"UDP length {length}, {size} bytes", wrap, 17, data)
            if size > 0:
                out.add(f"UDP length {length}, {size} bytes of 24", wrap, 17, data.ljust(24), size)
        # The size of the frame stands for an IP length of zero (TSO).
        out.add(f"UDP length {length}, {size} bytes, IP 0", ipv4, 17, data, length=0)
        if size > 0:
            name = f"UDP length {length}, {size} bytes of 24, IP 0"
            out.add(name, ipv4, 17, data.ljust(24), size, length=0)
    for wrap, protocol in ((ipv4, 4), (ipv4, 41), (ipv4, 47), (ipv6, 4), (ipv6, 41)):
        out.add(f"protocol {protocol} without a payload", wrap, protocol, b"")
    for kind in (b"\x08\0", b"\x86\xdd", b"\x08\x06", b"\x65\x58", b"\x12\x34"):
        out.add(f"GRE {kind.hex()} without a payload", ipv4, 47, b"\0\0" + kind)
    return out


TAGS = {
    "no tag": b"",
    "VLAN": b"\x81\0\0\5",
    "two VLANs": b"\x81\0\0\5\x81\0\0\6",
    "802.1ad": b"\x88\xa8\0\5",
}


def logical_link():
    out = Capture(1)
    kinds = {f"STP type {kind}": b"\x42\x42\3\0\0\0" + bytes([kind]) for kind in (0, 2, 128)}
    kinds["STP, information"] = b"\x42\x42\0\0\0\0\0\0"
    kinds["STP, supervisory"] = b"\x42\x42\1\0\0\0\0\0"
    kinds["SNAP"] = b"\xaa\xaa\3\x11\x22\x33\x44\x55"
    kinds["other address"] = b"\x2e\x2e\3"
    for (name, start), (tag, tags) in itertools.product(kinds.items(), TAGS.items()):
        for size in range(47):
            data, title = start.ljust(60, b"\0")[:size], f"{name}, {size} bytes, {tag}"
            # (a length of zero is a type)
            out.ethernet(title, max(size, 1), data, tags)
            for more in (1, 30):
                out.ethernet(f"{title}, length {more} more", size + more, data, tags)
            for captured in range(size):
                out.ethernet(title, size, data, tags, captured)
        for captured in range(60):
            data = start.ljust(60, b"\0")
            out.ethernet(f"{name}, 40 of 60 bytes, {tag}", 40, data, tags, captured)
    return out


def trailers():
    out = Capture(1)
    fills = {"zeros": bytes(30), "ones": b"\1" * 30, "PRP": b"\1" * 26 + b"\xa0\x10\x88\xfb"}
    for (tag, tags), size, (fill, tail) in itertools.product(
        TAGS.items(), (0, 10, 18, 40), fills.items()
    ):
        packet = ipv4(17, udp(b"\7" * size))
        for more in range(31):
            title, data = f"{size} bytes, {more} {fill}, {tag}", packet + tail[30 - more :]
            out.ethernet(title, 0x800, data, tags)
            if fill != "PRP":
                for captured in range(len(packet), len(data)):
                    out.ethernet(title, 0x800, data, tags, captured)
    return out


def rows(tool, data, options, env):
    """The frames that each filter selects, and the hierarchy."""
    args = [tool, "-r", "-", "-n", *options]
    run = lambda *more: subprocess.check_output([*args, *more], input=data, env=env).decode()  # noqa: E731
    chosen = [set(run("-Y", what, "-T", "fields", "-e", "frame.number").split()) for what in CHOSEN]
    return chosen, run("-q", "-z", "io,phs")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--show", type=int, default=3)
    a = ap.parse_args()
    env, failed = tshark_table.our_env(), False
    for part, capture, options in (
        ("short IPv6 header", ipv6_headers(), []),
        ("HTTP lines", http_lines(), []),
        ("HTTP lines, no reassembly", http_lines(), NO_REASSEMBLY),
        ("HTTP in pieces", http_pieces(), []),
        ("HTTP in pieces, no reassembly", http_pieces(), NO_REASSEMBLY),
        ("SSDP", ssdp(), []),
        ("TCP header", tcp_headers(), []),
        ("TCP options", tcp_options(), []),
        ("ICMPv6", icmpv6(), []),
        ("lengths", lengths(), []),
        ("802.3", logical_link(), []),
        ("Ethernet trailers", trailers(), []),
    ):
        data = capture.data()
        (want, tree), (got, ours) = (rows(tool, data, options, env) for tool in ("tshark", CLI))
        wrong = [want[0] ^ got[0], want[1] ^ got[1]]
        differ = sorted(map(int, wrong[0] | wrong[1]))
        print(
            f"Malformed items, {part}: {len(differ)} of {len(capture.names)} frames differ"
            f" ({len(want[0])} malformed, {len(want[1])} short, tshark {tshark_table.version()})"
        )
        for k in differ[: a.show]:
            marks = [
                "+".join(w for w, s in zip(CHOSEN, side, strict=True) if str(k) in s) or "nothing"
                for side in (want, got)
            ]
            print(f"  frame {k}: {capture.names[k - 1]}: tshark {marks[0]}, oxishark {marks[1]}")
        # (a few cut segments with an empty line have one node more or less, #1328; LLC and what it
        # carries are no nodes yet, #550)
        if tree != ours and not part.startswith(("HTTP", "802.3")):
            print("  the protocol hierarchy differs:")
            print(
                "\n".join(
                    difflib.unified_diff(*map(str.splitlines, (tree, ours)), lineterm="", n=1)
                )
            )
            failed = True
        failed |= bool(differ)
    if failed:
        raise SystemExit("malformed or short frames differ")


if __name__ == "__main__":
    main()
