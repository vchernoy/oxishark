#!/usr/bin/env python3
"""TCP connections with packets missing from the capture, for comparing oxiwatch with Zeek.

Stdlib only (no scapy). Two parts, each connection on its own client port:

- HTTP exchanges (bodies by length, chunked, compressed and until the close; keep-alive and
  pipelined requests), repeated with each packet that carries data left out in turn, and with a
  handshake packet left out;
- the first connections of the TLS and SSH captures beside this one in the tests' data, repeated
  the same way.

The capture is written to `crates/oxiwatch/tests/data/holes.pcap.gz` unless another path is given
(compressed when its name ends with `.gz`).

Usage: gen_zeek_holes.py [out.pcap[.gz]] [--only http|recorded]
"""

from __future__ import annotations

import argparse
import gzip
import os
import struct
import zlib
from collections.abc import Iterable

from gen_zeek_ftp import ACK, ROOT, SYN, Capture, Tcp

DATA = os.path.join(ROOT, "crates", "oxiwatch", "tests", "data")
DEFAULT_OUT = os.path.join(DATA, "holes.pcap.gz")
CLIENT, SERVER = "10.4.0.2", "10.4.0.1"

# One side's data in one packet each: (side, packets).
Turn = tuple[int, list[bytes]]


def split(data: bytes, size: int) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data), size)]


def gzipped(data: bytes) -> bytes:
    z = zlib.compressobj(9, zlib.DEFLATED, 31)
    return z.compress(data) + z.flush()


def get(path: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: h.example\r\nUser-Agent: t\r\n\r\n".encode()


def reply(framing: str, body: bytes) -> tuple[bytes, bytes]:
    """The header block and the framed body."""
    head = "HTTP/1.1 200 OK\r\nServer: s\r\n"
    if framing == "gzip":
        body = gzipped(body)
        head += "Content-Encoding: gzip\r\n"
    if framing == "chunked":
        parts = split(body, 700)
        body = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\n\r\n"
        head += "Transfer-Encoding: chunked\r\n"
    elif framing != "close":
        head += f"Content-Length: {len(body)}\r\n"
    return (head + "\r\n").encode(), body


def text(n: int) -> bytes:
    return "".join(f"line {i * 7919 % 9973} of the page\n" for i in range(n)).encode()


def exchanges() -> Iterable[tuple[int, list[Turn]]]:
    """The server's port and what both sides send."""
    for framing in ("length", "chunked", "gzip", "close"):
        body = text(120 if framing != "gzip" else 600)
        size = 500 if framing == "gzip" else 1000
        head, data = reply(framing, body)
        after: list[Turn] = []
        if framing != "close":
            h, b = reply("length", b"<html>second</html>")
            after = [(0, [get("/second")]), (1, [h + b])]
        # The header block in a packet of its own, then with the start of the body.
        yield 80, [(0, [get(f"/{framing}")]), (1, [head, *split(data, size)]), *after]
        yield 80, [(0, [get(f"/{framing}-joined")]), (1, split(head + data, size)), *after]
    # Small replies whose body is one packet, one request after the other.
    turns: list[Turn] = []
    for i in range(3):
        h, b = reply("length", b"0123456789")
        turns += [(0, [get(f"/small{i}")]), (1, [h, b])]
    yield 80, turns
    # A port where Zeek has to recognise HTTP by what is sent.
    yield 5000, turns
    yield 5000, turns[1:]
    # Pipelined requests, and a header block in two packets.
    h, b = reply("length", b"0123456789")
    yield 80, [(0, [get(f"/p{i}") for i in range(3)]), (1, [h[:20], h[20:] + b, h + b, h + b])]
    # A request with a body.
    post = b"POST /post HTTP/1.1\r\nHost: h.example\r\nContent-Length: 2500\r\n\r\n"
    yield (
        80,
        [
            (0, [post, *split(text(200)[:2500], 1000)]),
            (1, [h + b]),
            (0, [get("/after")]),
            (1, [h + b]),
        ],
    )


def http(cap: Capture) -> None:
    for port, turns in exchanges():
        packets = sum(len(p) for _, p in turns)
        # Handshake packets are numbered below zero: SYN, SYN-ACK. Not on other ports: Zeek
        # recognises HTTP there a packet or two later, which shows in the time of the first row.
        handshake = [-2, -1] if port == 80 else []
        # Nor without the first reply when the server speaks first: what is left of it is not HTTP.
        first = 0 if turns[0][0] == 0 else 1
        for lost in [None, *handshake, *range(first, packets)]:
            tcp = Tcp(cap, (CLIENT, cap.port()), (SERVER, port))
            if lost in (-2, -1):
                del cap.records[{-2: -3, -1: -2}[lost]]
            n = 0
            for side, pieces in turns:
                for piece in pieces:
                    tcp.pkt(side, ACK, piece)
                    tcp.seq[side] += len(piece)
                    if n == lost:
                        cap.records.pop()
                    n += 1
                tcp.pkt(1 - side, ACK)
            tcp.close(1)


def connections(path: str) -> list[list[tuple[float, bytes]]]:
    """The TCP connections of a little-endian Ethernet capture without fragments, over IPv4."""
    with open(path, "rb") as f:
        data = f.read()
    at = 24
    order: dict[frozenset[bytes], list[tuple[float, bytes]]] = {}
    while at + 16 <= len(data):
        sec, usec, caplen, _ = struct.unpack_from("<IIII", data, at)
        frame = data[at + 16 : at + 16 + caplen]
        at += 16 + caplen
        if frame[12:14] != b"\x08\x00" or frame[23] != 6:
            continue
        l4 = 14 + (frame[14] & 15) * 4
        ends = (frame[26:30] + frame[l4 : l4 + 2], frame[30:34] + frame[l4 + 2 : l4 + 4])
        order.setdefault(frozenset(ends), []).append((sec + usec / 1e6, frame))
    return list(order.values())


def recorded(cap: Capture, path: str, count: int, first: int) -> None:
    """The first `count` connections of a capture, without one of their `first` data packets."""
    for packets in connections(path)[:count]:
        first_frame = packets[0][1]
        l4 = 14 + (first_frame[14] & 15) * 4
        client = first_frame[26:30] + first_frame[l4 : l4 + 2]
        carrying = []
        for i, (_, frame) in enumerate(packets):
            total = int.from_bytes(frame[16:18], "big")
            if total > (frame[14] & 15) * 4 + (frame[l4 + 12] >> 4) * 4 or frame[l4 + 13] & SYN:
                carrying.append(i)
        for lost in [None, *carrying[:first]]:
            port = cap.port().to_bytes(2, "big")
            start = cap.t + 1
            for i, (t, frame) in enumerate(packets):
                sent = frame[26:30] + frame[l4 : l4 + 2] == client
                where = l4 if sent else l4 + 2
                if i != lost:
                    cap.t = start + t - packets[0][0]
                    cap.records.append((cap.t, frame[:where] + port + frame[where + 2 :]))


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("out", nargs="?", default=DEFAULT_OUT)
    args.add_argument("--only", choices=("http", "recorded"))
    opts = args.parse_args()
    cap = Capture()
    if opts.only != "recorded":
        http(cap)
    if opts.only != "http":
        recorded(cap, os.path.join(DATA, "tls", "tls_misc.pcap"), 3, 12)
        recorded(cap, os.path.join(DATA, "zeek_ssh.pcap"), 3, 16)
    plain = opts.out.removesuffix(".gz")
    cap.save(plain)
    if plain != opts.out:
        with open(plain, "rb") as f:
            data = f.read()
        os.remove(plain)
        with open(opts.out, "wb") as f:
            f.write(gzip.compress(data, mtime=0))


if __name__ == "__main__":
    main()
