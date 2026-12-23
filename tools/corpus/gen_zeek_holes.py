#!/usr/bin/env python3
"""TCP connections with packets missing from the capture, for comparing oxiwatch with Zeek.

Stdlib only (no scapy). Several parts, each connection on its own client port:

- HTTP exchanges (bodies by length, chunked, compressed and until the close; keep-alive and
  pipelined requests), repeated with each packet that carries data left out in turn, and with a
  handshake packet left out;
- the first connections of the TLS and SSH captures beside this one in the tests' data, repeated
  the same way, TLS also on a port that is not a TLS port;
- all of them once more without loss, every packet cut to 300 bytes as by a snap length.

With `--only odd` (kept as `http_odd.pcap.gz`): HTTP connections with a reset that carries text, an
early FIN, and about 100 requests waiting for a reply.

The capture is written to `crates/oxiwatch/tests/data/holes.pcap.gz` unless another path is given
(compressed when its name ends with `.gz`).

Usage: gen_zeek_holes.py [out.pcap[.gz]] [--only http|recorded|odd]
"""

from __future__ import annotations

import argparse
import gzip
import os
import struct
import zlib
from collections.abc import Iterable

from gen_zeek_ftp import ACK, FIN, ROOT, RST, SYN, Capture, Tcp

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

    # A request sent while the reply to the one before is under way, its headers in two packets.
    for framing in ("length", "chunked", "close"):
        head, data = reply(framing, text(100))
        whole = head + data
        first, second = get(f"/busy-{framing}"), get("/next")
        yield (
            80,
            [
                (0, [first[:40], first[40:]]),
                (1, [whole[:600]]),
                (0, [second]),
                (1, [whole[600:1500], whole[1500:]] + ([h + b] if framing != "close" else [])),
            ],
        )
    # A line that is no reply, after a body.
    head, data = reply("length", text(100))
    yield (
        80,
        [
            (0, [get("/a")]),
            (1, [head + data[:500], data[500:1000], data[1000:]]),
            (0, [get("/b")]),
            (1, [b"not a reply\r\n"]),
            (0, [get("/c")]),
            (1, [h + b]),
        ],
    )


class Cut(Capture):
    """A capture whose packets from number `first` on are cut to 300 bytes when saved."""

    first = 0

    def save(self, path: str) -> None:
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for i, (t, pkt) in enumerate(self.records):
                kept = pkt[:300] if i >= self.first else pkt
                sec, usec = divmod(round(t * 1e6), 1_000_000)
                f.write(struct.pack("<IIII", sec, usec, len(kept), len(pkt)) + kept)


def http(cap: Capture, lossy: bool = True) -> None:
    for port, turns in exchanges():
        packets = sum(len(p) for _, p in turns)
        # Handshake packets are numbered below zero: SYN, SYN-ACK. Not on other ports: Zeek
        # recognises HTTP there a packet or two later, which shows in the time of the first row.
        handshake = [-2, -1] if port == 80 else []
        # Nor without the first reply when the server speaks first: what is left of it is not HTTP.
        first = 0 if turns[0][0] == 0 else 1
        for lost in [None, *handshake, *range(first, packets)] if lossy else [None]:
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
            if packets % 2:
                tcp.close(1)
            else:
                tcp.pkt(0, RST | ACK)


def odd(cap: Capture) -> None:
    """Resets that carry text, a FIN before the end, and replies that nobody waits for."""
    head, data = reply("length", b"0123456789")

    def exchange(tcp: Tcp, path: str) -> None:
        for side, piece in ((0, get(path)), (1, head + data)):
            tcp.pkt(side, ACK, piece)
            tcp.seq[side] += len(piece)
            tcp.pkt(1 - side, ACK)

    for side in (0, 1):
        tcp = Tcp(cap, (CLIENT, cap.port()), (SERVER, 80))
        exchange(tcp, "/reset")
        tcp.pkt(side, RST | ACK, b"Connection reset by peer\r\n")
        tcp = Tcp(cap, (CLIENT, cap.port()), (SERVER, 80))
        exchange(tcp, "/fin")
        tcp.pkt(side, FIN | ACK)
        exchange(tcp, "/after-fin")
        tcp.close(1)
    for waiting in (99, 100, 101):
        tcp = Tcp(cap, (CLIENT, cap.port()), (SERVER, 80))
        for i in range(waiting):
            piece = get(f"/w{i}")
            tcp.pkt(0, ACK, piece)
            tcp.seq[0] += len(piece)
        exchange(tcp, "/last")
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


def recorded(cap: Capture, path: str, count: int, first: int, server: int | None = None) -> None:
    """The first `count` connections of a capture, without one of their `first` data packets, on
    the server's port or `server`."""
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
                    moved = frame[:where] + port + frame[where + 2 :]
                    if server:
                        there = l4 + 2 if sent else l4
                        moved = moved[:there] + server.to_bytes(2, "big") + moved[there + 2 :]
                    cap.records.append((cap.t, moved))


def save(cap: Capture, path: str) -> None:
    """Writes the capture, compressed when its name ends with `.gz`."""
    plain = path.removesuffix(".gz")
    cap.save(plain)
    if plain != path:
        with open(plain, "rb") as f:
            data = f.read()
        os.remove(plain)
        with open(path, "wb") as f:
            f.write(gzip.compress(data, mtime=0))


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("out", nargs="?", default=DEFAULT_OUT)
    args.add_argument("--only", choices=("http", "recorded", "odd"))
    opts = args.parse_args()
    cap = Cut()
    tls, ssh = os.path.join(DATA, "tls", "tls_misc.pcap"), os.path.join(DATA, "zeek_ssh.pcap")
    if opts.only in (None, "http"):
        http(cap)
    if opts.only in (None, "recorded"):
        recorded(cap, tls, 3, 12)
        recorded(cap, tls, 1, 12, 4433)
        recorded(cap, ssh, 3, 16)
    if opts.only == "odd":
        odd(cap)
    cap.first = len(cap.records)
    if opts.only in (None, "http"):
        http(cap, lossy=False)
    if opts.only in (None, "recorded"):
        recorded(cap, tls, 3, 0)
        recorded(cap, ssh, 3, 0)
    save(cap, opts.out)


if __name__ == "__main__":
    main()
