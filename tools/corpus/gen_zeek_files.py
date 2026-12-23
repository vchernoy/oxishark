#!/usr/bin/env python3
"""Files in HTTP messages, for comparing oxiwatch's files.log with Zeek's.

Stdlib only (no scapy). Each connection has its own client port:

- replies and requests with a body that comes in three pieces, with pauses around the two minutes
  after which Zeek gives a file up;
- transfers that never end, with the capture going on or not;
- file names in `Content-Disposition` and `Content-Type`, in the message and in the parts of a
  `multipart/form-data` body that comes in many packets;
- multipart bodies that end early, late or not at all, and one in chunks;
- parts with their own `Content-Length`, with headers over two lines, and boundaries in every form;
- compressed bodies under every name of the coding, with damage and with bytes behind their end;
- replies that come before their request is complete;
- a reply whose packets carry times that go back.

The capture is written to `crates/oxiwatch/tests/data/http_files.pcap.gz` unless another path is
given.

Usage: gen_zeek_files.py [out.pcap[.gz]]
"""

from __future__ import annotations

import argparse
import itertools
import os
import zlib

from gen_zeek_ftp import ACK, Capture, Tcp
from gen_zeek_holes import CLIENT, DATA, SERVER, get, gzipped, reply, save, split, text

DEFAULT_OUT = os.path.join(DATA, "http_files.pcap.gz")
BODY = text(300)

# Seconds to wait before a packet, its side (0: client) and its data.
Step = tuple[float, int, bytes]


def connection(cap: Capture, steps: list[Step], close: int | None = 1) -> None:
    t = Tcp(cap, (CLIENT, cap.port()), (SERVER, 80))
    for wait, side, data in steps:
        cap.t += wait
        t.pkt(side, ACK, data)
        t.seq[side] += len(data)
        t.pkt(1 - side, ACK)
    if close is not None:
        t.close(close)


def head(first: str, body: bytes, *fields: str) -> bytes:
    lines = [first, "Host: h.example", *fields, f"Content-Length: {len(body)}", "", ""]
    return "\r\n".join(lines).encode() + body


def pauses(cap: Capture) -> None:
    answer = b"".join(reply("length", BODY))
    upload = head("POST /up HTTP/1.1", BODY)
    for a, b in itertools.product((1, 100, 119.9, 121, 200, 245), (0, 115, 130, 245)):
        pieces = answer[:1000], answer[1000:5000], answer[5000:]
        connection(
            cap,
            [(0, 0, get("/a")), (0, 1, pieces[0]), (a, 1, pieces[1]), (b, 1, pieces[2])],
        )
        pieces = upload[:1000], upload[1000:5000], upload[5000:]
        connection(
            cap,
            [(0, 0, pieces[0]), (a, 0, pieces[1]), (b, 0, pieces[2]), (0, 1, answer)],
        )
    for wait in (400, 100):
        connection(cap, [(0, 0, get("/a")), (0, 1, answer[:1000])], close=None)
        cap.t += wait


def names(cap: Capture) -> None:
    ok = b"".join(reply("length", b"ok"))
    parts = [
        ('form-data; name="x"; filename="a b.txt"', "text/plain", BODY[:3000]),
        ('form-data; name="y"', "image/png; name=p.png", b"\x89PNG\r\n\x1a\n" + bytes(500)),
        ('form-data; name="z"', "text/plain", b"two\r\nlines"),
    ]
    form = b""
    for disposition, kind, content in parts:
        fields = f"--b\r\nContent-Disposition: {disposition}\r\nContent-Type: {kind}\r\n\r\n"
        form += fields.encode() + content + b"\r\n"
    form += b"--b--\r\n"
    data = head("POST /m HTTP/1.1", form, "Content-Type: multipart/form-data; boundary=b")
    connection(cap, [(0.01, 0, p) for p in split(data, 700)] + [(0, 1, ok)])
    for field in (
        'Content-Type: text/plain; name="n.txt"',
        "Content-Disposition: attachment; filename=d.txt",
        "Content-Encoding: gzip",
        "Content-Encoding: other",
    ):
        body = gzipped(BODY) if field.endswith("gzip") else BODY
        data = head("HTTP/1.1 200 OK", body, field)
        connection(cap, [(0, 0, get("/n")), *((0.01, 1, p) for p in split(data, 1400))])


def forms(cap: Capture) -> None:
    ok = b"".join(reply("length", b"ok"))
    kind = "Content-Type: multipart/form-data; boundary=b"
    parts = b"--b\r\nContent-Type: text/plain\r\n\r\nabc\r\ndef\r\n--b\nX: y\n\nabc\r\ndef\r\n"
    bodies = [parts + end for end in (b"", b"--b--\r\n", b"--b--", b"--b", b"zz")]
    bodies += [parts[:-2], b"--b\r\n\r\na\rb\nc\r\n\r\n--b x\r\n\r\n--c\r\n--b--\r\n", b"--b--\r\n"]
    for body, more, close, answered in itertools.product(bodies, (0, 50), (0, None), (0, 1)):
        data = head("POST /f HTTP/1.1", body + b"x" * more, kind)
        data = data[: len(data) - more]
        steps: list[Step] = [(0.01, 0, p) for p in split(data, 90)]
        connection(cap, steps + [(0, 1, ok)] * answered, close)
    content = b"--b\r\n\r\n" + BODY[:3000] + b"\r\n--b--\r\n"
    chunks = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in split(content, 1000))
    data = f"POST /c HTTP/1.1\r\nHost: h.example\r\n{kind}\r\nTransfer-Encoding: chunked\r\n\r\n"
    data = data.encode() + chunks + b"0\r\n\r\n"
    connection(cap, [*((0, 0, p) for p in split(data, 1400)), (0, 1, ok)])


def early(cap: Capture) -> None:
    ok = b"".join(reply("length", b"ok"))
    data = head("POST /e HTTP/1.1", BODY)
    start = len(data) - len(BODY)
    for size, rest, more in itertools.product((0, 1000, 5000), (0, 1), (0, 1)):
        steps: list[Step] = [(0, 0, data[: start + size]), (0, 1, ok)]
        if rest:
            steps.append((0.01, 0, data[start + size :]))
            steps += [(0, 0, get("/n")), (0, 1, ok), (0, 0, get("/m")), (0, 1, ok)] * more
        connection(cap, steps, 0)


def shapes(cap: Capture) -> None:
    """Multipart bodies with unusual headers, whole and in packets of one byte."""
    ok = b"".join(reply("length", b"ok"))
    pad = "X-Pad: " + "p" * 1100
    for fields in (
        "Content-Length: 2",
        "Content-Length: 0",
        "Content-Length : 9",
        "Content-Disposition: form-data;\r\n\tfilename=folded.txt",
        "Content-Disposition : form-data; filename*=UTF-8'en'%41%20b",
        "Content-Type: text/plain; name=a@b'c'd\r\nno colon",
    ):
        part = f"--b\r\n{fields}\r\n\r\nabcdef\r\ngh\r\n".encode()
        data = head(
            "POST /s HTTP/1.1",
            part * 2 + b"--b--\r\n",
            pad,
            "Content-Type: multipart/x; boundary=b",
        )
        for size in (1400, 1):
            start = len(data) - 2 * len(part) - 20
            steps: list[Step] = [(0, 0, data[:start])]
            connection(cap, steps + [(0, 0, p) for p in split(data[start:], size)] + [(0, 1, ok)])
    for kind, boundary in (
        ('mixed; boundary="b"; c', b"b"),
        ('mixed; boundary="b', b"b"),
        ("mixed; boundary=b x", b"b"),
        ("mixed; boundary=b(c;d; e=f", b"b(c;d;"),
        ("mixed;; x; a=b; BOUNDARY = b", b"b"),
        ("mixed; boundary=", b""),
        ('mixed; boundary=""', b""),
        ("mixed x; boundary=b", b"b"),
        ("; boundary=b", b"b"),
    ):
        body = b"--%s\r\n\r\nabc\r\n--%s--\r\n" % (boundary, boundary)
        data = head("POST /b HTTP/1.1", body, pad, "Content-Type: multipart/" + kind)
        connection(cap, [(0, 0, data), (0, 1, ok)])


def codings(cap: Capture) -> None:
    whole = gzipped(BODY)
    packed = zlib.compress(BODY)
    form = gzipped(b"--b\r\n\r\nabc\r\n--b--\r\n")
    for field, body in (
        ("gzip;q=1", whole),
        ('"X-GZIP"', whole),
        ("deflate, gzip", whole),
        ("identity, gzip", whole),
        ("gzip", packed),
        ("deflate", packed),
        ("deflate", packed + b"\n"),
        ("deflate", packed[2:-4]),
        ("deflate", packed[:-4] + b"none"),
        ("gzip", whole + b"\r\n"),
        ("gzip", whole[:-8] + b"12345678"),
        ("gzip", whole[:-8] + b"12"),
        ("gzip", whole[:3] + b"\x02" + whole[4:10] + b"no" + whole[10:]),
    ):
        data = head("HTTP/1.1 200 OK", body, "Content-Encoding: " + field)
        for size in (1400, 97):
            connection(cap, [(0, 0, get("/z")), *((0, 1, p) for p in split(data, size))])
    kind = "Content-Type: multipart/mixed; boundary=b"
    data = head("HTTP/1.1 200 OK", form, "Content-Encoding: gzip", kind)
    connection(cap, [(0, 0, get("/zm")), (0, 1, data)])
    chunks = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    for length in (5, 8, 2**64):
        fields = f"Transfer-Encoding: chunked\r\nContent-Length: {length}\r\n\r\n"
        data = b"HTTP/1.1 200 OK\r\n" + fields.encode() + chunks
        connection(cap, [(0, 0, get("/t")), (0, 1, data)])


def late_parts(cap: Capture) -> None:
    ok = b"".join(reply("length", b"ok"))
    one, two = (
        f"--b\r\nContent-Disposition: form-data; filename={n}\r\n\r\npart {n}\r\n".encode()
        for n in ("one", "two")
    )
    kind = "Content-Type: multipart/form-data; boundary=b"
    data = head("POST /l HTTP/1.1", one + two * 2 + b"--b--\r\n", kind)
    start = data.index(two)
    pieces = data[start : start + 20], data[start + 20 : start + len(two)], data[start + len(two) :]
    steps: list[Step] = [(0, 0, data[:start]), (0, 1, ok), *((0.1, 0, p) for p in pieces)]
    connection(cap, [*steps, (0, 0, get("/n")), (0, 1, ok)], 0)


def back(cap: Capture) -> None:
    """The second reply's packets are older than what came before them."""
    answer = b"".join(reply("length", BODY))
    steps: list[Step] = [(0, 0, get("/a"))]
    steps += [(w, 1, p) for w, p in zip((0.1, -0.05, 0.01), split(answer, 2500), strict=True)]
    connection(cap, [*steps, (-0.02, 0, get("/b")), (0, 1, answer)])


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("out", nargs="?", default=DEFAULT_OUT)
    opts = args.parse_args()
    cap = Capture()
    names(cap)
    back(cap)
    forms(cap)
    early(cap)
    pauses(cap)
    shapes(cap)
    codings(cap)
    late_parts(cap)
    save(cap, opts.out)


if __name__ == "__main__":
    main()
