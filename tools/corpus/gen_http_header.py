#!/usr/bin/env python3
"""Seeded captures for HTTP headers and for responses read with TCP reassembly (#556, #557, #1241):

- a response with no length whose FIN is in the segment that completes the headers, that holds the
  last bytes, or that is the only one; header lines ending in a bare LF next to CRLF ones;
- spurious retransmissions (a segment sent again after it was acknowledged) of messages in one or
  several segments, requests and responses, also in the middle of a message in the making;
- chunked bodies far bigger than anything the dissector holds (`Transfer-Encoding:  chunked` with
  two spaces, repeated `Connection` headers), cut into segments anywhere, followed by a second
  message in the last segment; among them single chunks of more than 256 KiB (#810);
- the headers shown as text (`User-Agent`, `Cookie`, `Accept`, `Connection`...): blanks, control and
  other bytes in values, empty, long and repeated ones, continuation lines, cuts inside a header,
  several messages;
- request URIs made of separators, `?`, `#` and odd bytes.
Every stream has its own port pair.
Usage: gen_http_header.py <outdir> <seed>
"""

import os
import random
import sys

from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import PcapWriter

REQ = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
H1 = b"HTTP/1.1 200 OK\r\nServer: x\r\nConnection: close\r\n"
BODY = b" \r\n<!-- hi -->\r\n\t"
LEN40 = b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n"
CHUNK_HEAD = (
    b"HTTP/1.1 200 OK\r\nServer: Apache/1.3.41 (Unix)\r\nContent-Encoding: gzip\r\n"
    b"Transfer-Encoding:  chunked\r\nConnection: keep-alive\r\n"
    b"Connection: Transfer-Encoding\r\n\r\n"
)


def fin_cases():
    """Responses without a length: where the FIN is."""
    out = {}
    for name, rest in (
        ("lf", b"Content-type: text/html\nSet-Cookie: a=b\n\n"),
        ("crlf", b"Content-type: text/html\r\nSet-Cookie: a=b\r\n\r\n"),
    ):
        s = lambda d, f="PA": ("s", "d", d, f)  # noqa: E731
        out[f"{name}_fin_with_body"] = [s(H1), s(rest + BODY, "FPA")]
        out[f"{name}_fin_after"] = [s(H1), s(rest + BODY), ("s", "fin")]
        out[f"{name}_fin_no_body"] = [s(H1), s(rest, "FPA")]
        out[f"{name}_one_segment_fin"] = [s(H1 + rest + BODY, "FPA")]
        out[f"{name}_one_segment_then_fin"] = [s(H1 + rest + BODY), ("s", "fin")]
        out[f"{name}_three_segments"] = [s(H1), s(rest), s(BODY, "FPA")]
        out[f"{name}_three_fin_after"] = [s(H1), s(rest), s(BODY), ("s", "fin")]
        out[f"{name}_head_cut_in_line"] = [s(H1[:30]), s(H1[30:] + rest + BODY, "FPA")]
    return out


TEXT_HEADERS = [
    b"User-Agent",
    b"Content-Type",
    b"Server",
    b"Referer",
    b"Cookie",
    b"Set-Cookie",
    b"Location",
    b"Accept",
    b"Accept-Encoding",
    b"Accept-Language",
    b"Connection",
    b"Transfer-Encoding",
    b"Cache-Control",
    b"Last-Modified",
    b"Upgrade",
    b"Range",
    b"Content-Range",
    b"Proxy-Authenticate",
    b"Proxy-Authorization",
    b"WWW-Authenticate",
    b"Sec-WebSocket-Accept",
    b"Sec-WebSocket-Extensions",
    b"Sec-WebSocket-Key",
    b"Sec-WebSocket-Protocol",
    b"Sec-WebSocket-Version",
]
# The captures that cut the headers at every byte use these (the others would be 3 times bigger).
CUT_HEADERS = TEXT_HEADERS[:7] + [b"Accept", b"Connection", b"Transfer-Encoding", b"Range"]


def text_headers():
    """The headers shown as text, in a request and in a response."""
    out = {}
    starts = {"c": b"GET /a HTTP/1.1\r\nHost: h\r\n", "s": b"HTTP/1.1 200 OK\r\n"}
    # A cookie with bytes above 0x7f near the end of the data is an exception in tshark, so
    # more follows.
    pad = b"X-Pad: " + b"p" * 100 + b"\r\nContent-Length: 0\r\n\r\n"
    values = {
        "plain": b" a=b; c",
        "no_blank": b"v",
        "blanks": b"\t \tv \t ",
        "tab_inside": b" a\tb",
        "empty": b"",
        "only_blanks": b" \t ",
        "controls": b" a\x01\x08\x0b\x0c\x1b\x7fz",
        "nul": b" ab\0cd",
        "not_ascii": b" caf\xc3\xa9 \xff",
        "punctuation": b" a\"b\\c\\t|<&>,'",
        "long": b" " + b"x=" * 1500,
    }
    for side, start in starts.items():
        for name, value in values.items():
            for case in (bytes, bytes.lower, bytes.upper):
                # (a segment holds 64 KiB: the long value goes with fewer headers)
                names = CUT_HEADERS if name == "long" else TEXT_HEADERS
                lines = b"".join(case(h) + b":" + value + b"\r\n" for h in names)
                out[f"{side}_{name}_{case.__name__}"] = [(side, "d", start + lines + pad)]
        lines = b"".join(h + b": 1\n" + h + b" : 2\r" + h + b": 3\r\n" for h in TEXT_HEADERS)
        out[f"{side}_repeated"] = [(side, "d", start + lines + pad + start + lines + pad)]
        lines = b"".join(h + b": 1\r\n\tb: 2\r\n " + h + b": 3\r\n" for h in TEXT_HEADERS)
        out[f"{side}_continued"] = [(side, "d", start + lines + pad)]
        lines = b"".join(h + b": v\r\n" for h in CUT_HEADERS)
        for at in range(len(start), len(start + lines) + 1):
            data = start + lines + pad
            out[f"{side}_cut_{at}"] = [(side, "d", data[:at]), (side, "d", data[at:] + data)]
    return out


def uris(rnd):
    """Request URIs with `?`, separators (`&;+,...`), `#`, percent signs, empty and odd parts, and
    the response that answers each (#1241: path, segments, query, parameters)."""
    alphabet = b"ab/?&;+,=!$'()*#%:@.-_~\x00\x01\x7f\xc3\xa9[]{}|"
    fixed = [b"/", b"/a?", b"?", b"?x=1", b"/a;b", b"/a?&", b"&&?&&", b";?;", b"/a?b?c;d;e", b"*"]
    fixed += [b"", b"", b""]
    out = {}
    for n in range(120):
        if n < len(fixed):
            uri = fixed[n]
        else:
            uri = bytes(rnd.choice(alphabet) for _ in range(rnd.randrange(1, 24)))
        # (an empty URI has a path when a separator follows anywhere in the data)
        more = [b"", b"Accept: */*\r\n", b"X: a;b\r\n"][n % 3]
        out[f"uri_{n}"] = [
            ("c", "d", b"GET " + uri + b" HTTP/1.1\r\nHost: h\r\n" + more + b"\r\n"),
            ("s", "d", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        ]
    return out


def retransmissions():
    """A segment sent again after the other side acknowledged it."""
    c = ("c", "d", REQ)
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789"
    d = lambda b: ("s", "d", b)  # noqa: E731
    ack, rt = ("c", "ack"), lambda k: ("s", "rt", k)  # noqa: E731
    z = b"0" * 10
    return {
        "single": [c, d(resp), ack, rt(0)],
        "single_not_acked": [c, d(resp), rt(0)],
        "single_acked_again": [c, d(resp), ack, rt(0), ack],
        "multi_last": [c, d(LEN40), d(z * 2), d(z * 2), ack, rt(2)],
        "multi_middle": [c, d(LEN40), d(z * 2), d(z * 2), ack, rt(1)],
        "multi_first": [c, d(LEN40), d(z * 2), d(z * 2), ack, rt(0)],
        "pending_first": [c, d(LEN40), ack, rt(0), d(z * 4)],
        "pending_middle": [c, d(LEN40), d(z), ack, rt(1), d(z * 3)],
        "pending_both": [c, d(LEN40), d(z), ack, rt(1), rt(0), d(z * 3)],
        "request": [c, ("s", "ack"), ("c", "rt", 0), d(resp)],
        "request_body": [
            ("c", "d", b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n"),
            ("c", "d", z),
            ("s", "ack"),
            ("c", "rt", 1),
            ("c", "rt", 0),
        ],
        "until_fin": [c, d(b"HTTP/1.1 200 OK\r\n\r\nxx"), d(b"yy"), ack, rt(1), ("s", "fin")],
        "chunked": [
            c,
            d(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n"),
            d(b"0\r\n\r\n"),
            ack,
            rt(1),
        ],
    }


def chunked(rnd):
    """Chunked responses, some of them bigger than 256 KiB, cut in all kinds of places."""
    out = {}
    for name, size, mss in (
        ("big", 300_000, 1380),
        ("big_odd", 270_000, 999),
        ("one_big_chunk", 270_000, 1447),
        ("big_chunks", 600_000, 1380),
        ("small_cut_anywhere", 3000, 37),
        ("small_cut_random", 3000, 0),
    ):
        parts, left = [], size
        while left > 0:
            n = min(left, rnd.choice([1, 5, 16, 1000, 16384, 20000]))
            if "chunk" in name:
                n = min(left, 270_000)
            parts.append(rnd.randbytes(n))
            left -= n
        body = b"".join(b"%08x\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\n\r\n"
        for tail_name, tail in (
            ("", b""),
            ("_pipelined", b"HTTP/1.1 304 Not Modified\r\n\r\n"),
            ("_trailer", None),
        ):
            data = CHUNK_HEAD + body
            data = data[:-2] + b"X-T: 1\r\n\r\n" if tail is None else data + tail
            segs, i = [], 0
            while i < len(data):
                n = mss or rnd.randrange(1, 200)
                segs.append(("s", "d", data[i : i + n]))
                i += n
            out[f"chunked_{name}{tail_name}"] = [("c", "d", REQ), *segs, ("c", "ack")]
    return out


def flow(w, n, steps, t, rnd):
    c, s = f"10.0.{n // 200}.{n % 200 + 1}", "192.0.2.80"
    cp, sp = 20000 + n, 80
    isn = {"c": rnd.randrange(1, 2**31), "s": rnd.randrange(1, 2**31)}
    nxt = {"c": isn["c"] + 1, "s": isn["s"] + 1}
    sent = {"c": [], "s": []}
    mac = {"c": "02:00:00:00:00:01", "s": "02:00:00:00:00:02"}

    def emit(side, seq, ack, flags, data=b""):
        nonlocal t
        t += 0.001
        a, b, ap, bp = (c, s, cp, sp) if side == "c" else (s, c, sp, cp)
        p = (
            Ether(src=mac[side], dst=mac["s" if side == "c" else "c"])
            / IP(src=a, dst=b)
            / TCP(sport=ap, dport=bp, seq=seq, ack=ack, flags=flags, window=65535)
            / Raw(data)
        )
        p.time = t
        w.write(p)

    emit("c", isn["c"], 0, "S")
    emit("s", isn["s"], nxt["c"], "SA")
    emit("c", nxt["c"], nxt["s"], "A")
    for st in steps:
        side, kind = st[0], st[1]
        other = "s" if side == "c" else "c"
        if kind == "d":
            fl = st[3] if len(st) > 3 else "PA"
            sent[side].append((nxt[side], st[2], fl))
            emit(side, nxt[side], nxt[other], fl, st[2])
            nxt[side] += len(st[2]) + ("F" in fl)
        elif kind == "rt":
            seq, data, fl = sent[side][st[2]]
            emit(side, seq, nxt[other], fl, data)
        elif kind == "ack":
            emit(side, nxt[side], nxt[other], "A")
        elif kind == "fin":
            emit(side, nxt[side], nxt[other], "FA")
            nxt[side] += 1
    return t


def generate(outdir, seed):
    os.makedirs(outdir, exist_ok=True)
    rnd = random.Random(seed * 7919 + 556)
    cases = {**fin_cases(), **retransmissions(), **chunked(rnd), **text_headers(), **uris(rnd)}
    w = PcapWriter(f"{outdir}/http_header_seed{seed}.pcap", linktype=1)
    t = 1_700_000_000.0
    for n, steps in enumerate(cases.values()):
        t = flow(w, n, steps, t, rnd)
    w.close()


if __name__ == "__main__":
    generate(sys.argv[1], int(sys.argv[2]))
