#!/usr/bin/env python3
"""HTTP/1.x conversations over full TCP connections, for comparing oxiwatch's http.log with Zeek's.

Stdlib only (no scapy). Each scenario is one TCP connection with a handshake, data segments split
where the scenario says, ACKs and a FIN close, on its own client port, so the rows of http.log can
be told apart. The capture is written to `crates/oxiwatch/tests/data/http_cases.pcap` unless
another path is given.

With `--random SEED`, writes instead seeded random conversations (methods, headers, bodies by
length, chunked or to the end of the connection, gzip, keep-alive, pipelining, segments split,
reordered and retransmitted), for a wider comparison that is not kept in the repository.

Usage: gen_http_zeek.py [out.pcap] [--random SEED [--count N]]
"""

from __future__ import annotations

import argparse
import base64
import gzip
import os
import random
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_OUT = os.path.join(ROOT, "crates", "oxiwatch", "tests", "data", "http_cases.pcap")

CLIENT = bytes([10, 1, 0, 2])
SERVER = bytes([10, 1, 0, 1])
T0 = 1_750_000_000.0

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def frame(
    src: bytes, dst: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, data: bytes
) -> bytes:
    tcp = struct.pack(
        "!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0
    )
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(data))
    csum = checksum(pseudo + tcp + data)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    total = 20 + len(tcp) + len(data)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + tcp + data


class Capture:
    def __init__(self) -> None:
        self.records: list[tuple[float, bytes]] = []
        self.t = T0

    def add(self, pkt: bytes, dt: float = 0.001) -> None:
        self.t += dt
        self.records.append((self.t, pkt))

    def save(self, path: str) -> None:
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, pkt in self.records:
                sec = int(t)
                usec = int(round((t - sec) * 1e6))
                f.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)))
                f.write(pkt)


class Conn:
    """One TCP connection; `send` writes payload from one side, split at the given sizes."""

    def __init__(self, cap: Capture, cport: int, sport: int = 80, handshake: bool = True) -> None:
        self.cap = cap
        self.cport, self.sport = cport, sport
        self.seq = [100_000 + cport * 7, 900_000 + cport * 13]
        if handshake:
            self.pkt(0, SYN, b"")
            self.seq[0] += 1
            self.pkt(1, SYN | ACK, b"")
            self.seq[1] += 1
            self.pkt(0, ACK, b"")

    def pkt(
        self, side: int, flags: int, data: bytes, seq: int | None = None, dt: float = 0.001
    ) -> None:
        src, dst = (CLIENT, SERVER) if side == 0 else (SERVER, CLIENT)
        sp, dp = (self.cport, self.sport) if side == 0 else (self.sport, self.cport)
        s = self.seq[side] if seq is None else seq
        self.cap.add(frame(src, dst, sp, dp, s, self.seq[1 - side], flags, data), dt)

    def send(
        self,
        side: int,
        data: bytes,
        sizes: list[int] | None = None,
        ack: bool = True,
        rnd: random.Random | None = None,
    ) -> None:
        pieces = []
        rest = data
        for n in sizes or []:
            pieces.append(rest[:n])
            rest = rest[n:]
        while rest:
            pieces.append(rest[:1400])
            rest = rest[1400:]
        segs = []
        for p in pieces:
            segs.append((self.seq[side], p))
            self.seq[side] += len(p)
        if rnd:
            # Swap neighbours and repeat segments now and then (reordering, retransmission).
            for i in range(len(segs) - 1):
                if rnd.random() < 0.15:
                    segs[i], segs[i + 1] = segs[i + 1], segs[i]
            segs += [s for s in segs if rnd.random() < 0.1]
        for seq, p in segs:
            self.pkt(side, PSH | ACK, p, seq=seq)
        if ack:
            self.pkt(1 - side, ACK, b"")

    def close(self) -> None:
        self.pkt(0, FIN | ACK, b"")
        self.seq[0] += 1
        self.pkt(1, FIN | ACK, b"")
        self.seq[1] += 1
        self.pkt(0, ACK, b"")


def req(
    method: str, uri: str, headers: list[str], body: bytes = b"", version: str = "1.1"
) -> bytes:
    head = f"{method} {uri} HTTP/{version}\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n"
    return head.encode("latin-1") + body


def resp(code: str, headers: list[str], body: bytes = b"", version: str = "1.1") -> bytes:
    head = f"HTTP/{version} {code}\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n"
    return head.encode("latin-1") + body


def chunked(parts: list[bytes], trailer: str = "") -> bytes:
    out = b""
    for p in parts:
        out += f"{len(p):x}\r\n".encode() + p + b"\r\n"
    return out + b"0\r\n" + trailer.encode() + b"\r\n"


HTML = (
    b"<!DOCTYPE html>\n<html><head><title>t</title></head><body>" + b"x" * 200 + b"</body></html>\n"
)
JSON = b'{"a": 1, "b": [1, 2, 3], "c": "' + b"y" * 100 + b'"}'
PNG = b"\x89PNG\r\n\x1a\n" + b"\0\0\0\rIHDR" + b"\0" * 60
TEXT = b"plain words in a text file, nothing else here.\n" * 3


def scenarios(cap: Capture) -> None:
    host = "Host: www.example.org"
    ua = "User-Agent: gen/1.0"
    # 1: POST with a Content-Length body, 200 with a Content-Length body.
    c = Conn(cap, 41001)
    c.send(
        0,
        req(
            "POST",
            "/form",
            [host, ua, "Content-Length: 11", "Content-Type: text/plain"],
            b"hello=world",
        ),
    )
    c.send(1, resp("200 OK", ["Content-Type: text/html", f"Content-Length: {len(HTML)}"], HTML))
    c.close()
    # 2: chunked response with an extension and a trailer.
    c = Conn(cap, 41002)
    c.send(0, req("GET", "/chunked", [host, ua]))
    body = chunked([JSON[:40], JSON[40:]], "X-Trailer: 1\r\n").replace(b"\r\n", b";ext=1\r\n", 1)
    c.send(
        1,
        resp("200 OK", ["Content-Type: application/json", "Transfer-Encoding: chunked"], body),
        [60, 7],
    )
    c.close()
    # 3: chunked request body.
    c = Conn(cap, 41003)
    c.send(
        0, req("PUT", "/upload", [host, ua, "Transfer-Encoding: chunked"], chunked([TEXT, TEXT]))
    )
    c.send(1, resp("204 No Content", []))
    c.close()
    # 4: 304 with a Content-Length header but no body, then a 200 on the same connection.
    c = Conn(cap, 41004)
    c.send(0, req("GET", "/cached", [host, ua, 'If-None-Match: "x"']))
    c.send(1, resp("304 Not Modified", ["Content-Length: 500", 'ETag: "x"']))
    c.send(0, req("GET", "/after", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 5"], b"after"))
    c.close()
    # 5: HEAD: the response announces a length but carries no body.
    c = Conn(cap, 41005)
    c.send(0, req("HEAD", "/head", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 12345", "Content-Type: text/html"]))
    c.send(0, req("GET", "/x", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 3"], b"abc"))
    c.close()
    # 6: pipelining: three requests in one segment, three responses in one segment.
    c = Conn(cap, 41006)
    reqs = b"".join(req("GET", f"/p{i}", [host, ua]) for i in range(3))
    c.send(0, reqs)
    resps = b"".join(resp("200 OK", [f"Content-Length: {i + 1}"], b"z" * (i + 1)) for i in range(3))
    c.send(1, resps)
    c.close()
    # 7: request line and headers split mid-line over several segments.
    c = Conn(cap, 41007)
    r = req(
        "GET",
        "/split/path?q=1",
        [host, ua, "Referer: http://ref.example/page", "Origin: http://o.example"],
    )
    c.send(0, r, [3, 10, 25, 1])
    c.send(1, resp("200 OK", ["Content-Length: 4"], b"done"), [5, 30])
    c.close()
    # 8: HTTP/1.0 response without a length: the body ends with the connection.
    c = Conn(cap, 41008)
    c.send(0, req("GET", "/eof", [host, ua], version="1.0"))
    c.send(1, resp("200 OK", ["Content-Type: text/plain"], TEXT, version="1.0"))
    c.pkt(1, FIN | ACK, b"")
    c.seq[1] += 1
    c.pkt(0, FIN | ACK, b"")
    c.seq[0] += 1
    c.pkt(1, ACK, b"")
    # 9: 100 Continue before the final response.
    c = Conn(cap, 41009)
    c.send(0, req("POST", "/cont", [host, ua, "Content-Length: 8", "Expect: 100-continue"]))
    c.send(1, resp("100 Continue", []))
    c.send(0, b"12345678")
    c.send(1, resp("201 Created", ["Content-Length: 2"], b"ok"))
    c.close()
    # 10: Basic authorization (user name logged), then a Bearer token.
    c = Conn(cap, 41010)
    cred = base64.b64encode(b"alice:secret").decode()
    c.send(0, req("GET", "/private", [host, ua, f"Authorization: Basic {cred}"]))
    c.send(1, resp("401 Unauthorized", ["Content-Length: 0"]))
    c.send(0, req("GET", "/private2", [host, ua, "Authorization: Bearer abc.def"]))
    c.send(1, resp("200 OK", ["Content-Length: 0"]))
    c.close()
    # 11: proxy headers.
    c = Conn(cap, 41011)
    c.send(
        0,
        req(
            "GET",
            "/via",
            [
                host,
                ua,
                "X-Forwarded-For: 192.0.2.7",
                "Via: 1.1 proxy.example",
                "Forwarded: for=192.0.2.8",
            ],
        ),
    )
    c.send(1, resp("200 OK", ["Content-Length: 0"]))
    c.close()
    # 12: escaped characters in the URI.
    c = Conn(cap, 41012)
    c.send(0, req("GET", "/a%20b/%41%2F%7e?x=%25&y=caf\xe9", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 0"]))
    c.close()
    # 13: Content-Disposition file names, PNG body.
    c = Conn(cap, 41013)
    c.send(0, req("GET", "/download", [host, ua]))
    c.send(
        1,
        resp(
            "200 OK",
            [
                "Content-Type: image/png",
                'Content-Disposition: attachment; filename="pic.png"',
                f"Content-Length: {len(PNG)}",
            ],
            PNG,
        ),
    )
    c.close()
    # 14: bare LF line endings.
    c = Conn(cap, 41014)
    c.send(0, b"GET /lf HTTP/1.1\nHost: lf.example\nUser-Agent: lf\n\n")
    c.send(1, b"HTTP/1.1 200 OK\nContent-Length: 2\n\nok")
    c.close()
    # 15: request without a response.
    c = Conn(cap, 41015)
    c.send(0, req("GET", "/noreply", [host, ua]))
    c.close()
    # 16: request segments out of order.
    c = Conn(cap, 41016)
    r = req("GET", "/ooo", [host, ua, "Accept: */*"])
    base = c.seq[0]
    c.pkt(0, PSH | ACK, r[20:], seq=base + 20)
    c.pkt(0, PSH | ACK, r[:20], seq=base)
    c.seq[0] += len(r)
    c.pkt(1, ACK, b"")
    c.send(1, resp("200 OK", ["Content-Length: 3"], b"ooo"))
    c.close()
    # 17: no handshake seen (the capture starts mid-connection).
    c = Conn(cap, 41017, handshake=False)
    c.send(0, req("GET", "/partial", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 3"], b"abc"))
    c.close()
    # 18: gzip content encoding.
    c = Conn(cap, 41018)
    z = gzip.compress(HTML, mtime=0)
    c.send(0, req("GET", "/gz", [host, ua, "Accept-Encoding: gzip"]))
    c.send(
        1,
        resp(
            "200 OK",
            ["Content-Type: text/html", "Content-Encoding: gzip", f"Content-Length: {len(z)}"],
            z,
        ),
    )
    c.close()
    # 19: two Host headers, a folded header, an empty reason phrase.
    c = Conn(cap, 41019)
    c.send(
        0,
        req(
            "GET",
            "/odd",
            ["Host: first.example", "Host: second.example", "User-Agent: part one", " part two"],
        ),
    )
    c.send(1, b"HTTP/1.1 200\r\nContent-Length: 1\r\n\r\n.")
    c.close()
    # 20: 101 Switching Protocols, then other bytes.
    c = Conn(cap, 41020)
    c.send(0, req("GET", "/ws", [host, ua, "Upgrade: websocket", "Connection: Upgrade"]))
    c.send(1, resp("101 Switching Protocols", ["Upgrade: websocket", "Connection: Upgrade"]))
    c.send(0, b"\x81\x05hello")
    c.send(1, b"\x81\x05world")
    c.close()
    # 21: CONNECT tunnel.
    c = Conn(cap, 41021, sport=3128)
    c.send(0, req("CONNECT", "secure.example:443", ["Host: secure.example:443", ua]))
    c.send(1, resp("200 Connection established", []))
    c.send(0, b"\x16\x03\x01\x00\x05hello")
    c.send(1, b"\x16\x03\x03\x00\x05world")
    c.close()
    # 22: a port that is not an HTTP port: request and response (found by content).
    c = Conn(cap, 41022, sport=5555)
    c.send(0, req("GET", "/other-port", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 2"], b"hi"))
    c.close()
    # 23: a port that is not an HTTP port: a request only.
    c = Conn(cap, 41023, sport=5556)
    c.send(0, req("GET", "/other-port-noreply", [host, ua]))
    c.close()
    # 24: bodies of several kinds (for the MIME type columns).
    c = Conn(cap, 41024)
    for i, (ctype, body) in enumerate(
        [
            ("text/plain", TEXT),
            ("application/json", JSON),
            ("text/html", HTML),
            ("application/xml", b'<?xml version="1.0"?><a/>'),
        ]
    ):
        c.send(
            0,
            req(
                "POST",
                f"/kind{i}",
                [host, ua, f"Content-Type: {ctype}", f"Content-Length: {len(body)}"],
                body,
            ),
        )
        c.send(1, resp("200 OK", [f"Content-Type: {ctype}", f"Content-Length: {len(body)}"], body))
    c.close()
    # 25: a response with no request before it, then a normal pair.
    c = Conn(cap, 41025)
    c.send(1, resp("200 OK", ["Content-Length: 4"], b"lost"))
    c.send(0, req("GET", "/late", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 2"], b"ok"))
    c.close()
    # 26: lower-case method and HTTP/0.9-style request line.
    c = Conn(cap, 41026)
    c.send(0, b"get /lower HTTP/1.1\r\nHost: l.example\r\n\r\n")
    c.send(1, resp("200 OK", ["Content-Length: 1"], b"l"))
    c.close()
    c = Conn(cap, 41027)
    c.send(0, b"GET /zeronine\r\n")
    c.send(1, b"<html>old</html>")
    c.pkt(1, FIN | ACK, b"")
    c.seq[1] += 1
    c.pkt(0, FIN | ACK, b"")
    c.seq[0] += 1
    c.pkt(1, ACK, b"")
    # 28: 404 with a body, keep-alive, then a request cut by a reset.
    c = Conn(cap, 41028)
    c.send(0, req("DELETE", "/thing", [host, ua]))
    c.send(1, resp("404 Not Found", ["Content-Length: 9"], b"not found"))
    c.send(0, req("GET", "/big", [host, ua]))
    c.send(1, resp("200 OK", ["Content-Length: 100000"], b"q" * 3000))
    c.pkt(0, RST | ACK, b"")
    # 29: response body sent in many small segments, with a retransmitted segment.
    c = Conn(cap, 41029)
    c.send(0, req("GET", "/retrans", [host, ua]))
    r = resp("200 OK", ["Content-Length: 300"], b"r" * 300)
    c.send(1, r[:100], ack=False)
    c.pkt(1, PSH | ACK, r[50:100], seq=c.seq[1] - 50)
    c.send(1, r[100:], [50, 50])
    c.close()
    # 30: OPTIONS * and an absolute URI through a proxy port.
    c = Conn(cap, 41030, sport=8080)
    c.send(0, req("OPTIONS", "*", [host, ua]))
    c.send(1, resp("200 OK", ["Allow: GET", "Content-Length: 0"]))
    c.send(
        0, req("GET", "http://www.example.org/abs?x=1", [host, ua, "Proxy-Connection: keep-alive"])
    )
    c.send(1, resp("200 OK", ["Content-Length: 2"], b"ab"))
    c.close()
    more_scenarios(cap)


def server_close(c: Conn) -> None:
    """The server closes first, then the client."""
    c.pkt(1, FIN | ACK, b"")
    c.seq[1] += 1
    c.pkt(0, FIN | ACK, b"")
    c.seq[0] += 1
    c.pkt(1, ACK, b"")


def exchange(
    cap: Capture, port: int, pairs: list[tuple[int, bytes, list[int] | None]], sport: int = 80
) -> None:
    c = Conn(cap, port, sport=sport)
    for side, data, sizes in pairs:
        c.send(side, data, sizes)
    c.close()


def more_scenarios(cap: Capture) -> None:
    """Strings, line breaks and lengths where Zeek has its own ways (ports 42000 and up)."""
    h = ["Host: h"]
    ok0 = resp("200 OK", ["Content-Length: 0"])
    # Escaping: valid UTF-8, a lone "-", "(empty)", tab, backslash, a comma in a set, empty values.
    cred = base64.b64encode(b"bob:x:y").decode()
    for i, (uri, headers) in enumerate(
        [
            ("/u%C3%A9x/caf\xc3\xa9", ["Host: h", "User-Agent: "]),
            ("/bad%zz/%4", ["Host: h", "User-Agent: -"]),
            (
                "/plus+sign%2",
                ["Host: h\tx", "X-Forwarded-For: 1.1.1.1, 2.2.2.2", "Referer: (empty)"],
            ),
            (
                "/t",
                [
                    "Host:   spaced   ",
                    "User-Agent: a\\b",
                    "Authorization: Basic !!!",
                    "Origin: x",
                ],
            ),
            ("/u", ["Host: h", "Authorization: Basic " + base64.b64encode(b"nocolon").decode()]),
            ("/v", ["Host: h", f"Authorization: basic {cred}", "Content-Length: 0"]),
        ]
    ):
        exchange(cap, 42000 + i, [(0, req("GET", uri, headers), None), (1, ok0, None)])
    # Reason phrases: extra spaces, none, only a space, bytes that are not UTF-8, a bad code.
    for i, line in enumerate(
        [b"404  Not  Found ", b"200", b"200 ", b"200 OK\xe9 caf\xc3\xa9", b"abc Bad", b"2000 OK"]
    ):
        reply = b"HTTP/1.1 " + line + b"\r\nContent-Length: 0\r\n\r\n"
        exchange(cap, 42010 + i, [(0, req("GET", f"/r{i}", h), None), (1, reply, None)])
    # Bodies that run to the end of the connection are counted by lines (CR LF, LF, CR).
    for i, body in enumerate([b"x" * 10, b"ab\rcd\r\nef\n", b"[1, 2, 3]", b""]):
        c = Conn(cap, 42020 + i)
        c.send(0, req("GET", f"/eof{i}", h, version="1.0"))
        c.send(1, resp("200 OK", [], body, version="1.0"), [5])
        server_close(c)
    # ... but not after "Connection: close", and a last line without a break is lost at a reset.
    c = Conn(cap, 42024)
    c.send(0, req("GET", "/close", h))
    c.send(1, resp("200 OK", ["Connection: close"], b"a\nb\nc"))
    server_close(c)
    c = Conn(cap, 42025)
    c.send(0, req("GET", "/reset", h))
    c.send(1, resp("200 OK", [], b"line one\nline two"))
    c.pkt(0, RST | ACK, b"")
    # After Content-Length: 0, a line cut by the end of the segment ends there.
    r1 = req("POST", "/a", ["Host: h", "Content-Length: 0"])
    r2 = req("GET", "/b", ["Host: h", "User-Agent: Mozilla"])
    a2 = resp("404 Not Found", ["Content-Length: 0"])
    k, m = r2.index(b"zilla"), a2.index(b"Found")
    exchange(cap, 42030, [(0, r1 + r2, [len(r1) + k]), (1, ok0 + a2, None)])
    exchange(cap, 42031, [(0, r1 + r2, None), (1, ok0 + a2, [len(ok0) + m])])
    # ... not when another length was announced in between.
    a304 = resp("304 Not Modified", ["Content-Length: 10"])
    exchange(cap, 42032, [(0, r1 + r2, None), (1, ok0 + a304 + a2, [len(ok0) + len(a304) + m])])
    # A reply without a body that announces a length: the next segments count against it.
    c = Conn(cap, 42033)
    c.send(0, req("HEAD", "/h", h))
    c.send(1, resp("201 Created", ["Content-Length: 10"]))
    c.send(0, req("GET", "/after-head", h))
    c.send(1, b"HTTP/1.1 2", ack=False)
    c.send(1, b"04 No Content\r\n\r\n")
    c.close()
    # A request line that ends with a CR at the end of a segment (CR ends the line).
    exchange(cap, 42034, [(0, req("GET", "/cr", h), [len(b"GET /cr HTTP/1.1\r")]), (1, ok0, None)])
    # Not HTTP on an HTTP port; HTTP found by content on other ports, the reply first.
    exchange(
        cap,
        42040,
        [
            (0, b"\x16\x03\x01\x00\x10binarybinarybin", None),
            (1, b"\x16\x03\x03\x00\x05world", None),
        ],
    )
    exchange(
        cap,
        42041,
        [(0, b"SSH-2.0-OpenSSH\r\n", None), (1, b"SSH-2.0-Server\r\n", None)],
        sport=8000,
    )
    exchange(
        cap,
        42042,
        [(1, resp("200 OK", ["Content-Length: 2"], b"hi"), None), (0, req("GET", "/x", h), None)],
        sport=5557,
    )
    # Bad lengths, a request body without a length, odd header lines, two replies to one request.
    bad = [
        (resp("200 OK", ["Transfer-Encoding: chunked"], b"zz\r\nabc\r\n0\r\n\r\n"), b"GET"),
        (resp("200 OK", ["Content-Length: abc"], b"hello world"), b"GET"),
        (resp("200 OK", ["Content-Length: 1"], b"k"), b"POST"),
        (
            resp("200 OK", ["Content-Length: 1"], b"k")
            + resp("200 OK", ["Content-Length: 1"], b"m"),
            b"GET",
        ),
        (resp("200 OK", ["Content-Length: 5", "Content-Length: 2"], b"abcde"), b"GET"),
        (
            resp(
                "200 OK", ["Content-Length: 100", "Transfer-Encoding: chunked"], chunked([b"abc"])
            ),
            b"GET",
        ),
        (
            resp("304 Not Modified", ["Transfer-Encoding: chunked"])
            + resp("200 OK", ["Content-Length: 1"], b"q"),
            b"GET",
        ),
    ]
    for i, (reply, method) in enumerate(bad):
        body = b"bodybytes" if method == b"POST" else b""
        headers = h + (
            ["NoColonHere", "User-Agent: ua", "User-Agent: b", "Referer: r1", "Referer: r2"]
            if i == 2
            else []
        )
        exchange(
            cap,
            42050 + i,
            [(0, req(method.decode(), f"/bad{i}", headers, body), None), (1, reply, None)],
        )
    exchange(
        cap,
        42060,
        [(0, b"\r\n\r\nGET  /double  HTTP/1.1\r\nHost: h\r\n\r\n", None), (1, ok0, None)],
    )
    exchange(
        cap,
        42061,
        [
            (0, req("GET", "/v2", h, version="2.0"), None),
            (1, resp("200 OK", ["Content-Length: 0"], version="2.0"), None),
        ],
    )
    # Deflate, multipart with two parts (one with a file name).
    z = zlib.compress(HTML)
    mp = b'--XX\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n'
    mp += b"Content-Type: text/plain\r\n\r\n"
    mp += (
        TEXT
        + b'\r\n--XX\r\nContent-Disposition: form-data; name="g"\r\n\r\n'
        + JSON
        + b"\r\n--XX--\r\n"
    )
    exchange(
        cap,
        42070,
        [
            (0, req("GET", "/deflate", h), None),
            (
                1,
                resp("200 OK", ["Content-Encoding: deflate", f"Content-Length: {len(z)}"], z),
                None,
            ),
            (
                0,
                req(
                    "POST",
                    "/mp",
                    [
                        "Host: h",
                        "Content-Type: multipart/form-data; boundary=XX",
                        f"Content-Length: {len(mp)}",
                    ],
                    mp,
                ),
                None,
            ),
            (1, ok0, None),
        ],
    )
    # Only the client side was captured (the SYN, no SYN-ACK).
    c = Conn(cap, 42080, handshake=False)
    c.pkt(0, SYN, b"")
    c.seq[0] += 1
    c.seq[1] += 1
    c.send(0, req("GET", "/onesided", h), ack=False)
    c.close()
    # The SYN-ACK was captured before the SYN, on ports that do not tell the server: the connection
    # turns round once the SYN is seen, but whether its port is one of HTTP's (a request line
    # without a version is then enough) was decided at the first packet.
    swapped = [
        (42081, 5556, req("GET", "/swapped-handshake", h)),
        (80, 2222, b"FOO /from-port-80\r\n\r\n"),
        (22, 8080, b"FOO /to-port-8080\r\n\r\n"),
    ]
    for cport, sport, request in swapped:
        c = Conn(cap, cport, sport=sport, handshake=False)
        c.seq[0] += 1
        c.pkt(1, SYN | ACK, b"")
        c.pkt(0, SYN, b"", seq=c.seq[0] - 1)
        c.seq[1] += 1
        c.pkt(0, ACK, b"")
        c.send(0, request)
        c.send(1, ok0)
        c.close()


def random_conversations(cap: Capture, seed: int, count: int) -> None:
    rnd = random.Random(f"http-zeek{seed}")
    methods = ["GET", "GET", "GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH"]
    codes = ["200 OK", "200 OK", "201 Created", "204 No Content", "301 Moved", "304 Not Modified"]
    codes += ["404 Not Found", "500 Internal Server Error", "302 Found"]
    bodies = [HTML, JSON, TEXT, PNG, b"\x00\x01binary\x02" * 20, b"short", b"[1, 2, 3]", b""]

    def uri() -> str:
        parts = ["", "a", "b%20c", "%41", "x?y=1&z=%25", "caf\xe9", "~u", "d.html"]
        return "/" + "/".join(rnd.choice(parts) for _ in range(rnd.randrange(1, 4)))

    def body(chunk: bool) -> tuple[list[str], bytes]:
        b = rnd.choice(bodies)
        if chunk:
            cut = rnd.randrange(0, len(b) + 1)
            return ["Transfer-Encoding: chunked"], chunked([p for p in (b[:cut], b[cut:]) if p])
        return [f"Content-Length: {len(b)}"], b

    for n in range(count):
        c = Conn(cap, 20000 + n, sport=rnd.choice([80, 80, 8080, 8000, 5000]))
        eol = "\n" if rnd.random() < 0.1 else "\r\n"
        exchanges = []
        for _ in range(rnd.randrange(1, 5)):
            method = rnd.choice(methods)
            headers = []
            for _ in range(rnd.randrange(0, 3)):
                headers.append(rnd.choice(["Host: example.com", "Host: 10.0.0.1:8080", "host: h"]))
            if rnd.random() < 0.7:
                headers.append(
                    rnd.choice(["User-Agent: curl/8.5.0", "User-Agent: Mozilla/5.0 (X11)"])
                )
            if rnd.random() < 0.2:
                headers.append("Referer: http://example.com/" + rnd.choice(["", "p?q=1"]))
            if rnd.random() < 0.1:
                headers.append("Origin: http://o.example")
            if rnd.random() < 0.1:
                cred = base64.b64encode(rnd.choice([b"u:p", b"admin:", b"x"])).decode()
                headers.append(f"Authorization: Basic {cred}")
            if rnd.random() < 0.1:
                headers.append("X-Forwarded-For: 192.0.2." + str(rnd.randrange(256)))
            rbody = b""
            if method in ("POST", "PUT", "PATCH"):
                extra, rbody = body(rnd.random() < 0.3)
                headers += extra
            code = rnd.choice(codes)
            resp_headers = []
            rb = b""
            last_close = False
            if code[:3] not in ("204", "304") and method != "HEAD":
                kind = rnd.random()
                if kind < 0.6:
                    resp_headers, rb = body(False)
                elif kind < 0.85:
                    resp_headers, rb = body(True)
                elif kind < 0.95:
                    z = gzip.compress(rnd.choice(bodies[:3]), mtime=0)
                    resp_headers, rb = ["Content-Encoding: gzip", f"Content-Length: {len(z)}"], z
                else:
                    rb = rnd.choice(bodies)
                    last_close = True
            elif rnd.random() < 0.3:
                resp_headers = ["Content-Length: 10"]
            head = f"{method} {uri()} HTTP/1.1{eol}" + "".join(h + eol for h in headers) + eol
            rhead = f"HTTP/1.1 {code}{eol}" + "".join(h + eol for h in resp_headers) + eol
            exchanges.append((head.encode("latin-1") + rbody, rhead.encode("latin-1") + rb))
            if last_close:
                break
        pipelined = rnd.random() < 0.3
        sizes = lambda d: [rnd.randrange(1, max(2, len(d))) for _ in range(rnd.randrange(0, 3))]  # noqa: E731
        if pipelined:
            reqs = b"".join(r for r, _ in exchanges)
            c.send(0, reqs, sizes(reqs), rnd=rnd)
            resps = b"".join(r for _, r in exchanges)
            c.send(1, resps, sizes(resps), rnd=rnd)
        else:
            for r, a in exchanges:
                c.send(0, r, sizes(r), rnd=rnd)
                c.send(1, a, sizes(a), rnd=rnd)
        if rnd.random() < 0.1:
            c.pkt(0, RST | ACK, b"")
        else:
            c.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", nargs="?", default=DEFAULT_OUT)
    ap.add_argument("--random", type=int, metavar="SEED")
    ap.add_argument("--count", type=int, default=200)
    args = ap.parse_args()
    cap = Capture()
    if args.random is None:
        scenarios(cap)
    else:
        random_conversations(cap, args.random, args.count)
    cap.save(args.out)
    print(f"{args.out}: {len(cap.records)} packets")


if __name__ == "__main__":
    main()
