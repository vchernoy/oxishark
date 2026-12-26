#!/usr/bin/env python3
"""HTTP conversations for `--export-objects http` (#50): what tshark writes, and under which name.

Stdlib only (the TCP framing comes from gen_http_zeek.py). Each scenario is one TCP connection on
its own client port, with a handshake and a FIN close unless the scenario is about their absence:
file names from URIs (query strings, trailing slashes, `..`, characters that are escaped, bytes
above 0x7f, names longer than 255 bytes), names that repeat, responses with no request (pipelined
requests, a second response), request bodies, chunked bodies, content codings (gzip, deflate with
and without the zlib wrapper, brotli, zstd, unknown ones, streams cut short or broken), bodies that
are empty, bodies to the FIN or cut by a RST, a lost segment, reordered and repeated segments,
data that starts no message ("continuation"), HEAD and the codes with no body, CONNECT, an
upgrade, the HTTP/2 preface, a port found by the heuristic and SSDP over UDP.

The capture is written to `crates/oxishark-cli/tests/data/http_objects.pcap` unless another path
is given. The expected files (names and SHA-256, from tshark 4.2.2) are next to it, see
`crates/oxishark-cli/tests/export_objects.rs`.

Usage: gen_http_objects.py [out.pcap]
"""

from __future__ import annotations

import gzip
import io
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_http_zeek import ACK, PSH, RST, Capture, Conn, checksum, chunked, req, resp  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_OUT = os.path.join(ROOT, "crates", "oxishark-cli", "tests", "data", "http_objects.pcap")

H = ["Host: h.example"]
PLAIN = b"PLAIN-" * 5
# PLAIN compressed by the reference encoders (brotli 1.1, zstd 1.5), so no module is needed here.
BROTLI = bytes.fromhex("1b1d00f88d94abb34b9dc4e404a55a82829e38803601")
ZSTD = bytes.fromhex("28b52ffd201e65000030504c41494e2d0100014b11")


class Ports:
    def __init__(self, cap: Capture) -> None:
        self.cap = cap
        self.next = 40000

    def conn(self, sport: int = 80, handshake: bool = True) -> Conn:
        self.next += 1
        return Conn(self.cap, self.next, sport, handshake)


def raw_req(method: bytes, uri: bytes, headers: list[str], body: bytes = b"") -> bytes:
    head = method + b" " + uri + b" HTTP/1.1\r\n"
    return head + "".join(h + "\r\n" for h in headers).encode("latin-1") + b"\r\n" + body


def ok(body: bytes, ctype: str | None = "text/plain", extra: list[str] | None = None) -> bytes:
    headers = [f"Content-Type: {ctype}"] if ctype else []
    return resp("200 OK", headers + (extra or []) + [f"Content-Length: {len(body)}"], body)


def names(p: Ports) -> None:
    uris = [
        b"/",
        b"/a/b/",
        b"/a/b/c.txt",
        b"/a/b/c.txt?x=1&y=/z",
        b"/a/b/c.txt#frag",
        b"/q?name=1",
        b"/?x",
        b"/dir/file.tar.gz",
        b"/dir/.hidden",
        b"/dir/noext",
        b"/a%20b.txt",
        b"/x\\y.txt",
        b"/x:y.txt",
        b"/x*y?z.txt",
        b'/x"y.txt',
        b"/x<y>z.txt",
        b"/x|y.txt",
        b"/..",
        b"/../../etc/passwd",
        b"/.",
        b"/dir/..",
        b"http://other.example/abs/path.js",
        b"http://other.example",
        b"*",
        b"/na\xc3\xafve.txt",
        b"/tab\tx.txt",
        b"/c\x01d.txt",
        b"/c\x7fd.txt",
        b"/c\x80d.txt",
        b"/c\xffd.txt",
        b"/pct%2fslash",
        b"/a;b=c",
        b"/dot.",
        b"/(1).txt",
        b"/x(1)",
        b"/x",
        b"/x",
        b"/dir/.hidden",
        b"/dir/noext",
        b"/dir/file.tar.gz",
        b"/" + b"0123456789" * 30 + b".txt",
        b"/" + b"*" * 100 + b".txt",
        b"/" + b"abcdefghij" * 30,
        b"/" + b"abcdefghij" * 30 + b".verylongextensionhere",
        b"/" + "\u00e9".encode() * 200 + b".txt",
        b"/x." + b"e" * 300,
        b"/x." + b"e" * 300,
        b"/" + b"q" * 300 + b".txt",
        b"/" + b"q" * 300 + b".txt",
    ]
    for i, uri in enumerate(uris):
        c = p.conn()
        c.send(0, raw_req(b"GET", uri, H))
        c.send(1, ok(f"name{i}".encode()))
        c.close()
    # Every printable ASCII byte and every control byte but CR and LF in a name.
    for ch in [*range(1, 32), *range(33, 127)]:
        if ch in (10, 13, 47):
            continue
        c = p.conn()
        c.send(0, raw_req(b"GET", b"/e" + bytes([ch]) + b"x", H))
        c.send(1, ok(b"E%02x" % ch, None))
        c.close()


def matching(p: Ports) -> None:
    # Pipelined requests: the first response takes the newest request, the others none.
    c = p.conn()
    c.send(0, req("GET", "/a1", H), ack=False)
    c.send(0, req("GET", "/a2", H))
    c.send(1, ok(b"A1"), ack=False)
    c.send(1, ok(b"A2"))
    c.close()
    c = p.conn()
    c.send(0, req("GET", "/b1", H) + req("GET", "/b2", H))
    c.send(1, ok(b"B1") + ok(b"B2"))
    c.close()
    c = p.conn()
    c.send(0, req("GET", "/c1", H))
    c.send(1, ok(b"C1"))
    c.send(0, req("GET", "/c2", H) + req("GET", "/c3", H))
    c.send(1, ok(b"C2"), ack=False)
    c.send(1, ok(b"C3"))
    c.close()
    # Responses with no request at all, with and without a content type.
    c = p.conn()
    c.send(1, resp("200 OK", ["Content-Length: 2"], b"D1"))
    c.close()
    for ctype in [
        "text/html; charset=utf-8",
        "Text/HTML ; charset=x",
        " image/svg+xml",
        "a\\b:c*d",
    ]:
        c = p.conn()
        c.send(1, resp("200 OK", [f"Content-Type: {ctype}", "Content-Length: 2"], b"E1"))
        c.close()
    # Two responses to one request, then a new request.
    c = p.conn()
    c.send(0, req("GET", "/l1", H))
    c.send(1, ok(b"L1"))
    c.send(1, ok(b"L2"))
    c.send(0, req("GET", "/l3", H))
    c.send(1, ok(b"L3"))
    c.close()
    # Request bodies, a 100 Continue (it takes no request), NOTIFY (not tracked).
    c = p.conn()
    form = ["Content-Type: application/x-www-form-urlencoded", "Content-Length: 7"]
    c.send(0, req("POST", "/post", H + form, b"a=1&b=2"))
    c.send(1, ok(b"RESP"))
    c.close()
    c = p.conn()
    c.send(0, req("POST", "/cont", H + ["Content-Length: 4", "Expect: 100-continue"]))
    c.send(1, resp("100 Continue", []))
    c.send(0, b"DATA")
    c.send(1, resp("201 Created", ["Content-Length: 2"], b"OK"))
    c.close()
    c = p.conn()
    c.send(0, req("GET", "/c_cont", H))
    c.send(1, resp("100 Continue", []))
    c.send(1, ok(b"CC"))
    c.close()
    c = p.conn()
    c.send(0, req("NOTIFY", "/notify", H + ["Content-Length: 5"], b"event"))
    c.send(1, ok(b"after notify"))
    c.close()


def bodies(p: Ports) -> None:
    def one(uri: str, headers: list[str], body: bytes, method: str = "GET") -> None:
        c = p.conn()
        c.send(0, req(method, uri, H))
        c.send(1, resp("200 OK", headers, body))
        c.close()

    one("/empty", ["Content-Length: 0"], b"")
    one("/emptychunk", ["Transfer-Encoding: chunked"], b"0\r\n\r\n")
    one("/badchunk", ["Transfer-Encoding: chunked"], b"zz\r\nabc\r\n0\r\n\r\n")
    one("/chx", ["Transfer-Encoding: chunked"], b"3;ext=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n")
    one("/both", ["Content-Length: 100", "Transfer-Encoding: chunked"], chunked([b"BOTH"]))
    one("/stream", ["Transfer-Encoding: chunked"], chunked([b"first\n", b"second\n", b"third\n"]))
    one("/fin", ["Content-Type: text/plain"], b"UNTIL-FIN")
    one("/badcl", ["Content-Length: abc"], b"BADCL")
    one("/twocl", ["Content-Length: 3", "Content-Length: 3"], b"TWO")
    c = p.conn()
    c.send(0, raw_req(b"POST", b"/postchunk0", H + ["Transfer-Encoding: chunked"], b"0\r\n\r\n"))
    c.send(1, ok(b"r"))
    c.close()
    c = p.conn()
    c.send(0, b"GET /barelf HTTP/1.1\nHost: h\n\n")
    c.send(1, b"HTTP/1.1 200 OK\nContent-Length: 4\n\nBARE")
    c.close()
    # No body: HEAD, 204, 304, 1xx (a length is honoured, a chunked body is not read).
    for code in ["204 No Content", "304 Not Modified", "100 Continue", "200 OK"]:
        for cl in (True, False):
            c = p.conn()
            c.send(0, req("HEAD", "/h" + code.split()[0] + ("cl" if cl else "nocl"), H))
            c.send(1, resp(code, ["Content-Length: 5"] if cl else [], b"XXXXX"))
            c.send(1, b"after\r\n")
            c.close()
    for code in ["204 No Content", "304 Not Modified"]:
        c = p.conn()
        c.send(0, req("GET", "/" + code.split()[0] + "chunk", H))
        c.send(1, resp(code, ["Transfer-Encoding: chunked"]) + ok(b"q", None))
        c.close()
    c = p.conn()
    c.send(0, req("HEAD", "/headchunk", H))
    c.send(1, resp("200 OK", ["Transfer-Encoding: chunked"]) + b"JUNK AFTER\r\n")
    c.close()
    # Bodies cut by a RST, or by the end of the capture, give nothing.
    c = p.conn()
    c.send(0, req("GET", "/rst", H))
    c.send(1, resp("200 OK", ["Content-Type: text/plain"], b"RSTBODY"))
    c.pkt(1, RST | ACK, b"")


def codings(p: Ports) -> None:
    def enc(name: str, coding: str, body: bytes, chunk: bool = False) -> None:
        c = p.conn()
        c.send(0, req("GET", "/" + name, H))
        length = "Transfer-Encoding: chunked" if chunk else f"Content-Length: {len(body)}"
        c.send(1, resp("200 OK", [f"Content-Encoding: {coding}", length], body))
        c.close()

    gz = gzip.compress(PLAIN)
    big = bytes(range(256)) * 40
    enc("gz.txt", "gzip", gz)
    enc("xgzip.txt", "x-gzip", gz)
    enc("GZIPUP.txt", "GZIP", gz)
    enc("chgz.txt", "gzip", chunked([gz[:10], gz[10:]]), chunk=True)
    enc("twomembers", "gzip", gzip.compress(b"MEMBER1-") + gzip.compress(b"MEMBER2-"))
    enc("gztrail.txt", "gzip", gz + b"JUNK")
    enc("gztrunc.txt", "gzip", gz[:-6])
    enc("gzcut.bin", "gzip", gzip.compress(big)[: len(gzip.compress(big)) // 2])
    enc("gzhdr", "gzip", gz[:12])
    enc("gzempty", "gzip", gzip.compress(b""))
    enc("gzchunkempty", "gzip", b"0\r\n\r\n", chunk=True)
    bio = io.BytesIO()
    with gzip.GzipFile(filename="inner.txt", mode="wb", fileobj=bio, mtime=0) as f:
        f.write(b"FNAME" * 4)
    enc("gzfname", "gzip", bio.getvalue())
    enc("badgz.txt", "gzip", b"NOTGZ!")
    enc("deflate.txt", "deflate", zlib.compress(PLAIN))
    raw = zlib.compressobj(wbits=-15)
    enc("rawdeflate.txt", "deflate", raw.compress(PLAIN) + raw.flush())
    z = zlib.compress(big)
    enc("zcut", "deflate", z[: len(z) // 2])
    enc("br.txt", "br", BROTLI)
    enc("badbr.txt", "br", b"BRBR")
    enc("zstd.txt", "zstd", ZSTD)
    enc("identity.txt", "identity", PLAIN)
    enc("xfoo.txt", "x-foo", PLAIN)
    enc("multi.txt", "gzip, br", PLAIN)
    enc("space.txt", " gzip ", gz)
    enc("emptycoding.txt", "", PLAIN)


def continuations(p: Ports) -> None:
    junk = [
        [b"JUNK\r\n\r\n"],
        [b"\x01JUNK\r\n\r\n"],
        [b"hello world\r\n"],
        [b"FOO /foo HTTP/1.1\r\n"],
        [b"JUNKJUNK", b"\x01\x02"],
        [b"JUNK\r\nContent-Type: text/html\r\n\r\nBODY"],
        [b"X-Foo: bar\r\nContent-Length: 4\r\n\r\nBODY"],
        [b"X-Foo: bar\r\nContent-Type: text/css\r\n\r\nBODY"],
        [b"\x80\x81 binary\r\n\r\n"],
        [b"\tTAB\r\n"],
        [b"\x7fDEL\r\n"],
        [b" leading space\r\n"],
        [b"\r\nJUNK\r\n"],
        [b"\nLF first\r\n"],
        [b"\r\n\r\n"],
    ]
    for i, segs in enumerate(junk):
        c = p.conn()
        c.send(0, req("GET", f"/k{i}", H))
        for s in segs:
            c.send(1, s)
        c.send(1, ok(b"R%02d" % i, None))
        c.close()
    # Data after a message in the same segment takes that message's request for its name.
    c = p.conn()
    c.send(0, req("GET", "/q1", H) + b"JUNK-REQ\r\n")
    c.send(1, ok(b"A1"))
    c.close()
    c = p.conn()
    c.send(0, req("GET", "/q3", H))
    c.send(1, ok(b"A3") + ok(b"B3") + b"JUNK3\r\n")
    c.close()
    c = p.conn()
    c.send(0, req("GET", "/k5", H))
    c.send(1, ok(b"ABC") + b"JUNK-AFTER\r\n")
    c.send(1, ok(b"R5"))
    c.close()
    c = p.conn()
    c.send(0, req("GET", "/a_bin", H))
    c.send(1, ok(b"ABC") + b"\x01\x02\x03")
    c.close()


def tcp(p: Ports) -> None:
    big = bytes(range(256)) * 40
    # A lost segment: the message is never complete; data after the gap starts anew.
    c = p.conn()
    c.send(0, req("GET", "/hole.bin", H))
    r = ok(b"Z" * 3000, "application/octet-stream")
    s0 = c.seq[1]
    c.pkt(1, PSH | ACK, r[:1000], seq=s0)
    c.pkt(1, PSH | ACK, r[2000:], seq=s0 + 2000)
    c.seq[1] += len(r)
    c.pkt(0, ACK, b"")
    c.close()
    for kind in ("complete", "headers", "body"):
        c = p.conn()
        c.send(0, req("GET", "/gap-" + kind, H))
        first = {
            "complete": ok(b"AA"),
            "headers": b"HTTP/1.1 200 OK\r\nX-A: 1",
            "body": b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nCC",
        }[kind]
        c.send(1, first)
        c.seq[1] += 100
        c.send(1, b"JUNK after gap\n")
        c.send(1, ok(b"after"))
        c.close()
    # Reordered and repeated segments of one body.
    c = p.conn()
    c.send(0, req("GET", "/ooo.bin", H))
    r = ok(big, "application/octet-stream")
    s0 = c.seq[1]
    parts = [(a, min(a + 1400, len(r))) for a in range(0, len(r), 1400)]
    for k in [0, 2, 1, 3, 3, 5, 4, 6, 7]:
        if k < len(parts):
            a, b = parts[k]
            c.pkt(1, PSH | ACK, r[a:b], seq=s0 + a)
    c.seq[1] += len(r)
    c.pkt(0, ACK, b"")
    c.close()
    # The capture starts in the middle of a conversation.
    c = p.conn(handshake=False)
    c.send(1, b"tail of a body")
    c.send(0, req("GET", "/after", H))
    c.send(1, ok(b"AF"))
    c.close()
    # Ports: one found by the heuristic, an HTTP one other than 80.
    for port in (5555, 8080):
        c = p.conn(sport=port)
        c.send(0, req("GET", f"/port{port}.txt", H))
        c.send(1, ok(b"P%d" % port))
        c.close()


def switches(p: Ports) -> None:
    c = p.conn(sport=3128)
    c.send(0, req("CONNECT", "secure.example:443", H))
    c.send(1, resp("200 Connection established", []))
    c.send(0, b"TLSDATA-client")
    c.send(1, b"TLSDATA-server")
    c.close()
    c = p.conn(sport=3128)
    c.send(0, req("CONNECT", "deny.example:443", H))
    c.send(1, resp("403 Forbidden", ["Content-Length: 6"], b"denied"))
    c.close()
    c = p.conn()
    c.send(0, req("GET", "/ws", H + ["Upgrade: websocket", "Connection: Upgrade"]))
    c.send(1, resp("101 Switching Protocols", ["Upgrade: websocket", "Connection: Upgrade"]))
    c.send(0, b"WSDATA-client")
    c.send(1, b"WSDATA-server")
    c.close()
    c = p.conn()
    c.send(0, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    c.send(0, b"after the preface\r\n")
    c.close()


def udp(cap: Capture) -> None:
    def datagram(sport: int, dport: int, data: bytes, src: bytes, dst: bytes) -> None:
        u = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
        total = 20 + len(u)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0x4000, 64, 17, 0, src, dst)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
        cap.add(eth + ip + u)

    a, b = bytes([10, 1, 0, 2]), bytes([10, 1, 0, 1])
    datagram(50001, 1900, b"*\xf5 not a message\r\n", a, b)
    datagram(50002, 1900, b"\x01binary", a, b)
    datagram(1900, 50003, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nSSDP", b, a)


def odd_lines(p: Ports) -> None:
    """Continuation lines among the headers (#759) and a lone line feed before a message (#301)."""
    typed = b"Host: h.example\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
    c = p.conn()
    c.send(0, b"POST /fold-first HTTP/1.1\r\n\tx: 1\r\n" + typed)
    c.send(1, b"HTTP/1.1 200 OK\r\nX: 1\r\n y: 2\r\n" + typed)
    c.send(0, b"POST /fold-type HTTP/1.1\r\nA: 1\r\n Content-Type: text/html\r\n" + typed)
    c.close()
    c = p.conn()
    c.send(0, b"\nPOST /lf HTTP/1.1\r\n" + typed)
    c.send(0, b"POST /then-lf HTTP/1.1\r\n" + typed + b"\nPOST /not-read HTTP/1.1\r\n" + typed)
    c.send(0, b"\r\nPOST /crlf HTTP/1.1\r\n" + typed)
    c.close()
    # The body's coding stands behind the continuation line.
    c = p.conn()
    fold = b" HTTP/1.1\r\n\tx: 1\r\nHost: h.example\r\n"
    chunks = b"5\r\nhello\r\n0\r\n\r\n"
    c.send(0, b"POST /fold-chunked" + fold + b"Transfer-Encoding: chunked\r\n\r\n" + chunks)
    packed = gzip.compress(b"hello hello", mtime=0)
    length = b"Content-Length: %d\r\n\r\n" % len(packed)
    c.send(0, b"POST /fold-gzip" + fold + b"Content-Encoding: gzip\r\n" + length + packed)
    c.close()
    # No tunnel starts at a reply behind a line feed.
    c = p.conn()
    c.send(0, b"CONNECT lf.example:1 HTTP/1.1\r\n\r\n")
    c.send(1, b"\nHTTP/1.1 200 OK\r\n\r\n")
    c.send(0, b"POST /no-tunnel HTTP/1.1\r\n" + typed)
    c.close()


def start_lines(p: Ports) -> None:
    """A request line and a status line in one header section (#855): the request lines in front of
    the last start line take their turn in the matching, one after the other."""
    cl = b"Content-Length: 3\r\n"
    ok_line, not_modified = b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 304 Not Modified\r\n"
    get = lambda u: b"GET /%s HTTP/1.1\r\n" % u  # noqa: E731
    c = p.conn()
    c.send(0, get(b"sl-one") + ok_line + cl + b"\r\nabc")
    c.send(0, get(b"sl-two") + get(b"sl-last") + ok_line + cl + b"\r\nabc")
    c.send(0, get(b"sl-no-name") + ok_line + not_modified + cl + b"\r\nabc")
    c.send(0, get(b"sl-100") + b"HTTP/1.1 100 Continue\r\n" + ok_line + cl + b"\r\nabc")
    c.send(0, get(b"sl-after") + ok_line + cl + b"\r\nabc" + get(b"sl-next") + b"\r\n")
    c.send(0, ok_line + get(b"sl-reverse") + cl + b"\r\nabc")
    c.send(0, get(b"sl-host") + b"Host: h.example\r\n" + ok_line + cl + b"\r\nabc")
    c.send(0, get(b"sl-kin") + b"NOTIFY /sl-notify HTTP/1.1\r\n" + ok_line + cl + b"\r\nabc")
    c.send(
        0, get(b"sl-chunked") + ok_line + b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    )
    c.close()


def cuts_and_tunnels(p: Ports) -> None:
    """Messages cut behind a blank line (#853, #854), malformed chunks and what is posted
    inside a CONNECT tunnel (#304)."""
    head = b" HTTP/1.1\r\nHost: h.example\r\nContent-Length: 6\r\n\r\n"
    c = p.conn()
    c.send(0, b"\r\nPOST /blank" + head + b"abc")
    c.send(0, b"def")
    c.send(0, b"POST /after-blank" + head + b"ghijkl")
    c.send(0, b"\r\nPOST /cut-line HT")
    c.send(0, b"TP/1.1\r\nContent-Length: 2\r\n\r\nmn")
    c.close()
    chunked = b" HTTP/1.1\r\nHost: h.example\r\nTransfer-Encoding: chunked\r\n\r\n"
    c = p.conn()
    c.send(0, b"POST /lost-cr" + chunked + b"3\r\nabc\r\n0\r\n\r")
    c.send(0, b"\n")
    c.send(0, b"POST /no-size" + chunked + b"3\r\nabc\r\nzz\r\n")
    c.close()
    for port in (1, 80):
        c = p.conn(sport=3128)
        c.send(0, req("CONNECT", f"inner.example:{port}", H))
        c.send(1, resp("200 OK", []))
        c.send(0, b"POST /inside-%d" % port + head + b"inside")
        c.send(1, ok(b"reply"))
        c.send(0, b"POST /second-%d" % port + head + b"second")
        c.close()


def names_and_ends(p: Ports) -> None:
    """NOTIFY behind a reply (#870), where HTTP ends (#890), and a tiny segment on TLS's port."""
    notify = req("NOTIFY", "/told", [*H, "Content-Length: 5"], b"event")
    interim = resp("100 Continue", [])
    # A reply that answers no request leaves its place to the NOTIFY behind it in the frame, a 1xx
    # one also the name of the next reply.
    for first in (ok(b"alone") + notify, interim + notify, interim + notify.replace(b"/", b"/re-")):
        c = p.conn()
        c.send(1, first)
        c.send(1, ok(b"next"))
        c.close()
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    upgrade = resp("101 Switching Protocols", ["Upgrade: websocket"])
    for inside in (preface, upgrade):
        c = p.conn()
        c.send(0, req("POST", "/around", [*H, f"Content-Length: {len(inside) + 3}"], b"ab"))
        c.send(0, inside + b"c")
        c.send(0, req("POST", "/still-http", [*H, "Content-Length: 1"], b"d"))
        c.close()
    c = p.conn()
    c.send(0, req("GET", "/upgrade", H))
    c.send(1, upgrade[:20])
    c.send(1, upgrade[20:])
    c.send(0, req("POST", "/no-http", [*H, "Content-Length: 1"], b"e"))
    c.close()
    c = p.conn(sport=443)
    c.send(0, b"PO")
    c.send(0, req("POST", "/tiny-start", [*H, "Content-Length: 3"], b"fgh")[2:])
    c.send(1, ok(b"seen"))
    c.close()


def scenarios(cap: Capture) -> None:
    p = Ports(cap)
    names(p)
    matching(p)
    bodies(p)
    codings(p)
    continuations(p)
    tcp(p)
    switches(p)
    udp(cap)
    odd_lines(p)
    start_lines(p)
    cuts_and_tunnels(p)
    names_and_ends(p)


def main() -> None:
    out = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_OUT
    cap = Capture()
    scenarios(cap)
    cap.save(out)
    print(f"{out}: {len(cap.records)} packets")


if __name__ == "__main__":
    main()
