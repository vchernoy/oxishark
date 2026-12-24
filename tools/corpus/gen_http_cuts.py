#!/usr/bin/env python3
"""Seeded HTTP streams cut into segments anywhere (#853, #854, #304, #88, #264), without loss.

- `cuts_seed<n>.pcap`: requests and responses of all kinds in both directions, among them blank
  lines (also lone line feeds) in front of a message, several start lines in one header section,
  header lines with no colon, odd `Content-Length` values, HEAD, codes with no body, chunked
  bodies and data that starts no message.
- `connect_seed<n>.pcap`: CONNECT requests and their replies (200 and others, with and without a
  length), then TLS, HTTP, SSH or a mix inside the tunnel, proxies on HTTP's ports and others.

Left out, because tshark reads them in a way oxishark does not follow: a second chunked message
behind the end of one in the same segment, a CONNECT inside a tunnel whose messages are cut or
follow data of the server, SSH and something else in one conversation (4.6), a tunnel to a port
of a dissector that puts segments together itself (SMTP, DNS, IRC), and a tunnel inside one to the
same host and port (4.6.4 stops with an error there; `AGAIN_CASES` in gen_tcp_cases.py has some).
Usage: gen_http_cuts.py <outdir> <seed>
"""

import os
import random
import struct
import sys

STREAMS = 700
FLAGS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16}
REQUESTS = [b"GET /a HTTP/1.1", b"POST /b HTTP/1.1", b"HEAD /h HTTP/1.1", b"PUT /p HTTP/1.1",
            b"NOTIFY /n HTTP/1.1", b"GET /q", b"GET"]  # fmt: skip
STATUS = [b"HTTP/1.1 200 OK", b"HTTP/1.1 404 No", b"HTTP/1.1 304 NM", b"HTTP/1.1 100 C",
          b"HTTP/1.0 204", b"ICY 200 OK"]  # fmt: skip
BLANK = [b"\r\n", b"\r\n", b"\r\n\r\n", b"\n", b"\r"]
LOOSE = [b"abc", b"abc: d\r\n", b"\x01\x02", b"junk line\r\n", b"\xff", b"\t", b" z"]
ODD_LINE = [b"bad line\r\n", b"\tfold: 1\r\n", b" x\r\n"]
ODD_LENGTH = [b"abc", b"0x10", b"12abc", b"-1", b"+5", b"5 5", b"", b"99999999999999999999",
              b"2147483648", b"9223372036854775808"]  # fmt: skip


class Capture:
    """Ethernet frames in a classic pcap, one millisecond apart."""

    def __init__(self):
        self.out = [struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
        self.count = 0

    def add(self, frame):
        sec, ms = divmod(self.count, 1000)
        head = struct.pack("<IIII", 1_700_000_000 + sec, ms * 1000, len(frame), len(frame))
        self.out.append(head + frame)
        self.count += 1

    def save(self, path):
        with open(path, "wb") as f:
            f.write(b"".join(self.out))


class Conv:
    """One TCP conversation between client 0 and server 1, after its handshake."""

    def __init__(self, cap, n, port):
        self.cap, self.ports, self.seq = cap, (40001 + n % 20000, port), [1000, 5000]
        self.ip = (bytes([10, n // 62500, n // 250 % 250, n % 250 + 1]), bytes([192, 0, 2, 1]))
        self.send(0, b"", "S")
        self.send(1, b"", "SA")
        self.send(0, b"", "A")

    def send(self, d, data, flags="PA"):
        ack = self.seq[1 - d] if "A" in flags else 0
        ports = (self.ports[d], self.ports[1 - d])
        bits = sum(FLAGS[c] for c in flags)
        tcp = struct.pack(">HHIIBBHHH", *ports, self.seq[d], ack, 0x50, bits, 65535, 0, 0) + data
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0)
        ip += self.ip[d] + self.ip[1 - d]
        mac = bytes([2, 0, 0, 0, 0, 2 - d, 2, 0, 0, 0, 0, 1 + d])
        self.cap.add(mac + b"\x08\x00" + ip + tcp)
        self.seq[d] += len(data) + ("S" in flags) + ("F" in flags)


def start(r, d):
    return r.choice(REQUESTS if d == 0 or r.random() < 0.1 else STATUS) + b"\r\n"


def message(r, d, odd):
    """One message as bytes, and whether its body is chunked."""
    out = r.choice(BLANK) if r.random() < odd else b""
    out += start(r, d)
    if r.random() < odd / 2 and d == 0:
        out += start(r, d)
    if r.random() < 0.5:
        out += b"Host: h\r\n"
    if r.random() < odd / 5:
        out += r.choice(ODD_LINE)
    if r.random() < odd / 5:
        out += b"Content-Length: " + r.choice(ODD_LENGTH) + b"\r\n"
    body = bytes(r.choice(b"abc xyz\r\n:5") for _ in range(r.choice([0, 1, 4, 20, 60])))
    kind = r.random()
    if kind < 0.5:
        return out + b"Content-Length: %d\r\n\r\n" % len(body) + body, False
    if kind < 0.7:
        out += b"Transfer-Encoding: chunked\r\n\r\n"
        while body:
            n = r.randrange(1, len(body) + 1)
            out += b"%x\r\n%s\r\n" % (n, body[:n])
            body = body[n:]
        return out + b"0\r\n\r\n", True
    return out + b"\r\n" + (r.choice(LOOSE) if r.random() < odd / 5 else b""), False


def cut(r, data, average):
    out = []
    while data:
        n = max(1, int(r.expovariate(1 / average)))
        out.append(data[:n])
        data = data[n:]
    return out


def cuts(r, cap):
    for n in range(STREAMS):
        conv = Conv(cap, n, r.choice([80, 80, 8080, 31000]))
        odd = r.choice([0.0, 0.3])
        average = r.choice([20, 60, 200])
        closed = set()
        for _ in range(r.randrange(1, 4)):
            d = int(r.random() < 0.5)
            if d in closed:
                continue
            data = b""
            segments = []
            for _ in range(r.randrange(1, 4)):
                m, chunked = message(r, d, odd)
                data += m
                if chunked:
                    segments += cut(r, data, average)
                    data = b""
            segments += cut(r, data, average)
            for i, s in enumerate(segments):
                last = i == len(segments) - 1 and r.random() < 0.05
                conv.send(d, s, "FPA" if last else "PA")
                if last:
                    closed.add(d)


def record(kind, body):
    return struct.pack(">BHH", kind, 0x0303, len(body)) + body


def handshake(kind, body):
    return record(22, bytes([kind]) + struct.pack(">I", len(body))[1:] + body)


SNI = b"example.com"
SNI_EXT = struct.pack(">HHHBH", 0, len(SNI) + 5, len(SNI) + 3, 0, len(SNI)) + SNI
CLIENT_HELLO = handshake(
    1,
    b"\x03\x03" + bytes(range(32)) + b"\0\0\x04\x13\x01\xc0\x2f\x01\0"
    + struct.pack(">H", len(SNI_EXT)) + SNI_EXT,
)  # fmt: skip
SERVER_HELLO = handshake(2, b"\x03\x03" + bytes(range(32, 64)) + b"\0\xc0\x2f\0")
DATA = record(23, b"x" * 40)
GET = b"GET /in HTTP/1.1\r\nHost: i\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
POST = b"POST /in HTTP/1.1\r\nHost: i\r\nContent-Length: 6\r\n\r\nabcdef"
INSIDE = [CLIENT_HELLO, SERVER_HELLO, DATA, GET, OK, POST]
SSH = [b"SSH-2.0-x\r\n"]


def status(code, *lines):
    return b"HTTP/1.1 %d X\r\n" % code + b"".join(ln + b"\r\n" for ln in lines) + b"\r\n"


REPLIES = [
    status(200),
    status(200),
    b"HTTP/1.0 200 Connection established\r\n\r\n",
    b"HTTP/1.1 200 Connection established\r\nProxy-Agent: x\r\n\r\n",
    status(200, b"Content-Length: 0"),
    status(200, b"Content-Length: 3"),
    status(200, b"Transfer-Encoding: chunked"),
    status(100) + status(200),
    status(201),
    status(204),
    status(403, b"Content-Length: 4") + b"nope",
    status(502, b"Content-Length: 0"),
]


def connect(r, cap):
    for n in range(STREAMS):
        proxy = r.choice([80, 80, 8080, 3128, 31000, 443])
        port = r.choice([443, 443, 443, 8443, 31001, 80, 8080, 22, 1, proxy])
        conv = Conv(cap, n, proxy)

        # Nothing is cut with a name without a number (port 0, where 4.6 does not find a cut
        # request) and around a tunnel in the tunnel.
        shape = r.choices(["plain", "odd name", "nested"], [85, 5, 10])[0]

        def send(d, data, p):
            if r.random() < p and len(data) > 12 and shape == "plain":  # noqa: B023
                at = r.randrange(6, len(data))
                conv.send(d, data[:at])  # noqa: B023
                data = data[at:]
            conv.send(d, data)  # noqa: B023

        if r.random() < 0.2:
            conv.send(0, GET)
            conv.send(1, OK)
        name = b"h.example:%d" % port
        if shape == "odd name":
            name = r.choice([b"h.example", b"[::1]:443", b"h.example:x"])
        elif shape == "nested":
            # (tshark mixes up tunnels of several connections to one host if the server is first)
            name = b"h%d.example:%d" % (n, port)
        request = b"CONNECT " + name + b" HTTP/1.1\r\nHost: " + name + b"\r\n\r\n"
        if r.random() < 0.15:
            conv.send(0, request)
            conv.send(1, status(407, b"Content-Length: 5", b"Proxy-Authenticate: Basic") + b"he")
            conv.send(1, b"llo")
        # (on port 443 only the rest of a cut request looks like HTTP to the heuristic)
        send(0, request, 0.15 if proxy != 443 else 0)
        send(1, r.choice(REPLIES), 0.15)
        kind = r.random()
        if shape == "nested":
            other = r.choice([443, 8443, 31001, 31002, 80, 8080, 22, port])
            conv.send(0, b"CONNECT i%d.example:%d HTTP/1.1\r\n\r\n" % (n, other))
            conv.send(1, r.choice([status(200), status(204), status(403, b"Content-Length: 0")]))
        if kind < 0.5:
            for d, data in (
                (0, CLIENT_HELLO),
                (1, SERVER_HELLO),
                (0, DATA),
                (1, DATA + DATA),
                (0, DATA),
            ):
                send(d, data, 0.3)
        elif kind < 0.75:
            for _ in range(r.randrange(1, 4)):
                send(0, r.choice([GET, POST]), 0.2)
                send(1, OK, 0.2)
        else:
            inside = INSIDE if r.random() < 0.8 else SSH
            for _ in range(r.randrange(1, 6)):
                send(r.randrange(2), r.choice(inside), 0.1)
        if r.random() < 0.2:
            conv.send(r.randrange(2), b"", "FA")


def generate(outdir, seed):
    os.makedirs(outdir, exist_ok=True)
    for name, make in (("cuts", cuts), ("connect", connect)):
        cap = Capture()
        make(random.Random(f"{name} {seed}"), cap)
        cap.save(f"{outdir}/{name}_seed{seed}.pcap")


if __name__ == "__main__":
    generate(sys.argv[1], int(sys.argv[2]))
