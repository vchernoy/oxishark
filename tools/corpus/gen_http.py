#!/usr/bin/env python3
"""Seeded HTTP/1.x captures built byte by byte: requests, responses, header-only fragments, several
messages per segment, odd methods, versions, status codes, header spellings and bodies, on HTTP
ports (TCP 80/8080/...), on port 40000 (not HTTP), and UDP/1900 (SSDP). Some frames are cut short
(snaplen style) or have one damaged byte.
Usage: gen_http.py <outdir> <seed>
"""

import os
import random
import struct
import sys

from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw

N = 1500
METHODS = [
    "GET", "GET", "GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "CONNECT", "PATCH",
    "PROPFIND", "M-SEARCH", "NOTIFY", "SUBSCRIBE", "get", "Get", "MKCALENDAR", "XICY", "X-FOO", "",
]  # fmt: skip
HTTP_PORTS = [80, 80, 80, 8080, 3128, 3132, 5985, 8088, 11371, 2869, 2710, 1900]
GUESS_PORTS = [8000, 8081, 9000, 8765, 20000]
WORDS = ["a", "index.html", "x y", "caf\u00e9", "%20", "?q=1&r=2", "\u00ff", "~u", "A"]


def generate(out_dir, seed):
    rnd = random.Random(f"http{seed}")

    def text(s):
        return s.encode("utf-8", "surrogateescape")

    def header_name(name):
        r = rnd.random()
        if r < 0.6:
            return name
        if r < 0.8:
            return name.lower()
        if r < 0.9:
            return name.upper()
        return name + rnd.choice([" ", "\t", "x"])  # not a match: space before the colon, etc.

    def headers():
        lines = []
        for _ in range(rnd.randrange(0, 6)):
            r = rnd.random()
            if r < 0.3:
                v = rnd.choice(
                    ["example.com", " example.org", "\texample", "h:80", "", "caf\u00e9"]
                )
                lines.append(header_name("Host") + ": " + v)
            elif r < 0.5:
                v = rnd.choice(
                    ["0", "5", "12 ", "abc", "-1", "12abc", "0x10", "", "99999999999999999999"]
                )
                lines.append(header_name("Content-Length") + ": " + v)
            elif r < 0.6:
                lines.append("Transfer-Encoding: chunked")
            elif r < 0.65:
                lines.append(" folded continuation")
            elif r < 0.68:
                lines.append("no colon here")
            else:
                lines.append(
                    rnd.choice(["Accept", "User-Agent", "X-A", "Connection"])
                    + ": "
                    + rnd.choice(["*/*", "x", "keep-alive", "\u00e9"])
                )
        return lines

    def body(lines):
        n = None
        chunked = False
        for ln in lines:
            low = ln.lower()
            if low.startswith("content-length:"):
                v = ln.split(":", 1)[1].strip()
                if v.isdigit() and int(v) < 100000 and n is None:
                    n = int(v)
            if low.startswith("transfer-encoding:"):
                chunked = True
        if n is not None:
            return bytes(rnd.randrange(32, 127) for _ in range(n if rnd.random() < 0.9 else n // 2))
        if chunked and rnd.random() < 0.8:
            out = b""
            for _ in range(rnd.randrange(0, 3)):
                k = rnd.randrange(1, 6)
                out += b"%x\r\n" % k + bytes(rnd.randrange(65, 91) for _ in range(k)) + b"\r\n"
            return out + b"0\r\n\r\n"
        return b"payload" if rnd.random() < 0.3 else b""

    def message(kind):
        eol = "\r\n" if rnd.random() < 0.9 else "\n"
        lines = headers()
        if kind == "req":
            m = rnd.choice(METHODS)
            uri = "".join(rnd.choice(WORDS) for _ in range(rnd.randrange(0, 3))) or "/"
            ver = rnd.choice(["HTTP/1.1", "HTTP/1.0", "HTTP/1.1", "HTTP/2", "", "junk words"])
            first = (
                f"{m} {uri} {ver}".rstrip(" ") if rnd.random() < 0.9 else rnd.choice([m, f"{m} "])
            )
        elif kind == "resp":
            code = rnd.choice(
                ["200", "404", "301", "500", "100", "20", "2000", "abc", "-20", "+20", "099", "20 "]
            )
            first = (
                rnd.choice(["HTTP/1.1", "HTTP/1.0", "HTTP/9", "HTTP/", "HTTPS/1.1", "ICY"])
                + " "
                + code
            )
            first += rnd.choice([" OK", " Not Found", "", " x"])
        else:
            first = None  # headers only
        head = ([first] if first is not None else []) + lines
        data = text(eol.join(head)) + text(eol)
        if rnd.random() < 0.95:
            data += text(eol)
            data += body(head)
        return data

    counter = [0]

    def packet():
        msg = b""
        if rnd.random() < 0.05:
            msg += b"\r\n"
        # tshark 4.6 adds a generated request URI to response messages that follow a request in
        # the same frame, so a frame holds one kind of message.
        kind = rnd.choices(["req", "resp", "hdr"], [6, 3, 1])[0]
        for _ in range(1 if rnd.random() < 0.8 else rnd.randrange(2, 4)):
            msg += message(kind)
        v6 = rnd.random() < 0.2
        eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02", type=0x86DD if v6 else 0x800)
        ip = (
            IPv6(src="2001:db8::1", dst="2001:db8::2")
            if v6
            else IP(src="10.0.0.1", dst="10.0.0.2", id=rnd.randrange(65536))
        )
        # Ports: tshark's HTTP list, unclaimed ports where it guesses from the first line, and
        # port 40000 (claimed by another dissector, so never HTTP).
        r = rnd.random()
        port = rnd.choice(HTTP_PORTS) if r < 0.6 else rnd.choice(GUESS_PORTS) if r < 0.85 else 40000
        # a fresh port pair per frame: tshark remembers a conversation once it called it HTTP
        counter[0] += 1
        sport, dport = 50000 + counter[0], port
        if port == 40000:
            sport = 40000
        if rnd.random() < 0.4:
            sport, dport = dport, sport
        if port == 1900 and rnd.random() < 0.7:
            return bytes(eth / ip / UDP(sport=sport, dport=dport) / Raw(msg))
        if rnd.random() < 0.03:
            return bytes(eth / ip / UDP(sport=sport, dport=rnd.choice([80, 5060])) / Raw(msg))
        l4 = TCP(sport=sport, dport=dport, flags="PA", seq=1, ack=1)
        return bytes(eth / ip / l4 / Raw(msg))

    records = []
    for i in range(N):
        raw = bytes(packet())
        orig = len(raw)
        r = rnd.random()
        if r < 0.15:
            raw = raw[: rnd.randrange(14, orig + 1)]  # snaplen: orig_len stays
        elif r < 0.25:
            raw = raw[: rnd.randrange(14, orig + 1)]
            orig = len(raw)  # a genuinely short packet
        elif r < 0.33:
            b = bytearray(raw)
            b[rnd.randrange(54 if len(b) > 54 else 0, len(b))] = rnd.randrange(256)
            raw = bytes(b)
        records.append((1700000000 + i, raw, orig))
    path = os.path.join(out_dir, f"http_seed{seed}.pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for sec, raw, orig in records:
            f.write(struct.pack("<IIII", sec, 0, len(raw), orig) + raw)
    print("ok", len(records), path)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/generated"
    os.makedirs(out, exist_ok=True)
    generate(out, int(sys.argv[2]) if len(sys.argv) > 2 else 1)
