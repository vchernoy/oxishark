#!/usr/bin/env python3
"""FTP sessions over TCP, for comparing oxiwatch's ftp.log with Zeek's.

Stdlib only (no scapy). Each case is one control connection on its own client port, with the data
connections its commands announce (PORT, PASV, EPRT, EPSV). The capture is written to
`crates/oxiwatch/tests/data/ftp_cases.pcap` unless another path is given.

With `--random SEED`, writes instead seeded random sessions (commands, replies, multi-line replies,
pipelining, odd input, data connections), for a wider comparison that is not kept in the repository.

Usage: gen_zeek_ftp.py [out.pcap] [--random SEED [--count N] [--loss PERCENT]]
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import random
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_OUT = os.path.join(ROOT, "crates", "oxiwatch", "tests", "data", "ftp_cases.pcap")

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
T0 = 1_770_000_000.0
C4, S4 = "10.3.0.2", "10.3.0.1"
C6, S6 = "2001:db8:3::2", "2001:db8:3::1"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Capture:
    def __init__(self) -> None:
        self.records: list[tuple[float, bytes]] = []
        self.t = T0
        self.ports = 40_000

    def port(self) -> int:
        self.ports = 20_000 + (self.ports - 19_999) % 40_000
        return self.ports

    def save(self, path: str) -> None:
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for t, pkt in self.records:
                sec = int(t)
                f.write(struct.pack("<IIII", sec, round((t - sec) * 1e6), len(pkt), len(pkt)) + pkt)


class Tcp:
    """One TCP connection; side 0 opens it."""

    def __init__(
        self,
        cap: Capture,
        orig: tuple[str, int],
        resp: tuple[str, int],
        handshake: bool = True,
    ) -> None:
        self.cap, self.ends = cap, (orig, resp)
        self.seq = [10_000 + orig[1], 50_000 + orig[1]]
        if handshake:
            self.pkt(0, SYN)
            self.seq[0] += 1
            self.pkt(1, SYN | ACK)
            self.seq[1] += 1
            self.pkt(0, ACK)

    def pkt(self, side: int, flags: int, data: bytes = b"", dt: float = 0.001) -> None:
        (src, sport), (dst, dport) = self.ends[side], self.ends[1 - side]
        a, b = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
        seq, ack = self.seq[side], self.seq[1 - side] if flags & ACK else 0
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + data
        c = checksum(a + b + struct.pack("!II", len(tcp), 6) + tcp)
        tcp = tcp[:16] + struct.pack("!H", c) + tcp[18:]
        if len(a) == 4:
            ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0) + a + b
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
            kind = b"\x08\x00"
        else:
            ip = struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + a + b
            kind = b"\x86\xdd"
        self.cap.t += dt
        self.cap.records.append((self.cap.t, b"\2\0\0\0\0\2\2\0\0\0\0\1" + kind + ip + tcp))

    def send(self, side: int, data: bytes, mss: int = 1400) -> None:
        for i in range(0, len(data), mss):
            piece = data[i : i + mss]
            self.pkt(side, PSH | ACK, piece)
            self.seq[side] += len(piece)
        self.pkt(1 - side, ACK)

    def close(self, side: int = 0) -> None:
        for s in (side, 1 - side):
            self.pkt(s, FIN | ACK)
            self.seq[s] += 1
        self.pkt(side, ACK)


class Session:
    """A control connection with its lines; `lines` holds "C: ..." and "S: ..." texts."""

    def __init__(self, cap: Capture, port: int = 21, v6: bool = False, **kw: bool) -> None:
        self.cap = cap
        self.client, self.server = (C6, S6) if v6 else (C4, S4)
        self.tcp = Tcp(cap, (self.client, cap.port()), (self.server, port), **kw)

    def talk(self, *lines: str) -> Session:
        for line in lines:
            side = 0 if line.startswith("C:") else 1
            self.tcp.send(side, line[3:].encode("latin-1") + b"\r\n")
        return self

    def raw(self, side: int, data: bytes) -> Session:
        self.tcp.send(side, data)
        return self

    def login(self, user: str = "bob", password: str = "secret") -> Session:
        return self.talk(
            "S: 220 ready",
            f"C: USER {user}",
            "S: 331 Password required",
            f"C: PASS {password}",
            "S: 230 Logged in",
        )

    def close(self, side: int = 0) -> None:
        self.tcp.close(side)


def pasv(host: str, port: int) -> str:
    return f"({host.replace('.', ',')},{port >> 8},{port & 255})"


SERVER_LINES = [
    b"21 short\r\n", b"abc\r\n", b"2212\r\n", b"221\r\n", b"221-\r\n221 x\r\n", b"\r\n",
    b" 220 x\r\n", b"220\tx\r\n", b"220  two\r\n", b"099 x\r\n", b"100 x\r\n", b"999 x\r\n",
    b"220x y\r\n", b"220-a\r\n221 b\r\n220-c\r\n220 d\r\n", b"220-a\r\n\r\n220\r\n", b"220 no end",
    b"220 cr only\r", b"220-a\r\n225 b 123456789\r\n", b"220 \x00\xffz\r\n",
    b"220 \xc3\xa9 \xe9 \\ \x01 ,\r\n", b"220 -\r\n",
    b"220 a \xff\xfb\x01b\xff\xfd\xfec\xff\xffd\xff\xfa\x01\x02\xff\xf0e\xff\xf9f\r\n",
    b"220 a\xff\xfa\x01zz\r\n220 kk\r\nXX\xff\xf0 tail\r\n", b"220 (empty)\r\n", b"220 a\ttab\r\n",
    b"220 " + b"m" * 4200 + b"\r\n",
]  # fmt: skip
CLIENT_LINES = [
    b"\r\nNOOP\r\n", b"QUIT\rNOOP\r\n", b"USER\tx\r\n", b"DELE a\x00b\r\n", b"DELE \xe9\xff\r\n",
    b"SITE EXEC x\r\n", b"part", b"dele x", b"\tDELE x\r\n", b"DELE  x  y \r\n", b"DELE\r\n",
    b"DELE \r\n", b"\x01\xff z\r\n", b"-\r\n", b"DELE -\r\n", b"DELE (empty)\r\n",
    b"DELE a,b\\c\r\n", b"USER\r\n", b"DELE\xa0x\r\n", b"DELE\x0bx\r\n", b"DELE x\r\r\n",
    b"DELE x\n\rNOOP\r\n", b"A.B c\r\n", b"X1\r\n", b"\xff\xf4\xff\xf2ABOR\r\n",
    b"L" * 100 + b" y\r\n", b"L" * 101 + b" y\r\n", b"1AB\r\n", b"DELE " + b"a" * 4200 + b"\r\n",
    b"USER " + b"u" * 130 + b"\r\n", b"PASS " + b"p" * 130 + b"\r\n",
]  # fmt: skip


def cases(cap: Capture) -> None:
    transfers(cap)
    # Reply and request lines of every shape, a connection each.
    for line in SERVER_LINES:
        s = Session(cap).raw(1, line)
        s.talk("C: DELE m", "S: 250 fine 250").close()
    for line in CLIENT_LINES:
        Session(cap).talk("S: 220 r").raw(0, line).talk("S: 200 k").close()
    # Failed logins, a session without a user, one that only asks for data.
    Session(cap).login("root", "x").talk("C: PASS y", "S: 530 Login incorrect.").close()
    Session(cap).talk("S: 220 x", "C: PASV", "S: 530 login first").close()
    # The working directory and the paths seen from it.
    s = Session(cap).login()
    for command, code, text in [
        ("CWD", 250, "ok"), ("DELE", 250, "ok"), ("CWD", 550, "no"), ("DELE", 550, "no"),
        ("CDUP", 200, "ok"), ("DELE", 250, "ok"), ("PWD", 257, '"/home/b o" is current'),
        ("DELE", 250, "ok"), ("XPWD", 257, "none"), ("DELE", 250, "ok"),
    ]:  # fmt: skip
        arg = (
            ""
            if command in ("CDUP", "PWD", "XPWD")
            else " d/../e"
            if command == "DELE"
            else " a//b/"
        )
        s.talk(f"C: {command}{arg}", f"S: {code} {text}")
    for path in ("/x/../y", "C:\\z", "c:/a/../b", "..", "/..", ".", "/a/", "../../q"):
        s.talk(f"C: DELE {path}", "S: 250 ok")
    s.close()
    # Pipelined commands, and replies that name the command they are for.
    s = Session(cap).talk("S: 220 x")
    s.raw(0, b"USER a\r\nPASS b\r\nDELE f\r\nRETR g\r\nCWD /tmp\r\n")
    s.raw(1, b"331 u\r\n530 no\r\n550 g: no\r\n550 f: no such file\r\n250 ok\r\n").close()
    s = Session(cap).talk("S: 220 x")
    s.raw(0, b"".join(b"DELE f%d\r\n" % i for i in range(25)))
    s.raw(1, b"".join(b"250 f%d\r\n" % i for i in range(25))).close()
    detection(cap)
    losses(cap)
    idle(cap)
    # AUTH TLS ends the session's FTP; other mechanisms do not.
    for mechanism, code in [("TLS", 234), ("TLS", 534), ("SSL", 234), ("tls", 234), ("TLS-C", 234)]:
        s = Session(cap).talk("S: 220 x", f"C: AUTH {mechanism}", f"S: {code} go")
        s.talk("C: USER x", "S: 331 x", "C: DELE f", "S: 250 ok").close()
    # A reset, no end, and a server that is not FTP.
    s = Session(cap).login().talk("C: DELE f", "S: 250 ok")
    s.tcp.pkt(1, RST | ACK)
    Session(cap).login().talk("C: DELE f")
    s = Session(cap).talk("S: 220 x").raw(0, b"GET / HTTP/1.0\r\n\r\n")
    s.raw(1, b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").close()


def transfers(cap: Capture) -> None:
    """Data connections of each kind, and when the type of what they carry is known."""
    png = b"\x89PNG\r\n\x1a\n" + bytes(1100)
    for v6 in (False, True):
        s = Session(cap, v6=v6).login()
        ways = ["EPSV", "EPRT", "EPSV 2"] if v6 else ["PASV", "PORT", "EPSV", "EPRT", "PASV"]
        bodies = (png, b"text\n" * 1200, b"%PDF-1.4\n", b"\1\2" * 600, b"")
        for way, body, wait in zip(ways, bodies, (0, 0, 7, 1, 0), strict=False):
            p = cap.port()
            ends = ((s.client, cap.port()), (s.server, p))
            if way == "PASV":
                s.talk("C: PASV", f"S: 227 Entering Passive Mode {pasv(s.server, p)}.")
            elif way.startswith("EPSV"):
                s.talk(f"C: {way}", f"S: 229 Extended Passive Mode (|||{p}|)")
            else:
                ends = ((s.server, 20), (s.client, p))
                where = pasv(s.client, p)[1:-1] if way == "PORT" else f"|{1 + v6}|{s.client}|{p}|"
                s.talk(f"C: {way} {where}", "S: 200 ok")
            s.talk("C: RETR a/b.bin", f"S: 150 Opening connection ({len(body)} bytes).")
            d = Tcp(cap, *ends)
            sender = 1 if ends[0][0] == s.client else 0
            if body:
                d.send(sender, body)
            d.close(sender)
            cap.t += wait
            s.talk("S: 226 Transfer complete.")
        s.talk("C: SIZE a", "S: 213 77", "C: RETR late", "S: 150 x").talk("S: 226 ok").close()
    # Announced and never used, unreadable, and used by another client.
    s = Session(cap).login("ANONYMOUS", "me@x")
    s.talk(
        "C: PASV", "S: 227 (1,2,3)", "C: PORT 1,2,3", "S: 501 bad", "C: EPRT |1|x|2|", "S: 501 bad"
    )
    p = cap.port()
    s.talk("C: PASV", f"S: 227 {pasv(S4, p)}")
    Tcp(cap, ("10.3.0.9", 5555), (S4, p)).close()
    # Expected for five minutes.
    cap.t += 301
    Tcp(cap, (C4, 5556), (S4, p)).close()
    s.talk("C: STOR f", "S: 226 ok").close()


def losses(cap: Capture) -> None:
    """Packets missing from the capture: Zeek skips a hole once the other side acknowledges it."""

    def lose(s: Session, side: int, count: int = 10) -> Session:
        s.tcp.seq[side] += count
        s.tcp.pkt(1 - side, ACK)
        return s

    s = lose(Session(cap).login().talk("C: DELE a", "S: 250 a"), 0)
    s.talk("S: 250 lost", "C: DELE b", "S: 250 b").close()
    s = lose(Session(cap).login().talk("C: DELE a"), 1).raw(1, b"not a reply\r\n")
    s.talk("C: DELE b", "S: 250 b").close()
    s = lose(Session(cap).login().raw(0, b"DELE a"), 0).raw(0, b"b\r\nDELE c\r\n")
    s.talk("S: 250 c").close()
    lose(Session(cap), 1).talk("C: USER a", "S: 331 x", "C: DELE q", "S: 250 q").close()
    # Sessions without some of their first packets.
    for first in ("", "S", "A", "a", "Sa", "As"):
        s = Session(cap, handshake=False)
        opening(s.tcp, first)
        s.raw(1, b"not a reply\r\n220 x\r\n")
        s.talk("C: USER a", "S: 331 x", "C: DELE q", "S: 250 q").close()
    # Data connections: without a SYN, with a hole at the start or later, of known type or not.
    png = b"\x89PNG\r\n\x1a\n"
    for first, before, after, start in [
        ("SAa", 0, 1400, png), ("SAa", 500, 300, png), ("SAa", 500, 1400, b"\1\2"),
        ("SAa", 5600, 0, png), ("A", 3000, 0, png), ("As", 3000, 0, png), ("", 3000, 0, png),
    ]:  # fmt: skip
        s = Session(cap).login()
        p = cap.port()
        s.talk("C: PASV", f"S: 227 x {pasv(s.server, p)}", "C: RETR f", "S: 150 x")
        d = Tcp(cap, (s.client, cap.port()), (s.server, p), handshake=False)
        opening(d, first)
        if before:
            d.send(1, start + bytes(before))
        if first == "SAa":
            d.seq[1] += 100
            d.pkt(0, ACK)
        if after:
            d.send(1, start + bytes(after))
        d.close(1)
        cap.t += 6
        s.talk("S: 226 k", "C: DELE q", "S: 250 q").close()
    # Two transfers over the same addresses and ports, a second apart.
    s = Session(cap).login()
    p = cap.port()
    for i in range(1, 3):
        s.talk(f"C: PORT {pasv(s.client, p)[1:-1]}", "S: 200 ok", "C: RETR a", "S: 150 x")
        d = Tcp(cap, (s.server, 20), (s.client, p), handshake=False)
        d.seq = [i * 10**7, i * 2 * 10**7]
        opening(d, "SAa")
        d.send(0, png + bytes(2000))
        d.close(0)
        cap.t += 1
        s.talk("S: 226 ok")
    s.close()


def opening(tcp: Tcp, packets: str) -> None:
    """The captured part of a handshake: S(YN), A (SYN-ACK), a(CK), s for a SYN out of order."""
    for kind in packets:
        if kind == "s":
            tcp.seq[0] -= 1
        if kind in "Ss":
            tcp.pkt(0, SYN)
            tcp.seq[0] += 1
        elif kind == "A":
            tcp.pkt(1, SYN | ACK)
            tcp.seq[1] += 1
        else:
            tcp.pkt(0, ACK)


def idle(cap: Capture) -> None:
    """Connections quiet for longer than five minutes, and for longer than an hour."""
    open_ones = [Session(cap, port=port).talk("S: 220 x") for port in (21, 22, 23, 513, 80)]
    open_ones.append(Session(cap, port=2121).login())
    s = Session(cap, port=2222).raw(1, b"SSH-2.0-a\r\n").raw(0, b"SSH-2.0-b\r\n")
    open_ones.append(s)
    for wait in (400, 3590, 3610):
        cap.t += wait
        for s in open_ones:
            s.talk("C: DELE x", "S: 250 k")


def detection(cap: Capture) -> None:
    """FTP on a port that is not its own: recognised by the greeting, USER and the reply."""
    user = (0, b"USER a\r\n")
    for parts in [
        [(1, b"220 x\r\n"), user, (1, b"331 y\r\n")],
        [(1, b"220-x\r\n220 x\r\n"), user, (1, b"331 y\r\n")],
        [(1, b"220 x\r\n"), (0, b"SYST\r\n"), (1, b"215 k\r\n"), user, (1, b"230 y\r\n")],
        [(1, b"220 x\n"), (0, b"  user a\n"), (1, b"  331\n")],
        [(1, b"220 x\r\n"), (0, b"USER\r\n"), (1, b"331 y\r\n")],
        [(1, b"2200 x\r\n"), user, (1, b"331 y\r\n")],
        [(1, b"220 " + b"x" * 1100 + b"\r\n"), user, (1, b"331 y\r\n")],
        [(1, b"220 " + b"x" * 990 + b"\r\n"), user, (1, b"331 " + b"y" * 40 + b"\r\n")],
        [(1, b"220 x\r\n"), (0, b"NOOP\r\n"), (1, b"331 y\r\n"), user],
        [user, (1, b"220 x\r\n331 y\r\n")],
        [(1, b"220 x\r\n"), (0, b"XUSER a\r\n"), (1, b"331 y\r\n")],
    ]:
        s = Session(cap, port=2121)
        for side, data in parts:
            s.raw(side, data)
        s.talk("C: DELE q", "S: 250 ok").close()
    Session(cap, port=2811).login().talk("C: DELE q", "S: 250 ok").close()
    Session(cap, handshake=False).login().talk("C: DELE q", "S: 250 ok").close()


def random_sessions(cap: Capture, seed: int, count: int) -> None:
    rnd = random.Random(seed)
    users = ["bob", "anonymous", "FTP", "guest", "", "a b", "x" * 140, "caf\xc3\xa9", "-", "\xff"]
    paths = [
        "a", "a/b.txt", "/abs/f", "../up", "./x", "C:/w/x", "C:\\w", "a b", "", "//d//e/", "..",
        ".", "-", "(empty)", "x\\y", "q\tz", "p,q", "/a/../../b", "z" * 300, "\xe9", "a\"b",
    ]  # fmt: skip
    texts = [
        "ok", "", "Transfer complete.", "no such file", "RETR ok", "x (1234 bytes)", "-", "(empty)",
        "12 34", "\xff\xffz", "a\\b", "\"/new dir\" is current", "\"/n/\"", "Login incorrect.", "a",
    ]  # fmt: skip
    codes = [200, 202, 211, 213, 220, 221, 226, 227, 229, 230, 250, 257, 331, 350, 421, 425, 500]
    codes += [501, 502, 503, 530, 550, 553, 100, 999]
    good = {
        "USER": 331, "PASS": 230, "CWD": 250, "CDUP": 250, "PWD": 257, "TYPE": 200, "SIZE": 213,
        "DELE": 250, "SYST": 215, "NOOP": 200, "RNFR": 350, "RNTO": 250, "MKD": 257, "ACCT": 230,
        "LIST": 226, "SITE": 200, "FEAT": 211, "XPWD": 257, "REST": 350, "QUIT": 221,
    }  # fmt: skip
    for _ in range(count):
        v6 = rnd.random() < 0.15
        port = rnd.choice([21] * 8 + [2811, 2121, 8021])
        s = Session(cap, port=port, v6=v6)
        client, server = s.client, s.server
        if rnd.random() < 0.3:
            cap.t += rnd.choice([0.5, 4.9, 5.1, 7, 40])
        if rnd.random() < 0.95:
            s.talk(
                "S: " + rnd.choice(["220 ready", "220-hi\r\n there\r\n220 go", "120 wait", "220"])
            )
        eol = rnd.choice(["\r\n"] * 6 + ["\n"])
        waiting: list[str] = []

        def reply(cmd: str, arg: str, s: Session = s, eol: str = eol) -> str:
            code = good.get(cmd, 200)
            text = rnd.choice([*texts, arg, cmd + " done"])
            if rnd.random() < 0.25:
                code = rnd.choice(codes)
            if rnd.random() < 0.12:
                inner = rnd.choice(["x", " 250 y", "230 0123456789ab", "550-z", ""])
                return f"{code}-{text}{eol}{inner}{eol}{code} end{eol}"
            if rnd.random() < 0.02:
                return rnd.choice(["bad line", "12", "2200 x", " 220 y"]) + eol
            return rnd.choice([f"{code} {text}"] * 5 + [f"{code}"]) + eol

        steps = rnd.randrange(1, 14)
        if rnd.random() < 0.8:
            user = rnd.choice(users)
            s.raw(0, f"USER {user}{eol}".encode("latin-1"))
            s.raw(1, f"331 need password{eol}".encode())
            if rnd.random() < 0.9:
                s.raw(0, f"PASS {rnd.choice(['secret', '', 'me@x', 'p' * 200])}{eol}".encode())
                s.raw(1, rnd.choice([f"230 in{eol}"] * 3 + [f"530 no{eol}"]).encode())
        for _ in range(steps):
            if rnd.random() < 0.05:
                cap.t += rnd.choice([1, 4, 6, 30])
            if rnd.random() < 0.35:
                p = cap.port()
                kind = rnd.choice(
                    ["EPSV", "EPRT"] if v6 else ["PASV", "PASV", "PORT", "EPSV", "EPRT"]
                )
                if kind == "PASV":
                    where = pasv(server, p)
                    ask, answer = "PASV", f"227 Entering Passive Mode {where}."
                elif kind == "PORT":
                    ask, answer = f"PORT {pasv(client, p)[1:-1]}", "200 PORT ok"
                elif kind == "EPSV":
                    ask, answer = "EPSV", f"229 Extended (|||{p}|)"
                else:
                    ask, answer = f"EPRT |{2 if v6 else 1}|{client}|{p}|", "200 EPRT ok"
                s.raw(0, (ask + eol).encode())
                s.raw(1, (answer + eol).encode())
                verb = rnd.choice(["RETR", "RETR", "STOR", "LIST", "STOU", "APPE", "NLST"])
                arg = rnd.choice(paths)
                s.raw(0, f"{verb} {arg}{eol}".encode("latin-1"))
                if rnd.random() < 0.2:
                    s.raw(1, f"550 {arg}: failed{eol}".encode("latin-1"))
                    continue
                late = rnd.random() < 0.3
                if late:
                    s.raw(1, f"150 Opening connection ({rnd.randrange(99999)} bytes){eol}".encode())
                ends = ((client, cap.port()), (server, p))
                if kind in ("PORT", "EPRT"):
                    ends = ((server, 20), (client, p))
                d = Tcp(cap, *ends)
                if not late:
                    s.raw(1, f"150 Opening connection ({rnd.randrange(99999)} bytes){eol}".encode())
                body = rnd.choice(
                    [b"text\n", b"\x89PNG\r\n\x1a\n", b"%PDF-1.4\n", b"\x1f\x8b\x08\0", b"\0\1"]
                )
                body += rnd.choice([b"", b"a" * 100, b"line\n" * 1200])
                from_client = verb in ("STOR", "STOU", "APPE")
                side = int(from_client == (kind in ("PORT", "EPRT")))
                d.send(side, body)
                d.close(side)
                if rnd.random() < 0.4:
                    cap.t += rnd.choice([1, 5.5, 8])
                s.raw(1, f"226 Transfer complete.{eol}".encode())
                continue
            cmd = rnd.choice(
                [*good, "ACCT", "DELE", "CWD", "CDUP", "XYZZY", "RMD", "MDTM", "OPTS", "STAT"]
            )
            arg = rnd.choice(paths)
            if cmd in ("CDUP", "PWD", "XPWD", "SYST", "NOOP", "FEAT", "QUIT"):
                arg = ""
            text = rnd.choice([cmd, cmd, cmd.lower()]) + (" " + arg if arg else "") + eol
            if rnd.random() < 0.03:
                text = rnd.choice(["X", "  ", "\x01\x02\x03", "$$ y"]) + eol
                s.raw(0, text.encode("latin-1"))
                continue
            s.raw(0, text.encode("latin-1"))
            waiting.append(reply(cmd, arg))
            if rnd.random() < 0.8:
                s.raw(1, "".join(waiting).encode("latin-1"))
                waiting = []
        if waiting and rnd.random() < 0.5:
            s.raw(1, "".join(waiting).encode("latin-1"))
        if rnd.random() < 0.1:
            s.tcp.pkt(0, RST | ACK)
        elif rnd.random() < 0.9:
            s.close(rnd.randrange(2))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", nargs="?", default=DEFAULT_OUT)
    ap.add_argument("--random", type=int, metavar="SEED")
    ap.add_argument("--count", type=int, default=300)
    ap.add_argument("--loss", type=float, default=0, help="percent of the packets to leave out")
    args = ap.parse_args()
    cap = Capture()
    if args.random is None:
        cases(cap)
    else:
        random_sessions(cap, args.random, args.count)
    if args.loss:
        rnd = random.Random(args.random)
        cap.records = [r for r in cap.records if rnd.random() * 100 >= args.loss]
    cap.save(args.out)
    print(f"{args.out}: {len(cap.records)} packets")


if __name__ == "__main__":
    main()
