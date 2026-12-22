#!/usr/bin/env python3
"""NTP exchanges for comparing oxiwatch's ntp.log with Zeek's, built byte by byte (stdlib only).

Each scenario uses its own client port, so it is its own connection: client and server modes of
NTP versions 1 to 4, symmetric and broadcast modes, stratum 0 (kiss codes), 1 (reference clock
names) and above (reference addresses), zero and odd timestamps, extreme poll and precision values,
negative root delays, MACs of 20 and 24 bytes, extension fields, trailing bytes, short datagrams,
control (mode 6) and private (mode 7) messages, a reply seen before its request, IPv6.
Usage: gen_zeek_ntp.py <outdir>                  (writes zeek_ntp.pcap)
       gen_zeek_ntp.py <outdir> --random <seed>  (writes zeek_ntp_random_<seed>.pcap)
"""

from __future__ import annotations

import os
import random
import struct
import sys

from gen_zeek_dns import Pcap, udp

T0 = 1_700_200_000
NTP_EPOCH = 2_208_988_800

C4, S4 = "10.2.0.5", "192.0.2.123"
C6, S6 = "2001:db8:2::5", "2001:db8:2::123"


def ts(unix: float) -> bytes:
    """An NTP timestamp for a Unix time (0 gives the all-zero timestamp)."""
    if unix == 0:
        return b"\x00" * 8
    whole = int(unix) + NTP_EPOCH
    frac = int((unix - int(unix)) * (1 << 32))
    return struct.pack(">II", whole & 0xFFFFFFFF, frac & 0xFFFFFFFF)


def std(
    mode: int,
    version: int = 4,
    leap: int = 0,
    stratum: int = 2,
    poll: int = 6,
    precision: int = -20,
    delay: tuple[int, int] = (0, 0x0400),
    disp: tuple[int, int] = (0, 0x0800),
    ref: bytes = b"\xc0\x00\x02\x01",
    ref_t: float = 0.0,
    org: float = 0.0,
    rec: float = 0.0,
    xmt: float = 0.0,
    tail: bytes = b"",
) -> bytes:
    first = (leap << 6) | (version << 3) | mode
    return (
        struct.pack(">BBbb", first, stratum, poll, precision)
        + struct.pack(">hH", *delay)
        + struct.pack(">hH", *disp)
        + ref
        + ts(ref_t)
        + ts(org)
        + ts(rec)
        + ts(xmt)
        + tail
    )


def ext(field_type: int, value: bytes = b"", sig: bytes = b"", length: int | None = None) -> bytes:
    """An RFC 5906 extension field (padded to a multiple of 4 unless `length` is given)."""
    body = struct.pack(">HII", 0, 0, 0) + struct.pack(">I", len(value)) + value
    body += struct.pack(">I", len(sig)) + sig
    total = 4 + len(body)
    if length is None:
        length = (total + 3) // 4 * 4
    out = struct.pack(">HH", field_type, length) + body
    return out + b"\x00" * max(0, length - len(out))


def control(op: int, seq: int, data: bytes = b"", r: bool = False, mac: bytes = b"") -> bytes:
    return (
        struct.pack(">BBHHHHH", (4 << 3) | 6, (0x80 if r else 0) | op, seq, 0, 0, 0, len(data))
        + data
        + mac
    )


def private(req: int, seq: int = 0, data: bytes = b"", version: int = 2) -> bytes:
    return struct.pack(">BBBBHH", (version << 3) | 7, seq, 3, req, 0, len(data)) + data


class Clock:
    def __init__(self) -> None:
        self.t = float(T0)
        self.port = 40000

    def conn(self) -> int:
        """A new client port, a minute after the previous connection."""
        self.t += 70.0
        self.port += 1
        return self.port

    def at(self, dt: float) -> float:
        return self.t + dt


def scenarios(p: Pcap) -> None:
    c = Clock()

    def exchange(
        port: int, req: bytes, rep: bytes | None, cli=C4, srv=S4, sport=123, dt=0.0
    ) -> None:
        p.add(c.at(dt), udp(cli, port, srv, sport, req))
        if rep is not None:
            p.add(c.at(dt + 0.012345), udp(srv, sport, cli, port, rep))

    # An SNTP client (v4, zero timestamps but the transmit time) and its server's reply.
    port = c.conn()
    t = c.at(0)
    exchange(
        port,
        std(3, stratum=0, poll=0, precision=0, delay=(0, 0), disp=(0, 0), ref=b"\0" * 4, xmt=t),
        std(4, stratum=2, poll=3, ref_t=t - 30.5, org=t, rec=t + 0.006, xmt=t + 0.0061),
    )
    # NTPv3, stratum 1 with a reference clock name, leap indicator set.
    port = c.conn()
    t = c.at(0)
    exchange(
        port,
        std(3, version=3, poll=10, ref=b"\0" * 4, xmt=t),
        std(4, version=3, leap=1, stratum=1, ref=b"GPS\0", ref_t=t - 1, org=t, rec=t, xmt=t),
    )
    # Kiss-o'-death (stratum 0, RATE) and an unsynchronised server (leap 3).
    port = c.conn()
    t = c.at(0)
    exchange(
        port,
        std(3, xmt=t),
        std(4, leap=3, stratum=0, ref=b"RATE", org=t),
    )
    # Reference names with odd bytes: all zero, high bytes, a tab.
    for ref in (b"\0\0\0\0", b"\xff\xfe\x80A", b"A\tB\n", b"\\x41"):
        port = c.conn()
        t = c.at(0)
        exchange(port, std(3, xmt=t), std(4, stratum=1, ref=ref, org=t, xmt=t))
    # Poll and precision extremes; negative and large root delay and dispersion.
    for poll, prec, delay, disp in (
        (17, -32, (-1, 0x8000), (0x7FFF, 0xFFFF)),
        (-128, 127, (-32768, 0), (1, 1)),
        (127, -128, (0, 1), (-1, 0xFFFF)),
        (4, -6, (2, 0x4000), (0, 0)),
    ):
        port = c.conn()
        t = c.at(0)
        exchange(
            port,
            std(3, poll=poll, precision=prec, delay=delay, disp=disp, xmt=t),
            std(4, poll=poll, precision=prec, delay=delay, disp=disp, org=t, xmt=t + 0.25),
        )
    # Timestamps at the edges of the NTP era and with every fraction bit.
    port = c.conn()
    t = c.at(0)
    raw = std(4, org=t)
    edge = raw[:16] + struct.pack(">II", 1, 0) + struct.pack(">II", 0, 1)
    edge += struct.pack(">II", 0xFFFFFFFF, 0xFFFFFFFF) + struct.pack(">II", NTP_EPOCH, 0x80000000)
    exchange(port, std(3, xmt=t), edge)
    # MACs: 4-byte key id with a 16-byte (MD5) and a 20-byte (SHA-1) digest, a bare key id.
    for mac in (b"\0\0\0\x07" + b"\x11" * 16, b"\0\0\0\x08" + b"\x22" * 20, b"\0\0\0\x09"):
        port = c.conn()
        t = c.at(0)
        exchange(port, std(3, xmt=t, tail=mac), std(4, org=t, xmt=t, tail=mac))
    # Extension fields: one, two, one with a MAC, one whose length is too small, trailing bytes.
    for tail in (
        ext(0x0102, b"abcd"),
        ext(0x0102, b"abcd") + ext(0x0203, b"", b"sig!"),
        ext(0x0102, b"abcdefgh") + b"\0\0\0\x07" + b"\x33" * 16,
        ext(0x0102, b"", length=12) + b"\0" * 16,
        b"\x01" * 12,
        b"\x02" * 25,
        b"\x03" * 28,
        b"\x04" * 40,
    ):
        port = c.conn()
        t = c.at(0)
        exchange(port, std(3, xmt=t, tail=tail), std(4, org=t, xmt=t))
    # Versions 1, 2, 5, 7 and 0.
    for version in (1, 2, 5, 7, 0):
        port = c.conn()
        t = c.at(0)
        exchange(port, std(3, version=version, xmt=t), std(4, version=version, org=t, xmt=t))
    # A client polling the same server three times in one connection.
    port = c.conn()
    for i in range(3):
        t = c.at(i * 16.0)
        exchange(port, std(3, xmt=t), std(4, org=t, xmt=t + 0.01), dt=i * 16.0)
    # Symmetric active/passive between two servers on port 123.
    c.conn()
    t = c.at(0)
    p.add(t, udp("10.2.0.7", 123, S4, 123, std(1, stratum=3, xmt=t)))
    p.add(t + 0.01, udp(S4, 123, "10.2.0.7", 123, std(2, stratum=2, org=t, xmt=t)))
    # A client on port 123 (as ntpd does), and a server reply on 123 seen before any request.
    c.conn()
    t = c.at(0)
    p.add(t, udp("10.2.0.8", 123, S4, 123, std(3, xmt=t)))
    p.add(t + 0.01, udp(S4, 123, "10.2.0.8", 123, std(4, org=t, xmt=t)))
    port = c.conn()
    t = c.at(0)
    p.add(t, udp(S4, 123, C4, port, std(4, org=t, xmt=t)))
    # Zeek's NTP analyzer turns a connection around for a server message from the originator or
    # a client message from the responder (both on port 123 here, so port rules do not): a reply
    # first, then the request; a control message kept and written again after the turn.
    c.conn()
    t = c.at(0)
    p.add(t, udp("10.2.0.9", 123, S4, 123, std(4, org=t, xmt=t)))
    p.add(t + 0.5, udp(S4, 123, "10.2.0.9", 123, std(3, xmt=t + 0.5)))
    p.add(t + 1.0, udp("10.2.0.9", 123, S4, 123, std(4, org=t, xmt=t + 1)))
    p.add(t + 1.5, udp(S4, 123, "10.2.0.9", 123, std(3, xmt=t + 1.5)))
    port = c.conn()
    t = c.at(0)
    p.add(t, udp(C4, port, S4, 123, control(2, 5)))
    p.add(t + 0.5, udp(S4, 123, C4, port, std(3, xmt=t)))
    p.add(t + 1.0, udp(C4, port, S4, 123, std(4, org=t, xmt=t)))
    # Broadcast and multicast servers (mode 5).
    c.conn()
    t = c.at(0)
    p.add(t, udp(S4, 123, "255.255.255.255", 123, std(5, xmt=t)))
    p.add(t + 64, udp(S4, 123, "224.0.1.1", 123, std(5, poll=6, xmt=t + 64)))
    # A short datagram (no row), an empty one, mode 0 (reserved), mode 6 and mode 7 only.
    port = c.conn()
    exchange(port, std(3)[:20], None)
    port = c.conn()
    exchange(port, b"", None)
    port = c.conn()
    t = c.at(0)
    exchange(port, std(0, xmt=t), std(0, xmt=t))
    port = c.conn()
    exchange(port, control(2, 1), control(2, 1, b"version=4", r=True))
    port = c.conn()
    exchange(port, private(42), private(42, data=b"\0" * 8))
    # A standard exchange followed by control and private messages and a mode 0 message in the
    # same connection (Zeek writes its last ntp row again for each of them).
    port = c.conn()
    t = c.at(0)
    exchange(port, std(3, xmt=t), std(4, org=t, xmt=t))
    exchange(port, control(1, 7), control(1, 7, b"", r=True), dt=1.0)
    exchange(port, private(20), None, dt=2.0)
    exchange(port, std(0)[:48], None, dt=3.0)
    exchange(port, std(3, xmt=t + 4), None, dt=4.0)
    # A control message with a 12-byte MAC.
    port = c.conn()
    exchange(port, control(3, 9, b"abcd", mac=b"\0\0\0\x01" + b"\x44" * 8), None)
    # NTP on another port is not analysed; IPv6.
    port = c.conn()
    t = c.at(0)
    exchange(port, std(3, xmt=t), std(4, org=t, xmt=t), sport=1123)
    port = c.conn()
    t = c.at(0)
    exchange(
        port,
        std(3, xmt=t),
        std(4, stratum=3, ref=b"\x20\x01\x0d\xb8", org=t, xmt=t),
        cli=C6,
        srv=S6,
    )


def random_scenarios(p: Pcap, seed: int) -> None:
    """Random datagrams to and from port 123, mostly well-formed NTP with random fields."""
    rnd = random.Random(seed)
    c = Clock()
    for _ in range(600):
        port = c.conn()
        for i in range(rnd.randint(1, 3)):
            mode = rnd.choice([1, 2, 3, 4, 5, 3, 4, 0, 6, 7])
            if mode == 6:
                msg = control(
                    rnd.randrange(32), rnd.randrange(65536), rnd.randbytes(rnd.randrange(9))
                )
            elif mode == 7:
                msg = private(rnd.randrange(256), data=rnd.randbytes(rnd.randrange(9)))
            else:
                msg = bytes([rnd.randrange(256) & 0xF8 | mode]) + rnd.randbytes(47)
                if rnd.random() < 0.3:
                    msg = msg[:4] + b"\0" * 44
                if rnd.random() < 0.3:
                    msg += rnd.choice(
                        [
                            rnd.randbytes(rnd.randrange(60)),
                            ext(rnd.randrange(65536), rnd.randbytes(rnd.randrange(12))),
                            b"\0\0\0\x01" + rnd.randbytes(rnd.choice([16, 20])),
                        ]
                    )
            if rnd.random() < 0.05:
                msg = msg[: rnd.randrange(len(msg) + 1)]
            from_client = i == 0 or rnd.random() < 0.5
            src, dst = (C4, S4) if from_client else (S4, C4)
            sp, dp = (port, 123) if from_client else (123, port)
            p.add(c.at(i * 0.5), udp(src, sp, dst, dp, msg))


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    p = Pcap()
    if len(sys.argv) > 3 and sys.argv[2] == "--random":
        seed = int(sys.argv[3])
        random_scenarios(p, seed)
        p.write(os.path.join(out, f"zeek_ntp_random_{seed}.pcap"))
        return 0
    scenarios(p)
    p.write(os.path.join(out, "zeek_ntp.pcap"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
