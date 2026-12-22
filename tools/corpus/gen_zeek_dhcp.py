#!/usr/bin/env python3
"""DHCP conversations for comparing oxiwatch's dhcp.log with Zeek's, built byte by byte (stdlib
only).

Each scenario uses its own transaction id (Zeek's dhcp.log has one row per transaction): the
four-message exchange with broadcast and with unicast replies, renewals, INFORM, NAK and DECLINE
with messages, RELEASE, client identifiers of other hardware types, client FQDN, relay agents,
two servers offering, hardware addresses of other lengths, odd host names, options that run past
the end, messages without a type, unknown types, proxyDHCP on port 4011, DHCP on other ports,
BOOTP, and a transaction id reused after its row was written.
Usage: gen_zeek_dhcp.py <outdir>                  (writes zeek_dhcp.pcap)
       gen_zeek_dhcp.py <outdir> --random <seed>  (writes zeek_dhcp_random_<seed>.pcap)
"""

from __future__ import annotations

import ipaddress
import os
import random
import struct
import sys

from gen_zeek_dns import Pcap, udp

T0 = 1_700_300_000
COOKIE = b"\x63\x82\x53\x63"
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = range(1, 9)
SRV, SRV2, RELAY = "10.3.0.1", "10.3.0.2", "10.3.1.1"
ANY, BCAST = "0.0.0.0", "255.255.255.255"


def ip(a: str) -> bytes:
    return ipaddress.ip_address(a).packed


def opt(code: int, value: bytes) -> bytes:
    return bytes([code, len(value)]) + value


def mtype(t: int) -> bytes:
    return opt(53, bytes([t]))


def bootp(
    op: int,
    xid: int,
    mac: bytes,
    options: bytes,
    ciaddr: str = ANY,
    yiaddr: str = ANY,
    siaddr: str = ANY,
    giaddr: str = ANY,
    htype: int = 1,
    hlen: int | None = None,
    flags: int = 0,
    secs: int = 0,
    sname: bytes = b"",
    file: bytes = b"",
    cookie: bytes = COOKIE,
    end: bool = True,
) -> bytes:
    if hlen is None:
        hlen = len(mac)
    msg = struct.pack(">BBBBIHH", op, htype, hlen, 0, xid, secs, flags)
    msg += ip(ciaddr) + ip(yiaddr) + ip(siaddr) + ip(giaddr)
    msg += mac.ljust(16, b"\0")[:16] + sname.ljust(64, b"\0")[:64] + file.ljust(128, b"\0")[:128]
    return msg + cookie + options + (b"\xff" if end else b"")


def mac(n: int) -> bytes:
    return bytes([0x02, 0x00, 0x5E, 0x10, 0x00, n & 0xFF])


def client_id(m: bytes, hwtype: int = 1) -> bytes:
    return opt(61, bytes([hwtype]) + m)


def lease_opts(server: str, lease: int = 3600, domain: bytes = b"example.lan") -> bytes:
    return (
        opt(54, ip(server))
        + opt(51, struct.pack(">I", lease))
        + opt(1, ip("255.255.255.0"))
        + opt(3, ip(server))
        + opt(6, ip(server) + ip("192.0.2.53"))
        + (opt(15, domain) if domain is not None else b"")
    )


class Clock:
    def __init__(self) -> None:
        self.t = float(T0)
        self.xid = 0x1000

    def next(self) -> tuple[float, int]:
        """A new transaction two minutes after the previous one (so connections have ended)."""
        self.t += 120.0
        self.xid += 0x111
        return self.t, self.xid


def scenarios(p: Pcap) -> None:
    c = Clock()

    def send(t, src, sport, dst, dport, msg):
        p.add(t, udp(src, sport, dst, dport, msg))

    def dora(t, xid, m, addr, server=SRV, cl=b"", unicast=False, req=b"", domain=b"example.lan"):
        send(t, ANY, 68, BCAST, 67, bootp(1, xid, m, mtype(DISCOVER) + cl + req))
        to = addr if unicast else BCAST
        send(
            t + 0.5,
            server,
            67,
            to,
            68,
            bootp(2, xid, m, mtype(OFFER) + lease_opts(server, domain=domain), yiaddr=addr),
        )
        send(
            t + 1.0,
            ANY,
            68,
            BCAST,
            67,
            bootp(1, xid, m, mtype(REQUEST) + cl + opt(50, ip(addr)) + opt(54, ip(server)) + req),
        )
        send(
            t + 1.5,
            server,
            67,
            to,
            68,
            bootp(2, xid, m, mtype(ACK) + lease_opts(server, domain=domain), yiaddr=addr),
        )

    # The classic exchange, all broadcast, with a client identifier and a host name.
    t, xid = c.next()
    m = mac(1)
    dora(t, xid, m, "10.3.0.101", cl=client_id(m) + opt(12, b"laptop-1") + opt(55, b"\x01\x03\x06"))
    # Replies sent to the new address (unicast), no client identifier.
    t, xid = c.next()
    dora(t, xid, mac(2), "10.3.0.102", unicast=True, req=opt(12, b"phone"))
    # A renewal: the client unicasts to the server from its address.
    t, xid = c.next()
    m = mac(3)
    send(t, "10.3.0.103", 68, SRV, 67, bootp(1, xid, m, mtype(REQUEST), ciaddr="10.3.0.103"))
    send(
        t + 0.01,
        SRV,
        67,
        "10.3.0.103",
        68,
        bootp(
            2, xid, m, mtype(ACK) + lease_opts(SRV, 7200), ciaddr="10.3.0.103", yiaddr="10.3.0.103"
        ),
    )
    # INFORM and its ACK (no address handed out).
    t, xid = c.next()
    m = mac(4)
    send(
        t,
        "10.3.0.104",
        68,
        BCAST,
        67,
        bootp(1, xid, m, mtype(INFORM) + opt(12, b"printer"), ciaddr="10.3.0.104"),
    )
    send(
        t + 0.01,
        SRV,
        67,
        "10.3.0.104",
        68,
        bootp(2, xid, m, mtype(ACK) + opt(54, ip(SRV)) + opt(15, b"corp.example")),
    )
    # A request refused with a NAK and a server message.
    t, xid = c.next()
    m = mac(5)
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, m, mtype(REQUEST) + opt(50, ip("10.9.9.9"))))
    send(
        t + 0.01,
        SRV,
        67,
        BCAST,
        68,
        bootp(2, xid, m, mtype(NAK) + opt(54, ip(SRV)) + opt(56, b"wrong network")),
    )
    # A DECLINE with a client message, and a RELEASE.
    t, xid = c.next()
    m = mac(6)
    send(
        t,
        ANY,
        68,
        BCAST,
        67,
        bootp(1, xid, m, mtype(DECLINE) + opt(50, ip("10.3.0.106")) + opt(56, b"address in use")),
    )
    t, xid = c.next()
    send(
        t,
        "10.3.0.107",
        68,
        SRV,
        67,
        bootp(1, xid, mac(7), mtype(RELEASE) + opt(54, ip(SRV)), ciaddr="10.3.0.107"),
    )
    # Client identifiers that are not Ethernet addresses (a DUID, a name), and an empty one.
    for cl in (
        client_id(b"\x00\x01\x00\x01\x2a\x2b\x2c\x2d" + mac(8), hwtype=255),
        opt(61, b"\x00myhost"),
        opt(61, b""),
        opt(61, b"\x01\x02\x00"),
    ):
        t, xid = c.next()
        dora(t, xid, mac(8), "10.3.0.108", cl=cl)
    # Client FQDN (option 81) with the name in DNS wire format and in ASCII.
    for fqdn in (
        b"\x05\x00\x00" + b"\x04host\x07example\x03com\x00",
        b"\x01\x00\x00host.example.com",
    ):
        t, xid = c.next()
        dora(t, xid, mac(9), "10.3.0.109", cl=opt(81, fqdn))
    # Through a relay agent (giaddr set, server to relay on port 67).
    t, xid = c.next()
    m = mac(10)
    relay = opt(82, b"\x01\x04abcd\x02\x02xy")
    send(t, RELAY, 67, SRV, 67, bootp(1, xid, m, mtype(DISCOVER) + relay, giaddr=RELAY))
    send(
        t + 0.2,
        SRV,
        67,
        RELAY,
        67,
        bootp(2, xid, m, mtype(OFFER) + lease_opts(SRV), yiaddr="10.3.2.10", giaddr=RELAY),
    )
    # Two servers offer; the client takes the second one.
    t, xid = c.next()
    m = mac(11)
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, m, mtype(DISCOVER)))
    send(
        t + 0.1,
        SRV,
        67,
        BCAST,
        68,
        bootp(2, xid, m, mtype(OFFER) + lease_opts(SRV, domain=b"one.lan"), yiaddr="10.3.0.111"),
    )
    send(
        t + 0.2,
        SRV2,
        67,
        BCAST,
        68,
        bootp(2, xid, m, mtype(OFFER) + lease_opts(SRV2, domain=b"two.lan"), yiaddr="10.3.0.211"),
    )
    send(t + 0.3, ANY, 68, BCAST, 67, bootp(1, xid, m, mtype(REQUEST) + opt(54, ip(SRV2))))
    send(
        t + 0.4,
        SRV2,
        67,
        BCAST,
        68,
        bootp(2, xid, m, mtype(ACK) + lease_opts(SRV2, domain=b"two.lan"), yiaddr="10.3.0.211"),
    )
    # Hardware addresses of other lengths and types, and none.
    for htype, hw in ((32, bytes(range(16))), (6, b"\xaa\xbb"), (1, b""), (1, mac(12) + b"\x99")):
        t, xid = c.next()
        send(t, ANY, 68, BCAST, 67, bootp(1, xid, hw, mtype(DISCOVER), htype=htype))
        send(
            t + 0.1,
            SRV,
            67,
            BCAST,
            68,
            bootp(2, xid, hw, mtype(OFFER) + lease_opts(SRV), yiaddr="10.3.0.112", htype=htype),
        )
    # A length byte above 16.
    t, xid = c.next()
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(13), mtype(DISCOVER), hlen=40))
    # Host names and domains with odd bytes; empty ones.
    for name in (b"caf\xc3\xa9", b"bad\xff", b"tab\there", b"", b"-", b"with,comma", b"nul\x00end"):
        t, xid = c.next()
        dora(t, xid, mac(14), "10.3.0.114", req=opt(12, name), domain=name)
    # Options that run past the end, a missing end option, padding, a zero-length lease.
    t, xid = c.next()
    send(
        t, ANY, 68, BCAST, 67, bootp(1, xid, mac(15), mtype(DISCOVER) + b"\x0c\x20short", end=False)
    )
    t, xid = c.next()
    send(
        t,
        ANY,
        68,
        BCAST,
        67,
        bootp(1, xid, mac(15), b"\x00\x00" + mtype(DISCOVER) + b"\x00", end=False),
    )
    t, xid = c.next()
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(15), mtype(DISCOVER) + opt(51, b"\x00\x00")))
    t, xid = c.next()
    send(
        t,
        SRV,
        67,
        BCAST,
        68,
        bootp(2, xid, mac(15), mtype(OFFER) + opt(51, b"\xff\xff\xff\xff"), yiaddr="10.3.0.115"),
    )
    t, xid = c.next()
    send(
        t,
        SRV,
        67,
        BCAST,
        68,
        bootp(2, xid, mac(15), mtype(OFFER) + opt(50, b"\x0a\x03"), yiaddr="10.3.0.115"),
    )
    # Data after the end option; an option 53 that is too long.
    t, xid = c.next()
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(15), mtype(DISCOVER) + b"\xffjunk", end=False))
    t, xid = c.next()
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(15), opt(53, b"\x01\x02")))
    # No message type (BOOTP), unknown types, no cookie.
    t, xid = c.next()
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(16), opt(12, b"bootp-client")))
    send(t + 0.1, SRV, 67, BCAST, 68, bootp(2, xid, mac(16), b"", yiaddr="10.3.0.116"))
    for ty in (19, 99, 0):
        t, xid = c.next()
        send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(17), mtype(ty)))
    t, xid = c.next()
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(18), mtype(DISCOVER), cookie=b"\0\0\0\0"))
    t, xid = c.next()
    send(t, ANY, 68, BCAST, 67, bootp(1, xid, mac(18), mtype(DISCOVER))[:200])
    # proxyDHCP on port 4011, DHCP between other ports (found by the cookie), other UDP on 67.
    t, xid = c.next()
    send(
        t, "10.3.0.120", 68, SRV, 4011, bootp(1, xid, mac(20), mtype(REQUEST), ciaddr="10.3.0.120")
    )
    send(
        t + 0.1,
        SRV,
        4011,
        "10.3.0.120",
        68,
        bootp(2, xid, mac(20), mtype(ACK) + opt(54, ip(SRV)), ciaddr="10.3.0.120"),
    )
    t, xid = c.next()
    send(
        t, "10.3.0.121", 5000, SRV, 6000, bootp(1, xid, mac(21), mtype(INFORM), ciaddr="10.3.0.121")
    )
    t, xid = c.next()
    send(t, "10.3.0.122", 1234, SRV, 67, b"not dhcp at all")
    # Server ports both 67, both 68; the client using port 67.
    t, xid = c.next()
    send(t, "10.3.0.123", 68, "10.3.0.124", 68, bootp(1, xid, mac(23), mtype(INFORM)))
    # A transaction id used again: soon after (one row), 8 s later, 40 s later (new rows), and a
    # transaction that keeps going for 40 s.
    t, xid = c.next()
    m = mac(24)
    for dt in (0, 3, 8, 50):
        send(t + dt, ANY, 68, BCAST, 67, bootp(1, xid, m, mtype(DISCOVER)))
    t, xid = c.next()
    for dt in range(0, 44, 4):
        send(t + dt, ANY, 68, BCAST, 67, bootp(1, xid, m, mtype(DISCOVER)))
    # More than 10 connections and more than 50 messages in one transaction.
    t, xid = c.next()
    for i in range(12):
        send(t + i * 0.1, f"10.3.5.{i + 1}", 68, SRV, 67, bootp(1, xid, m, mtype(INFORM)))
    t, xid = c.next()
    for i in range(55):
        send(t + i * 0.05, ANY, 68, BCAST, 67, bootp(1, xid, m, mtype(DISCOVER)))
    # Two relayed messages with option 82 on one connection (Zeek's sub-option sum carries over).
    t, xid = c.next()
    for i, sub in enumerate((b"\x01\x04abcd", b"\x01\x02ab\x02\x01z", b"\x01\x03abc")):
        send(
            t + i,
            RELAY,
            67,
            SRV,
            67,
            bootp(1, xid + i, mac(26), mtype(DISCOVER) + opt(82, sub), giaddr=RELAY),
        )
    # A violation on a connection stops its analysis: a message without a type, then a good one.
    t, xid = c.next()
    send(t, "10.3.0.127", 68, SRV, 67, bootp(1, xid, mac(27), opt(12, b"x")))
    send(t + 1, "10.3.0.127", 68, SRV, 67, bootp(1, xid + 1, mac(27), mtype(INFORM)))
    # A message too short for the fixed header, or with a wrong cookie, stops the analyzer
    # without a match of Zeek's cookie signature; the next good message matches it, the analyzer
    # is attached again and the buffered messages are replayed to it (the bad one stops it again
    # after the good one is logged).
    for bad in (
        bootp(1, xid, mac(29), mtype(DISCOVER))[:212],
        bootp(1, xid, mac(29), mtype(DISCOVER), cookie=b"\0\0\0\0"),
    ):
        t, xid = c.next()
        send(t, "10.3.0.129", 68, SRV, 67, bad)
        for i in (1, 2):
            send(t + i, "10.3.0.129", 68, SRV, 67, bootp(1, xid + i, mac(29), mtype(INFORM)))
    # The same after a good message: the signature has matched already, nothing is replayed.
    t, xid = c.next()
    send(t, "10.3.0.130", 68, SRV, 67, bootp(1, xid, mac(30), mtype(INFORM)))
    send(t + 1, "10.3.0.130", 68, SRV, 67, bootp(1, xid + 1, mac(30), mtype(INFORM))[:200])
    send(t + 2, "10.3.0.130", 68, SRV, 67, bootp(1, xid + 2, mac(30), mtype(INFORM)))
    # Overlapping transactions at irregular times among other traffic, for the timing of Zeek's
    # table expiry (transactions are looked at every 10 s, from the packet that moved the clock).
    t, xid = c.next()
    rnd = random.Random(7)
    for i in range(90):
        send(t + i * 0.73, "10.3.9.1", 9999, "10.3.9.2", 9999, b"tick")
    for k in range(16):
        start = t + rnd.uniform(0, 30)
        for _ in range(rnd.randint(1, 5)):
            dt = rnd.choice([0, rnd.uniform(0, 4), rnd.uniform(4, 12), rnd.uniform(9, 40)])
            send(start + dt, ANY, 68, BCAST, 67, bootp(1, xid + k, mac(28), mtype(REQUEST)))
    # A server option list with every address option Zeek decodes; secs and flags set.
    t, xid = c.next()
    send(
        t,
        SRV,
        67,
        BCAST,
        68,
        bootp(
            2,
            xid,
            mac(25),
            mtype(OFFER)
            + lease_opts(SRV)
            + opt(2, b"\xff\xff\xf1\xf0")
            + opt(4, ip(SRV))
            + opt(42, ip(SRV) + ip(SRV2))
            + opt(44, ip(SRV))
            + opt(58, b"\0\0\x07\x08")
            + opt(59, b"\0\0\x0c\x4e")
            + opt(43, b"\x01\x02ab")
            + opt(60, b"MSFT 5.0"),
            yiaddr="10.3.0.125",
            secs=7,
            flags=0x8000,
            sname=b"bootsrv",
            file=b"pxelinux.0",
        ),
    )


def random_scenarios(p: Pcap, seed: int) -> None:
    """Random DHCP transactions: random message types, options, directions and some damage."""
    rnd = random.Random(seed)
    c = Clock()
    codes = [1, 3, 6, 12, 15, 50, 51, 53, 54, 56, 61, 81, 0, 255]
    for _ in range(400):
        t, xid = c.next()
        m = mac(rnd.randrange(256))
        for i in range(rnd.randint(1, 5)):
            options = b""
            for _ in range(rnd.randint(0, 6)):
                code = rnd.choice(codes)
                if code in (0, 255):
                    options += bytes([code])
                    continue
                size = rnd.choice([0, 1, 2, 4, 4, 6, 8, rnd.randrange(20)])
                value = rnd.randbytes(size)
                if code == 53 and size and rnd.random() < 0.8:
                    value = bytes([rnd.randint(1, 9)]) + value[1:]
                if code == 61 and size and rnd.random() < 0.5:
                    value = b"\x01" + m
                options += opt(code, value)
            client = rnd.random() < 0.5
            op = rnd.choice([1, 2]) if rnd.random() < 0.1 else (1 if client else 2)
            msg = bootp(
                op,
                xid,
                m,
                options,
                ciaddr=rnd.choice([ANY, "10.3.9.9"]),
                yiaddr=rnd.choice([ANY, "10.3.9.10"]),
                end=rnd.random() < 0.8,
            )
            if rnd.random() < 0.05:
                msg = msg[: rnd.randrange(len(msg))]
            if client:
                src, sp, dst, dp = rnd.choice([(ANY, 68, BCAST, 67), ("10.3.9.9", 68, SRV, 67)])
            else:
                src, sp, dst, dp = rnd.choice([(SRV, 67, BCAST, 68), (SRV, 67, "10.3.9.10", 68)])
            send_t = t + i * rnd.choice([0.1, 1.0, 6.0])
            p.add(send_t, udp(src, sp, dst, dp, msg))


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    p = Pcap()
    if len(sys.argv) > 3 and sys.argv[2] == "--random":
        seed = int(sys.argv[3])
        random_scenarios(p, seed)
        p.write(os.path.join(out, f"zeek_dhcp_random_{seed}.pcap"))
        return 0
    scenarios(p)
    p.write(os.path.join(out, "zeek_dhcp.pcap"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
