#!/usr/bin/env python3
"""Text fields of HTTP and DHCP with control characters, quotes, backslashes and bytes that are not
UTF-8, in `-T fields`, JSON and EK output and in filters (#1262)."""

import os
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

import tshark_table
from hierarchy import CLI, GLOBAL, ethernet, ip, tcp

HTTP = [
    "http.host",
    "http.request.method",
    "http.request.uri",
    "http.request.full_uri",
    "http.request.version",
    "http.user_agent",
    "http.server",
]
DHCP = [
    "dhcp.server",
    "dhcp.file",
    "dhcp.option.hostname",
    "dhcp.option.domain_name",
    "dhcp.option.vendor_class_id",
    "dhcp.fqdn.name",
]
BYTES = [byte for byte in range(1, 256) if byte not in (10, 13, 32) and not 48 <= byte <= 122]
VALUES = [
    *(bytes([97, byte, 98]) for byte in BYTES),
    *(b"a\\tb", b"a\\\\b", b"\\", b"a\x07\x08\x0bb\\ab", b"\ta\t", b"a\xc3\xa9b", b"a\0b"),
]
# A tab, a bell, a backslash followed by `t`, a quote: as a filter writes them.
WANTED = ("a\\tb", "a\\ab", "a\\x01b", "a\\\\b", "a\\\\tb", 'a\\"b')


def segment(client, back, seq, payload):
    ports, ends = ((80, client), (2, 1)) if back else ((client, 80), (1, 2))
    return ethernet(ip(False, *ends, 6, tcp(*ports, seq, 1, 0x18, payload)))


def datagram(port, payload):
    udp = struct.pack(">HHHH", port, port, 8 + len(payload), 0) + payload
    return ethernet(ip(False, 1, 2, 17, udp))


def dhcp(value):
    names = value.ljust(64, b"\0") + value.ljust(128, b"\0")
    options = [(53, b"\1"), (12, value), (15, value), (60, value), (81, bytes(3) + value)]
    rest = b"".join(bytes([code, len(data)]) + data for code, data in options)
    return b"\1\1\6" + bytes(41) + names + b"\x63\x82\x53\x63" + rest + b"\xff"


def frames():
    for client, value in enumerate(VALUES, 20000):
        request = b"GET /" + value + b" HTTP/1.1" + value + b"\r\nHost: " + value
        request += b"\r\nUser-Agent: " + value + b"\r\n\r\n"
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nServer: " + value + b"\r\n\r\n"
        yield segment(client, False, 1, request)
        yield segment(client, True, 1, response)
        # The same in two segments.
        yield segment(client + 10000, False, 1, request[:9])
        yield segment(client + 10000, False, 10, request[9:])
        yield segment(client + 10000, True, 1, response)
        yield datagram(1900, b"NOTIFY /" + value + b" HTTP/1.1\r\nHost: " + value + b"\r\n\r\n")
        yield datagram(67, dhcp(value))


def runs():
    """What to ask for, by name."""
    every = [arg for field in HTTP + DHCP for arg in ("-e", field)]
    for output in ("fields", "json", "ek"):
        yield output, ["-T", output, *every]
    for field in HTTP + DHCP:
        for text in WANTED:
            for wanted in (f'{field} contains "{text}"', f'{field} == "{text}"'):
                yield wanted, ["-Y", wanted, "-T", "fields", "-e", "frame.number"]
        wanted = f'{field} matches "a\\tb"'
        yield wanted, ["-Y", wanted, "-T", "fields", "-e", "frame.number"]


def main():
    data = GLOBAL + b"".join(
        struct.pack("<IIII", 1000 + i, 0, len(frame), len(frame)) + frame
        for i, frame in enumerate(frames())
    )
    env = tshark_table.our_env() | {"TZ": "UTC"}

    def output(args):
        return [
            subprocess.run(
                [c, "-nr", "-", *args], input=data, stdout=subprocess.PIPE, check=True, env=env
            ).stdout
            for c in ("tshark", CLI)
        ]

    asked = dict(runs())
    differ = found = 0
    with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        for name, (want, got) in zip(asked, pool.map(output, asked.values()), strict=True):
            found += bool(want)
            if want != got:
                differ += 1
                pairs = zip(want.split(b"\n"), got.split(b"\n"), strict=False)
                print(f"   {name}: {next((p for p in pairs if p[0] != p[1]), 'another length')}")
    count = len(asked)
    print(f"Text values: {count - differ} of {count} outputs are the same, {found} not empty")
    if differ or found < count // 2:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
