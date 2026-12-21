"""Check UDP Decode As when registered dissectors compete in both directions."""

import itertools
import os
import struct
import subprocess
from pathlib import Path

import tshark_table
from ntp import packet

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def capture(sources=(67, 1900, 5353, 5355, 60000, 61234), destinations=(67, 5353, 60000, 61000)):
    original = (ROOT / "corpus/loopback/dns_loopback.pcap").read_bytes()
    record = original[24 : 40 + int.from_bytes(original[32:36], "little")]
    # Ethernet, IPv4 without options, UDP. Only vary ports in the first query.
    return original[:24] + b"".join(
        record[:50] + struct.pack(">HH", src, dst) + record[54:]
        for src in sources
        for dst in destinations
    )


def check():
    data = capture()
    env = tshark_table.our_env()
    columns = ["frame.number", "udp.srcport", "udp.dstport", "dns.id", "dns.qry.name"]
    rules = [
        ("60000",),
        ("5353",),
        ("67",),
        ("60000-61000",),
        ("60000:1000",),
        ("60000:1001",),
        ("67", "60000"),
        ("5353-5355", "5355", "60000"),
    ]
    cases = list(itertools.product(rules, ("", "dns", "mdns or llmnr"), ("fields", "json", "ek")))
    for ports, expr, fmt in cases:
        compare(data, env, columns, tuple(f"{port},dns" for port in ports), expr, fmt)

    # Exercise mDNS cache-flush on a nonstandard port, including ordinary
    # DNS and LLMNR registrations at the opposite endpoint.
    answers = bytearray(data[:24])
    for src, cls in itertools.product((53, 5353, 5355, 61000), (0, 1, 3, 255, 0x8001, 0xFFFF)):
        header = struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0)
        rr = b"\x01a\x00" + struct.pack(">HHIH4B", 1, cls, 5, 4, 1, 2, 3, 4)
        answers.extend(packet(False, src, 60000, header + rr))
    mdns = [
        (data, ("60000,mdns",)),
        (data, ("60000:1001,mdns",)),
        (data, ("67,mdns", "60000,dns")),
        (data, ("5353-5355,dns", "5355,mdns")),
        (answers, ("60000,mdns",)),
        (answers, ("60000,dns",)),
    ]
    for sample, ports in mdns:
        for expr, fmt in (("", "fields"), ("mdns", "json"), ("dns", "ek"), ("llmnr", "fields")):
            compare(sample, env, [*columns, "dns.a"], ports, expr, fmt)

    endpoints = (53, 123, 5353, 60000, 61000)
    data = capture(endpoints, endpoints)
    columns.extend(["ntp.flags", "ntp.flags.mode"])
    bindings = [
        ("60000,ntp",),
        ("60000,ntp", "61000,dns"),
        ("61000,dns", "60000,ntp"),
        ("60000-61000,dns", "60000,ntp"),
        ("60000:1001,ntp", "60000,dns"),
        ("53,ntp", "123,dns"),
        ("53,data",),
        ("123,data",),
        ("5353,data",),
        ("60000:1001,data",),
        ("53,data", "123,ntp"),
        ("60000-61000,data", "60000,dns"),
        ("60000,dns", "60000,data"),
    ]
    for ports in bindings:
        for expr, fmt in (
            ("", "fields"),
            ("ntp", "fields"),
            ("dns", "json"),
            ("ntp.flags.mode == 6", "ek"),
        ):
            compare(data, env, columns, ports, expr, fmt)
    count = len(cases) + 4 * (len(bindings) + len(mdns))
    print(f"UDP Decode As: {count} exact cases on {env['OXISHARK_COMPAT']}")


def compare(data, env, columns, ports, expr, fmt):
    args = ["-n", "-r", "-", "-T", fmt]
    for rule in ports:
        args.extend(["-d", f"udp.port=={rule}"])
    args.extend(arg for name in columns for arg in ("-e", name))
    if expr:
        args.extend(["-Y", expr])
    expected = subprocess.check_output(["tshark", *args], input=data)
    actual = subprocess.check_output([CLI, *args], input=data, env=env)
    if actual != expected:
        raise SystemExit(f"Decode As differs for {fmt}, UDP {ports}, filter {expr!r}")


if __name__ == "__main__":
    check()
