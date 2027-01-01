"""Check UDP Decode As when registered dissectors compete in both directions."""

import itertools
import os
import struct
import subprocess
from pathlib import Path

import tshark_table
from ah import record as ip_record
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
    count = (
        len(cases)
        + 4 * (len(bindings) + len(mdns))
        + vxlan(env)
        + snmp_or_vxlan(env)
        + switches(env)
        + ntp_switches(env)
        + ssdp_switches(env)
        + dns_heuristic(env)
        + protocol_lists(env)
        + multicast_switches(env, "mdns", 5353)
        + multicast_switches(env, "llmnr", 5355)
    )
    print(f"UDP Decode As: {count} exact cases on {env['OXISHARK_COMPAT']}")


def vxlan(env):
    # Eight VXLAN bytes, a complete inner Ethernet header, experimental EtherType.
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    payload = bytes.fromhex("08000000 00000700 123456789abc 123456789ade 88b5 11112222")
    for src, dst in ((60000, 53), (53, 60000), (60000, 61000), (61000, 60000)):
        for cut in (0, 1, 7, 8, 20, 21, 22, len(payload)):
            data.extend(packet(False, src, dst, payload, cut))
            data.extend(packet(True, src, dst, payload[:cut]))
    rules = [
        ("60000,vxlan",),
        ("60000-61000,vxlan",),
        ("60000,data", "60000,vxlan"),
        ("60000,vxlan", "61000,data"),
    ]
    columns = ["frame.number", "eth.src", "eth.dst", "eth.type", "udp.dstport"]
    for ports in rules:
        for expr, fmt in (
            ("", "fields"),
            ("eth.type == 0x88b5", "fields"),
            ("eth.src == 12:34:56:78:9a:de", "json"),
            ("", "ek"),
        ):
            compare(data, env, columns, ports, expr, fmt)
    return len(rules) * 4


def snmp_or_vxlan(env):
    """Port 4789 with an SNMP port: SNMP only when the datagram looks like it (#1416)."""
    message = bytes.fromhex(
        "302902010104067075626c6963a01c02040491c4c5020100020100300e300c06082b060102010101000500"
    )
    body = message[2:]
    messages = [
        message[:at] + bytes([v]) + message[at + 1 :] for at in range(3) for v in range(256)
    ]
    messages += [message[:size] for size in range(len(message))]
    messages += [message + bytes(3), bytes.fromhex("0800000000002a00") + body, bytes(8) + body]
    # Long forms of the length: its low 32 bits count. Then the indefinite form.
    for length in ("8129", "812a", "82002a", "8400000029", "850000000029", "850100000005", "aa"):
        messages.append(b"\x30" + bytes.fromhex(length) + body)
    # A datagram that ends in its first tag.
    messages += [bytes.fromhex(end) for end in ("3f", "1f", "3f81", "3f90", "1f9081", "5f81")]
    messages += [b"\x30\x80" + body, b"\x30\x80\0\0" + body, b"\x3f\x10" + message[1:]]
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    # Every datagram in a conversation of its own: tshark remembers who spoke SNMP.
    count = 0
    for payload in messages:
        for src, dst in ((4789, 161), (162, 4789), (8161, 4789)):
            for cut in (len(payload), 1, 6) if len(payload) == len(message) else (len(payload),):
                count += 1
                udp = struct.pack("!HHHH", src, dst, 8 + len(payload), 0) + payload
                ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
                ip += struct.pack("!II", 0x0A000000 + count, 0x0B000000 + count)
                frame = bytes.fromhex("0200000000020200000000010800") + ip + udp
                size = len(frame) - len(payload) + cut
                data.extend(struct.pack("<4I", 1, 0, size, len(frame)) + frame[:size])
    columns = ["frame.number", "eth.src", "eth.dst", "eth.type", "udp.dstport"]
    for expr, fmt in (("", "fields"), ("eth.type == 0x6963", "json")):
        compare(data, env, columns, (), expr, fmt)
    return 2


def dns_heuristic(env):
    ports = (53, 5353, 5355, 60000, 61000)
    data = capture(ports, ports)
    disable = ["--disable-heuristic", "dns_udp"]
    enable = ["--enable-heuristic=dns_udp"]
    cases = [
        disable,
        enable,
        disable + enable,
        enable + disable,
        ["--disable-heuristic=dns_udp", "-d", "udp.port==60000,dns"],
        [*disable, "--disable-protocol=mdns"],
        [*disable, "--disable-protocol=llmnr"],
        [*enable, "-d", "udp.port==53,data"],
    ]
    columns = ["frame.number", "udp.srcport", "udp.dstport", "dns.id", "dns.qry.name"]
    for controls in cases:
        for expr, fmt in (("", "fields"), ("dns", "json"), ("not dns", "ek")):
            compare(data, env, columns, (), expr, fmt, controls)
    return 3 * len(cases)


def protocol_lists(env):
    ports = (53, 5353, 5355, 60000, 61000)
    data = capture(ports, ports)
    disable = ["--disable-protocol", "mdns,llmnr"]
    enable = ["--enable-protocol=llmnr,mdns"]
    cases = [
        disable,
        disable + enable,
        enable + disable,
        ["--disable-protocol=llmnr,mdns,mdns"],
        ["--disable-protocol=ssdp,ntp,mdns,vxlan,llmnr"],
        [*disable, "--enable-protocol=mdns"],
        ["--disable-protocol=mdns", *enable],
        ["-d", "udp.port==60000,llmnr", *disable],
    ]
    columns = ["frame.number", "udp.srcport", "udp.dstport", "dns.id", "dns.qry.name"]
    for controls in cases:
        for expr, fmt in (("", "fields"), ("mdns", "json"), ("dns", "ek"), ("llmnr", "fields")):
            compare(data, env, columns, (), expr, fmt, controls)
    return 4 * len(cases)


def multicast_switches(env, protocol, port):
    ports = (53, 5353, 5355, 60000, 61000)
    data = capture(ports, ports)
    disable = ["--disable-protocol", protocol]
    enable = [f"--enable-protocol={protocol}"]
    rules = [
        disable,
        enable,
        disable + enable,
        enable + disable,
        [f"--disable-protocol={protocol}", "-d", f"udp.port==60000,{protocol}"],
        ["-d", f"udp.port==60000,{protocol}", *enable],
        [*disable, "-d", f"udp.port=={port},data"],
        [*disable, "--enable-protocol=ssdp"],
    ]
    columns = ["frame.number", "udp.srcport", "udp.dstport", "dns.id", "dns.qry.name"]
    for controls in rules:
        for expr, fmt in (("", "fields"), ("mdns", "json"), ("dns", "ek"), ("llmnr", "fields")):
            compare(data, env, columns, (), expr, fmt, controls)
    return 4 * len(rules)


def ssdp_switches(env):
    data = bytearray(capture()[:24])
    for v6 in (False, True):
        for src, dst in (
            (1900, 60000),
            (60000, 1900),
            (60000, 60001),
            (60001, 60000),
            (1900, 5353),
            (5353, 1900),
        ):
            for payload in (
                b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n",
                b"HTTP/1.1 200 OK\r\n\r\n",
            ):
                data.extend(packet(v6, src, dst, payload))
    disable = ["--disable-protocol", "ssdp"]
    enable = ["--enable-protocol=ssdp"]
    rules = [
        disable,
        enable,
        disable + enable,
        enable + disable,
        ["--disable-protocol=ssdp", "-d", "udp.port==60001,ssdp"],
        ["-d", "udp.port==60001,ssdp", *enable],
        [*disable, "-d", "udp.port==1900,data"],
        [*enable, "--disable-protocol=ntp"],
    ]
    columns = ["frame.number", "ssdp", "http.request.method", "http.response.code", "dns.id"]
    for controls in rules:
        for expr, fmt in (("", "fields"), ("ssdp", "json"), ("not ssdp", "ek"), ("mdns", "fields")):
            compare(data, env, columns, (), expr, fmt, controls)
    return 4 * len(rules)


def ntp_switches(env):
    payload = bytes([0x23]) + bytes(47)
    data = bytearray(capture((123, 60001), (60000,)))
    for src, dst in (
        (123, 60000),
        (60000, 123),
        (123, 53),
        (123, 5353),
        (5355, 123),
        (123, 123),
        (123, 60001),
        (60000, 60001),
        (60001, 53),
        (5353, 60001),
    ):
        for v6 in (False, True):
            for cut in (1, 11, 48):
                data.extend(packet(v6, src, dst, payload, cut))
    for v6 in (False, True):
        for src, dst in ((42000, 123), (123, 42001), (53, 123), (123, 80)):
            header = struct.pack(">HHIIHHHH", src, dst, 1, 0, 0x5018, 4096, 0, 0)
            data.extend(ip_record(v6, 6, header + payload, len(header + payload)))
    disable = ["--disable-protocol", "ntp"]
    enable = ["--enable-protocol=ntp"]
    rules = [
        disable,
        enable,
        disable + enable,
        enable + disable,
        disable + disable,
        ["--disable-protocol=ntp", "-d", "udp.port==60001,ntp"],
        ["-d", "udp.port==53,ntp", *disable],
        [*disable, "-d", "udp.port==123,dns"],
        ["--enable-protocol=vxlan", *disable],
        [*enable, "--disable-protocol=vxlan"],
    ]
    columns = ["frame.number", "ntp.flags", "ntp.stratum", "dns.id", "udp.dstport"]
    for controls in rules:
        for expr, fmt in (("", "fields"), ("ntp", "json"), ("not ntp", "ek"), ("dns", "fields")):
            compare(data, env, columns, (), expr, fmt, controls)
    return 4 * len(rules)


def switches(env):
    data = bytearray(capture()[:24])
    payload = bytes.fromhex("08000000 00000700 123456789abc 123456789ade 88b5 11112222")
    for src, dst in (
        (4789, 60000),
        (60000, 4789),
        (4789, 53),
        (4789, 5353),
        (5355, 4789),
        (4789, 4789),
        (8472, 60001),
        (60000, 60001),
        (60001, 53),
        (5353, 60001),
    ):
        for cut in (7, 21, len(payload)):
            data.extend(packet(False, src, dst, payload, cut))
            data.extend(packet(True, src, dst, payload, cut))
    data.extend(capture((4789, 60001), (60000,))[24:])
    disable = ["--disable-protocol", "vxlan"]
    enable = ["--enable-protocol=vxlan"]
    rules = [
        disable,
        enable,
        disable + enable,
        enable + disable,
        disable + disable,
        ["--disable-protocol=vxlan", "-d", "udp.port==60001,vxlan"],
        ["-d", "udp.port==53,vxlan", *disable],
        [*disable, "-d", "udp.port==4789,dns"],
    ]
    columns = ["frame.number", "eth.src", "eth.type", "dns.id", "udp.dstport"]
    for controls in rules:
        for expr, fmt in (
            ("", "fields"),
            ("eth.type == 0x88b5", "fields"),
            ("dns", "json"),
            ("not ntp", "ek"),
        ):
            compare(data, env, columns, (), expr, fmt, controls)
    return 4 * len(rules)


def compare(data, env, columns, ports, expr, fmt, controls=()):
    args = ["-n", "-r", "-", "-T", fmt, *controls]
    for rule in ports:
        args.extend(["-d", f"udp.port=={rule}"])
    args.extend(arg for name in columns for arg in ("-e", name))
    if expr:
        args.extend(["-Y", expr])
    expected = subprocess.check_output(["tshark", *args], input=data)
    actual = subprocess.check_output([CLI, *args], input=data, env=env)
    if actual != expected:
        raise SystemExit(f"Decode As differs for {fmt}, UDP {ports}, {controls}, filter {expr!r}")


if __name__ == "__main__":
    check()
