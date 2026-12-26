"""Check raw frame metadata, filtered layer offsets and exact formatting."""

import json
import os
import struct
import subprocess
from pathlib import Path

import ah
import snoop
import tshark_table
from ntp import packet as udp_packet

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def pcapng(order, named=False, kind=6, options=b"", link=1, sequence=None, second=None):
    def pack(fmt, *args):
        return struct.pack(order + fmt, *args)

    def block(kind, body):
        size = len(body) + 12
        return pack("II", kind, size) + body + pack("I", size)

    cap = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    n = int.from_bytes(cap[32:36], "little")
    first = cap[40 : 40 + n]
    data = block(0x0A0D0D0A, pack("IHHq", 0x1A2B3C4D, 1, 0, -1))
    for d in (6, 9):
        name = pack("HH4s", 2, 4, b"eth0") if named else b""
        data += block(
            1, pack("HHIHHB3x", link if d == 9 else 1, 0, 65535, 9, 1, d) + name + bytes(4)
        )
    for number, record in enumerate(sequence or [kind, kind]):
        frame = second if second is not None and number % 2 and record != 3 else first
        n = len(frame)
        packet = frame + bytes(-n % 4)
        if record == 3:
            data += block(3, pack("I", n) + packet)
            continue
        i = number % 2
        interface = pack("HH", i, 65535) if record == 2 else pack("I", i)
        data += block(record, interface + pack("IIII", 1, 2, n, n) + packet + options)
    return data


def packet_options(env):
    count = 0
    for order in ("<", ">"):
        comment = struct.pack(order + "HH3sx", 1, 3, b"abc")
        queue = struct.pack(order + "HHI", 6, 4, 7)
        drops = struct.pack(order + "HHQ", 4, 8, 100)
        identifier = struct.pack(order + "HHQ", 5, 8, 42)
        layouts = [comment, comment * 2, queue, drops, identifier]
        for direction in range(4):
            flags = struct.pack(order + "HHI", 2, 4, direction)
            layouts.append(comment + drops + flags + identifier + queue)
        for i, layout in enumerate(layouts):
            data = pcapng(order, options=layout + bytes(4)) + pcapng(order)
            compare(env, data, f"EPB options {order} {i}", [])
            count += 1
        # Compare all reception types and directions, each high error bit and
        # their combination. Batch sections to avoid hundreds of CLI startups.
        for mask in [0, *(1 << bit for bit in range(24, 32)), 0xFF000000]:
            data = b"".join(
                pcapng(order, options=struct.pack(order + "HHII", 2, 4, mask | low, 0))
                for low in range(32)
            )
            compare(env, data, f"EPB flags {order} {mask:#x}", [])
            count += 1
    return count


def link_cases(env):
    cap = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    ip = cap[54 : 40 + int.from_bytes(cap[32:36], "little")]
    udp = ip[20:]
    ipv6 = struct.pack(">IHBB", 6 << 28, len(udp), 17, 64) + bytes(31) + b"\1" + udp
    count = 0
    for packet, family, kind, proto, raw in [
        (ip, 2, 0x0800, 0x21, 228),
        (ipv6, 24, 0x86DD, 0x57, 229),
    ]:
        links = {
            101: b"",
            raw: b"",
            0: struct.pack("<I", family),
            108: struct.pack(">I", family),
            9: bytes([255, 3, 0, proto]),
            113: struct.pack(">HHH8sH", 0, 1, 6, bytes(8), kind),
            276: struct.pack(">HHIHBB8s", kind, 0, 1, 1, 0, 6, bytes(8)),
        }
        for link, prefix in links.items():
            frame = prefix + packet
            label = f"link {link} family {family}"
            data = cap[:20] + struct.pack("<I", link) + cap[24:32]
            compare(env, data + struct.pack("<II", len(frame), len(frame)) + frame, label, [])
            compare(env, pcapng("<", link=link, second=frame), label + " pcapng", [])
            count += 2
    return count


def ntp_cases(env):
    count = 0
    for link in (1, 101, 276):
        data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
        for v6 in (False, True):
            for mode in range(8):
                for size in (1, 3, 4, 8, 11, 12, 47, 48, 49, 52, 68, 96):
                    body = bytes([32 + mode]) + bytes(size - 1)
                    src, dst = (123, 42000) if size % 2 else (42000, 123)
                    frame = udp_packet(v6, src, dst, body)[16:]
                    if link == 101:
                        frame = frame[14:]
                    elif link == 276:
                        frame = frame[12:14] + bytes(18) + frame[14:]
                    elif size % 2:
                        frame = frame[:12] + bytes.fromhex("81000001") + frame[12:]
                    data.extend(struct.pack("<4I", 1, 0, len(frame), len(frame)) + frame)
        for args in ([], ["-Y", "ntp.flags.mode == 3"], ["--no-duplicate-keys"]):
            compare(env, data, f"NTP link {link}", args)
            count += 1
    empty = struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    empty += b"".join(
        udp_packet(v6, 60000, port, b"")
        for v6 in (False, True)
        for port in (53, 123, 5353, 1900, 4789, 61000)
    )
    opaque = empty + b"".join(
        udp_packet(v6, 60000, 61000, bytes([0x99]) * size)
        for v6 in (False, True)
        for size in (1, 2, 3, 4, 12, 36, 512)
    )
    compare(env, empty, "empty UDP datagrams", [])
    compare(env, opaque, "UDP data", [])
    compare(env, opaque, "filtered UDP data", ["-Y", "udp.length > 8"])
    return count + 3


def lldp_cuts(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for kind in (0x88CC, 0x8942):
        for tag in (b"", bytes.fromhex("81000004")):
            prefix = bytes.fromhex("0180c200000e020000000001") + tag + struct.pack(">H", kind)
            for body in (
                bytes.fromhex("020704020000000001040405657468060200780000"),
                bytes.fromhex("02030761620403076364060200000000"),
                bytes.fromhex("02030761620403076364060200010000"),
            ):
                padded = [body, body.ljust(60 - len(prefix), b"\x00")]
                if tag:
                    # A single tag with four trailer bytes after the minimum frame (#530).
                    padded.append(body.ljust(64 - len(prefix), b"\x00"))
                for payload in padded:
                    full = prefix + payload
                    for cut in range(len(prefix), len(full) + 1):
                        data.extend(struct.pack("<4I", 1, 0, cut, len(full)) + full[:cut])
    cases = ([], ["-Y", "lldp"], ["-Y", "lldp.time_to_live == 120"], ["--no-duplicate-keys"])
    for args in cases:
        compare(env, data, "LLDP cuts", args)
    return len(cases)


def mpls_cuts(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for kind in (0x8847, 0x8848):
        for tag in (b"", bytes.fromhex("81000004")):
            prefix = bytes(12) + tag + struct.pack(">H", kind)
            for count in (1, 2, 3):
                stack = bytes.fromhex("03039c40") * (count - 1) + bytes.fromhex("fffff103")
                for tail in (b"", bytes.fromhex("ff11223344556677")):
                    full = prefix + stack + tail
                    for cut in range(len(prefix), len(full) + 1):
                        data.extend(struct.pack("<4I", 1, 0, cut, len(full)) + full[:cut])
    cases = ([], ["-Y", "mpls"], ["-Y", "mpls.label == 12345"], ["--no-duplicate-keys"])
    for args in cases:
        compare(env, data, "MPLS cuts", args)
    return len(cases)


def ipsec_cuts(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for spi, seq in ((1, 0), (0x12345678, 0xFFFFFFFF)):
            pair = struct.pack(">II", spi, seq)
            for proto, header in (
                (50, pair),
                (51, bytes([59, 1, 0, 0]) + pair),
                (51, bytes([59, 4, 0, 0]) + pair + bytes(range(12))),
            ):
                for cut in range(len(header) + 1):
                    data.extend(ah.record(v6, proto, header, cut))
    cases = ([], ["-Y", "ah"], ["-Y", "esp"], ["--no-duplicate-keys"])
    for args in cases:
        compare(env, data, "AH and ESP header cuts", args)
    return len(cases)


def vrrp_cuts(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    for v6, version in ((False, 2), (False, 3), (True, 3)):
        for count in (1, 2):
            address = bytes.fromhex("20010db8" + "00" * 11 + "03" if v6 else "c0000203")
            header = (
                struct.pack(">4BHH", version * 16 + 1, 7, 111, count, 1 if version == 2 else 100, 0)
                + address * count
                + bytes(8 if version == 2 else 0)
            )
            for cut in range(len(header) + 1):
                data.extend(ah.record(v6, 112, header, cut))

    cases = (
        [],
        ["-Y", "vrrp"],
        ["-Y", "vrrp.version == 2"],
        ["-Y", "ipv6 && vrrp.version == 3"],
        ["--no-duplicate-keys"],
    )
    for args in cases:
        compare(env, data, "VRRP advertisement cuts", args)
    return len(cases)


def igmp_cuts(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for kind, delay in ((0x11, 0), (0x11, 100), (0x12, 0), (0x16, 0), (0x17, 0)):
        for group in (0, 0xE9010203):
            header = struct.pack(">BBHI", kind, delay, 0x1234, group)
            for cut in range(9):
                data.extend(ah.record(False, 2, header, cut))
    cases = ([], ["-Y", "igmp"], ["-Y", "igmp.version == 2"], ["--no-duplicate-keys"])
    for args in cases:
        compare(env, data, "IGMP membership cuts", args)
    return len(cases)


def dccp_cuts(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for bits, offset in ((4, 3), (5, 4)):
            for coverage, checksum in ((0, 0), (0xAB, 0x1234)):
                header = struct.pack(">HHBBHB", 4567, 9876, offset, coverage, checksum, bits)
                header += bytes(range(4 * offset - len(header)))
                for cut in range(len(header) + 1):
                    data.extend(ah.record(v6, 33, header, cut))
    cases = ([], ["-Y", "dccp"], ["-Y", "dccp.type == 2"], ["--no-duplicate-keys"])
    for args in cases:
        compare(env, data, "DCCP cuts", args)
    return len(cases)


def sctp_cuts(env):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for tag in (0, 0x12345678):
            for kind in (None, 8, 11, 14):
                segment = struct.pack(">HHII", 4567, 9876, tag, 0)
                if kind is not None:
                    segment += bytes([kind, 0, 0, 4])
                for cut in range(len(segment) + 1):
                    data.extend(ah.record(v6, 132, segment, cut))
    cases = ([], ["-Y", "sctp"], ["--no-duplicate-keys"], ["-Y", "frame.cap_len < frame.len"])
    for args in cases:
        compare(env, data, "SCTP cuts", args)
    return len(cases)


def arp_cuts(env):
    original = (ROOT / "corpus/synthetic/arp_icmp.pcap").read_bytes()
    data = bytearray(original[:24])
    for tag in (b"", bytes.fromhex("81000001"), bytes.fromhex("88a8000181000002")):
        prefix = original[40:52] + tag + original[52:54]
        for opcode in (1, 2):
            body = original[54:60] + struct.pack(">H", opcode) + original[62:82]
            for cut in range(len(body) + 1):
                data.extend(struct.pack("<4I", 1, 0, len(prefix) + cut, len(prefix) + len(body)))
                data.extend(prefix + body[:cut])
    cases = ([], ["-Y", "frame.cap_len < frame.len"], ["--no-duplicate-keys"])
    for args in cases:
        compare(env, data, "ARP cuts", args)
    return len(cases)


def udp_cuts(env):
    count = 0
    for link, tag in ((1, b""), (1, bytes.fromhex("81000001")), (101, b"")):
        data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
        for v6 in (False, True):
            for body in (b"", b"ab", bytes(3), bytes(4), bytes(12), bytes(32), b"\x99" * 32):
                udp = struct.pack(">HHHH", 60000, 61000, 8 + len(body), 0) + body
                for cut in range(len(udp) + 1):
                    rec = ah.record(v6, 17, udp, cut)
                    prefix = b"" if link == 101 else rec[16:28] + tag + rec[28:30]
                    base = len(prefix) + (40 if v6 else 20)
                    data.extend(struct.pack("<4I", 1, 0, base + cut, base + len(udp)))
                    data.extend(prefix + rec[30:])
        for args in ([], ["-Y", "frame.cap_len < frame.len"], ["--no-duplicate-keys"]):
            compare(env, data, f"UDP cuts {link} {tag!r}", args)
            count += 1
    return count


def echo_cases(env):
    # Unsupported application layers must still fail.
    unsupported = [
        ah.record(False, 33, bytes(12), 12),
        ah.record(True, 33, bytes(4) + bytes([3]) + bytes(7), 12),
        ah.record(False, 132, bytes(11), 11),
        ah.record(True, 132, bytes(12) + bytes([14, 0, 0, 8]), 16),
        ah.record(False, 132, bytes(12) + bytes([1, 0, 0, 4]), 16),
        ah.record(True, 58, b"\x87" + bytes(23), 5),
        udp_packet(False, 60000, 53, bytes(24), 5),
        ah.record(False, 17, struct.pack(">HHHH", 60000, 61000, 16, 0) + bytes(4), 7),
    ]
    if env["OXISHARK_COMPAT"].startswith(("4.4", "4.6")):
        unsupported.append(udp_packet(False, 60000, 61000, bytes([36]) + bytes(11), 4))
    for rec in unsupported:
        header = struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        result = subprocess.run(
            [CLI, "-nr", "-", "-Tjsonraw", "-j", "frame"],
            check=False,
            env=env,
            input=header + rec,
            capture_output=True,
        )
        if result.returncode != 2 or b"unsupported raw layer layout" not in result.stderr:
            raise SystemExit("expected unsupported cut to fail")
    count = 0
    for link, tag in ((1, b""), (1, bytes.fromhex("81000001")), (101, b"")):
        capture = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
        for v6 in (False, True):
            for kind in (128, 129) if v6 else (8, 0):
                body = bytes([kind, 0, 1, 2, 3, 4, 5, 6]) + bytes(range(32))
                for wire in (*range(1, 9), len(body)):
                    for cut in range(wire + 1):
                        rec = ah.record(v6, 58 if v6 else 1, body[:wire], cut)
                        prefix = b"" if link == 101 else rec[16:28] + tag + rec[28:30]
                        base = len(prefix) + (40 if v6 else 20)
                        capture.extend(struct.pack("<4I", 1, 0, base + cut, base + wire))
                        capture.extend(prefix + rec[30:])
        for args in ([], ["-Y", "frame.cap_len < frame.len"], ["--no-duplicate-keys"]):
            compare(env, capture, f"echo cuts {link} {tag!r}", args)
            count += 1
    return count


def decode_cases(env):
    dns = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    body = dns[82 : 40 + int.from_bytes(dns[32:36], "little")]
    custom = dns[:24] + b"".join(
        udp_packet(v6, src, dst, body)
        for v6 in (False, True)
        for src, dst in ((60000, 60001), (60001, 60000), (5353, 60000), (60000, 53))
    )
    cases = [
        (dns, ["-dudp.port==53,data"]),
        (dns, ["-dudp.port==53,mdns"]),
        (dns, ["-dudp.port==53,ntp"]),
        (custom, ["-dudp.port==60000,dns"]),
        (custom, ["-dudp.port==60000:2,mdns", "-Y", "mdns"]),
        (custom, ["-dudp.port==60000,data", "--no-duplicate-keys"]),
        (custom, ["-dudp.port==60000-60001,mdns", "-dudp.port==60000,dns"]),
    ]
    for data, args in cases:
        compare(env, data, "UDP Decode As", args)
    return len(cases)


def check():
    env = dict(tshark_table.our_env(), TZ="UTC")
    cases = [
        ("corpus/synthetic/dns_basic.pcap", []),
        ("corpus/synthetic/arp_icmp.pcap", []),
        ("corpus/synthetic/dns_basic.pcap", ["-Y", "frame.number == 2"]),
        ("corpus/synthetic/dns_basic.pcap", ["-Y", "frame.number == 0"]),
        ("web/examples/varied.pcap", ["-c", "3"]),
    ]
    for path, options in cases:
        compare(env, (ROOT / path).read_bytes(), path, options)

    sections = pcapng("<") + pcapng(">", named=True)
    for options in ([], ["-Y", "frame.number == 2"], ["--no-duplicate-keys"]):
        compare(env, sections, "mixed sections", options)
    compare(env, pcapng(">", kind=2), "obsolete packet blocks", [])
    records = bytearray(b"snoop\0\0\0" + struct.pack(">II", 2, 4))
    snoop.append_dns(records)
    compare(env, records, "snoop", [])
    compare(env, pcapng(">", sequence=[3, 3, 6]), "untimed first", [])
    mixed = pcapng("<", sequence=[6, 6, 3, 6, 6])
    for expr in [
        "",
        "frame.number != 3",
        "frame.number == 3 || frame.number == 5",
        "frame.number == 4",
    ]:
        compare(env, mixed, "mixed timestamps", ["-Y", expr] if expr else [])
    extra = packet_options(env) + link_cases(env) + echo_cases(env) + udp_cuts(env) + arp_cuts(env)
    extra += igmp_cuts(env)
    extra += vrrp_cuts(env)
    extra += sctp_cuts(env) + dccp_cuts(env) + ipsec_cuts(env) + mpls_cuts(env) + lldp_cuts(env)
    # Link type 101 now works for bare IP. Mislabeled Ethernet must still fail.
    invalid_raw = subprocess.run(
        [CLI, "-n", "-r", "-", "-T", "jsonraw", "-j", "frame"],
        input=pcapng("<", link=101),
        env=env,
        capture_output=True,
        check=False,
    )
    if invalid_raw.returncode != 2 or b"unsupported raw layer layout" not in invalid_raw.stderr:
        raise SystemExit("expected Ethernet mislabeled as raw IP to fail")
    for invalid in (
        pcapng("<", link=127),
        pcapng("<", options=struct.pack("<HH4sI", 3, 4, b"hash", 0)),
        # A drop count of the wrong length (an option that does not fit is refused by the reader).
        pcapng("<", options=struct.pack("<HHI", 4, 4, 0)),
        pcapng("<", options=struct.pack("<HHII", 2, 4, 0x100, 0)),
    ):
        result = subprocess.run(
            [CLI, "-n", "-r", "-", "-T", "jsonraw", "-j", "frame"],
            check=False,
            input=invalid,
            env=env,
            capture_output=True,
        )
        if result.returncode != 2 or b"unsupported jsonraw capture record" not in result.stderr:
            raise SystemExit("expected unsupported pcapng record error")

    # Add service and customer tags to a complete ARP request and DNS query. Adjust both lengths.
    tagged = 0
    for fixture in ("arp_icmp", "dns_basic"):
        original = (ROOT / f"corpus/synthetic/{fixture}.pcap").read_bytes()
        size = int.from_bytes(original[32:36], "little")
        for tags in (
            (0x8100,),
            (0x88A8,),
            (0x9100,),
            (0x88A8, 0x8100),
            (0x8100, 0x8100),
            (0x9100, 0x8100),
            (0x8100, 0x9100, 0x8100),
            (0x88A8, 0x8100, 0x8100),
        ):
            header = b"".join(struct.pack(">HH", tag, 100 + i) for i, tag in enumerate(tags))
            length = size + len(header)
            packet = (
                original[:32]
                + struct.pack("<II", length, length)
                + original[40:52]
                + header
                + original[52 : 40 + size]
            )
            compare(env, packet, f"{fixture} {tags}", [])
            compare(env, packet, f"{fixture} {tags}", ["--no-duplicate-keys"])
            tagged += 2

    # Repeat the first Ethernet/IPv4 DNS query with conflicting registrations
    # and two unregistered ports. No transport checksum validation is requested.
    capture = (ROOT / "corpus/loopback/dns_loopback.pcap").read_bytes()
    record = capture[24 : 40 + int.from_bytes(capture[32:36], "little")]
    ports = (53, 5353, 5355, 55225)
    queries = b"".join(
        record[:50] + struct.pack(">HH", src, dst) + record[54:] for src in ports for dst in ports
    )
    compare(env, capture[:24] + queries, "DNS port pairs", [])
    total = len(cases) + 11 + tagged + extra + ntp_cases(env) + decode_cases(env)
    print(f"jsonraw -j frame: {total} exact cases on {env['OXISHARK_COMPAT']}")


def compare(env, data, path, options):
    args = ["-n", "-r", "-", "-T", "jsonraw", "-j", "frame", *options]
    expected = subprocess.check_output(["tshark", *args], env=env, input=data)
    actual = subprocess.check_output([CLI, *args], env=env, input=data)
    if json.loads(expected) != json.loads(actual) or expected != actual:
        raise SystemExit(f"raw JSON differs for {path} {options} with {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
