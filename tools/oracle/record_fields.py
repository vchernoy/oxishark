"""Compare pcapng record metadata with the CLI reference."""

import struct
import subprocess

import snoop
import tshark_table
from ah import record
from json_output import repeated
from ntp import packet
from raw_json import CLI, ROOT, pcapng


def flag_columns():
    names = [
        "-eframe.packet_flags",
        "-eframe.packet_flags_direction",
        "-eframe.packet_flags_reception_type",
        "-eframe.packet_flags_fcs_length",
        "-eframe.packet_flags_reserved",
        "-eframe.packet_flags_crc_error",
        "-eframe.packet_flags_packet_too_error",
        "-eframe.packet_flags_packet_too_short_error",
        "-eframe.packet_flags_wrong_inter_frame_gap_error",
        "-eframe.packet_flags_unaligned_frame_error",
        "-eframe.packet_flags_start_frame_delimiter_error",
        "-eframe.packet_flags_preamble_error",
        "-eframe.packet_flags_symbol_error",
    ]
    for order in ("<", ">"):

        def flags(value, order=order):
            return struct.pack(order + "HHI", 2, 4, value)

        data = pcapng(order, sequence=[6, 2, 3])
        values = [0, 1, 2, 3, 0xFFFFFFFF, 0x55555555, 0xAAAAAAAA, 0xFFFF, 0xDEADBEEF]
        for value in values:
            data += pcapng(order, sequence=[6, 2], options=flags(value) + bytes(4))
        data += pcapng(order, sequence=[6], options=flags(1) + flags(2) + bytes(4))
        for mode in ("fields", "json", "ek"):
            yield data, ["-T", mode, *names]
        yield data, ["-Tfields", "-Y", "frame.number > 2", *names]
        for expr in (
            "frame.packet_flags",
            "not frame.packet_flags",
            "frame.packet_flags == 0",
            "frame.packet_flags == 0xffffffff",
            "frame.packet_flags_direction == 1",
            "frame.packet_flags_reception_type > 3",
            "frame.packet_flags_fcs_length == 15",
            "frame.packet_flags_reserved == 127",
            "frame.packet_flags_crc_error",
            "frame.packet_flags_crc_error == 0",
            "frame.packet_flags_direction == frame.packet_flags_reception_type",
            "frame.number > 3 and frame.packet_flags_direction == 2",
        ):
            yield data, ["-Tfields", "-Y", expr, "-eframe.number"]
        for field in names[5:]:
            yield data, ["-Tfields", "-Y", field[2:] + " == 1", "-eframe.number", field]


def packet_columns():
    names = ["-eframe.interface_queue", "-eframe.packet_id", "-eframe.drop_count"]
    for order in ("<", ">"):

        def options(value, order=order):
            return struct.pack(
                order + "HHIHHQHHQ", 6, 4, value & 0xFFFFFFFF, 5, 8, value, 4, 8, value
            )

        other = struct.pack(order + "HH4s", 3, 4, b"\x03abc")
        sections = [pcapng(order, sequence=[3, 2, 6])]
        for attrs in (options(0), options(2**64 - 1), options(1) + options(2), other + options(3)):
            sections.append(pcapng(order, sequence=[6, 2], options=attrs + bytes(4)))
        for count, extra in (
            (0, b""),
            (2, b""),
            (65534, b""),
            (65535, b""),
            (2, options(17) + bytes(4)),
        ):
            # Two 32-byte IDBs follow the 28-byte SHB. Packet Block drops at offset 10.
            block = bytearray(pcapng(order, sequence=[2], options=extra))
            struct.pack_into(order + "H", block, 102, count)
            sections.append(block)
        data = b"".join(sections)
        for mode in ("fields", "json", "ek"):
            yield data, ["-T", mode, *names]
        yield data, ["-Tfields", "-Y", "frame.number > 1", *names]
        for expr in (
            "frame.interface_queue == 0",
            "not frame.packet_id",
            "frame.packet_id > 4294967295",
            "frame.drop_count == 2",
            "frame.drop_count == frame.packet_id",
        ):
            yield data, ["-Tfields", "-Y", expr, "-eframe.number", *names]


def packet_statistics():
    for order in ("<", ">"):
        data = pcapng(order, sequence=[6])
        for index, value in enumerate((0, 1, 2, 0xFFFFFFFFFFFFFFFF), 1):
            opts = struct.pack(
                order + "HHIHHIHHQHHQ",
                2,
                4,
                value & 0xFF000003,  # Keep the DNS payload intact with a zero FCS length.
                6,
                4,
                value & 0xFFFFFFFF,
                5,
                8,
                value,
                4,
                8,
                value,
            )
            packet = bytearray(pcapng(order, sequence=[6], options=opts + bytes(4)))
            # After the SHB and two IDBs, advance the EPB timestamp by 1 ms per packet.
            struct.pack_into(order + "I", packet, 92 + 16, 2 + index * 1000)
            data += packet
        for spec in (
            "conv,udp,frame.packet_flags_direction == 1",
            "endpoints,ip,frame.packet_flags_crc_error == 0",
            "io,phs,frame.packet_id > 4294967295",
            "io,stat,0,frame.interface_queue == 0,not frame.packet_flags,frame.drop_count == 2",
        ):
            yield data, ["-q", "-z", spec]
        yield (
            data,
            [
                "-Tfields",
                "-eframe.packet_id",
                "-Y",
                "frame.packet_id == 0",
                "-z",
                "conv,udp,frame.packet_flags",
            ],
        )


def description_cases():
    def capture(order, options):
        # Replace the first IDB name option, retaining timestamp resolution.
        base = pcapng(order, named=True)
        extra = b"".join(
            struct.pack(order + "HH", code, len(text)) + text + bytes(-len(text) % 4)
            for code, text in options
        )
        size = struct.pack(order + "I", 32 + len(extra))
        return base[:32] + size + base[36:52] + extra + base[60:64] + size + base[68:]

    sections = [
        capture("<", [(2, b"wan"), (3, b"test")]),
        capture(">", [(3, "café".encode()), (2, b"wan")]),
        capture("<", [(3, b"first"), (3, b"next")]),
        capture(">", [(2, b""), (3, b"abc")]),
        capture("<", [(3, b"")]),
        capture(">", [(3, b"abc\x00def")]),
    ]
    description = "-eframe.interface_description"
    labels = ["-eframe.interface_name", description, "-eframe"]
    for data in sections:
        yield data, ["-Tfields", *labels]
        yield data, ["-Tjson", description]
    for mode in ("fields", "json", "ek"):
        yield b"".join(sections), ["-T", mode, *labels, "-Y", "frame.interface_id == 0"]


def application_labels(classic):
    cases = []
    # Application protocol labels follow the selected dissector and header bits.
    apps = ["-edns", "-emdns", "-ellmnr", "-entp"]
    names = classic[:24] + b"".join(
        packet(False, 62000, port, struct.pack(">6H", 1234, flags, 0, 0, 0, 0), cut)
        for port in (53, 5353, 5355)
        for flags in (0, 0x8000, 0x2800, 0xFFFF)
        for cut in (0, 2, 4, 8, 12)
    )
    clocks = classic[:24] + b"".join(
        packet(True, 123, 62000, bytes([flags]) + bytes(47), cut)
        for flags in range(64)
        for cut in (0, 1, 48)
    )
    for data in (names, clocks):
        for mode in ("fields", "json", "ek"):
            cases.append((data, ["-T", mode, *apps]))
        cases.append((data, ["-Tfields", "-Y", "udp", *apps]))
    cases.append((names, ["-Tfields", "-d", "udp.port==5355,mdns", *apps]))
    cases.append((names, ["-Tfields", "-d", "udp.port==5353,dns", *apps]))
    return cases


def arp_labels(classic):
    data = bytearray(classic[:24])
    for opcode in (*range(27), 65535):
        for src, dst, target in ((1, 2, 0), (0, 2, 0), (0, 2, 1), (1, 1, 0), (1, 1, 1)):
            raw = (
                bytes(12)
                + struct.pack(">HHHBBH", 0x0806, 1, 0x0800, 6, 4, opcode)
                + bytes.fromhex("000102030405")
                + struct.pack(">I", src)
                + bytes([target]) * 6
                + struct.pack(">I", dst)
            )
            for size in (14, 15, 16, 21, 22, 41, 42) if opcode == 1 else (42,):
                data.extend(struct.pack("<4I", 1, 0, size, len(raw)) + raw[:size])
    cases = [(data, ["-T", mode, "-earp"]) for mode in ("fields", "json", "ek")]
    cases.append((data, ["-Tfields", "-earp", "-Y", "arp"]))
    return cases


def transport_labels(classic):
    frames = bytearray(classic[:24])
    for v6 in (False, True):
        for size in range(21):
            body = struct.pack(">HHIIHHHH", 43100 + size, 80, 1234, 999, 0x5018, 4096, 0, 0)
            frames.extend(record(v6, 6, body, size))
        variants = [
            (0x5002, 0),
            (0x5010, 0),
            (0x5004, 34),
            (0x4010, 22),
            (0x7010, 22),
            (0x5014, 0),
            (0x5000, 9),
        ]
        for i, (flags, ack) in enumerate(variants):
            body = struct.pack(">HHIIHHHH", 43400 + i, 80, 111, ack, flags, 1024, 0, 0)
            frames.extend(record(v6, 6, body, len(body)))
    for data in (bytes(frames), repeated()):
        for mode in ("fields", "json", "ek"):
            yield data, ["-T", mode, "-etcp", "-ehttp"]
        yield data, ["-Tfields", "-Y", "frame.number > 1", "-etcp", "-ehttp"]


def radio_labels():
    labels = ["-eradiotap", "-ewlan"]
    sample = (ROOT / "corpus/synthetic/radiotap.pcap").read_bytes()
    cases = [(sample, ["-T", mode, *labels]) for mode in ("fields", "json", "ek")]
    header = bytes.fromhex("0000080000000000")
    frames = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))

    def add(data):
        frames.extend(struct.pack("<4I", 1, 0, len(data), 200) + data)

    for fc in range(0, 256, 4):
        add(header + bytes([fc]) + bytes(91))
    for fc in (0x08, 0x88, 0x80, 0xD4, 0x74):
        for flags in (1, 2, 4, 8, 16, 32, 64, 128, 255):
            add(header + bytes([fc, flags]) + bytes(38))
        for n in range(42):
            add((header + bytes([fc, 255]) + bytes(38))[:n])
    for fc in (0x24, 0x34, 0x54, 0x84, 0x94):
        for n in (1, 2, 15, 16, 17, 18, 19, 20, 21, 22, 24, 28, 148, 192):
            add(header + bytes([fc]) + bytes(n - 1))
    for revision in range(3):
        for bitmap in (0, 1, 2, 0x80000000):
            add(struct.pack("<BBHI", revision, 0, 8, bitmap) + bytes(24))
    for n in range(13):
        add((bytes.fromhex("0100080000000000") + bytes(8))[:n])
    cases.append((frames, ["-Tfields", *labels]))
    cases.append((frames, ["-Tfields", *labels, "-Y", "frame.number > 10"]))
    return cases


def check():
    env = tshark_table.our_env()
    sections = pcapng("<", sequence=[6, 2, 3]) + pcapng(">", named=True, sequence=[3, 6, 2])
    records = bytearray(b"snoop\0\0\0" + struct.pack(">II", 2, 4))
    snoop.append_dns(records)
    classic = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    fields = ["-eframe.number", "-eframe.interface_id", "-eframe.section_number"]
    cases = [
        (data, ["-T", mode, *fields])
        for data in (classic, records, sections)
        for mode in ("fields", "json")
    ]
    cases.append(
        (sections, ["-Tfields", "-Y", "frame.number > 3", *fields, "-eframe.interface_id"])
    )
    for expr in (
        "frame.interface_id == 0",
        "frame.section_number == 2 && frame.interface_id == 1",
        "not frame.interface_id",
        "udp && frame.section_number == 1",
    ):
        for data in (classic, sections):
            cases.append((data, ["-Tfields", "-Y", expr, *fields]))
        cases.append((sections, ["-Tjson", "-Y", expr, "-eframe.number"]))
    cases.append((sections, ["-q", "-z", "conv,udp,frame.interface_id == 1"]))
    named = pcapng(">", named=True).replace(b"eth0", b"wan1", 1)
    single = named[:68] + named[108:212]  # First interface and packet only.
    cases.extend(flag_columns())
    cases.extend(packet_columns())
    cases.extend(packet_statistics())
    cases.extend(description_cases())
    name = "-eframe.interface_name"
    for data in (
        classic,
        records,
        sections,
        named,
        single + named.replace(b"wan1", b"wan2"),
        named + sections,
    ):
        for mode in ("fields", "json"):
            cases.append((data, ["-T", mode, *fields, name]))
    cases.append((named, ["-Tfields", name, "-Y", "frame.number==2"]))
    if env["OXISHARK_COMPAT"].startswith("4.6"):
        cases.append((sections, ["-Tfields", "-eframe.interface_id#1", "-eframe.section_number#2"]))
    comment = "-eframe.comment"
    notes = b""
    for order in ("<", ">"):
        for kind in (6, 2):
            for values in (
                [b""],
                [b'one,"', "Привет".encode()],
                [b"A\nB\nC", b"D\r\nE\n"],
                [b"\t\\", b"\n\n", b"end\0more"],
            ):
                options = b"".join(
                    struct.pack(order + "HH", 1, len(text)) + text + bytes(-len(text) % 4)
                    for text in values
                )
                notes += pcapng(order, kind=kind, options=options + bytes(4), sequence=[kind])
    for data in (classic, records, sections, notes):
        for mode in ("fields", "json"):
            cases.append((data, ["-T", mode, *fields, comment]))
    for extra in (
        ["-Equote=d"],
        ["-Eoccurrence=f"],
        ["-Eoccurrence=l"],
        ["-Y", "frame.number > 4"],
    ):
        cases.append((notes, ["-Tfields", *extra, comment]))
    if env["OXISHARK_COMPAT"].startswith("4.6"):
        cases.append((notes, ["-Tfields", comment + "#1", comment + "#2"]))
    labels = ["-eframe", "-enull", "-eppp", "-esll", "-eframe.number"]
    tiny = struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(
        struct.pack("<4I", 1, 0, cap, total) + bytes(cap)
        for cap, total in ((0, 0), (1, 1), (1, 2), (0, 1), (16, 1000000000))
    )
    early = tiny[:24] + b"".join(
        struct.pack("<4I", 0, micros, 1, 1) + b"\0" for micros in (0, 1, 1000, 33000, 333000)
    )
    cases.append((early, ["-Tek", "-eframe.number"]))
    links = [
        (ROOT / f"corpus/synthetic/{name}.pcap").read_bytes()
        for name in ("null", "loop", "ppp", "sll", "sll2")
    ]
    cases.append((links[-1], ["-q", "-z", "io,phs,frame.number==24"]))
    for data in (classic, records, tiny, sections, *links):
        for mode in ("fields", "json", "ek"):
            cases.append((data, ["-T", mode, *labels]))
        cases.append((data, ["-Tfields", "-Y", "frame.number > 1", *labels]))
    if env["OXISHARK_COMPAT"].startswith("4.6"):
        cases.append((links[-1], ["-Tfields", *labels, "-eframe#1", "-esll#1"]))
    # Header labels and their boundaries: Ethernet II, 802.3 lengths,
    # the unassigned range, UDP ports and an ICMP quote.
    labels = ["-eeth", "-eudp"]
    frame = classic[40 : 40 + int.from_bytes(classic[32:36], "little")]
    cuts = classic[:24] + b"".join(
        struct.pack("<4I", 1, 0, n, len(frame)) + frame[:n] for n in range(1, len(frame) + 1)
    )
    types = classic[:24] + b"".join(
        struct.pack("<4I", 1, 0, len(frame), len(frame))
        + frame[:12]
        + struct.pack(">H", kind)
        + frame[14:]
        for kind in (0, 1, 1500, 1501, 1535, 1536, 2048)
    )
    for data in (cuts, types, repeated()):
        for mode in ("fields", "json", "ek"):
            cases.append((data, ["-T", mode, *labels]))
        cases.append((data, ["-Tfields", "-Y", "udp", *labels]))
    if env["OXISHARK_COMPAT"].startswith("4.6"):
        cases.append((classic, ["-Tfields", *labels, "-eeth#1", "-eudp#1"]))
    # Numeric IP labels on truncated, nested, source-routed and quoted packets.
    ip = ["-eip", "-eipv6"]
    v4, v6 = (record(version, 253, bytes(16), 16)[16:] for version in (False, True))
    route = v4[:14] + bytes([0x47]) + v4[15:34] + bytes.fromhex("8307040102030400") + v4[34:]
    snapshots = classic[:24] + b"".join(
        struct.pack("<4I", 1, 0, n, len(raw)) + raw[:n]
        for raw in (v4, v6, v4[:14] + v6[14:], route)
        for n in range(14, len(raw) + 1)
    )
    nested = classic[:24] + b"".join(
        record(outer, proto, raw[14:], len(raw) - 14)
        for outer in (False, True)
        for proto, raw in ((4, v4), (41, v6))
    )
    bare = (
        classic[:20]
        + struct.pack("<I", 228)
        + b"".join(
            struct.pack("<4I", 1, 0, len(raw), len(raw)) + raw for raw in (bytes([0x15]), v6[14:])
        )
    )
    cases.append((bare, ["-Tfields", *ip, "-eip.version"]))
    for data in (snapshots, nested, repeated()):
        for mode in ("fields", "json", "ek"):
            cases.append((data, ["-T", mode, *ip]))
        cases.append((data, ["-Tfields", "-Y", "frame.number > 1", *ip]))
    if env["OXISHARK_COMPAT"].startswith("4.6"):
        cases.append((nested, ["-Tfields", *ip, "-eip#1", "-eipv6#1"]))
    # A protocol node can precede the first decodable field.
    headers = classic[:24] + b"".join(
        record(v6, proto, body, n)
        for v6, proto, body in (
            (False, 1, bytes.fromhex("0800000000010002")),
            (True, 58, bytes.fromhex("8000000000010002")),
            (True, 51, bytes.fromhex("3b0100000000123400000002")),
            (False, 50, bytes.fromhex("0000123400000002")),
        )
        for n in range(len(body) + 1)
    )
    short = ["-eicmp", "-eicmpv6", "-eah", "-eesp"]
    for data in (headers, repeated()):
        for mode in ("fields", "json", "ek"):
            cases.append((data, ["-T", mode, *short]))
        cases.append((data, ["-Tfields", "-Y", "frame.number > 1", *short]))
    cases.extend(application_labels(classic))
    cases.extend(arp_labels(classic))
    cases.extend(radio_labels())
    cases.extend(transport_labels(classic))
    for i, (data, options) in enumerate(cases):
        args = ["-n", "-r", "-", *options]
        expected = subprocess.check_output(["tshark", *args], env=env, input=data)
        actual = subprocess.check_output([CLI, *args], env=env, input=data)
        if "-Y" in options:
            reference = subprocess.check_output([CLI, "--reference", *args], env=env, input=data)
            if actual != reference:
                raise SystemExit(f"reference mismatch in case {i}")
        if expected != actual:
            raise SystemExit(f"record fields differ in case {i}: {args}, {env['OXISHARK_COMPAT']}")
    print(f"Record fields: {len(cases)} exact cases on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
