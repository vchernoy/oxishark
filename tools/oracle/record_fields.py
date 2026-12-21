"""Compare pcapng record metadata with the CLI reference."""

import struct
import subprocess

import snoop
import tshark_table
from json_output import repeated
from raw_json import CLI, ROOT, pcapng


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
