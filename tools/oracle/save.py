"""Compare saved classic pcap bytes and read the filtered result back with tshark."""

import gzip
import json
import os
import random
import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table
from captured_dns import answer, packet
from captured_dns import capture as dns_capture
from raw_json import pcapng

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def deterministic(data, fmt):
    if fmt != "pcapng":
        return data
    # Application and version metadata in the section header are producer-specific.
    if not data.startswith(b"\x0a\x0d\x0d\x0a"):
        raise ValueError("missing section header")
    return data[int.from_bytes(data[4:8], "little") :]


def comments(data):
    """Retain option headers, contents and padding. Ignore producer metadata."""
    end = int.from_bytes(data[4:8], "little") - 4
    pos = 24
    rows = []
    while pos < end:
        code = int.from_bytes(data[pos : pos + 2], "little")
        size = int.from_bytes(data[pos + 2 : pos + 4], "little")
        following = pos + 4 + (size + 3) // 4 * 4
        if code == 1:
            rows.append(data[pos:following])
        pos = following
    return rows


def modified_pcap(env):
    for fmt in ("modpcap", "rh6_1pcap"):
        check_variant(env, fmt)


def check_variant(env, fmt):
    classic = (ROOT / "docs/samples/dns_basic.pcap").read_bytes()
    ng = (ROOT / "docs/samples/dns_basic.pcapng").read_bytes()
    nanos = bytearray(classic)
    nanos[:4] = bytes.fromhex("4d3cb2a1")
    struct.pack_into("<I", nanos, 28, 123456789)
    read = ["-Tfields", "-eframe.time_epoch", "-eframe.len", "-eeth.src", "-eudp.port"]
    with tempfile.TemporaryDirectory() as tmp:
        # The reader distinguishes modified pcap variants by seeking in the file.
        path = Path(tmp) / "out.pcap"
        for data in (classic, ng, nanos):
            for flags in ([], ["-Yipv6"], ["-Y", "frame.number > 9"]):
                args = ["-nr-", *flags, f"-F{fmt}", "-w-"]
                want, got = [
                    subprocess.check_output([exe, *args], input=data, env=env)
                    for exe in ("tshark", CLI)
                ]
                if want != got:
                    raise SystemExit(f"{fmt} differs: {flags}, {data[:4]!r}")
                if len(got) > 24:
                    path.write_bytes(got)
                    rows = subprocess.check_output(["tshark", "-nr", path, *read], env=env)
                    base = subprocess.check_output(
                        [CLI, "-nr-", *flags, "-Fpcap", "-w-"], input=data, env=env
                    )
                    expected = subprocess.check_output(
                        ["tshark", "-nr-", *read], input=base, env=env
                    )
                    if rows != expected:
                        raise SystemExit(f"{fmt} readback: {rows!r} != {expected!r}")


def damaged_pcap(classic):
    """Classic files whose first records are sound or not in either record layout (#761)."""
    rng = random.Random(761)
    words = (0, 0, 1, 2, 8, 24, 44, 999999, 1000000, 65536, 1 << 27, 1 << 28, 2**32 - 1)
    cases = {
        # The captures of two fuzz inputs that the streaming reader read in two ways.
        "damaged-fuzz-chunk": bytes.fromhex(
            "d4c3b2a10200040000000000d4c3b2a1020004000000000000000000000004000100"
            "0000c43e276bb8c002004600000046000000000000040001000000c43e276bb8c002"
            "00460000fe38beef0100040000000000000000000000040001000000c43e276bb8c0"
            "02004600000046000000000000040001000000c43e276bb8c0020046000000000100"
            "00000000ff0c022f"
        ),
        "damaged-fuzz-struct": bytes.fromhex(
            "d4c3b2a1020004000000000000000000000000000000000000000000c0830d006100"
            "000061000000ffffff0023b4643713f1611b5bffff060000006961d041215b82174a"
            "2417b7db1e6e59a7ffffffffffffffffffffff010000000000000010636363636363"
            "636961d041215b82174a2417b7db1e6e59a7ffffffffffffffffffff636363636300"
            "000d6e285776dd5b956600000066"
        ).ljust(263, b"\0"),
    }
    while len(cases) < 80:
        ext = rng.choice((0, 8))
        body = b""
        for sec in range(1, rng.randint(2, 5)):
            data = b"".join(struct.pack("<I", rng.choice(words)) for _ in range(12))
            data = data[: rng.choice((0, 1, 8, 16, 20, 24, 28, 44))]
            head = [sec, 5, len(data), len(data)]
            if rng.random() < 0.2:
                # Not the captured length: tshark refuses records above 262144 bytes.
                head[rng.choice((0, 1, 3))] = rng.choice(words)
            body += struct.pack("<4I", *head) + bytes(ext) + data
        if rng.random() < 0.25:
            body = body[: rng.randint(0, len(body))]
        data = classic(0xA1B2C3D4, "<", b"", recs=[], extra=body)
        cases[f"damaged-{len(cases)}"] = data
    with tempfile.TemporaryDirectory() as tmp:
        for name in list(cases):
            path = Path(tmp) / name
            path.write_bytes(cases[name])
            # A third layout, which oxishark does not read.
            if b"nokia" in subprocess.check_output(["captype", path]):
                del cases[name]
    return cases


def extended_pcap_readback(env):
    """Read modified pcap, Red Hat 6.1 pcap and snoop files with both tools."""
    eth = bytes([0xFF] * 6 + [0xAA] * 6 + [8, 0])
    sizes = ((1, 5, 30, 44), (2, 0, 40, 54), (3, 9, 20, 34))
    records = [(sec, usec, eth + bytes(range(n)), orig) for sec, usec, n, orig in sizes]

    def classic(magic, order, ext, version=(2, 4), link=1, recs=records, extra=b""):
        out = struct.pack(order + "IHHiIII", magic, *version, 0, 0, 65535, link)
        for sec, usec, data, orig in recs:
            out += struct.pack(order + "IIII", sec, usec, len(data), orig) + ext + data
        return out + extra

    zeros, note = bytes(8), struct.pack("<IHBB", 3, 0x0800, 4, 0)
    cases = {}
    for name, order in (("le", "<"), ("be", ">")):
        for magic, label in ((0xA1B2CD34, "mod"), (0xA1B2C3D4, "rh")):
            for n in (2, 3):
                cases[f"{label}-{name}-{n}"] = classic(magic, order, zeros, recs=records[:n])
        cases[f"plain-{name}"] = classic(0xA1B2C3D4, order, b"")
    cases["mod-link0"] = classic(0xA1B2CD34, "<", zeros, link=0)
    cases["mod-ext-bytes"] = classic(0xA1B2CD34, "<", note)
    cases["rh-ext-bytes"] = classic(0xA1B2C3D4, "<", note)
    cases["rh-empty"] = classic(0xA1B2C3D4, "<", zeros, recs=[])
    cases["rh-big-orig"] = classic(0xA1B2C3D4, "<", zeros, recs=[records[0], (2, 0, eth, 9000)])
    cases["rh-cut"] = cases["rh-le-3"][:-5]
    cases["plain-trailing-8"] = classic(0xA1B2C3D4, "<", b"", recs=records[:2], extra=bytes(8))
    # Zeros at the end of a frame and times near the epoch look like an empty plain record.
    padded = [(sec, 0, eth + bytes(30), 44) for sec in range(1, 5)]
    for n in range(1, 5):
        cases[f"rh-padded-{n}"] = classic(0xA1B2C3D4, "<", zeros, recs=padded[:n])
    # Snoop with a captured length above the original one.
    snoop = b"snoop\0\0\0" + struct.pack(">II", 2, 4)
    cases["snoop-cap-above-orig"] = snoop + struct.pack(">6I", 40, 60, 84, 0, 1, 5) + bytes(60)
    fields = ["-Tfields", "-eframe.len", "-eframe.cap_len", "-eframe.time_epoch", "-eeth.src"]
    # On a pipe the reference reads a Red Hat file as plain pcap and refuses the modified magic.
    piped = {name for name in cases if name.startswith("plain")}
    if env["OXISHARK_COMPAT"].startswith("4.2."):
        # Damaged files are known to be read differently by later releases (#629, #761).
        cases.update(damaged_pcap(classic))
        piped |= {name for name in cases if name.startswith(("rh", "damaged"))}
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in cases.items():
            path = Path(tmp) / f"{name}.pcap"
            path.write_bytes(data)
            for pipe in [False, True][: 1 + (name in piped)]:
                columns = fields
                if name.startswith("damaged") or pipe and name.startswith("rh"):
                    # Impossible fractions and lengths above 2^31 are printed differently.
                    columns = [fields[0], fields[2], fields[4]]
                # Compare rows only: a damaged file makes both tools report the error after them.
                want, got = [
                    subprocess.run(
                        [exe, "-nr", "-" if pipe else path, *columns],
                        input=data if pipe else None,
                        env=env,
                        capture_output=True,
                        check=False,
                    )
                    for exe in ("tshark", CLI)
                ]
                if want.stdout != got.stdout:
                    raise SystemExit(f"{name} {pipe=}: rows {got.stdout!r} != {want.stdout!r}")
                if bool(want.returncode) != bool(got.returncode):
                    raise SystemExit(f"{name} {pipe=}: exit {got.returncode} != {want.returncode}")
    print(
        f"extended pcap and snoop readback: {len(cases)} files, {len(piped)} of them "
        "also on a pipe, match tshark"
    )


def snoop_round_trip(env):
    source = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    # Nanosecond input, four padding widths and a record with no bytes.
    capture = (
        b"\x4d\x3c\xb2\xa1"
        + source[4:24]
        + b"".join(
            struct.pack("<4I", 1700000000, 123456789, n, 70) + source[40 : 40 + n]
            for n in (61, 62, 63, 64, 0)
        )
    )

    def compare(data, fmt):
        args = ["-n", "-r", "-", "-F", fmt, "-w", "-"]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if deterministic(expected, fmt) != deterministic(actual, fmt):
            raise SystemExit(f"snoop conversion to {fmt} differs")
        return actual

    records = compare(capture, "snoop")
    for fmt in ["pcap", "nsecpcap", "pcapng", "snoop"]:
        compare(records, fmt)


def pcapng_links(env):
    for name in ("rawip_101", "rawip_228", "rawip_229", "sll", "sll2"):
        original = (ROOT / f"corpus/synthetic/{name}.pcap").read_bytes()
        data = subprocess.check_output(
            [CLI, "-r", "-", "-F", "pcapng", "-w", "-"], input=original, env=env
        )
        for fmt in ("pcap", "nsecpcap"):
            for extra in ([], ["-Y", "frame.number == 2"]):
                args = ["-n", "-r", "-", "-F", fmt, "-w", "-", *extra]
                expected = subprocess.check_output(["tshark", *args], input=data)
                actual = subprocess.check_output([CLI, *args], input=data, env=env)
                if actual != expected or actual[20:24] != original[20:24] or len(actual) <= 24:
                    raise SystemExit(f"pcapng {name} to {fmt} differs for {extra}")
    # An unsupported first interface must not produce a header.
    unknown = bytearray(pcapng(">")[:60])
    struct.pack_into(">H", unknown, 36, 0xFFFF)
    refused = subprocess.run(
        [CLI, "-r", "-", "-F", "pcap", "-w", "-"],
        input=unknown,
        env=env,
        capture_output=True,
        check=False,
    )
    if not refused.returncode or refused.stdout or b"unsupported pcapng link" not in refused.stderr:
        raise SystemExit("expected refusal for an unsupported link type")
    # Append a section with a different link type to the last cooked capture.
    changed = data + pcapng("<")
    result = subprocess.run(
        [CLI, "-r", "-", "-F", "pcap", "-w", "-"],
        input=changed,
        env=env,
        capture_output=True,
        check=False,
    )
    if not result.returncode or b"link type changed" not in result.stderr:
        raise SystemExit("expected rejection of later Ethernet section")


def from_pcapng(env):
    section = pcapng("<", sequence=[6, 2, 3]) + pcapng(">", named=True)
    empty = pcapng(">")[:60]  # Section and one interface.
    for fmt in ("pcap", "nsecpcap", "snoop"):
        for data, extra in (
            (empty, []),
            (section, []),
            (section, ["-Y", "frame.number == 2"]),
            (section, ["-Y", "frame.number == 0"]),
            (section, ["-c", "1"]),
        ):
            args = ["-n", "-r", "-", "-F", fmt, "-w", "-", *extra]
            expected = subprocess.check_output(["tshark", *args], input=data)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if actual != expected:
                raise SystemExit(f"pcapng to {fmt} differs for {extra} ({len(data)} bytes)")
            if fmt == "snoop":
                fields = ["-nr-", "-Tfields", "-eframe.time_epoch", "-eframe.cap_len", "-eeth.src"]
                reference = subprocess.check_output(["tshark", *fields], input=actual)
                ours = subprocess.check_output([CLI, *fields], input=expected, env=env)
                if reference != ours:
                    raise SystemExit(f"snoop readback differs for {extra}")
    with tempfile.TemporaryDirectory() as tmp:
        for data in (pcapng("<", link=101), empty[:28]):
            path = Path(tmp) / "refused.pcap"
            args = ["-n", "-r", "-", "-F", "pcap", "-Y", "frame.number == 1", "-w"]
            for tool, dest in (("tshark", "-"), (CLI, path)):
                result = subprocess.run(
                    [tool, *args, dest], input=data, capture_output=True, env=env, check=False
                )
                if not result.returncode or result.stdout or path.exists():
                    raise SystemExit(f"expected refusal before writing for {tool}")


def copy_comments(env):
    for order in ("<", ">"):
        source = pcapng(order, named=True, sequence=[6])
        old = struct.pack(order + "HH4sHH4s", 1, 3, b"old", 2, 4, b"host")
        new = struct.pack(order + "HH4sHH4sI", 1, 3, b"one", 1, 2, "é".encode(), 0)

        def section(options, endian=order, source=source):
            length = struct.pack(endian + "I", 28 + len(options))
            return source[:4] + length + source[8:24] + options + length

        args = ["-n", "-r-", "-w-", "--capture-comment", "one", "--capture-comment", "é"]
        for existing in (b"", old + bytes(4)):
            data = section(existing) + source[28:]
            for extra, suffix in [([], source[28:]), (["-Y", "frame.number == 0"], source[28:108])]:
                expected = subprocess.check_output(["tshark", *args, *extra], input=data)
                actual = subprocess.check_output([CLI, *args, *extra], input=data, env=env)
                if actual != section(existing[:-4] + new) + suffix:
                    raise SystemExit("section update changed existing data")
                # Read back through tshark to compare comment options in native byte order.
                reread = subprocess.check_output(["tshark", "-n", "-r-", "-w-"], input=actual)
                if comments(reread) != comments(expected):
                    raise SystemExit("copied section comments differ from tshark")

        for malformed in (
            bytes(8),
            struct.pack(order + "HH", 1, 8),
            struct.pack(order + "HH", 0, 2),
        ):
            result = subprocess.run(
                [CLI, *args],
                input=section(malformed) + source[28:],
                capture_output=True,
                env=env,
                check=False,
            )
            if not result.returncode or result.stdout:
                raise SystemExit("modified a damaged section")


def multi_section(env):
    modern = not env["OXISHARK_COMPAT"].startswith(("4.0.", "4.2."))
    for order, other in (("<", ">"), (">", "<")):
        section = pcapng(order, named=True, sequence=[6, 6])
        header = section[:108]
        middle = section.replace(b"eth0", b"mid1")
        last = section.replace(b"eth0", b"end2")
        source = section + middle + last
        args = ["-n", "-r-", "-w-"]
        size = struct.pack(order + "I", 40)
        option = struct.pack(order + "HH4sI", 1, 4, b"note", 0)
        annotated = header[:4] + size + header[8:24] + option + size + section[28:]
        bad = [
            section + annotated,
            section + pcapng(other, named=True),
            section + header[:-1],
            section + header[:28],
            section + header[:28] + section[108:],
            source[:-3],
        ]
        if not modern:
            bad.append(source)
        for capture in bad:
            result = subprocess.run(
                [CLI, *args], input=capture, capture_output=True, env=env, check=False
            )
            if result.returncode == 0:
                raise SystemExit("silently dropped unsupported section metadata")
        if not modern:
            continue
        fields = [
            "tshark",
            "-nr-",
            "-Tfields",
            "-eframe.interface_id",
            "-eframe.interface_name",
            "-eframe.section_number",
            "-eframe.time_epoch",
            "-edns.id",
        ]
        for extra in (
            [],
            ["-Y", "frame.number > 2"],
            ["-Y", "frame.section_number == 3"],
            ["-Y", "frame.interface_id == 1"],
            ["-Y", "frame.number == 0"],
            ["-c", "3"],
            ["--capture-comment", "multi"],
        ):
            expected = subprocess.check_output(["tshark", *args, *extra], input=source)
            actual = subprocess.check_output([CLI, *args, *extra], input=source, env=env)
            if subprocess.check_output(fields, input=actual) != subprocess.check_output(
                fields, input=expected
            ):
                raise SystemExit(f"multi-section readback differs for {order} {extra}")
            if actual.count(b"multi") != expected.count(b"multi"):
                raise SystemExit("wrong number of section comments")
        # Retain every IDB when earlier sections have no selected packets.
        empty = subprocess.check_output(
            [CLI, *args, "-Y", "frame.number == 0"], input=source, env=env
        )
        if empty != header + middle[28:108] + last[28:108]:
            raise SystemExit("lost interface blocks when dropping all packets")
        # A valid empty section may also be followed by further packets.
        got = subprocess.check_output([CLI, *args], input=header + last, env=env)
        if not got.startswith(header + last[28:108]):
            raise SystemExit("lost interfaces from an empty section")


def copy_statistics(env):
    """Keep initial counters in interface order even for empty selections."""
    for order in ("<", ">"):
        source = pcapng(order)
        prefix, packets = source[:92], source[92:]
        size = struct.unpack_from(order + "I", packets, 4)[0]

        def block(interface, timestamp, options=b"", endian=order):
            length = 24 + len(options)
            fixed = struct.pack(endian + "5I", 5, length, interface, 2, timestamp)
            return fixed + options + struct.pack(endian + "I", length)

        received = struct.pack(order + "HHQ", 4, 8, 120) + bytes(4)
        a = block(0, 9)
        b = block(1, 1, received)
        c = block(1, 4)
        data = prefix + b + c + a + packets
        fields = [
            "-nr-",
            "-Tfields",
            "-eframe.number",
            "-eframe.interface_id",
            "-eframe.time_epoch",
        ]
        for extra, selected in (
            ([], packets),
            (["-Y", "frame.number == 2"], packets[size:]),
            (["-Y", "frame.number > 99"], b""),
            (["-c1"], packets[:size]),
        ):
            args = ["-nr-", "-w-", *extra]
            ref, got = [
                subprocess.check_output([exe, *args], input=data, env=env)
                for exe in ("tshark", CLI)
            ]
            if got != prefix + selected + a + b + c:
                raise SystemExit(f"ISB copy order differs for {order} {extra}")
            if order == "<" and deterministic(ref, "pcapng") != got[28:]:
                raise SystemExit(f"ISB output differs from TShark for {extra}")
            if subprocess.check_output(["tshark", *fields], input=got) != subprocess.check_output(
                [CLI, *fields], input=ref, env=env
            ):
                raise SystemExit(f"ISB readback differs for {order} {extra}")
        # Statistics of an interface that is not described are left out.
        ref, got = [
            subprocess.check_output(
                [exe, "-nr-", "-w-"], input=prefix + block(2, 1) + packets, env=env
            )
            for exe in ("tshark", CLI)
        ]
        if got != source or order == "<" and deterministic(ref, "pcapng") != got[28:]:
            raise SystemExit(f"statistics of an unknown interface differ for {order}")
        for invalid in (block(0, 1, received[:4]), b[:-4] + bytes(4)):
            result = subprocess.run(
                [CLI, "-nr-", "-w-"],
                input=prefix + invalid + packets,
                env=env,
                capture_output=True,
                check=False,
            )
            if not result.returncode or result.stdout:
                raise SystemExit("accepted invalid statistics before packet output")


def copy_pcapng(env):
    for order in ("<", ">"):
        options = struct.pack(order + "HH3sxI", 1, 3, b"abc", 0)
        source = pcapng(order, named=True, options=options, sequence=[6, 6, 6])
        # Two named interfaces and three packets. Change the middle comment.
        header = source[:108]
        size = struct.unpack_from(order + "I", source, 112)[0]
        first = source[108 : 108 + size]
        middle = source[108 + size : 108 + 2 * size].replace(b"abc", b"XYZ")
        data = header + first + middle + first
        for extra, packets in (
            ([], first + middle + first),
            (["-F", "pcapng", "-Y", "frame.number != 2"], first + first),
            (["-Y", "frame.interface_id == 1"], middle),
            (["-Y", "frame.number == 0"], b""),
            (["-c", "1"], first),
        ):
            args = ["-n", "-r", "-", "-w", "-", *extra]
            expected = subprocess.check_output(["tshark", *args], input=data)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if actual != header + packets:
                raise SystemExit(f"pcapng copy changed blocks for {order} {extra}")
            if order == "<" and deterministic(expected, "pcapng") != deterministic(
                actual, "pcapng"
            ):
                raise SystemExit(f"pcapng copy differs from tshark for {extra}")
            fields = [
                "tshark",
                "-nr",
                "-",
                "-Tfields",
                "-eframe.interface_name",
                "-eframe.time_epoch",
                "-eframe.comment",
            ]
            if subprocess.check_output(fields, input=actual) != subprocess.check_output(
                fields, input=expected
            ):
                raise SystemExit(f"pcapng readback differs for {order} {extra}")

        for bad in (data[:-1], data[:-4] + bytes(4), data + header[:-1], header + bytes(12)):
            result = subprocess.run(
                [CLI, "-r", "-", "-w", "-"], input=bad, env=env, capture_output=True, check=False
            )
            if result.returncode == 0:
                raise SystemExit("accepted damaged or unsupported pcapng copy")
        # A finite section length becomes unknown after filtering. Exercise
        # compaction in the middle of packets by crossing the input buffer.
        large = (
            header[:16]
            + struct.pack(order + "q", len(header) - 28 + 5000 * size)
            + header[24:]
            + first * 5000
        )
        result = subprocess.check_output(
            [CLI, "-r", "-", "-w", "-", "-Y", "frame.number == 5000"], input=large, env=env
        )
        if result != header + first:
            raise SystemExit("incorrect pcapng section length or packet after refill")


def nrb_rows(data):
    # Compare the set of records: the reference can vary their order.
    order = "<" if data[8:12] == bytes.fromhex("4d3c2b1a") else ">"
    rows = []
    while data:
        kind, size = struct.unpack_from(order + "II", data)
        if (
            not 12 <= size <= len(data)
            or struct.unpack_from(order + "I", data, size - 4)[0] != size
        ):
            raise SystemExit("invalid pcapng block size")
        if kind == 4:
            pos = 8
            while True:
                tag, n = struct.unpack_from(order + "HH", data, pos)
                pos += 4
                if not tag:
                    break
                if tag not in (1, 2) or pos + n > size - 4:
                    raise SystemExit("invalid name record")
                rows.append((tag, data[pos : pos + n]))
                pos += (n + 3) & ~3
        data = data[size:]
    return sorted(rows)


def dns_names(data):
    for options in (
        ["-eip.host", "-eipv6.host"],
        ["-eframe.number"],
        ["-eip.src", "-c2"],
        ["-eip.host", "-c4"],
        ["-eip.host", "-Y", "!dns"],
        ["-eip.host", "-Y", "frame.number==1"],
        ["-eip.host", "-Y", "frame.number>22"],
    ):
        yield data, ["-N", "nd", *options]
    yield data, ["-N", "dn", "-eip.host"]
    yield data, ["-N", "d", "-eip.host"]
    for v6 in (False, True):
        # Return an address absent from the reply endpoints. It can appear
        # before or after the answer, or never occur in an IP header.
        reply = answer(v6, b"\xc0\x0c", (1, 0, 0), 1)[:-1] + bytes([7])
        related = bytearray(packet(v6, 61234, 60000, b"abc"))
        related[16 + 14 + (23 if v6 else 15)] = 7
        for records in (reply, related + reply, reply + related):
            yield data[:24] + records, ["-N", "nd", "-eip.host", "-eipv6.host"]


def names(env):

    data = dns_capture()
    with tempfile.TemporaryDirectory() as tmp:
        hosts = Path(tmp) / "hosts"
        hosts.write_text(
            "192.0.2.1 one\\n192.0.2.2 two\\n198.51.100.5 extra\\n2001:db8::1 three\\n"
            "2001:db8::2 four\\n10.0.0.5 source\\n10.0.0.1 dest\\n"
        )
        cases = [
            (data, ["-eip.host", "-eipv6.host"]),
            (data, ["-eip.src", "-Y", "frame.number==1"]),
            (data, ["-eframe.number"]),
            (data, ["-eip.len", "-c2"]),
            (data, ["-eipv6.host"]),
            (pcapng(">"), ["-eip.src"]),
            (pcapng("<"), ["-eip.dst"]),
        ]
        cases = [(source, ["-N", "n", "-H", str(hosts), *flags]) for source, flags in cases]
        cases.extend(dns_names(data))
        for i, (source, flags) in enumerate(cases):
            results = []
            for tool in ("tshark", CLI):
                path = Path(tmp) / f"{i}-{Path(tool).name}"
                args = [
                    tool,
                    "-nr-",
                    "-W",
                    "n",
                    "-w",
                    str(path),
                    "-Tfields",
                    *flags,
                ]
                text = subprocess.check_output(args, env=env, input=source)
                saved = path.read_bytes()
                readback = subprocess.check_output(
                    ["tshark", "-nr-", "-Tfields", "-eframe.len", "-eframe.time_epoch"],
                    input=saved,
                    env=env,
                )
                results.append((text, nrb_rows(saved), readback))
            if results[0] != results[1]:
                raise SystemExit(f"NRB mismatch on {env['OXISHARK_COMPAT']} for {i}: {results}")
        limited = Path(tmp) / "address-limit"
        proc = subprocess.run(
            [CLI, "-nr-", "-Nnd", "-Wn", "-w", str(limited), "-Tfields", "-eip.host"],
            input=data,
            env=dict(env, OXISHARK_MAX_FLOWS="1"),
            capture_output=True,
            check=False,
        )
        if (
            proc.returncode != 2
            or b"too many addresses" not in proc.stderr
            or nrb_rows(limited.read_bytes())
        ):
            raise SystemExit("expected bounded address tracking without a partial name block")
        print(f"NRB: {len(cases)} exact selections, record sets and readbacks")


def compressed_output(env):
    modern = not env["OXISHARK_COMPAT"].startswith(("4.0", "4.2"))
    cases = [
        (".gz", [], "gzip", "pcap"),
        (".lz4", [], "lz4", "pcapng"),
        (".GZ", [], "none", "pcap"),
        (".gzip", [], "none", "pcap"),
        (".gz", ["--compress=none"], "none", "pcap"),
        ("-", ["--compress", "gzip"], "gzip", "nsecpcap"),
    ]
    if modern:
        cases += [
            ("-", ["--compress=lz4"], "lz4", "pcap"),
            (".lz4", ["--compress=gzip"], "gzip", "pcapng"),
            (".gz", ["--compress", "lz4"], "lz4", "pcap"),
        ]
    magic = {"gzip": bytes.fromhex("1f8b"), "lz4": bytes.fromhex("04224d18")}
    fields = ["-nr-", "-Tfields", "-eframe.len", "-edns.qry.name"]
    with tempfile.TemporaryDirectory() as directory:
        for i, (suffix, opts, codec, fmt) in enumerate(cases):
            # Both the block-copy and the format-conversion paths.
            source = "dns_basic.pcapng" if fmt == "pcapng" else "dns_basic.pcap"
            data = (ROOT / "docs/samples" / source).read_bytes()
            for writer, reader in (("tshark", CLI), (CLI, "tshark")):
                path = Path(directory) / f"{i}-{Path(writer).name}{suffix}"
                dest = "-" if suffix == "-" else str(path)
                args = ["-nr-", "-Ydns", "-F", fmt, *opts, "-w", dest]
                out = subprocess.check_output([writer, *args], input=data, env=env)
                saved = out if dest == "-" else path.read_bytes()
                actual = next((k for k, v in magic.items() if saved.startswith(v)), "none")
                if actual != (codec if modern else "none"):
                    raise SystemExit(f"{writer} {args}: unexpected compression {actual}")
                if actual == "gzip":
                    gzip.decompress(saved)  # Validate the trailer and CRC.
                rows = subprocess.check_output([reader, *fields], input=saved, env=env)
                if rows != b"73\talpha.example\n92\tbeta.example\n":
                    raise SystemExit(f"{reader} reading {writer} {args}: {rows!r}")
        existing = Path(directory) / "existing.gz"
        existing.write_bytes(b"keep")
        result = subprocess.run(
            [CLI, "-nr-", "-w", existing], input=data, env=env, capture_output=True, check=False
        )
        if not result.returncode or existing.read_bytes() != b"keep":
            raise SystemExit("compressed output replaced an existing file")
    print(f"capture compression: {len(cases)} bidirectional checks on {env['OXISHARK_COMPAT']}")


def time_reference_exports(env):
    """Match the CLI side of the hidden-reference browser saves in tools/wasm/columns.mjs."""
    cases = Path(__file__).with_name("time_reference.json")
    fields = ["tshark", "-nr-", "-Tfields", "-eframe.time_epoch"]
    with tempfile.TemporaryDirectory() as tmp:
        for name, case in json.loads(cases.read_text(encoding="utf-8")).items():
            source = ROOT / "web/examples" / name
            data = source.read_bytes()
            select = ["-Y", case["filter"]]
            before = subprocess.check_output([*fields, *select], input=data)
            if before.decode().splitlines() != case["epochs"]:
                raise SystemExit(f"unexpected reference selection for {name}")
            for fmt in ("pcap", "pcapng"):
                path = Path(tmp) / f"{name}.{fmt}"
                args = [*select, "-F", fmt, "-w"]
                expected = subprocess.check_output(["tshark", "-r", "-", *args, "-"], input=data)
                subprocess.run([CLI, "-r", source, *args, path], check=True, env=env)
                actual = path.read_bytes()
                if deterministic(actual, fmt) != deterministic(expected, fmt):
                    raise SystemExit(f"reference export bytes differ for {name} as {fmt}")
                if subprocess.check_output(fields, input=actual) != before:
                    raise SystemExit(f"reference export epochs differ for {name} as {fmt}")
                print(f"hidden reference: {name} as {fmt} matches tshark records and epochs")


def check():
    source = ROOT / "web/examples/varied.pcap"
    # Feed tshark via stdin as in tshark_table.py (Ubuntu AppArmor).
    data = source.read_bytes()
    env = tshark_table.our_env()
    time_reference_exports(env)
    compressed_output(env)
    names(env)
    modified_pcap(env)
    extended_pcap_readback(env)
    snoop_round_trip(env)
    multi_section(env)
    copy_comments(env)
    copy_pcapng(env)
    copy_statistics(env)
    from_pcapng(env)
    pcapng_links(env)
    # Ethernet with a declared four-byte FCS. Compare all record bytes as
    # well as the generated link type and interface options.
    sample = (ROOT / "corpus/loopback/dns_loopback.pcap").read_bytes()
    declared = sample[:20] + (0x24000001).to_bytes(4, "little") + sample[24:]
    for fmt in ("pcap", "nsecpcap", "pcapng"):
        flags = ["-r", "-", "-F", fmt, "-w", "-"]
        expected = subprocess.check_output(["tshark", *flags], input=declared)
        actual = subprocess.check_output([CLI, *flags], input=declared, env=env)
        if deterministic(actual, fmt) != deterministic(expected, fmt):
            raise SystemExit(f"FCS input conversion differs for {fmt}")
    with tempfile.TemporaryDirectory() as tmp:
        for flag in ([], ["-g"]):
            path = Path(tmp) / ("group.pcap" if flag else "private.pcap")
            args = ["-r", "-", *flag, "-F", "pcap", "-w"]
            expected = subprocess.check_output(["tshark", *args, "-"], input=sample)
            subprocess.run([CLI, *args, path], input=sample, check=True, env=env)
            if path.read_bytes() != expected:
                raise SystemExit(f"offline output differs for {flag}")
            if os.name == "posix" and path.stat().st_mode & 0o077:
                raise SystemExit(f"unexpected group or other permissions for {flag}")
        for fmt in ["pcap", "nsecpcap", "pcapng", "snoop"]:
            for expr in ["udp", "frame.number == 0"]:
                args = ["-F", fmt, "-Y", expr, "-w"]
                if fmt == "pcapng":
                    args = ["--capture-comment", "one", "--capture-comment", "café", *args]
                path = Path(tmp) / f"{fmt}-{expr}.pcap"
                expected = subprocess.check_output(["tshark", "-r", "-", *args, "-"], input=data)
                subprocess.run([CLI, "-r", source, *args, path], check=True, env=env)
                if deterministic(expected, fmt) != deterministic(path.read_bytes(), fmt):
                    raise SystemExit(f"saved bytes differ for {fmt}, {expr}")
                if fmt == "pcapng" and comments(expected) != comments(path.read_bytes()):
                    raise SystemExit(f"section comments differ for {expr}")
                fields = ["-n", "-T", "fields", "-e", "frame.time_epoch", "-e", "frame.len"]
                before = subprocess.check_output(
                    ["tshark", "-r", "-", "-Y", expr, *fields], input=data
                )
                after = subprocess.check_output(
                    ["tshark", "-r", "-", *fields], input=path.read_bytes()
                )
                if before != after:
                    raise SystemExit(f"saved timestamps or lengths differ for {fmt}, {expr}")
                for switch in ([], ["-P"]):
                    named = path.with_suffix(".printed" if switch else ".fields")
                    rows = subprocess.check_output(
                        [
                            CLI,
                            "-r",
                            source,
                            *switch,
                            *fields,
                            "-Eheader=y",
                            "-Ebom=y",
                            *args,
                            named,
                        ],
                        env=env,
                    )
                    if rows != before or named.read_bytes() != path.read_bytes():
                        raise SystemExit(f"print and write differ for {switch}, {fmt}, {expr}")
    print(f"saved pcap, nsecpcap, pcapng and snoop match tshark {tshark_table.version()}")


if __name__ == "__main__":
    check()
