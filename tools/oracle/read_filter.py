"""Exercise read filtering on seekable inputs and check error statuses."""

import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table
from ah import record
from raw_json import CLI, ROOT


def compare(env, path, flags, fields):
    args = ["-2", "-nr", str(path), *flags, *fields]
    expected = subprocess.check_output(["tshark", *args], env=env)
    for mode in ([], ["--reference"]):
        actual = subprocess.check_output([CLI, *mode, *args], env=env)
        if expected != actual:
            raise SystemExit(f"{args}: {expected[:480]!r} != {actual[:480]!r}")


def resets(env, data):
    fields = [
        "-eframe.number",
        "-eframe.time_relative",
        "-eframe.time_delta",
        "-eframe.time_delta_displayed",
        "-edns.id",
        "-eudp.port",
    ]
    cases = [
        ["-M1"],
        ["-M2"],
        ["-M2", "-c2"],
        ["-M2", "-c3"],
        ["-M2", "-M", "3"],
        ["-M3", "-Y", "frame.number != 2"],
        ["-M2", "-Yipv6"],
        ["-M2", "-Q", "-Y", "frame.number == 1"],
        ["-M3", "-Y", "frame.number == 2"],
        ["-M2", "-Y", "frame.time_delta > 1"],
    ]
    for fmt in ("fields", "json", "ek"):
        for flags in cases:
            args = ["-nr-", "-T", fmt, *fields, *flags]
            ref = subprocess.run(
                ["tshark", *args], input=data, capture_output=True, env=env, check=True
            )
            for mode in ([], ["--reference"]):
                got = subprocess.run(
                    [CLI, *mode, *args], input=data, capture_output=True, env=env, check=True
                )
                if (
                    got.stdout != ref.stdout
                    or got.stderr
                    != b"resetting session.\n" * ref.stderr.count(b"resetting session.")
                ):
                    raise SystemExit(f"reset {args}: {ref.stdout[:220]!r} != {got.stdout[:220]!r}")
    # Header-only packets on distinct port pairs expose session-local stream IDs.
    headers = data[:24] + b"".join(
        record(False, 6, struct.pack(">HHIIHHHH", port, 80, 1, 0, 0x5002, 1024, 0, 0), 20)
        for port in range(41000, 41006)
    )
    compare_streams = ["-nr-", "-Tfields", "-M2", "-eframe.number", "-etcp.stream"]
    want, got = [
        subprocess.check_output([exe, *compare_streams], input=headers, env=env)
        for exe in ("tshark", CLI)
    ]
    if want != got:
        raise SystemExit(f"stream IDs across resets: {want!r} != {got!r}")
    for flags in (["-M0"], ["-M-1"], ["-Mx"], ["-M2147483648"], ["-M1", "-2"]):
        args = ["-nr-", "-Tfields", *fields, *flags]
        ref, got = [
            subprocess.run([exe, *args], input=data, capture_output=True, env=env, check=False)
            for exe in ("tshark", CLI)
        ]
        if ref.returncode != 1 or got.returncode != 1 or got.stdout or not got.stderr:
            raise SystemExit(f"bad session reset: {args}")
    print(f"Session reset: {3 * len(cases)} selections on {env['OXISHARK_COMPAT']}")


def damaged(env, paths, cases, fields):
    """Files that end inside a record, or have one of an impossible length (#1106): the same rows,
    status and kind of message as tshark, whichever pass meets the damage."""
    for path in paths:
        for flags in cases:
            args = ["-n", "-2", "-r", path, *flags, *fields]
            results = [
                subprocess.run([exe, *args], check=False, capture_output=True, env=env)
                for exe in ("tshark", CLI)
            ]
            want, got = [
                (r.returncode, r.stdout, b"cut short" in r.stderr, b"or corrupt" in r.stderr)
                for r in results
            ]
            if want != got:
                raise SystemExit(f"{path.name} {flags}: {want} vs {got}")
    print(f"Damaged files: {len(paths) * len(cases)} runs on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    sample = ROOT / "docs/samples/dns_basic.pcap"
    data = sample.read_bytes()
    fields = ["-Tfields", "-eframe.number", "-eframe.len", "-eudp.dstport", "-eip.src"]
    fields.extend(["-eframe.time_relative", "-eframe.time_delta", "-eframe.time_delta_displayed"])
    cases = [
        ["-Ripv6"],
        ["-R", "frame.time_relative >= 1"],
        ["-R", "ipv6 || frame.time_delta > 3"],
        ["-R", "frame.number == 1 || frame.time_delta_displayed > 2"],
        ["-R", "frame.time_relative >= 1 && frame.time_delta >= 0"],
        ["-Ripv6", "-Y", "frame.time_delta > 0"],
        ["-Ripv6", "-Y", "frame.time_relative > 3"],
        ["-Rudp", "-Y", "frame.number == 1 || frame.time_delta_displayed >= 2"],
        [],
        ["-Ripv6", "-c1"],
        ["-R", "udp.dstport == 53", "-c2"],
        # The count is of packets read, and a packet that passes the filter ends the reading (#832).
        ["-Ripv6", "-c2"],
        ["-Ripv6", "-c4"],
        ["-Ripv6", "-c7", "-Y", "frame.number > 1"],
        ["-R", "!ipv6", "-c3"],
        ["-R", "udp.dstport == 53", "-Yipv6"],
        ["-R", "frame.number > 1"],
        ["-R", "frame.number == 1"],
        ["-R", "ipv6 || frame.number == 2", "-Y", "frame.number > 1"],
        ["-R", "udp", "-c65", "-Y", "frame.number >= 63"],
    ]
    with tempfile.TemporaryDirectory() as tmp:
        # Two-pass reads need real files. As for compressed captures in
        # flags.py, use temporary fixtures that Ubuntu TShark can open.
        classic = Path(tmp) / "basic.pcap"
        classic.write_bytes(data)
        ng = Path(tmp) / "basic.pcapng"
        ng.write_bytes(sample.with_suffix(".pcapng").read_bytes())
        long = Path(tmp) / "long.pcap"
        long.write_bytes(data + data[24:] * 49)
        spaced = Path(tmp) / "spaced.pcap"
        frames = bytearray(data + data[24:] * 2)
        offset = 24
        for second in range(9):
            struct.pack_into("<I", frames, offset, second + 100)
            offset += 16 + struct.unpack_from("<I", frames, offset + 8)[0]
        spaced.write_bytes(frames)
        resets(env, frames)
        for path in (classic, ng, long, spaced):
            for flags in cases:
                compare(env, path, flags, fields)
        cut = Path(tmp) / "cut.pcap"
        cut.write_bytes(data[:-3])
        cut_ng = Path(tmp) / "cut.pcapng"
        cut_ng.write_bytes(ng.read_bytes()[:-3])
        length = Path(tmp) / "length.pcap"
        # Behind the first records: tshark up to 4.4 takes damage there for another pcap variant.
        frames = bytearray(data + data[24:] * 3)
        offset = 24
        for _ in range(8):
            offset += 16 + struct.unpack_from("<I", frames, offset + 8)[0]
        struct.pack_into("<I", frames, offset + 8, 900_000_000)
        length.write_bytes(frames)
        damaged(env, (cut, cut_ng, length), cases, fields)
        for fmt in ("json", "ek"):
            selected = ["-T", fmt, *fields[1:], "-eudp.port"]
            for path in (ng, spaced):
                for flags in (["-Ripv6"], ["-Rudp", "-Yipv6", "-c5"], ["-R", "frame.number > 1"]):
                    compare(env, path, flags, selected)
    for flags in (["-2", "-r-"], ["-Rdns", "-r-"]):
        results = [
            subprocess.run(
                [exe, *flags, *fields], input=data, check=False, capture_output=True, env=env
            )
            for exe in ("tshark", CLI)
        ]
        if results[0].returncode != results[1].returncode or any(
            not r.returncode or r.stdout or not r.stderr for r in results
        ):
            raise SystemExit(f"error mismatch: {results}")
    for extra in (["-etcp.stream"], ["-R", "tcp.stream == 1"], ["-Y", "tcp.stream == 1"]):
        result = subprocess.run(
            [CLI, "-2", "-r", sample, *fields, *extra], check=False, capture_output=True, env=env
        )
        if result.returncode != 2 or result.stdout:
            raise SystemExit(f"stateful selection accepted: {result}")
    print(f"Read filters: {4 * len(cases) + 12} selections on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
