"""Exercise read filtering on seekable inputs and check error statuses."""

import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table
from raw_json import CLI, ROOT


def compare(env, path, flags, fields):
    args = ["-2", "-nr", str(path), *flags, *fields]
    expected = subprocess.check_output(["tshark", *args], env=env)
    for mode in ([], ["--reference"]):
        actual = subprocess.check_output([CLI, *mode, *args], env=env)
        if expected != actual:
            raise SystemExit(f"{args}: {expected[:480]!r} != {actual[:480]!r}")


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
        for path in (classic, ng, long, spaced):
            for flags in cases:
                compare(env, path, flags, fields)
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
