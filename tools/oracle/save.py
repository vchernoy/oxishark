"""Compare saved classic pcap bytes and read the filtered result back with tshark."""

import os
import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table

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


def check():
    source = ROOT / "web/examples/varied.pcap"
    # Feed tshark via stdin as in tshark_table.py (Ubuntu AppArmor).
    data = source.read_bytes()
    env = tshark_table.our_env()
    snoop_round_trip(env)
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
