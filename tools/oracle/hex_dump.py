"""Compare frame dumps including alignment spaces, printable bytes and separators."""

import os
import struct
import subprocess
from pathlib import Path

import pdml
import tshark_table
from fields import TSHARK_OPTS_STAGE0

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def block(kind, body):
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def mixed():
    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    resolutions = [9, 6, 3, 0, 1, 2, 4, 5, 7, 8, 10, 128, 129, 135, 138, 147, 148, 154, 158]
    for value in resolutions:
        data += block(1, struct.pack("<HHIHHB3xI", 1, 0, 65535, 9, 1, value, 0))
    for index, value in enumerate(resolutions):
        units = 2 ** (value - 128) if value >= 128 else 10**value
        high, low = divmod(4 * units + units * 8 // 9, 2**32)
        data += block(6, struct.pack("<IIIII4s", index, high, low, 1, 1, b"x"))
    # A simple packet block has no timestamp. Follow it with another timed frame.
    data += block(3, struct.pack("<I4s", 1, b"x"))
    return data + block(6, struct.pack("<IIIII4s", 0, 1, 42, 1, 1, b"x"))


def cases(version):
    data = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    yield data, ["-x"]
    yield data, ["-x", "-S", "---", "-Y", "frame.number == 2"]
    yield data, ["-T", "tabs", "--hexdump", "frames", "--hexdump", "delimit"]
    yield data, ["-T", "text", "--hexdump", "noascii"]
    yield data, ["--hexdump", "ascii", "-c", "1"]
    if version.startswith("4.6."):
        for mode in ("e", "r", "d", "dd", "u", "ud", "udoy"):
            flags = ["--hexdump", "time", "-t", mode]
            yield mixed(), flags
            if mode in ("d", "dd"):
                yield mixed(), [*flags, "-u", "hms"]
                yield mixed(), [*flags, "-Y", "frame.number != 20"]
        for magic in (0xA1B2C3D4, 0xA1B23C4D):
            timed = bytearray(struct.pack("<IHHIIII", magic, 2, 4, 0, 0, 262144, 1))
            for sec, sub in ((4, 200), (4, 200), (4, 0), (3665, 12345)):
                timed.extend(struct.pack("<IIII", sec, sub, 1, 1) + b"x")
            # Leap day, last second of a leap year, non-leap century and u32 boundary.
            for sec in (951782400, 978307199, 4107542400, 4294967295):
                sub = 999999999 if magic == 0xA1B23C4D and sec == 4294967295 else 42
                timed.extend(struct.pack("<IIII", sec, sub, 1, 1) + b"x")
            for mode in ("e", "r", "d", "dd", "u", "ud", "udoy"):
                flags = ["--hexdump", "time", "-t", mode]
                yield bytes(timed), flags
                yield bytes(timed), [*flags, "-u", "hms"]
                if mode in ("d", "dd"):
                    yield bytes(timed), [*flags, "-u", "s"]
                    yield (
                        bytes(timed),
                        [*flags, "-u", "hms", "-Y", "frame.number == 2 || frame.number == 4"],
                    )
                yield bytes(timed), [*flags, "-Y", "frame.number == 2 || frame.number == 4"]
        for mode in ("e.0", "r.1", "d.2", "dd.3", "ad.4", "ud.5", "u.6", "e.7", "u.8", "udoy.9"):
            yield mixed(), ["--hexdump", "time", "-t", mode]
        for mode in ("d", ".6", "e.", ".", "e.0"):
            yield mixed(), ["--hexdump", "time", "-te.3", "-t", mode]
        yield data, ["--hexdump", "time"]
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
    records = bytearray(header)
    for size in (0, 1, 15, 16, 17, 256, 65536, 65537):
        records.extend(struct.pack("<IIII", 1, 0, size, size))
        records.extend((bytes(range(256)) * (size // 256 + 1))[:size])
    yield bytes(records), ["--hexdump", "frames"]


def hex_options(env):
    options = {
        b"all",
        b"frames",
        b"ascii",
        b"delimit",
        b"noascii",
        b"time",
        b"notime",
        b"help",
    }

    def listed(text):
        return [
            line.split()[0]
            for line in text.splitlines()
            if line.split() and line.split()[0] in options
        ]

    data = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    for opts in (["help"], ["invalid"], ["notime"], ["time", "notime"], ["notime", "time"]):
        args = ["-nr", "-", *(f"--hexdump={value}" for value in opts)]
        ref, got = [
            subprocess.run([exe, *args], input=data, capture_output=True, env=env, check=False)
            for exe in ("tshark", CLI)
        ]
        if ref.returncode != got.returncode:
            raise SystemExit(f"Hex option status differs for {opts}")
        if opts == ["help"]:
            if not listed(ref.stdout) or listed(ref.stdout) != listed(got.stdout):
                raise SystemExit("Hex help options differ")
        elif got.stdout != ref.stdout:
            raise SystemExit(f"Hex option output differs for {opts}")
        if (
            ref.returncode
            and ref.stderr[ref.stderr.rfind(b"tshark:") :].replace(b"tshark", b"oxishark")
            != got.stderr
        ):
            raise SystemExit(f"Hex option diagnostic differs for {opts}")


def local_clock(env):
    # One second before and at each US DST boundary in 2024.
    header = struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1)
    timed = header + b"".join(
        struct.pack("<IIII", sec, 123456789, 1, 1) + b"x"
        for sec in (0, 1710053999, 1710054000, 1730613599, 1730613600, 4294967295)
    )
    for zone in ("UTC", "America/New_York", "Asia/Kathmandu", ""):
        for mode in ("a", "ad", "adoy"):
            args = ["-n", "-r", "-", "--hexdump", "time", "-t", mode]
            for data in (timed, mixed()):
                expected = subprocess.check_output(
                    ["tshark", *args], input=data, env=dict(env, TZ=zone)
                )
                actual = subprocess.check_output([CLI, *args], input=data, env=dict(env, TZ=zone))
                if expected != actual:
                    raise SystemExit(f"local clock differs for {mode} in TZ={zone}")


def precision(env):
    data = next(cases(env["OXISHARK_COMPAT"]))[0]
    legacy = env["OXISHARK_COMPAT"].startswith("4.0.")
    valid = ("e.3", ".3", "e.", "r.03", "dd.9", "e.0")
    for mode in (*valid, "e.10", "e.+2", "e.x", "r.-1"):
        args = ["-nr", "-", "-t", mode, "-Tfields", "-eframe.time_epoch", "-eframe.time_relative"]
        ref, got = [
            subprocess.run([exe, *args], input=data, capture_output=True, env=env, check=False)
            for exe in ("tshark", CLI)
        ]
        if ref.returncode != int(legacy or mode not in valid) or (got.returncode, got.stdout) != (
            ref.returncode,
            ref.stdout,
        ):
            raise SystemExit(f"Timestamp precision differs for {mode}")
        if (
            not legacy
            and mode not in valid
            and got.stderr
            != ref.stderr[ref.stderr.rfind(b"tshark:") :].replace(b"tshark:", b"oxishark:")
        ):
            raise SystemExit(f"Timestamp precision diagnostic differs for {mode}")


def color(env):
    data = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    options = [
        ["-x"],
        ["-Ttabs", "-x"],
        ["--hexdump", "delimit"],
        ["-Tfields", "-eframe.number", "-edns.id"],
        ["--color", "-Tjson", "-edns.id"],
        ["-Tek", "-edns.id", "-Y", "dns"],
        ["-q", "-z", "conv,udp"],
    ]
    if env["OXISHARK_COMPAT"].startswith("4.0"):
        options.append(["-Tjsonraw", "-j", "frame"])
        flags = ["--color", "-edns.id"]
        if pdml.normalized("tshark", env, data, flags) != pdml.normalized(CLI, env, data, flags):
            raise SystemExit("color differs for selected PDML")
    else:
        for flags in (["-Tjsonraw", "-j", "frame"], ["-Tpdml", "-edns.id"]):
            result = subprocess.run(
                [CLI, "-nr", "-", "--color", *flags],
                input=data,
                env=env,
                capture_output=True,
                check=False,
            )
            if result.returncode != 2 or result.stdout:
                raise SystemExit(f"expected rejection of coloring metadata for {flags}")
    for flags in options:
        args = ["-nr", "-", "--color", *flags]
        ref, got = [
            subprocess.check_output([tool, *args], input=data, env=env) for tool in ("tshark", CLI)
        ]
        if ref != got:
            raise SystemExit(f"color differs for {flags}")
    for flag in ("--color=always", "--color=never"):
        ref, got = [
            subprocess.run(
                [tool, "-nr", "-", flag, "-x"],
                input=data,
                env=env,
                capture_output=True,
                check=False,
            )
            for tool in ("tshark", CLI)
        ]
        message = ref.stderr.partition(b"tshark: ")[2].split(b"\n", 1)[0]
        if ref.returncode != got.returncode or got.stderr != b"oxishark: " + message + b"\n":
            raise SystemExit(f"color diagnostic differs for {flag}")
    print(
        f"--color: {len(options)} outputs, PDML, two diagnostics on {env['OXISHARK_COMPAT']}",
        flush=True,
    )


def check():
    env = tshark_table.our_env()
    color(env)
    precision(env)
    if env["OXISHARK_COMPAT"].startswith("4.6."):
        local_clock(env)
    hex_options(env)
    for data, flags in cases(env["OXISHARK_COMPAT"]):
        args = ["-n", "-r", "-", *TSHARK_OPTS_STAGE0, *flags]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if expected != actual:
            raise SystemExit(f"hex dump differs for {flags} on {env['OXISHARK_COMPAT']}")
    print(f"hex dumps identical on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
