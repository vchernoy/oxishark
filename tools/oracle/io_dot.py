"""io,stat with integer intervals written with a dot (`1.0`, `1.`, `2.0e0`, `0.9999999`) (#178).

tshark 4.2.2 prints these tables with six decimals, and in about half of the runs it dies with
SIGFPE and no output (not reproducible, the same command passes on the next try). So the tshark
side is run again after a SIGFPE (up to 40 times) and compared with oxishark, which never crashes.
4.4 and 4.6 keep the decimals as they were written.
"""

import os
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
SPECS = ["1", "1.0", "1.", "2.0", "0.9999999", "1.0000000", "2.0e0", "2.00E+0", "0.20e1", "10.0",
         "1.5", "0.5", "100.0"]  # fmt: skip
TRIES = 40


def tshark_table_for(args, data):
    """tshark's stdout, or None when every try died of SIGFPE."""
    for _ in range(TRIES):
        r = subprocess.run(["tshark", *args], input=data, capture_output=True, check=False)
        if r.returncode == 0:
            return r.stdout
        if r.returncode not in (-8, 136):
            raise SystemExit(f"tshark {args}: rc {r.returncode}")
    return None


def boundary_tables(first, packet, env):
    """Check the explicit last bucket at whole-capture precision (#305)."""
    durations = (
        1,
        499,
        500,
        501,
        999,
        1234499,
        1234500,
        1234501,
        1234999,
        9999999,
        10000000,
        10049000,
        10050000,
        10051000,
        19355676,
        19999999,
        99555555,
    )
    cases = [(us, us) for us in durations]
    cases.extend((19355676, iv) for iv in (0, 19355675, 19355677))
    for us, iv in cases:
        sec, frac = divmod(us, 1000000)
        data = first + struct.pack("<II", 1 + sec, frac) + packet
        interval = f"{iv // 1000000}.{iv % 1000000:06}" if iv else "0"
        args = ["-r", "-", "-n", "-q", "-z", "io,stat," + interval]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if actual != expected:
            raise SystemExit(f"duration {us} us, interval {interval}: {expected!r} vs {actual!r}")
    print(f"io,stat boundary: {len(cases)} exact tables on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    source = (ROOT / "corpus/loopback/dns_loopback.pcap").read_bytes()
    packet = source[32 : 40 + int.from_bytes(source[32:36], "little")]
    first = source[:24] + struct.pack("<II", 1, 0) + packet
    data = first + struct.pack("<II", 20, 355676) + packet  # 19.355676 s long
    boundary_tables(first, packet, env)
    done = 0
    for spec in SPECS:
        args = ["-r", "-", "-n", "-q", "-z", "io,stat," + spec]
        expected = tshark_table_for(args, data)
        if expected is None:
            print(f"io,stat,{spec}: tshark died of SIGFPE in all {TRIES} runs, not compared")
            continue
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if actual != expected:
            raise SystemExit(f"io,stat,{spec} differs on {env['OXISHARK_COMPAT']}")
        done += 1
    print(f"io,stat with written decimals: {done} exact tables on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
