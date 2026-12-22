"""Compare the echo pairing fields (`icmp.resp_to`, `icmp.resptime`, and the `icmpv6` pair).

The captures of `icmp_srt.py` (matching rules: identifier, sequence, adjusted checksum, endpoints)
are read through `-T fields`, `-T json` and `-T ek`, with and without a display filter on the
field, and a seeded sweep of 2 x 3000 reply delays checks how the double is printed (fifteen
significant digits, an exponent below 1e-4).
"""

import os
import random
import struct
import subprocess
from pathlib import Path

import tshark_table
from icmp_srt import HEADER, packet, sample

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")


def run(exe, args, data):
    return subprocess.run(
        [exe, "-nr", "-", *args],
        check=False,
        input=data,
        capture_output=True,
        env=tshark_table.our_env(),
    ).stdout


def expect(name, args, data):
    want, got = run("tshark", args, data), run(CLI, args, data)
    if want != got:
        raise SystemExit(f"{name} {args}: expected {want[:200]!r}, got {got[:200]!r}")


def stamped(v6, sec, nsec, reply, seq):
    frame = packet(v6, 0, seq, 42, 0, reply)
    struct.pack_into("<II", frame, 0, sec, nsec)
    return bytes(frame)


def sweep(v6):
    rng = random.Random(7 + v6)
    frames = []
    for seq in range(1, 3001):
        base = rng.choice([10, 10**9, 2 * 10**9])
        kind = rng.random()
        if kind < 0.3:
            delta = rng.randint(-(10**6), 10**6)
        elif kind < 0.6:
            delta = rng.randint(-(10**10), 10**10)
        elif kind < 0.9:
            delta = int(rng.random() * 10 ** rng.randint(1, 18)) * rng.choice([1, -1])
        else:
            delta = rng.choice([1, -1, 10**6, 5 * 10**5, 999999999, 10**9, -(10**9)])
        t = max(0, min(base * 10**9 + delta, 4294967295 * 10**9 + 999999999))
        frames.append(stamped(v6, base, 0, False, seq))
        frames.append(stamped(v6, t // 10**9, t % 10**9, True, seq))
    return HEADER + b"".join(frames)


def check():
    count = 0
    for v6 in (False, True):
        proto = "icmpv6" if v6 else "icmp"
        seq = "icmpv6.echo.sequence_number" if v6 else "icmp.seq"
        fields = ["frame.number", f"{proto}.resp_to", f"{proto}.resptime", seq]
        selected = [arg for name in fields for arg in ("-e", name)]
        for name, packets in sample(v6):
            data = HEADER + b"".join(packets)
            for tail in ([], ["-Y", f"{proto}.resp_to"], ["-Y", f"{proto}.resp_to == 1"]):
                expect(name, ["-Tfields", *selected, *tail], data)
            for fmt in ("json", "ek"):
                expect(name, ["-T", fmt, *selected], data)
            count += 1
        expect("sweep", ["-Tfields", *selected], sweep(v6))
    version = tshark_table.our_env()["OXISHARK_COMPAT"]
    print(f"ICMP pairs: {count} captures and 2 delay sweeps on {version}")


if __name__ == "__main__":
    check()
