"""Check the time and its deltas across skipped or untimed packets."""

import struct
import subprocess

import tshark_table
from raw_json import CLI, pcapng


def check():
    env = tshark_table.our_env()
    classic = struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(
        struct.pack("<4I", secs, micros, 1, 1) + bytes(1)
        for secs, micros in [(4, 100000), (5, 500000), (3, 800000), (2, 900000), (5, 0), (5, 0)]
    )
    nanos = struct.pack("<IHH4I", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1) + b"".join(
        struct.pack("<4I", secs, ns, 1, 1) + bytes(1)
        for secs, ns in [(4, 999999999), (5, 1), (5, 0), (5, 0), (4, 999999999)]
    )
    fields = [
        "-eframe.number",
        "-eframe.time_epoch",
        "-eframe.time_relative",
        "-eframe.time_delta",
        "-eframe.time_delta_displayed",
    ]
    count = 0
    for data in (
        classic,
        nanos,
        pcapng("<", sequence=[3, 6, 6, 3, 6, 6]),
        pcapng(">", sequence=[6, 6, 3, 6, 6]),
    ):
        for extra in (
            ["-Tfields"],
            ["-Tfields", "-t", "r", "-Y", "frame.number != 1 && frame.number != 4"],
            ["-Tfields", "-u", "hms", "-Y", "frame.number != 3"],
            ["-Tjson", "-Y", "frame.number >= 2"],
            ["-Tek", "-t", "dd"],
            ["-Tfields", "-Y", "frame.time_relative < 0"],
            ["-Tfields", "-Y", "frame.time_relative >= 0.000000001"],
            ["-Tfields", "-Y", "frame.time_delta"],
            ["-Tfields", "-Y", "frame.time_delta < 0"],
            ["-Tfields", "-Y", "frame.time_delta_displayed == 0"],
            ["-Tfields", "-Y", "frame.number == 1 || frame.time_delta_displayed > 0"],
            ["-Tjson", "-Y", "frame.time_delta != frame.time_relative"],
            ["-Tek", "-Y", "frame.time_relative && frame.time_delta >= 0"],
            ["-Tfields", "-Y", "frame.time_epoch"],
            ["-Tfields", "-Y", "!frame.time_epoch"],
            ["-Tfields", "-Y", "frame.time_epoch < 5"],
        ):
            args = ["-n", "-r", "-", *extra, *fields]
            expected = subprocess.check_output(["tshark", *args], input=data, env=env)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if expected != actual:
                raise SystemExit(f"Time fields differ for case {count} on {env['OXISHARK_COMPAT']}")
            if "-Y" in args:
                reference = subprocess.check_output(
                    [CLI, "--reference", *args], input=data, env=env
                )
                if actual != reference:
                    raise SystemExit(f"Time reference differs for case {count}")
            count += 1
    print(f"Time fields: {count} exact outputs on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
