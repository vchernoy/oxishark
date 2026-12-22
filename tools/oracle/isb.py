"""Interface statistics blocks must not become packets or change packet timestamps."""

import struct
import subprocess

import tshark_table
from raw_json import CLI, pcapng


def short_custom_blocks(env):
    count = 0
    for order in ("<", ">"):
        data = pcapng(order)
        first = 92
        second = first + struct.unpack_from(order + "I", data, first + 4)[0]
        for kind in (0xBAD, 0x40000BAD):
            block = struct.pack(order + "III", kind, 12, 12)
            for offset in (first, second, len(data)):
                sample = data[:offset] + block + data[offset:]
                for flags in ([], ["-Yframe.number == 2"]):
                    args = ["-nr-", "-Tfields", "-eframe.number", "-eframe.time_epoch", *flags]
                    ref, got = [
                        subprocess.run(
                            [exe, *args], input=sample, env=env, capture_output=True, check=False
                        )
                        for exe in ("tshark", CLI)
                    ]
                    if (
                        not ref.returncode
                        or (ref.returncode, ref.stdout) != (got.returncode, got.stdout)
                        or b"CB" not in ref.stderr
                        or b"CB" not in got.stderr
                    ):
                        raise SystemExit(
                            f"CB {order} {kind} {offset} {flags}: {ref.returncode}/{got.returncode}"
                        )
                    count += 1
    print(f"Short custom blocks: {count} selections on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    short_custom_blocks(env)
    count = 0
    for order in ("<", ">"):
        data = pcapng(order)
        first = 92  # SHB and two IDBs
        second = first + struct.unpack_from(order + "I", data, first + 4)[0]
        fixed = struct.pack(order + "III", 1, 2, 3)
        received = struct.pack(order + "HHQ", 4, 8, 120) + bytes(4)
        cut = struct.pack(order + "HHI", 4, 8, 0)
        padded = struct.pack(order + "HHI", 1, 1, 65)
        unknown = struct.pack(order + "HH", 55, 65535)
        for offset in (first, second, len(data)):
            for body in (
                b"",
                fixed[:4],
                fixed[:8],
                fixed,
                fixed + received,
                fixed + cut,
                fixed + padded + unknown,
                fixed + bytes(4) + cut,
                fixed + struct.pack(order + "HHI", 4, 4, 7),
                fixed + struct.pack(order + "HH", 0, 8),
            ):
                size = len(body) + 12
                block = struct.pack(order + "II", 5, size) + body + struct.pack(order + "I", size)
                sample = data[:offset] + block + data[offset:]
                args = [
                    "-nr-",
                    "-Tfields",
                    "-eframe.number",
                    "-eframe.interface_id",
                    "-eframe.time_epoch",
                    "-eframe.time_delta",
                ]
                if len(body) > 12:
                    args.extend(["-Y", "frame.number == 2"])
                ref, got = [
                    subprocess.run(
                        [exe, *args], input=sample, env=env, capture_output=True, check=False
                    )
                    for exe in ("tshark", CLI)
                ]
                if ref.stdout != got.stdout or ref.returncode != got.returncode:
                    raise SystemExit(
                        f"ISB {order} {offset} {size}: {ref.returncode} vs {got.returncode}"
                    )
                if len(body) < 12 and not (
                    ref.returncode and b"ISB" in ref.stderr and b"ISB" in got.stderr
                ):
                    raise SystemExit("missing ISB diagnostic")
                if (
                    len(body) > 12
                    and ref.returncode
                    and not (b"option" in ref.stderr and b"option" in got.stderr)
                ):
                    raise SystemExit("missing ISB option diagnostic")
                count += 1
    print(f"ISB: {count} selections on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
