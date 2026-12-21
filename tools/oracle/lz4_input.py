"""LZ4 frames with independent blocks, no local compressor required (#55)."""

import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table
from raw_json import CLI, ROOT


def block(data, stored):
    assert 15 <= len(data) < 64000
    if stored:
        block = struct.pack("<I", len(data) | 0x80000000) + data
    else:
        # One final sequence of literal bytes, no match.
        extra, last = divmod(len(data) - 15, 255)
        payload = b"\xf0" + b"\xff" * extra + bytes([last]) + data
        block = struct.pack("<I", len(payload)) + payload
    return block


def frame(data, *, stored=False):
    # LZ4 frame format v1, independent 64 KiB blocks. 0x82 is the
    # descriptor checksum for FLG=0x60, BD=0x40.
    blocks = b"".join(block(data[i : i + 32768], stored) for i in range(0, len(data), 32768))
    return bytes.fromhex("04224d18604082") + blocks + bytes(4)


def damaged(env):
    data = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    packed = frame(data)
    args = ["-nr-", "-Tfields", "-eframe.number"]
    stored = frame(data, stored=True)
    # Cuts around the global header and the first record boundary (#421).
    end = 40 + int.from_bytes(data[32:36], "little")
    cuts = (0, 4, 20, 23, 24, 25, 40, end - 1, end, end + 1, len(data) - 25, len(data) - 1)
    # Feed a pipe. A seekable stream behaves differently on 4.4 (#420).
    for sample in (
        packed[:-2],
        packed[:-9],
        packed[:6] + b"\x83" + packed[7:],
        stored[:-2],
        *(stored[: 11 + n] for n in cuts),
        stored[:-9],
    ):
        ref = subprocess.run(["tshark", *args], input=sample, capture_output=True, check=False)
        out = subprocess.run([CLI, *args], input=sample, capture_output=True, check=False, env=env)
        if (ref.returncode, ref.stdout) != (out.returncode, out.stdout):
            raise SystemExit(f"LZ4 damage differs on {env['OXISHARK_COMPAT']} at {len(sample)}")

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "stored.lz4"
        path.write_bytes(stored[:-9])
        cmd = ["-nr", str(path), *args[1:]]
        ref = subprocess.run(["tshark", *cmd], capture_output=True, check=False)
        out = subprocess.run([CLI, *cmd], capture_output=True, check=False, env=env)
        if (ref.returncode, ref.stdout) != (out.returncode, out.stdout):
            raise SystemExit(f"Stored LZ4 file differs on {env['OXISHARK_COMPAT']}")

    # No quiet EOF for incomplete stored blocks, partial records or -w.
    for sample, extra in (
        (frame(data, stored=True)[:-9], []),
        (frame(data[:57])[:-2], []),
        (packed[:-2], ["-w", "-"]),
        (stored[:-9], ["-w", "-"]),
    ):
        cmd = [CLI, "-nr-", *(extra or args[1:])]
        out = subprocess.run(cmd, input=sample, capture_output=True, check=False, env=env)
        if out.returncode == 0 or not out.stderr:
            raise SystemExit(f"Missing LZ4 error at {len(sample)} for {cmd}")


def check():
    env = tshark_table.our_env()
    damaged(env)
    count = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("dns_basic.pcap", "rawip_mixed.pcapng", "edge_seed100.pcap"):
            data = (ROOT / "corpus/synthetic" / name).read_bytes()
            flags = ["-n", "-Tfields", "-eframe.number", "-eframe.len", "-edns.qry.name"]
            reference = subprocess.check_output(["tshark", "-r-", *flags], input=data)
            for compressed in (
                frame(data),
                frame(data, stored=True),
                frame(data[:57]) + frame(data[57:], stored=True),
            ):
                path = Path(tmp) / "archive.bin"
                path.write_bytes(compressed)
                for arg in ("-", str(path)):
                    for tool in ("tshark", CLI):
                        got = subprocess.check_output(
                            [tool, "-r", arg, *flags],
                            input=compressed if arg == "-" else None,
                            env=env,
                        )
                        if got != reference:
                            raise SystemExit(f"LZ4 input differs on {tool} for {name} via {arg}")
                    count += 1
    print(f"LZ4: {count} exact outputs on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
