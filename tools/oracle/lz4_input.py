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


def check():
    env = tshark_table.our_env()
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
