"""The text of PDML values and PSML cells with every ASCII character in it (#1506).

The comment of a packet reaches `-T pdml -e frame.comment` as it is, and the name in a DNS query
reaches the packet list. Each has to be written with the same escapes as in tshark, and so has the
name of the capture file.
"""

import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
TEXTS = [chr(c) for c in range(1, 128)] + [
    "\u0416",
    "\u20ac",
    "\U0001f600",
    'it\'s <a> & "b"\t\x01',
]
# In the packet list OxiShark writes control characters in a form of its own, on a marked line.
LISTED = [text for text in TEXTS if text.isascii() and text.isprintable() and " " not in text]


def block(kind, body):
    body += bytes(-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


def packet(data, comment=""):
    text = comment.encode()
    options = struct.pack("<HH", 1, len(text)) + text + bytes(-len(text) % 4 + 4) if text else b""
    head = struct.pack("<5I", 0, 0, 0, len(data), len(data))
    return block(6, head + data + bytes(-len(data) % 4) + options)


def query(number, text):
    name = f"a{text}b".encode()
    dns = struct.pack(">6H", number, 0x0100, 1, 0, 0, 0) + bytes([len(name)]) + name
    dns += struct.pack(">BHH", 0, 1, 1)
    udp = struct.pack(">4H", 1024 + number, 53, 8 + len(dns), 0) + dns
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
    return ip + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + udp


def capture():
    start = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    start += block(1, struct.pack("<HHI", 101, 0, 65535))
    comments = [packet(query(0, "x"), f"a{text}b") for text in TEXTS]
    names = [packet(query(number, text)) for number, text in enumerate(LISTED, 1)]
    return start + b"".join(comments + names)


def check():
    env = tshark_table.our_env()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "it's <a> & \t\x01.pcapng"
        path.write_bytes(capture())
        cases = {
            "pdml": (["-Tpdml", "-eframe.comment"], rb'(?:capture_file|comment" value)="[^"]*"'),
            "psml": (["-Tpsml"], rb"<section>Standard query.*</section>"),
        }
        for name, (args, pattern) in cases.items():
            ref, got = (
                re.findall(
                    pattern,
                    subprocess.run(
                        [tool, "-nr", path, *args], env=env, capture_output=True, check=True
                    ).stdout,
                )
                for tool in ("tshark", CLI)
            )
            if ref != got or len(ref) < len(LISTED):
                pairs = [pair for pair in zip(ref, got, strict=False) if pair[0] != pair[1]]
                raise SystemExit(f"{name} text differs: {len(ref)} {len(got)} {pairs[:3]}")
    version = env["OXISHARK_COMPAT"]
    print(f"XML text: {len(TEXTS)} PDML values, {len(LISTED)} PSML cells, identical on {version}")


if __name__ == "__main__":
    check()
