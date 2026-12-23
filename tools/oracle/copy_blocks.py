"""Save pcapng files whose packets have statistics, secrets, names and interfaces around them.

`-w` of both programs on the same files (#773): seeded random orders of the blocks that dumpcap,
editcap and Wireshark write, whole and selected, to pcapng and pcap, from a file and a pipe. The
section header names the program and is not compared, nor is the order of the records inside a
Name Resolution Block, which tshark changes.
"""

import random
import struct
import subprocess
import tempfile
from pathlib import Path

import tshark_table
from save import CLI

ROOT = Path(__file__).resolve().parents[2]
SECTION, NAMES, STATISTICS, SECRETS = 0x0A0D0D0A, 4, 5, 10
UNKNOWN = 0x80000001  # for local use
PACKET = b"\x06\0\0\0"
END = bytes(4)
FRAME = bytes([2] * 12) + b"\x88\xb5" + bytes(range(30))


def block(kind, body):
    body += bytes(-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


def option(code, value):
    return struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)


def interface(number):
    options = option(2, b"eth%d" % number)
    if number % 2:
        options += option(9, b"\x09")
    return block(1, struct.pack("<HHI", 1, 0, 262144) + options + END)


def packet(rng, interfaces):
    data = FRAME[: rng.randint(14, len(FRAME))]
    options = rng.choice((b"", option(1, b"note") + END))
    head = struct.pack(
        "<5I", rng.randrange(interfaces), 0, rng.randrange(1 << 30), *[len(data)] * 2
    )
    return block(6, head + data + bytes(-len(data) % 4) + options)


def metadata(rng, interfaces):
    """One block that is not a packet."""
    kind = rng.choice((STATISTICS, SECRETS, NAMES, UNKNOWN))
    if kind == STATISTICS and (interfaces or rng.random() < 0.3):
        count = option(4, struct.pack("<Q", rng.randrange(1 << 40)))
        options = rng.choice((b"", count + END, option(1, b"by dumpcap") + count + END))
        # Sometimes of an interface that is not described, or not yet.
        number = rng.randrange(interfaces + (rng.random() < 0.2 or not interfaces))
        return block(kind, struct.pack("<3I", number, 0, 7) + options)
    if kind == SECRETS:
        key = rng.choice((b"", b"CLIENT_RANDOM 00 11\n", b"LOCAL_STATIC_PRIVATE_KEY = AA=\n"))
        options = rng.choice((b"", option(1, b"secret") + END))
        head = struct.pack("<II", rng.choice((0x544C534B, 0x57474B4C)), len(key))
        return block(kind, head + key + bytes(-len(key) % 4) + options)
    if kind == NAMES:
        records = option(1, bytes([192, 0, 2, 1]) + b"host\0")
        if rng.random() < 0.5:
            records += option(2, bytes(15) + b"\x01six\0")
        return block(kind, records + END)
    return block(UNKNOWN, b"local")


def capture(rng):
    data = block(SECTION, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    if rng.random() < 0.3:
        data += metadata(rng, 0)
    count = 0
    for _ in range(rng.randint(1, 2)):
        data += interface(count)
        count += 1
        if rng.random() < 0.4:
            data += metadata(rng, count)
    for _ in range(rng.randint(0, 5)):
        for _ in range(rng.choice((0, 0, 1, 2))):
            data += metadata(rng, count)
        if rng.random() < 0.25:
            data += interface(count)
            count += 1
            for _ in range(rng.choice((0, 1, 2))):
                data += metadata(rng, count)
        data += packet(rng, count)
    for _ in range(rng.randint(0, 2)):
        data += metadata(rng, count)
    return data


def comparable(data):
    """The blocks after the section header, with the records of a name block sorted."""
    if data is None:
        return None
    if not data.startswith(struct.pack("<I", SECTION)):
        return data
    rows = []
    pos = 0
    while pos < len(data):
        kind, size = struct.unpack_from("<II", data, pos)
        row = data[pos : pos + size]
        pos += size
        if kind == UNKNOWN:
            continue  # 4.6.4 writes blocks of unknown types, less their last four bytes
        if kind == NAMES:
            records, at = [], 8
            while row[at : at + 4] != END:
                length = struct.unpack_from("<H", row, at + 2)[0]
                records.append(row[at : at + 4 + length])
                at += 4 + (length + 3) // 4 * 4
            row = (kind, sorted(records), row[at:-4])
        rows.append(row)
    return rows[1:]


def save(tool, data, extra, pipe, env):
    """The saved file, or `None` if there is none, and whether the tool succeeded."""
    with tempfile.TemporaryDirectory() as tmp:
        source, dest = Path(tmp) / "in.pcapng", Path(tmp) / "out"
        source.write_bytes(data)
        args = [tool, "-nr", "-" if pipe else source, *extra, "-w", dest]
        result = subprocess.run(
            args, input=data if pipe else None, check=False, stderr=subprocess.DEVNULL, env=env
        )
        return dest.read_bytes() if dest.exists() else None, result.returncode == 0


def injected():
    """TLS keys put into a real capture by editcap."""
    with tempfile.TemporaryDirectory() as tmp:
        keys, dest = Path(tmp) / "keys.log", Path(tmp) / "out.pcapng"
        keys.write_text(f"CLIENT_RANDOM {'0a' * 32} {'0b' * 48}\n")
        source = ROOT / "corpus/synthetic/tls_handshakes.pcap"
        subprocess.check_call(["editcap", "--inject-secrets", f"tls,{keys}", source, dest])
        return dest.read_bytes()


def check():
    env = tshark_table.our_env()
    rng = random.Random(773)
    selections = [
        [],
        ["-Y", "frame.number == 2"],
        ["-Y", "frame.number > 2"],
        ["-Y", "frame.number == 0"],
        ["-c", "1"],
        ["-F", "pcap"],
        ["-F", "nsecpcap"],
    ]
    cases = [(injected(), extra) for extra in selections]
    cases += [(capture(rng), selections[i % len(selections)]) for i in range(140)]
    whole = len(cases)
    # Captures cut anywhere after the section header: what is saved, or that nothing is.
    for i in range(140):
        data = capture(rng)
        cases.append((data[: rng.randint(29, len(data) - 1)], selections[i % len(selections)]))
    empty = 0
    for number, (data, extra) in enumerate(cases):
        pipe = number % 3 == 0
        results = [save(tool, data, extra, pipe, env) for tool in ("tshark", CLI)]
        want, got = [(comparable(saved), success) for saved, success in results]
        if number >= whole and want == (b"", False) and env["OXISHARK_COMPAT"].startswith("4.6"):
            # A cut capture with no selected packet: 4.6.4 leaves an empty file, oxishark
            # one without packets, as 4.2 and 4.4 do.
            empty += 1
            want = got if not got[1] and all(row[:4] != PACKET for row in got[0]) else want
        if want != got or number < whole and not want[1]:
            raise SystemExit(f"copy {number} {extra} {pipe=} differs:\n{want}\n{got}\n{data.hex()}")
    print(
        f"pcapng copies with other blocks: {len(cases)}, {len(cases) - whole} of them cut, "
        f"match tshark {env['OXISHARK_COMPAT']}" + f" ({empty} empty files there)" * (empty > 0)
    )


if __name__ == "__main__":
    check()
