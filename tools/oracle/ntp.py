"""Compare the NTP flags, stratum and exponents, including control and private modes."""

import random
import struct
import subprocess

import tshark_table
from ah import CLI, record


def packet(v6, src, dst, payload, cut=None):
    udp = struct.pack(">HHHH", src, dst, 8 + len(payload), 0) + payload
    return record(v6, 17, udp, len(udp) if cut is None else 8 + cut)


def hierarchy(env):
    """Compare individual UDP chains, including short snapshots and short datagrams."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-r", "-", "-q"]
    number = 0
    for v6 in (False, True):
        for mode in range(8):
            size = {6: 12, 7: 4}.get(mode, 48)
            payload = bytes([32 + mode]) + bytes(size - 1)
            for cut in (0, 1, size - 1, size):
                for record_bytes in (
                    packet(v6, 42000, 123, payload[:cut]),
                    packet(v6, 123, 42000, payload, cut),
                ):
                    data.extend(record_bytes)
                    number += 1
                    args.extend(["-z", f"io,phs,frame.number=={number}"])
    # Inspect trailing bytes after complete headers. A control request
    # with a nonzero count need not read the same padding as an empty one.
    for mode, size, count in ((3, 48, 0), (6, 12, 0), (6, 12, 1), (6, 12, 5), (7, 4, 0)):
        header = bytes([32 + mode]) + bytes(size - 2) + bytes([count])
        for length in (1, 3, 4, 5, 20, 24, 25, 28, 32, 52):
            tail = (
                (struct.pack(">HH", 0x1234, 16) + bytes(length))[:length]
                if mode == 3
                else bytes(length)
            )
            for cut in sorted({0, min(4, length), min(5, length), length - 1, length}):
                data.extend(packet(True, 123, 42000, header + tail, size + cut))
                number += 1
                args.extend(["-z", f"io,phs,frame.number=={number}"])
    want = subprocess.check_output(["tshark", *args], input=data, env=env)
    got = subprocess.check_output([CLI, *args], input=data, env=env)
    if want != got or want.count(b"Filter:") != number:
        raise SystemExit(f"NTP hierarchy differs on {env['OXISHARK_COMPAT']}")
    print(f"NTP hierarchy: {number} exact tables")


def control(rng):
    """A random control message (mode 6) and where its capture ends, None for a whole one."""
    operation = rng.choice([0, 1, 1, 2, 2, 3, 4, 5, 6, 7, 8, rng.randrange(32)])
    association = rng.choice([0, 0, 7])
    if rng.random() < 0.5:
        text = b", ".join(rng.choice(ITEMS) for _ in range(rng.randrange(1, 5)))
    else:
        text = bytes(rng.choice(SYMBOLS) for _ in range(rng.randrange(20)))
    count = max(
        0, rng.choice([len(text), len(text), len(text) + rng.randrange(9), 4 * (len(text) // 4)])
    )
    tail = bytes(rng.choice([0, 0, rng.randrange(8), 20, 24, 28, rng.randrange(60)]))
    flags = rng.choice([0, 0x80, 0xA0, 0xC0]) | operation
    header = struct.pack(">BBHHHHH", 0x16, flags, 1, 0, association, 0, count)
    message = (header + text + tail)[: rng.choice([1000, 1000, rng.randrange(40)])]
    cut = rng.choice([None, None, rng.randrange(len(message) + 1)])
    # On 4.6 a capture that ends just before an authenticator is short in the hierarchy only.
    aligned = (12 + count + 7) // 8 * 8
    return message, None if cut in (16, aligned) else cut


def private(rng, code):
    """The same for a private message (mode 7), long enough on the wire if the capture is cut."""
    items = rng.choice([0, 1, 1, 1, 2, 3])
    size = rng.choice([0, 8, 19, 20, 72, rng.randrange(200)])
    flags = rng.choice([0x17, 0x97])
    authenticated = rng.choice([0, 0, 0x80])
    implementation = rng.choice([3, 3, 3, 2])
    header = struct.pack(">BBBBHH", flags, authenticated, implementation, code, items, size)
    data = rng.choice([bytes(1200), bytes([1]) * 1200, rng.randbytes(1200)])
    if rng.random() < 0.3:
        return header + data, rng.randrange(700)
    return (header + data)[: rng.choice([rng.randrange(60), rng.randrange(400)])], None


# Parts of the text in a control message, and the bytes that its reading depends on.
ITEMS = [b"a=1", b'b="x y"', b"c", b"d='q r'", b"e=1.5", b'f="a, b=c"', b"g= 2", b'h=""', b"i j=3"]
SYMBOLS = b"aab1.==,,  \n\0\"'\\:"


def lengths(env):
    """Which control and private messages are malformed or short, by what they announce."""
    rng = random.Random(1369)
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    messages = [control(rng) for _ in range(12000)]
    messages += [private(rng, code) for code in range(50) for _ in range(160)]
    for number, (message, cut) in enumerate(messages):
        ports = (42000, 123) if number % 2 else (123, 42000)
        data.extend(packet(False, *ports, message, cut))
    for name in ("_ws.malformed", "_ws.short"):
        args = ["-nr", "-", "-Y", name, "-Tfields", "-eframe.number"]
        want = subprocess.check_output(["tshark", *args], input=data, env=env).split()
        got = subprocess.check_output([CLI, *args], input=data, env=env).split()
        differ = sorted(set(map(int, want)) ^ set(map(int, got)))
        if differ or not want:
            shown = [(messages[n - 1][0].hex(), messages[n - 1][1]) for n in differ[:5]]
            raise SystemExit(f"NTP {name}: {len(differ)} frames differ, like {differ[:5]} {shown}")
        print(f"NTP: the same {len(want)} of {len(messages)} messages are {name}")


def check():
    env = tshark_table.our_env()
    # 4.0 prints the octets as unsigned (#398).
    signed = not env["OXISHARK_COMPAT"].startswith("4.0.")
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for flags in range(256):
            payload = bytes([flags]) + bytes(47)
            data.extend(packet(v6, 42000, 123, payload))
            data.extend(packet(v6, 123, 42000, payload))
        for value in range(256):
            data.extend(packet(v6, 123, 42000, bytes([36, value]) + bytes(46)))
        maximum = 255
        for value in range(maximum + 1):
            payload = bytes([36, 1, value, maximum - value]) + bytes(44)
            data.extend(packet(v6, 123, 42000, payload))
        for mode in range(8):
            payload = bytes([32 + mode, 1, 6, maximum]) + bytes(44)
            for cut in (0, 1, 2, 3, 4, 47):
                data.extend(packet(v6, 42000, 123, payload, cut))
                data.extend(packet(v6, 123, 42000, payload[:cut]))
            for ports in ((42000, 42001), (53, 123), (123, 53), (123, 123)):
                data.extend(packet(v6, *ports, payload))
        for index, ports in enumerate(((42000, 123), (123, 42001), (53, 123), (123, 80))):
            header = struct.pack(">HHIIHHHH", *ports, 1, 0, 0x5018, 4096, 0, 0)
            payload = bytes([0x23 + index])
            data.extend(record(v6, 6, header + payload, len(header) + 1))
    filters = [
        "",
        "ntp",
        "not ntp",
        "ntp.flags == 0x23",
        "ntp.flags.vn == 4 && ntp.flags.mode == 4",
        "ntp.flags.li == 3",
        "ntp.stratum",
        "ntp.stratum == 0",
        "ntp.stratum >= 2 && ntp.stratum <= 15",
        "ntp.stratum == 255",
        "ntp.ppoll && !ntp.precision",
        "ntp.precision == 127",
        "ntp.flags.mode == 7 && !ntp.flags.li",
    ]
    if signed:
        filters.extend(
            [
                "ntp.ppoll < -127",
                "ntp.precision < 0",
                "ntp.ppoll in {-127, -1, 0, 127}",
                "ntp.precision >= -20 && ntp.precision <= -1",
                "ntp.ppoll > ntp.precision",
            ]
        )
    else:
        filters.extend(
            [
                "ntp.ppoll == 255",
                "ntp.precision >= 128",
                "ntp.ppoll in {0, 127, 128, 255}",
                "ntp.precision >= 128 && ntp.precision <= 254",
                "ntp.ppoll > ntp.precision",
                "ntp.stratum < ntp.ppoll",
            ]
        )
    hierarchy(env)
    lengths(env)
    for expr in filters:
        args = ["-nr", "-", "-Tfields", "-eframe.number"]
        for field in (
            "ntp.flags",
            "ntp.flags.li",
            "ntp.flags.vn",
            "ntp.flags.mode",
            "ntp.stratum",
            "ntp.ppoll",
            "ntp.precision",
        ):
            args.extend(["-e", field])
        if expr:
            args.extend(["-Y", expr])
        want = subprocess.check_output(["tshark", *args], input=data, env=env)
        got = subprocess.check_output([CLI, *args], input=data, env=env)
        if "ntp.ppoll" in expr or "ntp.precision" in expr:
            reference = subprocess.check_output([CLI, "--reference", *args], input=data, env=env)
            if reference != got:
                raise SystemExit(f"NTP reference differs for {expr!r} on {env['OXISHARK_COMPAT']}")
        if got != want:
            raise SystemExit(f"NTP selection differs for {expr!r} on {env['OXISHARK_COMPAT']}")
    print(f"NTP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
