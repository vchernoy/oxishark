"""Check the time and its deltas across skipped or untimed packets."""

import random
import re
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


def check_local():
    """`frame.time` and the time of a packet in PDML in several zones: across a change of the clock,
    before and after 1970 there."""
    env = tshark_table.our_env()
    seconds = [0, 4, 86399, 951_782_400, 1_699_163_999, 1_699_164_000, 1_710_054_000, 1_730_595_600]
    seconds += [2**31 - 1, 2**32 - 1]
    frames = [struct.pack("<4I", at, n, 1, 1) + bytes(1) for at in seconds for n in (0, 987654321)]
    classic = struct.pack("<IHH4I", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1) + b"".join(frames)
    zones = [
        None, "", "UTC", "America/New_York", "Europe/Moscow", "Asia/Kolkata", "Australia/Lord_Howe",
        ":Asia/Tokyo", "Etc/GMT+3", "EST5EDT,M3.2.0,M11.1.0", "<+0330>-3:30",
    ]  # fmt: skip
    value = re.compile(rb"^(?!.*(?:<pdml|_index)).*\d\d:\d\d:\d\d.*$", re.MULTILINE)
    old = env["OXISHARK_COMPAT"].startswith("4.0")
    utc = [[f"-T{f}", "-eframe.time_utc"] for f in ("fields", "json", "ek", "pdml")]
    count = 0
    for data in (classic, pcapng("<", sequence=[3, 6, 6, 3])):
        for zone in zones:
            for extra in (
                ["-Tfields", "-eframe.time", "-eframe.time_epoch"],
                ["-Tfields", "-t", "ud", "-eframe.time"],
                ["-Tjson", "-eframe.time", "-eframe.time_delta"],
                ["-Tek", "-eframe.time"],
                ["-Tpdml", "-eframe.time"],
                *([] if old else utc),
            ):
                here = {k: v for k, v in env.items() if k != "TZ"}
                if zone is not None:
                    here["TZ"] = zone
                args = ["-n", "-r", "-", *extra]
                expected = subprocess.check_output(["tshark", *args], input=data, env=here)
                actual = subprocess.check_output([CLI, *args], input=data, env=here)
                # Only the values: the head of PDML and `_index` of JSON have a time of their own.
                expected, actual = (value.findall(text) for text in (expected, actual))
                if zone == "":
                    # The C library reads the zone file `Universal`; without one, that is the name.
                    expected = [line.replace(b" Universal", b" UTC") for line in expected]
                if not expected:
                    raise SystemExit(f"No time in the output of tshark for {extra}")
                if expected != actual:
                    lines = zip(expected, actual, strict=False)
                    first = next((pair for pair in lines if pair[0] != pair[1]), "length")
                    raise SystemExit(f"frame.time differs in {zone} {extra}: {first}")
                count += 1
    print(f"Local time: {count} exact outputs on {env['OXISHARK_COMPAT']}")


def datagram(i):
    """A UDP datagram of one of three conversations."""
    frame = bytes(12) + bytes.fromhex("08004500002000000000401100000a0000010a000002")
    return frame + struct.pack(">HHHH", 1000 + i % 3, 2000, 12, 0) + b"abcd"


def capture(times, packet=datagram):
    """Frames `packet(i)`: Enhanced Packet Blocks `times` seconds after a start, Simple Packet
    Blocks for `None`."""

    def block(kind, body):
        body += bytes(-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)

    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack("<HHI", 1, 0, 0))
    for i, time in enumerate(times):
        frame = packet(i)
        size = len(frame)
        if time is None:
            data += block(3, struct.pack("<I", size) + frame)
        else:
            us = 1_700_000_000_000_000 + round(time * 1_000_000)
            head = struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, size, size)
            data += block(6, head + frame)
    return data


def compare(args, data, times, env):
    expected = subprocess.check_output(["tshark", *args], input=data, env=env)
    actual = subprocess.check_output([CLI, *args], input=data, env=env)
    if expected != actual:
        raise SystemExit(f"{args} differ for the times {times}: {expected!r}, {actual!r}")


def response_times():
    """The time from an ICMP echo request to its reply: always from the times in the file."""

    def echo(i):
        reply, number = i % 2, i // 2 + 1
        total = (0 if reply else 0x0800) + 7 + number
        ends = bytes([10, 0, 0, 2 if reply else 1, 10, 0, 0, 1 if reply else 2])
        head = bytes.fromhex("08004500001c0000000040010000") + ends
        return (
            bytes(12)
            + head
            + struct.pack(">HHHH", 0 if reply else 0x0800, ~total & 0xFFFF, 7, number)
        )

    env = tshark_table.our_env()
    # (long ones are 18 minutes and more, for the format of the number)
    long = [0, 1000, 1000, 2100, 2100, 13100, 13100, 24200, 24200, 1258700, 1258700, 2493200.5]
    sequences = [long, [0, 0.0001, 1, 1.35, 2, 2.5], [None, 0.35], [0.35, None], [None, None]]
    sequences += [[None, 0.25, 0.25, 0.35, 0.5, None], [0.25, None, 1, 1.5, 1.5, None, None, 2]]
    for times in sequences:
        data = capture(times, echo)
        for args in (["-qzicmp,srt"], ["-Tfields", "-eicmp.resptime", "-eicmp.resp_to"]):
            compare(["-nr-", *args], data, times, env)
    print(
        f"ICMP response times with untimed frames: {len(sequences)} captures, 2 equal outputs each"
    )


def statistics():
    """The tables that use times, with frames that have none at any place (#1334)."""
    rng = random.Random(1334)
    sequences = [
        [None, None],
        [None, 0.25, 1.5, None],
        [0.25, None, 1.5],
        [None, 3, 1.5, None, 0.2],
    ]
    for number in range(30):
        time, sequence = 0, []
        for _ in range(rng.randint(2, 9)):
            time = time + rng.choice([0, 0.02, 0.1, 0.35, 1, 2.5]) if number % 3 else rng.random()
            sequence.append(None if rng.random() < 0.3 else round(time, 3))
        sequences.append(sequence)
    env = tshark_table.our_env()
    for times in sequences:
        for tables in (
            [
                "conv,udp",
                "conv,ip,udp.srcport != 1001",
                "endpoints,udp",
                "plen,tree",
                "ip_ttl,tree",
            ],
            ["io,stat,0", "io,stat,1", "io,stat,0.3,udp,udp.srcport == 1000", "io,phs"],
        ):
            args = ["-nqr-"] + [arg for table in tables for arg in ("-z", table)]
            compare(args, capture(times), times, env)
    print(f"Statistics with untimed frames: {len(sequences)} captures, 9 equal tables each")


if __name__ == "__main__":
    check()
    check_local()
    response_times()
    statistics()
