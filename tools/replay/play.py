#!/usr/bin/env python3
"""Plays a capture file into a pipe, as if its packets were arriving now.

    python3 tools/replay/play.py capture.pcap |
        oxiwatch -l -r - --rules my.rules --stdout --log notice

A test tool, not part of a release. The packets keep the pauses between them. `--speed 10` makes
the pauses ten times shorter and moves the times in the packets with them, so that the reader sees
traffic that really is ten times faster; with `--keep-times` the times stay those of the file.
`--speed 0` has no pauses and always keeps the times.
"""

from __future__ import annotations

import argparse
import math
import struct
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import BinaryIO

NANO = 1_000_000_000
# The magic number of a pcap file: byte order, and nanoseconds in a unit of the second time field.
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}

# A packet: its time in nanoseconds since 1970, its bytes, and its length on the wire.
Packet = tuple[int, bytes, int]


def read_pcap(file: BinaryIO) -> tuple[int, Iterator[Packet]]:
    """The link type of a pcap file, and its packets."""
    head = file.read(24)
    if len(head) < 24 or head[:4] not in MAGIC:
        raise SystemExit("not a pcap file (convert others with: oxishark -r in -F pcap -w out)")
    order, unit = MAGIC[head[:4]]
    record = struct.Struct(f"{order}IIII")

    def packets() -> Iterator[Packet]:
        while len(head := file.read(16)) == 16:
            seconds, part, kept, wire = record.unpack(head)
            data = file.read(kept)
            if len(data) < kept:
                break
            yield seconds * NANO + part * unit, data, wire
        else:
            if not head:
                return
        print("play.py: the capture is cut short, without its last packet", file=sys.stderr)

    return struct.unpack(f"{order}I", head[20:])[0], packets()


def pcap_head(link: int = 1) -> bytes:
    """The start of a pcap stream with times in nanoseconds."""
    return struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262_144, link)


def pcap_record(packet: Packet) -> bytes:
    at, data, wire = packet
    return struct.pack("<IIII", at // NANO, at % NANO, len(data), wire) + data


def repeated(packets: Iterable[Packet], times: int, gap: int) -> Iterator[Packet]:
    """The packets again and again, each time moved on to `gap` nanoseconds after the last one."""
    block = list(packets)
    if not block:
        return
    length = max(p[0] for p in block) - block[0][0] + gap
    for n in range(times):
        for at, data, wire in block:
            yield at + n * length, data, wire


def play(
    packets: Iterable[Packet],
    out: BinaryIO,
    speed: float = 1,
    keep_times: bool = False,
    written: Callable[[int, float], None] = lambda _number, _at: None,
) -> None:
    """Writes each packet when it is due, and tells `written` its number (from 0) and the moment
    just before that by the monotonic clock. A late packet is written at once, so that delays do
    not add up."""
    first, start = None, time.monotonic()
    for number, (at, data, wire) in enumerate(packets):
        first = at if first is None else first
        stamp = at
        if speed:
            due = start + (at - first) / NANO / speed
            if (pause := due - time.monotonic()) > 0:
                time.sleep(pause)
            if not keep_times:
                stamp = max(0, first + round((at - first) / speed))
        now = time.monotonic()
        # In one piece and at once, like `tcpdump -U`.
        out.write(pcap_record((stamp, data, wire)))
        out.flush()
        written(number, now)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    add = parser.add_argument
    add("capture", help="a pcap file, or - for the standard input")
    add("--speed", type=float, default=1, help="times faster than it was captured; 0: no pauses")
    add("--keep-times", action="store_true", help="do not change the times in the packets")
    add("--repeat", type=int, default=1, help="play the file so many times, the times going on")
    add("--gap", type=float, default=1, help="seconds between two repetitions (default 1)")
    add("--hold", type=float, default=0, help="keep the pipe open for so many seconds at the end")
    o = parser.parse_args()
    if not all(0 <= x < math.inf for x in (o.speed, o.gap, o.hold)) or o.repeat < 1:
        parser.error("--speed, --gap and --hold need a number from 0 on, --repeat one from 1 on")
    out = sys.stdout.buffer
    if out.isatty():
        parser.error("the output is a capture; send it to a program or a file")
    try:
        file = sys.stdin.buffer if o.capture == "-" else Path(o.capture).open("rb")  # noqa: SIM115
    except OSError as e:
        raise SystemExit(f"{o.capture}: {e.strerror}") from None
    try:
        link, packets = read_pcap(file)
        if o.repeat > 1:
            packets = repeated(packets, o.repeat, round(o.gap * NANO))
        out.write(pcap_head(link))
        out.flush()
        play(packets, out, o.speed, o.keep_times)
        time.sleep(o.hold)
    except BrokenPipeError:
        # The reader has had enough. Nothing is left to flush at the end of the program.
        sys.stderr.close()
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
