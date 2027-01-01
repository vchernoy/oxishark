"""Dates in display filters, `-Y 'frame.time > "2023-11-14 22:13:20"'` (#1241).

The packets of one capture have irregular times around the changes of the clock. The time of each is
written in the forms that tshark reads, with and without a zone, and must select the same packets.
A few filters with operators, functions and texts that are no dates follow.

    python3 tools/oracle/dates.py [seed]
"""

import os
import random
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
ENV = tshark_table.our_env()
OLD = ENV["OXISHARK_COMPAT"].startswith("4.0")
ZONES = ["UTC", "America/New_York", "Europe/Berlin", "Asia/Kolkata", "Australia/Lord_Howe"]
# Noon of days with a change of the clock in one of the zones, a leap day and the first one.
DAYS = [(2023, 3, 12), (2023, 11, 5), (2023, 3, 26), (2023, 10, 29), (2023, 4, 2), (2024, 2, 29)]
NAMED = {"EST": -5, "edt": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6, "PST": -8, "Pdt": -7}
NAMED |= {"UT": 0, "GMT": 0, "Z": 0, "A": 1, "I": 9, "L": 11, "M": 12, "N": -1, "Y": -12}

DAY = '"2023-11-05"'
FILTERS = [
    "frame.time",
    "!frame.time",
    f"frame.time > {DAY}",
    f"frame.time_utc > {DAY}",
    f"frame.time_epoch > {DAY}",
    f"frame.time_relative > {DAY}",
    f"{DAY} < frame.time",
    f'"2023-03-26" < frame.time < {DAY}',
    f'frame.time in {{"2023-03-26" .. {DAY}, 2024-02-28 .. 2024-03-01}}',
    f'frame.time not in {{"2023-03-26" .. {DAY}}}',
    f"any frame.time >= {DAY}",
    f"all frame.time >= {DAY}",
    f"count(frame.time) == 1 && frame.time > {DAY}",
    f'max(frame.time) > {DAY} and min(frame.time, "2023-12-01") > {DAY}',
    f"max(frame.time, frame.time_epoch) > {DAY}",
    f"max(frame.time, frame.time_relative) > {DAY}",
    "frame.time == frame.time_epoch",
    "frame.time > frame.time_relative",
    "frame.time_epoch > frame.time_relative",
    f"frame.time - 3600 > {DAY}",
    f"frame.time > {DAY} + 3600",
    f"frame.time - frame.time_relative < {DAY}",
    "frame.time - frame.time_epoch == 0",
    "abs(frame.time) > 1700000000",
    "-frame.time < -1700000000",
    "frame.time > 1700000000.5",
    "frame.time_epoch > 1700000000.5",
    "1700000000 < frame.time",
    "frame.time > -5",
    "frame.time > 2023-11-05T04:30",
    "frame.time > 2023-11-05T04:30:00.5Z",
    "frame.time > 2023-11-05T04:30:00-05:00",
    "frame.time > 2023-11-05T04:30:00+05:00",
    "frame.time > 2023-11-05 + 5",
    "frame.time > tcp",
    "frame.time > 'a'",
    "frame.time > .5",
    'frame.time contains "2023"',
    'frame.time matches "2023"',
    'frame.time[0:4] == "2023"',
    'string(frame.time) contains "2023"',
    "frame.time & 1",
]
# Times that a clock shows twice, or skips. (In a list tshark's choice depends on the ones before.)
CHANGES = [
    ("America/New_York", ["2023-11-05 01:30", "2023-11-05 02:00", "2023-03-12 02:30"]),
    ("Europe/Berlin", ["2023-10-29 02:30", "2023-10-29 03:00", "2023-03-26 02:30"]),
    ("Australia/Lord_Howe", ["2023-04-02 01:45", "2023-10-01 02:15"]),
]
# Texts after `frame.time > `; the last ones are refused.
TEXTS = """
2023-11-05|2023-11-5|2023-11-05 |2023-02-29|2023-04-31|2023-11-05 UTC|2023-11-05 EST
2023-11-05+02:00|2023-11-05T04:30|2023-11-05 4:30|2023-11-05 04:30 UTC|2023-11-05 04:30:60
2023-11-05 04:30:00,25|Nov 5, 2023 04:30:00|nov  5,2023 04:30:00|Nov 5, 2023 04:30:00 UTC
Nov 5, 2023 04:30:00.25 UTC
2023-11-05 04:30:00+02|2023-11-05 04:30:00+0230|2023-11-05 04:30:00 +02:30|2023-11-05 04:30:00UTC
1700000000|1700000000.25|-1|2023-11-05 04:30:00 J
2023|2023-11|2023-13-01|2023-00-01|2023-11-32|2023/11/05|20231105T043000Z|5 Nov 2023|Novem 5, 2023
2023-11-05 24:00|2023-11-05 04:60|2023-11-05 04:30:62|2023-11-05 04:30.5|2023-11-05x
2023-11-05T04:30:00 |2023-11-05T04:30:00 Z|2023-11-05T04:30:00UTC|2023-11-05T04:30:00EST
2023-11-05 04:30:00 CET|2023-11-05 04:30:00 K|2023-11-05 04:30:00 gmt|2023-11-05 04:30:00 UTC+1
2023-11-05 04:30:00+12345|2023-11-05 04:30:00+|now|1e9|0x65|1700000000Z
""".replace("\n", "|").strip("|")


def capture(times):
    """Frames at these nanoseconds since 1970."""

    def block(kind, body):
        size = struct.pack("<I", len(body) + 12)
        return struct.pack("<I", kind) + size + body + size

    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack("<HHIHHB3xI", 1, 0, 0, 9, 1, 9, 0))
    for t in times:
        data += block(6, struct.pack("<5I", 0, t >> 32, t & 0xFFFFFFFF, 4, 4) + b"abcd")
    return data


def passing(program, data, text, zone):
    """The frames that pass the filter; `None` if it is refused."""
    args = [program, "-n", "-r", "-", "-Y", text, "-Tfields", "-eframe.number"]
    env = ENV | {"TZ": zone}
    run = subprocess.run(args, input=data, capture_output=True, env=env, check=False)
    return run.stdout.split() if run.returncode == 0 else None


def written(rng, nanos, zone):
    """A time as a text that tshark reads, in quotes."""
    suffixes = [("", None), ("Z", 0), (" UTC", 0)]
    hours, minutes = rng.randint(0, 14), rng.choice([0, 30, 45])
    sign = rng.choice([1, -1])
    offset = sign * (hours * 60 + minutes) * 60
    mark = "-+"[sign > 0]
    suffixes.append((f"{mark}{hours:02}{rng.choice(['', ':'])}{minutes:02}", offset))
    if not OLD:
        suffixes += [(" " + suffixes[-1][0], offset)] * 2
        suffixes += [(" " + name, NAMED[name] * 3600) for name in rng.sample(sorted(NAMED), 3)]
    there = datetime.fromtimestamp(nanos // 10**9, ZoneInfo(zone))
    twice = there.replace(fold=0).utcoffset() != there.replace(fold=1).utcoffset()
    suffix, offset = rng.choice(suffixes[1:] if twice else suffixes)
    if offset is not None:
        there = there.astimezone(timezone(timedelta(seconds=offset)))
    clock = f"{there:%H:%M:%S}"
    if nanos % 10**9:
        clock += f".{nanos % 10**9:09}".rstrip("0")
    forms = [f"{there:%Y-%m-%d} {clock}"]
    if suffix in ("", "Z", "-0000") or suffix[0] in "+-":
        forms.append(f"{there:%Y-%m-%d}T{clock}")
    if not OLD or suffix in ("", " UTC"):
        forms.append(f"{there:%b} {there.day}, {there.year} {clock}")
        forms.append(f"{there:%b} {there.day:2}, {there.year} {clock}")
    if not OLD:
        forms.append(f"{there:%B} {there.day}, {there.year} {clock}")
        forms.append(f"{nanos // 10**9}.{nanos % 10**9:09}")
        suffix = "" if (form := rng.choice(forms)) is forms[-1] else suffix
    else:
        form = rng.choice(forms)
    return f'"{form}{suffix}"'


def main():
    rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1241)
    times = []
    for day in DAYS:
        noon = int(datetime(*day, 12, tzinfo=timezone.utc).timestamp())
        for quarter in range(-120, 120):
            second = noon + quarter * 900 + rng.randint(0, 899)
            times.append(second * 10**9 + rng.choice([0, 0, 5 * 10**8, rng.randint(1, 999999999)]))
    data = capture(times)

    cases = [(text, zone) for text in FILTERS for zone in ZONES[:2]]
    cases += [(f'frame.time > "{text}"', ZONES[1]) for text in TEXTS.split("|")]
    cases += [(f'frame.time > "{text}"', zone) for zone, texts in CHANGES for text in texts]
    for zone in ZONES:
        for field in ("frame.time", "frame.time" if OLD else "frame.time_epoch"):
            for _ in range(6):
                some = rng.sample(times, 40)
                texts = ", ".join(written(rng, t, zone) for t in some)
                cases.append((f"{field} in {{{texts}}}", zone))

    def compare(case):
        return [passing(program, data, *case) for program in ("tshark", CLI)]

    with ThreadPoolExecutor(os.cpu_count()) as pool:
        for (text, zone), (theirs, ours) in zip(cases, pool.map(compare, cases), strict=True):
            if theirs != ours:
                raise SystemExit(
                    f"Dates differ in {zone}: {text}\ntshark   {theirs}\noxishark {ours}"
                )
    version = ENV["OXISHARK_COMPAT"]
    print(f"Dates in filters: {len(cases)} filters select the same packets on {version}")


if __name__ == "__main__":
    main()
