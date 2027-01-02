"""The local time of `oxishark` is that of the zone Windows is set to (#1551).

Sets one zone after another with `tzutil` and compares `frame.time` with the local time of the C
library, which Python has too and which tshark 4.6.10 shows. The zone of before is set again at the
end. `--all` takes every zone of `tzutil /l`, and `--tshark PATH` compares with that tshark as well.
"""

import argparse
import calendar
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import time

OURS = os.path.join("target", "debug", "oxishark.exe")
# Each has something of its own: hours before midnight, half hours, a summer time of 30 minutes,
# the south, no summer time, changes that are not on a Sunday, and the setting without summer time.
ZONES = (
    "Eastern Standard Time",
    "Eastern Standard Time_dstoff",
    "W. Europe Standard Time",
    "Pacific SA Standard Time",
    "Newfoundland Standard Time",
    "Lord Howe Standard Time",
    "New Zealand Standard Time",
    "Nepal Standard Time",
    "Israel Standard Time",
    "Egypt Standard Time",
    "Greenland Standard Time",
    "Morocco Standard Time",
    "Line Islands Standard Time",
    "Dateline Standard Time",
    "UTC",
)


def times():
    """Each half hour of two years with the second before it, and some of other years."""
    first = calendar.timegm((2026, 1, 1, 0, 0, 0))
    found = [at - before for at in range(first, first + 2 * 365 * 86400, 1800) for before in (1, 0)]
    rng = random.Random(1551)
    return found + [rng.randrange(1 << 31) for _ in range(2000)]


def local(at):
    clock = time.localtime(at)
    offset = (calendar.timegm(clock) - at) // 60
    sign = "-" if offset < 0 else "+"
    zone = f"{sign}{abs(offset) // 60:02}{abs(offset) % 60:02}"
    return time.strftime("%Y-%m-%dT%H:%M:%S.000000000", clock) + zone


def output(args, **variables):
    env = {name: value for name, value in os.environ.items() if name != "TZ"} | variables
    return subprocess.run(args, env=env, capture_output=True, text=True, check=True).stdout


def check(tshark, every):
    zones = ZONES
    if every:
        lines = output(["tzutil", "/l"]).splitlines()
        # (a name to show, the name of the zone, an empty line)
        zones = [name.strip() for name in lines[1::3]]
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for at in times():
        data += struct.pack("<4I", at, 0, 1, 1) + b"\0"
    with tempfile.TemporaryDirectory() as folder:
        capture = os.path.join(folder, "times.pcap")
        with open(capture, "wb") as file:
            file.write(data)
        fields = ["-nr", capture, "-T", "fields", "-e", "frame.time"]
        for zone in zones:
            subprocess.run(["tzutil", "/s", zone], check=True)
            # The C library reads the zone once, so this needs a process of its own.
            want = json.loads(output([sys.executable, __file__, "--print"]))
            runs = {"oxishark": output([OURS, *fields]), "TZ=": output([OURS, *fields], TZ="")}
            if tshark:
                runs["tshark"] = output([tshark, *fields])
            for name, text in runs.items():
                got = text.splitlines()
                wrong = [pair for pair in zip(want, got, strict=True) if pair[0] != pair[1]]
                if wrong:
                    raise SystemExit(f"{zone}, {name}: {len(wrong)} times differ: {wrong[:5]}")
            print(f"{zone}: {len(want)} times equal, the first {want[0]}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--tshark")
    parser.add_argument("--print", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.print:
        print(json.dumps([local(at) for at in times()]))
        return
    before = output(["tzutil", "/g"])
    try:
        check(args.tshark, args.all)
    finally:
        subprocess.run(["tzutil", "/s", before.strip()], check=True)


if __name__ == "__main__":
    main()
