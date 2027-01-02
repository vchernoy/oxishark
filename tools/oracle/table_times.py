"""The times of the tables of `-z io,stat` and `-z conv` as `-t` asks for them (#1507).

Random captures (out of order too, with durations that round up to one more digit) and intervals in
four zones, byte for byte, and the formats that `io,stat` refuses.

Left out: an interval of whole seconds written with a dot on 4.0 and 4.2, where tshark dies now and
then (tools/oracle/io_dot.py), and a table in which no packet counted, where 4.6 prints a time that
was never set.
"""

import os
import random
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
CASES = 400
SECOND = 10**9
ZONES = ("America/New_York", "UTC", "Asia/Kolkata", "EST5EDT")
STARTS = (1700000000, 1699163990, 951782390, 1710054000, 86400 * 365)
FRACTIONS = (0, 999999000, 500000000, 123456000)
SPANS = (1, 5, 9, 12, 70, 100, 7000, 90000, 120000)
COLUMNS = (
    "",
    ",ip",
    ",udp.port==1001",
    ",udp.srcport==1002",
    ",COUNT(ip.len)ip.len",
    ",SUM(frame.len)frame.len",
    ",,udp",
    ",ip,COUNT(ip.len)ip.len",
)
MODES = ("r", "a", "ad", "adoy", "u", "ud", "udoy", "d", "dd", "e")


def capture(rng, times):
    data = bytearray(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 101))
    for at, time in enumerate(times):
        host = 2 if at == 0 else rng.randrange(1, 4)
        packet = struct.pack(">BBHHHBBH", 0x45, 0, 48, 0, 0, 64, 17, 0)
        packet += bytes([10, 0, 0, host, 10, 0, 0, 9])
        packet += struct.pack(">4H", 1000 + host, 1001, 28, 0) + bytes(20)
        data += struct.pack("<4I", *divmod(time, SECOND), len(packet), len(packet)) + packet
    return bytes(data)


def case(rng):
    start = rng.choice(STARTS) * SECOND + rng.choice((*FRACTIONS, rng.randrange(10**6) * 1000))
    span = rng.choice(SPANS)
    times = [start]
    times += sorted(start + rng.randrange(span * 10**6 + 1) * 1000 for _ in range(rng.randrange(8)))
    if rng.random() < 0.3:
        whole = rng.choice((9, 99, 999, 9999)) * SECOND
        rounds_up = rng.choice((950, 960, 999, 949, 500)) * 10**6 + rng.choice((0, 1000, 999000))
        times, span = [start, start + whole + rounds_up], whole // SECOND + 1
    if rng.random() < 0.15:
        rng.shuffle(times)
    whole_seconds = ("0", "1", "2", "10", str(span), str(span + 1))
    interval = rng.choice((*whole_seconds, "0.5", "0.25", f"{span / 7:f}", f"{span}.000001"))
    if float(interval) > 0 and span / float(interval) > 3000:
        interval = "0"
    table = f"io,stat,{interval}{rng.choice(COLUMNS)}"
    if rng.random() < 0.25:
        table = rng.choice(("conv,ip", "conv,udp", "endpoints,udp"))
    return capture(rng, times), ["-t", rng.choice(MODES), "-z", table], rng.choice(ZONES)


def run(tool, data, args, zone):
    env = {**tshark_table.our_env(), "TZ": zone}
    result = subprocess.run(
        [tool, "-nqr", "-", *args], input=data, env=env, capture_output=True, check=False
    )
    return result.returncode, result.stdout


def compare(job):
    data, args, zone = job
    return run("tshark", data, args, zone) == run(CLI, data, args, zone)


def check():
    rng = random.Random(1507)
    jobs = [case(rng) for _ in range(CASES)]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        same = list(pool.map(compare, jobs))
    wrong = [job[1:] for job, equal in zip(jobs, same, strict=True) if not equal]
    if wrong:
        raise SystemExit(f"{len(wrong)} tables with -t differ: {wrong[:4]}")
    version = tshark_table.our_env()["OXISHARK_COMPAT"]
    print(f"Tables with -t: {CASES} random ones identical on {version}")


if __name__ == "__main__":
    check()
