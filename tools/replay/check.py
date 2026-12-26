#!/usr/bin/env python3
"""The replay rig (#875): does oxiwatch raise its alerts while packets arrive, and how soon?

    python3 tools/replay/check.py

Plays traffic with a known content (traffic.py) into the real program through a pipe that stays
open, reads the alerts from its standard output, and compares them with those that have to come:
none missing, none too many. The time from the packet that completes an attack to its alert is taken
with the clock of this program, not from the times in the packets. Then the same at other speeds,
and the memory of a run that goes on for hours of traffic. Needs no network and no rights.
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from play import NANO, Packet, pcap_head, pcap_record, play
from traffic import Alert, attacks, slow_scan

ROOT = Path(__file__).resolve().parents[2]
OXIWATCH = os.getenv("OXIWATCH", str(ROOT / "target/release/oxiwatch"))
RULES = [ROOT / "crates/oxiwatch/rules" / name for name in ("examples.rules", "combined.rules")]
# How long an alert may take beyond the wait that the row of its connection has. Usually it is a
# second or less; a busy machine in CI may need more.
PATIENCE = 10.0
# How long to look for alerts that should not come, once all others are there.
QUIET = 1.0


@dataclass
class Run:
    """What came out of the program: each alert with the moment when it was read."""

    alerts: list[tuple[float, dict]] = field(default_factory=list)
    # When each packet was written.
    packets: list[float] = field(default_factory=list)
    # How many alerts there were while the input was still open.
    in_time: int = 0
    messages: str = ""

    def keys(self) -> list[tuple[str, str, str]]:
        return [(a["note"], a.get("src", "-"), a.get("dst", "-")) for _, a in self.alerts]

    def lines(self) -> list[dict]:
        return [a for _, a in self.alerts]


def command(*args: object) -> list[str]:
    rules = [word for path in RULES for word in ("--rules", str(path))]
    return [OXIWATCH, *map(str, args), *rules, "--stdout", "--log", "notice", "--json"]


class Program:
    """oxiwatch with a pipe for its packets. `live`: it runs with `-i`, and a stand-in for dumpcap
    on PATH hands the packets on, so that oxiwatch lets the time go on while nothing arrives."""

    def __init__(self, live: bool) -> None:
        self.run = Run()
        self.folder = tempfile.TemporaryDirectory()
        fifo = Path(self.folder.name, "packets")
        env, args = os.environ.copy(), ("-l", "-r", "-")
        if live:
            os.mkfifo(fifo)
            script = Path(self.folder.name, "dumpcap")
            script.write_text(f"#!/bin/sh\necho \"Capturing on 'lo'\" >&2\nexec cat '{fifo}'\n")
            script.chmod(0o755)
            env["PATH"] = f"{self.folder.name}:{env['PATH']}"
            args = ("-i", "lo")
        pipe = subprocess.PIPE
        self.process = subprocess.Popen(
            command(*args), stdin=pipe, stdout=pipe, stderr=pipe, env=env
        )
        self.input = fifo.open("wb") if live else self.process.stdin
        self.readers = [threading.Thread(target=f) for f in (self.read, self.read_messages)]
        for reader in self.readers:
            reader.start()
        self.input.write(pcap_head())

    def read(self) -> None:
        for line in self.process.stdout:
            self.run.alerts.append((time.monotonic(), json.loads(line)))

    def read_messages(self) -> None:
        self.run.messages = self.process.stderr.read().decode()

    def end(self) -> Run:
        """Closes the input and waits for the end."""
        self.run.in_time = len(self.run.alerts)
        self.input.close()
        for reader in self.readers:
            reader.join(60)
        code = self.process.wait(60)
        self.folder.cleanup()
        if code:
            raise SystemExit(f"oxiwatch ended with {code}: {self.run.messages}")
        return self.run


def replay(
    packets: list[Packet],
    expected: list[Alert],
    speed: float = 0,
    keep_times: bool = True,
    live: bool = False,
    pause: tuple[int, float] = (-1, 0),
) -> Run:
    """Plays the packets. The input stays open until every alert has come, or its time is over.
    `pause`: before the packet with this number, nothing is written for so many seconds."""
    program = Program(live)
    run = program.run
    at, seconds = pause

    def written(number: int, moment: float) -> None:
        run.packets.append(moment)
        if number + 1 == at:
            time.sleep(seconds)

    play(packets, program.input, speed, keep_times, written)
    due = max((run.packets[a.packet] + a.wait for a in expected), default=0) + PATIENCE
    while len(run.alerts) < len(expected) and time.monotonic() < due:
        time.sleep(0.01)
    time.sleep(QUIET)
    return program.end()


def differences(run: Run, expected: list[Alert]) -> list[str]:
    """The alerts that are missing and those that should not be there."""
    want, got = Counter(a.key for a in expected), Counter(run.keys())
    late = Counter(run.keys()[run.in_time :])
    return (
        [f"missing: {' '.join(key)}" for key in (want - got).elements()]
        + [f"not expected: {' '.join(key)}" for key in (got - want).elements()]
        + [f"only when the input was closed: {' '.join(key)}" for key in (late & want).elements()]
    )


def fail_if(problems: list[str], where: str) -> None:
    if problems:
        raise SystemExit("\n".join([f"{where}:", *(f"  {p}" for p in problems)]))


def delays(run: Run, expected: list[Alert]) -> list[tuple[Alert, float]]:
    """For each alert the seconds from the packet that completed the attack to the alert."""
    came = dict(zip(run.keys(), (at for at, _ in run.alerts), strict=True))
    return [(a, came[a.key] - run.packets[a.packet]) for a in expected]


def alerts_in_time() -> None:
    """At the original speed, from a pipe, and as a live capture that falls silent after the last
    attack."""
    scenes = {"a pipe": attacks().finish(), "a live capture": attacks(tail=0).finish()}
    with ThreadPoolExecutor() as pool:
        runs = [
            pool.submit(replay, *scene, speed=1, live="live" in name)
            for name, scene in scenes.items()
        ]
    measured = []
    for (name, (packets, expected)), future in zip(scenes.items(), runs, strict=True):
        run = future.result()
        fail_if(differences(run, expected), name)
        if "live" in name and f"\n{len(packets)} packets captured" not in run.messages:
            raise SystemExit(f"{name}: {len(packets)} packets were played: {run.messages}")
        measured.append(delays(run, expected))
        slow = [f"{a.note}: {s:.2f} s" for a, s in measured[-1] if not 0 <= s <= a.wait + PATIENCE]
        fail_if(slow, f"{name}: too late")
        print(
            f"{name}: {len(packets)} packets, {len(expected)} of {len(expected)} alerts, no other"
        )
    print("seconds from the packet that completes the attack to its alert:")
    print(f"  {'':30} {'row after':>9} {'pipe':>6} {'live':>6}")
    for (alert, pipe), (_, live) in zip(*measured, strict=True):
        print(f"  {alert.note:30} {alert.wait:9.0f} {pipe:6.2f} {live:6.2f}")


def same_at_any_speed() -> None:
    """The alerts, cell by cell and in their order, do not depend on how fast the packets come as
    long as their times are the same. When the times move together, too, a slow scan is a fast one.
    """
    packets, expected = attacks().finish()
    middle = expected[-1].packet
    slow, scan = slow_scan().finish()
    with ThreadPoolExecutor() as pool:
        runs = [
            pool.submit(replay, packets, expected),
            pool.submit(replay, packets, expected),
            pool.submit(replay, packets, expected, speed=5),
            pool.submit(replay, packets, expected, pause=(middle, 5)),
        ]
        slowly = pool.submit(replay, slow, [])
        # Live, as the last connections have no packet after them that lets the time go on.
        fast = pool.submit(replay, slow, scan, speed=20, keep_times=False, live=True)
    first = runs[0].result()
    fail_if(differences(first, expected), "without pauses")
    if any(run.result().lines() != first.lines() for run in runs):
        raise SystemExit("the alerts depend on the speed")
    print(f"{len(runs)} runs (no pauses twice, 5 times faster, a pause of 5 s): the same alerts")
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "all.pcap")
        file.write_bytes(pcap_head() + b"".join(map(pcap_record, packets)))
        done = subprocess.run(command("-r", file), capture_output=True, text=True, check=True)
    whole = [json.loads(line) for line in done.stdout.splitlines()]
    if sorted(map(json.dumps, whole)) != sorted(map(json.dumps, first.lines())):
        raise SystemExit("the alerts differ from those of `oxiwatch -r` on the whole file")
    print("the same as `oxiwatch -r` gives for the finished file")
    fail_if(differences(slowly.result(), []), "a slow scan")
    fail_if(differences(fast.result(), scan), "a slow scan, faster")
    print("a slow scan: no alert; played 20 times faster with its times: 1 alert")


def the_rig_notices() -> None:
    """A rig that cannot fail proves nothing: it has to report an attack that is one packet short as
    missing, and an alert that nobody expects as well."""
    packets, expected = attacks().finish()
    names = next(a for a in expected if a.note == "DNS::NXDOMAIN_Storm")
    # Without the answers from the 21st on there are 20 names, as many as the rule allows.
    answer = packets[names.packet][1][26:34]
    short = [p for n, p in enumerate(packets) if n < names.packet or p[1][26:34] != answer]
    run = Program(live=False)
    play(short, run.input, 0)
    missing = differences(run.end(), [names])
    if f"missing: {' '.join(names.key)}" not in missing:
        raise SystemExit(f"a missing alert was not noticed: {missing}")
    others = [a for a in expected if a is not names]
    if differences(replay(packets, others), others) != [f"not expected: {' '.join(names.key)}"]:
        raise SystemExit("an alert too many was not noticed")
    print("the rig notices a missing alert and one too many")


def resident(pid: int) -> int:
    """The memory of a process in KiB."""
    size = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, check=True)
    return int(size.stdout)


def hours(blocks: int = 300, every: int = 60) -> None:
    """The attacks once a minute for hours, by other clients on other servers each time: the memory
    levels off once the longest window (2 hours and 10 minutes) is full, and no alert is lost."""
    packets, expected = attacks().finish()
    parts, places, size = [], [], 0
    for packet in packets:
        record = pcap_record(packet)
        # Where the time is, and the second to fourth byte of the client's and the server's address.
        nets = [size + 16 + o for o in (26, 30) if record[16 + o : 19 + o] == b"\x0a\0\0"]
        servers = [size + 16 + o for o in (26, 30) if record[16 + o : 19 + o] == b"\x0a\xfa\0"]
        places.append((size, packet[0] // NANO, nets, servers))
        parts.append(record)
        size += len(record)
    block = bytearray(b"".join(parts))
    program = Program(live=False)
    want: Counter = Counter()
    memory = []
    for n in range(blocks):
        for at, seconds, nets, servers in places:
            struct.pack_into("<I", block, at, seconds + n * every)
            for net in nets:
                block[net + 1 : net + 3] = n.to_bytes(2, "big")
            for server in servers:
                block[server + 2] = n % 256
        program.input.write(block)
        for note, src, dst in (a.key for a in expected):
            client = src.replace("10.0.0.", f"10.{n // 256}.{n % 256}.")
            want[note, client, dst.replace("10.250.0.", f"10.250.{n % 256}.")] += 1
        if n % 10 == 9:
            memory.append(resident(program.process.pid))
    run = program.end()
    got = Counter(run.keys())
    if got != want:
        lost, more = (want - got).total(), (got - want).total()
        raise SystemExit(f"hours of traffic: {lost} alerts missing, {more} not expected")
    full = memory[(2 * 60 + 10) * 60 // every // 10 + 1]
    if max(memory) > full * 1.5:
        raise SystemExit(f"the memory grows: {memory} KiB")
    print(
        f"{blocks * every / 3600:.0f} hours of traffic, {blocks * len(packets)} packets: "
        f"{got.total()} alerts, none missing, no other; "
        f"memory {full / 1024:.0f} MB with full windows, {memory[-1] / 1024:.0f} MB at the end"
    )


def main() -> None:
    if sys.platform == "win32":
        raise SystemExit("the rig needs named pipes and signals of a Unix system")
    alerts_in_time()
    same_at_any_speed()
    the_rig_notices()
    hours()


if __name__ == "__main__":
    main()
