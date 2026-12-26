#!/usr/bin/env python3
"""The replay rig (#875): does oxiwatch raise its alerts while packets arrive, and how soon?

    python3 tools/replay/check.py

Plays traffic with a known content (traffic.py) into the real program through a pipe that stays
open, reads the alerts from its standard output, and compares them with those that have to come:
none missing, none too many, each with the right number and time. The time from the packet that
completes an attack to its alert is taken with the clock of this program, not from the times in
the packets. Then the same at other speeds, and the memory of a run that goes on for hours of
traffic. Needs no network and no rights.
"""

from __future__ import annotations

import contextlib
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
from typing import BinaryIO

from play import NANO, Packet, pcap_head, pcap_record, play
from traffic import Alert, attacks, slow_scan

ROOT = Path(__file__).resolve().parents[2]
OXIWATCH = os.getenv("OXIWATCH", str(ROOT / "target/release/oxiwatch"))
RULES = [ROOT / "crates/oxiwatch/rules" / name for name in ("examples.rules", "combined.rules")]
# How long an alert may take beyond the wait that the row of its connection has: up to 2.2 s in a
# live capture that has fallen silent (`Clock` in crates/oxiwatch/src/live.rs), else nearly nothing.
LATE = 3.0
# How long to wait for alerts before they count as missing.
PATIENCE = 15.0
# After this time a program that does not read, or does not end, is killed.
LIMIT = 120.0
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

    def keys(self) -> list[tuple]:
        """What `Alert.key` says of the alerts that have to come."""
        cells = ("note", "src", "dst", "n", "ts")
        return [tuple(a.get(cell, "-") for cell in cells) for _, a in self.alerts]

    def lines(self) -> list[str]:
        return [json.dumps(a) for _, a in self.alerts]


def command(*args: object) -> list[str]:
    rules = [word for path in RULES for word in ("--rules", str(path))]
    return [OXIWATCH, *map(str, args), *rules, "--stdout", "--log", "notice", "--json"]


class Program:
    """oxiwatch with a pipe for its packets. `live`: it runs with `-i`, and a stand-in for dumpcap
    on PATH hands the packets on, so that oxiwatch lets the time go on while nothing arrives."""

    def __init__(self, live: bool = False) -> None:
        self.run = Run()
        self.killed = False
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
        self.timer = threading.Timer(LIMIT, self.kill)
        self.readers = [
            threading.Thread(target=f, daemon=True) for f in (self.read, self.read_messages)
        ]
        self.timer.daemon = True
        for thread in (self.timer, *self.readers):
            thread.start()
        self.input = self.open(fifo) if live else self.process.stdin

    def __enter__(self) -> Program:
        return self

    def __exit__(self, kind: type | None, *_: object) -> None:
        self.timer.cancel()
        self.process.kill()
        self.process.wait()
        for reader in self.readers:
            reader.join(5)
        with contextlib.suppress(OSError):
            self.input.close()
        self.folder.cleanup()
        if kind is BrokenPipeError:
            raise self.failure() from None

    def open(self, fifo: Path) -> BinaryIO:
        """The pipe, once the stand-in reads it. Without O_NONBLOCK this could wait for ever."""
        while True:
            try:
                file = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
            except OSError:
                if self.process.poll() is not None:
                    self.readers[1].join(5)
                    raise self.failure() from None
                time.sleep(0.01)
            else:
                os.set_blocking(file, True)
                return os.fdopen(file, "wb")

    def kill(self) -> None:
        self.killed = True
        self.process.kill()

    def failure(self) -> SystemExit:
        if self.killed:
            return SystemExit(f"oxiwatch was killed after {LIMIT:.0f} s: {self.run.messages}")
        return SystemExit(f"oxiwatch ended with {self.process.returncode}: {self.run.messages}")

    def read(self) -> None:
        for line in self.process.stdout:
            self.run.alerts.append((time.monotonic(), json.loads(line)))

    def read_messages(self) -> None:
        self.run.messages = self.process.stderr.read().decode(errors="replace")

    def wait_for(self, alerts: int, until: float) -> None:
        """Waits until there are so many alerts, or until this moment."""
        while len(self.run.alerts) < alerts and time.monotonic() < until:
            time.sleep(0.01)

    def end(self) -> Run:
        """Closes the input and waits for the end."""
        self.run.in_time = len(self.run.alerts)
        self.input.close()
        code = self.process.wait()
        for reader in self.readers:
            reader.join()
        if code:
            raise self.failure()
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
    at, seconds = pause
    with Program(live) as program:
        run = program.run

        def written(number: int, moment: float) -> None:
            run.packets.append(moment)
            if number + 1 == at:
                time.sleep(seconds)

        program.input.write(pcap_head())
        play(packets, program.input, speed, keep_times, written)
        due = max((run.packets[a.packet] + a.wait for a in expected), default=0)
        program.wait_for(len(expected), due + PATIENCE)
        time.sleep(QUIET)
        return program.end()


def text(key: tuple) -> str:
    return " ".join(map(str, key))


def differences(run: Run, want: Counter) -> list[str]:
    """The alerts that are missing and those that should not be there."""
    got, late = Counter(run.keys()), Counter(run.keys()[run.in_time :])
    return (
        [f"missing: {text(key)}" for key in (want - got).elements()]
        + [f"not expected: {text(key)}" for key in (got - want).elements()]
        + [f"only when the input was closed: {text(key)}" for key in (late & want).elements()]
    )


def keys(expected: list[Alert], speed: float = 1) -> Counter:
    return Counter(a.key(speed) for a in expected)


def fail_if(problems: list[str], where: str) -> None:
    if problems:
        raise SystemExit("\n".join([f"{where}:", *(f"  {p}" for p in problems)]))


def delays(run: Run, expected: list[Alert]) -> list[tuple[Alert, float]]:
    """For each alert the seconds from the packet that completed the attack to the alert."""
    came = dict(zip(run.keys(), (at for at, _ in run.alerts), strict=True))
    return [(a, came[a.key()] - run.packets[a.packet]) for a in expected]


def wrong_delays(measured: list[tuple[Alert, float]]) -> list[str]:
    """The player may be late with the packets behind the last one of an attack, never early."""
    return [
        f"{a.note} after {seconds:.2f} s, not about {a.wait:.0f}"
        for a, seconds in measured
        if not a.wait - 0.5 <= seconds <= a.wait + LATE
    ]


def at_original_speed() -> tuple[list[list[tuple[Alert, float]]], list[str]]:
    """The delays from a pipe and as a live capture that falls silent after the last attack, and
    what is wrong with them."""
    scenes = {"a pipe": attacks().finish(), "a live capture": attacks(tail=0).finish()}
    with ThreadPoolExecutor() as pool:
        futures = [
            pool.submit(replay, *scene, speed=1, live="live" in name)
            for name, scene in scenes.items()
        ]
    runs = [future.result() for future in futures]
    measured, problems = [], []
    for (name, (packets, expected)), run in zip(scenes.items(), runs, strict=True):
        fail_if(differences(run, keys(expected)), name)
        if "live" in name and f"\n{len(packets)} packets captured" not in run.messages:
            raise SystemExit(f"{name}: {len(packets)} packets were played: {run.messages}")
        measured.append(delays(run, expected))
        problems += [f"{name}: {problem}" for problem in wrong_delays(measured[-1])]
        print(
            f"{name}: {len(packets)} packets, {len(expected)} of {len(expected)} alerts, no other"
        )
    if sorted(runs[0].lines()) != sorted(runs[1].lines()):
        raise SystemExit("the alerts of the live capture differ from those of the pipe")
    return measured, problems


def alerts_in_time() -> None:
    measured, problems = at_original_speed()
    if problems:
        print("\n".join(["too late, so once more in case the machine was busy:", *problems]))
        measured, problems = at_original_speed()
        fail_if(problems, "too late")
    print("seconds from the packet that completes the attack to its alert:")
    print(f"  {'':30} {'row after':>9} {'pipe':>6} {'live':>6}")
    for (alert, pipe), (_, live) in zip(*measured, strict=True):
        print(f"  {alert.note:30} {alert.wait:9.0f} {pipe:6.2f} {live:6.2f}")


def same_at_any_speed() -> None:
    """The alerts, cell by cell and in their order, do not depend on how fast the packets come as
    long as their times are the same. When the times move together, too, a slow scan is a fast one.
    """
    packets, expected = attacks().finish()
    slow, scan = slow_scan().finish()
    speed = 20
    with ThreadPoolExecutor() as pool:
        runs = [
            pool.submit(replay, packets, expected),
            pool.submit(replay, packets, expected),
            pool.submit(replay, packets, expected, speed=5),
            pool.submit(replay, packets, expected, pause=(expected[-1].packet, 5)),
        ]
        slowly = pool.submit(replay, slow, [])
        # Live, as the last connections have no packet after them that lets the time go on.
        fast = pool.submit(replay, slow, scan, speed=speed, keep_times=False, live=True)
    first = runs[0].result()
    fail_if(differences(first, keys(expected)), "without pauses")
    if any(run.result().lines() != first.lines() for run in runs):
        raise SystemExit("the alerts depend on the speed")
    print(f"{len(runs)} runs (no pauses twice, 5 times faster, a pause of 5 s): the same alerts")
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "all.pcap")
        file.write_bytes(pcap_head() + b"".join(map(pcap_record, packets)))
        done = subprocess.run(command("-r", file), capture_output=True, text=True, check=True)
    whole = [json.dumps(json.loads(line)) for line in done.stdout.splitlines()]
    if sorted(whole) != sorted(first.lines()):
        raise SystemExit("the alerts differ from those of `oxiwatch -r` on the whole file")
    print("the same as `oxiwatch -r` gives for the finished file")
    fail_if(differences(slowly.result(), Counter()), "a slow scan")
    fail_if(differences(fast.result(), keys(scan, speed)), "a slow scan, faster")
    print(f"a slow scan: no alert; played {speed} times faster with its times: 1 alert")
    the_rig_notices(first, expected)


def the_rig_notices(run: Run, expected: list[Alert]) -> None:
    """A rig that cannot fail proves nothing, so a good run is spoilt in several ways."""
    at, alert = run.alerts[0]
    others, late = run.alerts[1:], run.packets[expected[0].packet] + LATE + 1
    if run.keys()[0] != expected[0].key():
        raise SystemExit("the first alert has changed")
    spoilt = {
        "missing": others,
        "twice": [(at, alert), *run.alerts],
        "a wrong number": [(at, alert | {"n": alert["n"] + 1}), *others],
        "a wrong time": [(at, alert | {"ts": alert["ts"] + 1}), *others],
        "late": [(late, alert), *others],
    }
    for what, alerts in spoilt.items():
        bad = Run(alerts, run.packets, len(alerts))
        found = differences(bad, keys(expected))
        if not found:
            # Without pauses only the first alert, which has no row to wait for, has a real delay.
            found = wrong_delays(delays(bad, expected)[:1])
        if not found:
            raise SystemExit(f"the rig does not notice an alert that is {what}")
    if not differences(Run(run.alerts, run.packets, in_time=3), keys(expected)):
        raise SystemExit("the rig does not notice alerts that come only at the end")
    print("the rig notices an alert that is missing, twice, wrong, late, or there only at the end")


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
    want: Counter = Counter()
    memory = []
    with Program() as program:
        program.input.write(pcap_head())
        for n in range(blocks):
            for at, seconds, nets, servers in places:
                struct.pack_into("<I", block, at, seconds + n * every)
                for net in nets:
                    block[net + 1 : net + 3] = n.to_bytes(2, "big")
                for server in servers:
                    block[server + 2] = n % 256
            program.input.write(block)
            for note, src, dst, count, ts in keys(expected):
                client = src.replace("10.0.0.", f"10.{n // 256}.{n % 256}.")
                server = dst.replace("10.250.0.", f"10.250.{n % 256}.")
                want[note, client, server, count, round(ts + n * every, 6)] += 1
            if n % 10 == 9:
                memory.append(resident(program.process.pid))
        program.input.flush()
        program.wait_for(want.total(), time.monotonic() + PATIENCE)
        run = program.end()
    problems = differences(run, want)
    fail_if([*problems[:20], f"{len(problems)} in all"] if problems else [], "hours of traffic")
    full = memory[(2 * 60 + 10) * 60 // every // 10 + 1]
    if max(memory) > full * 1.5:
        raise SystemExit(f"the memory grows: {memory} KiB")
    print(
        f"{blocks * every / 3600:.0f} hours of traffic, {blocks * len(packets)} packets: "
        f"{want.total()} alerts, none missing, no other; "
        f"memory {full / 1024:.0f} MB with full windows, {memory[-1] / 1024:.0f} MB at the end"
    )


def main() -> None:
    if sys.platform == "win32":
        raise SystemExit("the rig needs named pipes and signals of a Unix system")
    alerts_in_time()
    same_at_any_speed()
    hours()


if __name__ == "__main__":
    main()
