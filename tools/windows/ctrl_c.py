"""Ctrl+C on Windows ends a live capture without losing anything (#1005).

    python tools/windows/ctrl_c.py [directory with oxishark.exe and oxiwatch.exe]

fake_dumpcap.rs plays dumpcap, so neither Npcap nor any right is needed. Each run gets a console of
its own, and Ctrl+C is sent to that console: to oxishark and to dumpcap, as from the keyboard."""

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "web/examples/varied.pcap"
ENDED_BY_CTRL_C = 0xC000013A
LIMIT = 30

# A process can be attached to one console only, so another one sends the key.
PRESS = """
import ctypes, sys, time
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.FreeConsole()
if not kernel32.AttachConsole(int(sys.argv[1])):
    sys.exit(f"AttachConsole: error {ctypes.get_last_error()}")
kernel32.SetConsoleCtrlHandler(None, 1)
for pause in sys.argv[2:]:
    time.sleep(float(pause))
    # The last keys may come too late, when all is done.
    if not kernel32.GenerateConsoleCtrlEvent(0, 0) and pause is sys.argv[2]:
        sys.exit(f"GenerateConsoleCtrlEvent: error {ctypes.get_last_error()}")
time.sleep(0.2)
"""


def press(pid, pauses):
    """Ctrl+C after each of the pauses, given in seconds."""
    command = [sys.executable, "-I", "-c", PRESS, str(pid), *map(str, pauses)]
    subprocess.run(command, check=True, timeout=LIMIT)


def fail(what, *details):
    raise SystemExit("\n".join([f"FAILED: {what}", *map(str, details)]))


class Runner:
    def __init__(self, programs, work):
        self.programs = programs
        self.work = work
        subprocess.run(
            [
                "rustc",
                "--edition=2024",
                "-o",
                work / "dumpcap.exe",
                ROOT / "tools/windows/fake_dumpcap.rs",
            ],
            check=True,
        )

    def plain(self, tool, *args):
        """A run on the file: what a live run of the same packets should give."""
        command = [self.programs / f"{tool}.exe", "-r", SOURCE, *args]
        return subprocess.run(command, check=True, capture_output=True, timeout=LIMIT).stdout

    def live(self, mode, tool, *args, keys=(0.3,), stalled=False):
        """Runs `tool -i`, presses Ctrl+C after each of the pauses in `keys`, the first one counted
        from the last packet. Returns the exit code, both outputs and the time since that packet."""
        ready = self.work / "ready"
        ready.unlink(missing_ok=True)
        env = os.environ | {
            "PATH": f"{self.work}{os.pathsep}{os.environ['PATH']}",
            "FAKE_MODE": mode,
            "FAKE_SOURCE": str(SOURCE),
            "FAKE_READY": str(ready),
        }
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(
                [self.programs / f"{tool}.exe", "-i", "fake", *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE if stalled else out,
                stderr=err,
                env=env,
                creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
            try:
                start = time.monotonic()
                while not stalled and not ready.exists():
                    if process.poll() is not None or time.monotonic() - start > LIMIT:
                        fail(f"{tool} {args}: the capture did not start")
                    time.sleep(0.02)
                if stalled:
                    time.sleep(2)  # Never ready: the pipes are full. Its console has to be there.
                start = time.monotonic()
                press(process.pid, keys)
                code = process.wait(LIMIT)
                took = time.monotonic() - start
            finally:
                process.kill()
                if process.stdout:
                    process.stdout.close()
            for file in (out, err):
                file.seek(0)
            return code, out.read(), err.read().decode(), took


def logs(directory):
    """The rows of each log, without the times of opening and closing, and whether it was closed."""
    found = {}
    for path in directory.glob("*.log"):
        lines = path.read_text(encoding="utf-8").splitlines()
        rows = sorted(line for line in lines if not line.startswith("#"))
        found[path.name] = rows, any(line.startswith("#close") for line in lines)
    return found


def main():
    default = ROOT / "target/debug"
    programs = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else default
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        work = Path(name)
        run = Runner(programs, work)

        table = ["-n", "-q", "-z", "conv,tcp"]
        expected = run.plain("oxishark", *table)
        for mode in ("flush", "stays", "deaf", "fails"):
            code, out, err, took = run.live(mode, "oxishark", *table)
            # 0.7 s for the last packets, then 1 s for one that stays; 3 s for one that is silent.
            slow = took > {"stays": 4, "deaf": 6}.get(mode, 3)
            if code or out != expected or slow or "failed" in err or "cut short" in err:
                fail(f"statistics, dumpcap {mode}", code, took, out.decode(), err)
            print(f"ok: statistics after Ctrl+C, dumpcap {mode} ({took:.1f} s)")

        saved = work / "saved.pcapng"
        code, _, err, _ = run.live("flush", "oxishark", "-w", str(saved))
        numbers = [
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "frame.len",
            "-e",
            "frame.time_epoch",
        ]
        command = [programs / "oxishark.exe", "-r", saved, *numbers]
        packets = subprocess.run(command, check=True, capture_output=True, timeout=LIMIT).stdout
        if code or packets != run.plain("oxishark", *numbers) or "packets captured" not in err:
            fail("-w", code, err)
        print("ok: all packets in the file of -w")

        run.plain("oxiwatch", "-d", str(work / "file"))
        code, _, err, _ = run.live("flush", "oxiwatch", "-d", str(work / "live"))
        file, live = logs(work / "file"), logs(work / "live")
        if code or live != file or not all(closed for _, closed in live.values()):
            fail("oxiwatch logs", code, err, {k: len(v[0]) for k, v in live.items()})
        print(f"ok: all rows of {len(live)} logs, and each log is closed")

        # A key that is held down: nothing of what has been read is lost.
        held = [0.3, 0.6, *[0.03] * 30]
        code, _, err, _ = run.live("deaf", "oxiwatch", "-d", str(work / "held"), keys=held)
        if code or logs(work / "held") != file:
            fail("oxiwatch logs, Ctrl+C held down", code, err)
        print("ok: all rows with Ctrl+C held down")

        rows = run.plain("oxishark", *numbers).splitlines()
        code, out, err, _ = run.live("dies", "oxishark", *numbers)
        if code or out.splitlines() != rows[:-1] or "cut short" in err or "damaged" in err:
            fail("dumpcap ended by Ctrl+C in a record", code, out[-200:], err)
        print("ok: a dumpcap that Ctrl+C ends in the middle of a record")

        code, out, err, _ = run.live("early", "oxishark", *numbers)
        if code or out or "fail" in err or "died" in err:
            fail("dumpcap ended by Ctrl+C before the first packet", code, out[-200:], err)
        print("ok: Ctrl+C before the first packet")

        code, out, err, took = run.live("deaf", "oxishark", *table, keys=(0.3, 0.8))
        if code or out != expected or took > 3:
            fail("a second Ctrl+C", code, took, out.decode(), err)
        print(f"ok: a second Ctrl+C does not wait for a silent dumpcap ({took:.1f} s)")

        # Nobody reads the rows. As the capture cannot go on, the third key ends the process.
        wide = ["-T", "fields", *[x for n in ("eth.src", "ip.src", "ip.dst") for x in ("-e", n)]]
        code, _, err, _ = run.live(
            "flush", "oxishark", "-l", *wide, keys=(0.3, 0.8, 0.8), stalled=True
        )
        if code != ENDED_BY_CTRL_C:
            fail("a third Ctrl+C with a stalled reader", hex(code), err)
        print("ok: a third Ctrl+C ends a run whose output nobody reads")


if __name__ == "__main__":
    main()
