"""Exercise graceful pipe termination with a writer that never sends EOF."""

import os
import select
import signal
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
DATA = (ROOT / "corpus/synthetic/tcp_http.pcap").read_bytes()
OPTIONS = ["-n", "-l", "-Tfields", "-eframe.number", "-z", "conv,tcp"]


def check(path, writer, sig, expected, partial=False):
    with subprocess.Popen(
        [CLI, "-r", path, *OPTIONS],
        stdin=subprocess.PIPE if writer is None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    ) as proc:
        try:
            (writer or proc.stdin).write(DATA + (DATA[24:44] if partial else b""))
            # Synchronize on the last row, without sleeping or closing the writer.
            rows = b""
            for number in range(1, 6):
                if not select.select([proc.stdout], [], [], 10)[0]:
                    raise SystemExit(f"timeout waiting for frame {number} on {path}")
                row = proc.stdout.readline()
                if row != f"{number}\n".encode():
                    raise SystemExit(f"unexpected frame {row!r}")
                rows += row
            proc.send_signal(sig)
            code = proc.wait(timeout=5)
            if code or rows + proc.stdout.read() != expected or proc.stderr.read():
                raise SystemExit(f"unexpected result on {path}, {sig}, exit {code}")
        finally:
            if proc.poll() is None:
                proc.kill()


def snapshot():
    """SIGUSR1 prints one statistics line on stderr and the run goes on (tshark dies instead)."""
    with subprocess.Popen(
        [CLI, "-r", "-", *OPTIONS],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    ) as proc:
        try:
            proc.stdin.write(DATA)
            for number in range(1, 6):
                if not select.select([proc.stdout], [], [], 10)[0]:
                    raise SystemExit(f"timeout waiting for frame {number}")
                proc.stdout.readline()
            proc.send_signal(signal.SIGUSR1)
            if not select.select([proc.stderr], [], [], 10)[0]:
                raise SystemExit("timeout waiting for the SIGUSR1 snapshot")
            line = proc.stderr.readline()
            if not line.startswith(b"oxishark: statistics: 5 frames read"):
                raise SystemExit(f"unexpected snapshot {line!r}")
            if proc.poll() is not None:
                raise SystemExit("the run stopped on SIGUSR1")
            proc.send_signal(signal.SIGTERM)
            if proc.wait(timeout=5) != 0:
                raise SystemExit("SIGTERM after a snapshot did not end cleanly")
        finally:
            if proc.poll() is None:
                proc.kill()


def main():
    if os.name != "posix":
        return
    expected = subprocess.check_output([CLI, "-r", "-", *OPTIONS], input=DATA)
    if b"TCP Conversations" not in expected:
        raise SystemExit("missing TCP statistics")
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "capture")
        os.mkfifo(path)
        with open(path, "r+b", buffering=0) as writer:
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                check("-", None, sig, expected)
                check(path, writer, sig, expected)
            check("-", None, signal.SIGTERM, expected, partial=True)
        snapshot()
    print("Pipe stop: 8 cases passed")


if __name__ == "__main__":
    main()
