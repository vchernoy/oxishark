"""Live capture: the same arguments to tshark and oxishark on the loopback interface.

Every case captures only the datagrams that this script sends to a port of its own. Without the
right to capture (root, or dumpcap with cap_net_raw) the script says so and checks nothing.
"""

import difflib
import os
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", str(ROOT / "target/release/oxishark"))
FIELDS = ["-Tfields", "-eframe.number", "-eudp.length", "-eframe.interface_name", "-n"]
VERSION = re.search(r"\d+\.\d+", subprocess.check_output(["tshark", "-v"], text=True))[0]
ENV = os.environ | {"OXISHARK_COMPAT": VERSION}
PCAP = ROOT / "corpus/synthetic/tcp_http.pcap"


class Traffic:
    """Sends a datagram of a fixed size to a bound port every 20 ms."""

    def __enter__(self):
        self.receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.receiver.bind(("127.0.0.1", 0))
        self.port = self.receiver.getsockname()[1]
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.send)
        self.thread.start()
        return self

    def send(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            while not self.done.wait(0.02):
                sender.sendto(b"live capture", ("127.0.0.1", self.port))

    def __exit__(self, *_):
        self.done.set()
        self.thread.join()
        self.receiver.close()


def messages(tool, text):
    """What tshark says besides its warning about root, under one name.

    An unpacked release that runs with the libraries of the system also gets warnings from the
    dynamic linker (`...: no version information available (required by ...)`).
    """
    lines = [
        line.replace("tshark: ", "oxishark: ", 1) if tool == "tshark" else line
        for line in text.decode().splitlines()
        if not line.startswith("Running as user")
        and ": no version information available (required by " not in line
    ]
    # A capture filter error names the interface a little differently in dumpcap itself, and
    # the capabilities error ends with a full stop there.
    joined = "\n".join(lines).strip().rstrip(".")
    return joined.replace("for interface 'Loopback'", "for interface 'lo'")


def run(tool, args, **options):
    result = subprocess.run(
        [tool, *args], capture_output=True, timeout=30, check=False, env=ENV, **options
    )
    name = "tshark" if tool == "tshark" else "oxishark"
    return result.returncode, result.stdout.decode(), messages(name, result.stderr)


def same(args, **options):
    expected, got = run("tshark", args, **options), run(CLI, args, **options)
    if expected != got:
        print(f"differs: {args}\n  tshark   {expected}\n  oxishark {got}")
    return expected == got


def until_signal(tool, args, sig):
    """Waits for three rows, sends the signal, and checks that nothing is lost at the end."""
    with subprocess.Popen(
        [tool, *args, "-l"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV
    ) as proc:
        rows = b""
        while rows.count(b"\n") < 3:
            if not select.select([proc.stdout], [], [], 15)[0]:
                proc.kill()
                raise SystemExit(f"no rows from {tool}")
            rows += os.read(proc.stdout.fileno(), 4096)
        proc.send_signal(sig)
        rest, errors = proc.communicate(timeout=15)
    numbers = [line.split("\t")[0] for line in (rows + rest).decode().splitlines()]
    name = "tshark" if tool == "tshark" else "oxishark"
    said = messages(name, errors).replace(f"\n{len(numbers)} packets captured", "\nN captured")
    consecutive = numbers == [str(n + 1) for n in range(len(numbers))]
    return proc.returncode, consecutive, said


def saved(tool, args, directory):
    """The files that a capture leaves: number, type, link type and packets of each."""
    subprocess.run(
        [tool, *args, "-w", f"{directory}/{Path(tool).name}.out"],
        capture_output=True,
        timeout=30,
        check=True,
        env=ENV,
    )
    result = []
    for path in sorted(Path(directory).glob(f"{Path(tool).name}*.out")):
        info = subprocess.check_output(
            ["capinfos", "-T", "-m", "-r", "-t", "-E", "-c", path], text=True
        )
        fields = subprocess.check_output(
            ["tshark", "-r", "-", *FIELDS], stdin=path.open("rb"), stderr=subprocess.DEVNULL
        )
        # The statistics at the end count too. tshark gives the files its own program name.
        end = path.read_bytes()[-108:] if b"pcapng" in info.encode() else b""
        kept = end[:4] == b"\5\0\0\0"
        result.append((info.split(",", 1)[1], kept, path.stat().st_mode & 0o777, fields))
        path.unlink()
    return result


def main():
    probe = subprocess.run(
        ["tshark", "-i", "lo", "-f", "udp port 9", "-a", "duration:0.1"],
        capture_output=True,
        check=False,
    )
    if probe.returncode:
        reason = messages("tshark", probe.stderr).splitlines()[-3:]
        print(f"live capture: skipped, this user cannot capture on lo {reason}")
        return 0
    passed = []
    with Traffic() as traffic, tempfile.TemporaryDirectory() as directory:
        only = ["-i", "lo", "-f", f"udp port {traffic.port}"]
        three = [*only, "-c", "3"]
        stat = ["-q", "-z", "endpoints,udp"]
        for args in [
            [*three, *FIELDS],
            [*three, *FIELDS, "-q"],
            [*three, *FIELDS, "-Q"],
            [*three, *FIELDS, "-Eheader=y", "-Y", "frame.number>1"],
            [*three, *FIELDS, "-Y", "frame.number>5"],
            [*three, *FIELDS, "-a", "packets:2"],
            [*FIELDS, *only, "-a", "packets:2", "-c", "4"],
            [*three, *FIELDS, "-s", "40", "-eframe.cap_len", "-p", "-B", "1", "-yEN10MB"],
            ["-s", "40", *three, "-s", "0", *FIELDS, "-eframe.cap_len"],
            [*three, "-eframe.number", "-Tjson"],
            [*FIELDS, "-c", "2", "-i", "lo", f"udp port {traffic.port}"],
            [*FIELDS, "-c", "2", "-i", "lo", "udp", "port", str(traffic.port)],
            [*FIELDS, "-c", "2", "-f", f"udp port {traffic.port}", "-i", "lo"],
            ["-i", "nosuch", *FIELDS],
            ["-i", "nosuch", "-w", f"{directory}/none"],
            ["-i", "9999", *FIELDS],
            ["-i", "", *FIELDS],
            ["-i", "-a", *FIELDS],
            ["-i", "lo", "-f", "bogus((", *FIELDS],
            ["-i", "lo", "-f", "-w /tmp/x", *FIELDS],
            ["-i", "lo", "-y", "NOPE", *FIELDS],
            ["-i", "lo", "-y", "DOCSIS", *FIELDS],
            ["-i", "lo", "-I", *FIELDS],
            ["-L", "-i", "lo"],
            ["-L", "-i", "lo", "-i", "any"],
            ["-L"],
            ["-L", "-i", "nosuch"],
            [*only, *FIELDS, "-w", f"{directory}/x", "-Y", "udp"],
            [*only, "-w", f"{directory}/x", "-F", "snoop"],
            [*only, "-w", "-", "-b", "filesize:1"],
        ]:
            passed.append(same(args))
        # The addresses of the table are the same in both runs, the port of the sender is not.
        rows = [
            (code, len(out.splitlines()), said)
            for code, out, said in (run(tool, [*three, *stat]) for tool in ("tshark", CLI))
        ]
        passed.append(rows[0] == rows[1])
        for data in (PCAP.read_bytes(), b"", b"this is not a capture"):
            passed.append(same(["-i", "-", *FIELDS], input=data))
        passed.append(same(["-i", "-", "-c", "2", *FIELDS], input=PCAP.read_bytes()))

        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            ends = [until_signal(tool, [*only, *FIELDS], sig) for tool in ("tshark", CLI)]
            passed.append(ends[0] == ends[1] and ends[1][1])
            if not passed[-1]:
                print(f"differs: {sig!r} {ends}")

        for args in [
            three,
            [*three, "-F", "pcap"],
            [*three, "-g"],
            [*only, "-a", "filesize:1"],
            [*only, "-b", "packets:2", "-c", "5"],
            [*only, "-b", "packets:2", "-b", "files:2", "-c", "7", "-F", "pcap"],
            [*only, "-b", "packets:2", "-a", "files:3", "-g"],
        ]:
            files = [saved(tool, args, directory) for tool in ("tshark", CLI)]
            passed.append(files[0] == files[1] and bool(files[0]))
            if not passed[-1]:
                print(f"differs: {args}")
                print(*difflib.ndiff(*(list(map(str, f)) for f in files)), sep="\n")

    # tshark also lists its extcap programs, after the interfaces.
    ours = run(CLI, ["-D"])[1].splitlines()
    passed.append(bool(ours) and run("tshark", ["-D"])[1].splitlines()[: len(ours)] == ours)
    left = subprocess.run(["pgrep", "-P", str(os.getpid())], capture_output=True, check=False)
    passed.append(len(left.stdout.split()) <= 1)  # pgrep itself
    print(f"live capture: {sum(passed)}/{len(passed)} cases agree")
    return passed.count(False) != 0


if __name__ == "__main__":
    sys.exit(main())
