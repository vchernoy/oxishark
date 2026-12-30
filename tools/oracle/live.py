"""Live capture: the same arguments to tshark and oxishark on the loopback interface.

Every case captures only the datagrams that this script sends to a port of its own. Without the
right to capture (root, or dumpcap with cap_net_raw) the script says so and checks nothing, or
fails if OXISHARK_REQUIRE_CAPTURE is set, as it is in CI.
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

from export_objects import tshark_copy

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", str(ROOT / "target/release/oxishark"))
FIELDS = ["-Tfields", "-eframe.number", "-eudp.length", "-eframe.interface_name", "-n"]
VERSION = re.search(r"\d+\.\d+", subprocess.check_output(["tshark", "-v"], text=True))[0]
ENV = os.environ | {"OXISHARK_COMPAT": VERSION}
OLD = tuple(map(int, VERSION.split("."))) < (4, 3)
PCAP = ROOT / "corpus/synthetic/tcp_http.pcap"


# Values that are refused before anything is captured. Another name for -b is ignored by 4.2.
STOPS = [
    *("bogus:1", "bogus", ":1", "duration:-1", "filesize:0", "filesize:x", "filesize:-1"),
    *("filesize:4294967296", "files:0", "files:-1", "files:2147483648", "packets:0", "packets:x"),
]
RINGS = [
    *("bogus", "duration:-1", "filesize:0", "filesize:-1", "filesize:4294967296", "files:-1"),
    *("files:0", "packets:-1", "interval:0", "interval:1.5", "nametimenum:0", "printname:"),
    *([] if OLD else ["bogus:1"]),
]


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
    dynamic linker (`...: no version information available (required by ...)`), and Ubuntu's
    AppArmor profile keeps the libraries behind libpcap from their settings (`libibverbs: ...`).
    """
    lines = [
        line.replace("tshark: ", "oxishark: ", 1) if tool == "tshark" else line
        for line in text.decode().splitlines()
        if not line.startswith("Running as user")
        and ": no version information available (required by " not in line
        and not line.startswith("libibverbs: Warning: ")
    ]
    # A capture filter error names the interface a little differently in dumpcap itself, and
    # the capabilities error ends with a full stop there.
    joined = "\n".join(lines).strip().rstrip(".")
    return joined.replace("for interface 'Loopback'", "for interface 'lo'")


def run(tool, args, **options):
    result = subprocess.run(
        [tool, *args], capture_output=True, timeout=30, check=False, env=ENV, **options
    )
    name = "oxishark" if tool == CLI else "tshark"
    return result.returncode, result.stdout.decode(), messages(name, result.stderr)


def same(args, tshark="tshark", **options):
    expected, got = run(tshark, args, **options), run(CLI, args, **options)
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


def with_ignored_hangup(tool, args):
    """Whether the capture outlives a SIGHUP that was ignored when it started, as with nohup."""
    command = ["sh", "-c", 'trap "" HUP; exec "$@"', "sh", tool, *args, "-l"]
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV
    ) as proc:
        if not proc.stdout.readline():
            raise SystemExit(f"no rows from {tool}")
        proc.send_signal(signal.SIGHUP)
        try:
            proc.wait(1)
            survived = False
        except subprocess.TimeoutExpired:
            survived = True
            proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=15)
    return survived, proc.returncode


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
        if os.getenv("OXISHARK_REQUIRE_CAPTURE"):
            print(f"live capture: this user cannot capture on lo {reason}")
            return 1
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
            [*only, "-w", f"{directory}/no/such/file"],
            [*only, "-w", f"{directory}/no/such/file", "-F", "pcap"],
            [*only, "-w", directory],
            [*three, "-q", "-Y", "frame.number==2"],
            *([*three, *FIELDS, "-a", bad] for bad in STOPS),
            *([*three, *FIELDS, "-b", bad] for bad in RINGS),
        ]:
            passed.append(same(args))
        # Next to a file: the filter of an interface goes unused, a default one is an error.
        # -a filesize ends the reading at the first record that begins at this byte or later.
        # AppArmor does not let the installed tshark read the file, and -2 reads no stdin.
        read = ["-r", str(PCAP), *FIELDS]
        (copy,) = tshark_copy(directory)
        for args in [
            ["-i", "lo", "-f", "udp", "-s", "9", "-B", "1", "-p"],
            ["-f", "udp", "-i", "lo"],
            ["-f", "udp"],
            *(["-a", f"filesize:{n}"] for n in (1, 24, 25, 100, 500, 1000, 4294967295)),
            ["-a", "filesize:500", "-a", "filesize:25"],
            ["-a", "filesize:500", "-c", "2"],
            ["-a", "filesize:500", "-Y", "frame.number>2"],
            ["-2", "-a", "filesize:500"],
            ["-2", "-R", "tcp.dstport==80", "-a", "filesize:500"],
            ["-b", "packets:1"],
            ["-a", "files:1"],
            ["-a", "duration:1"],
            # Names of link types are checked even so.
            *(["-y", name] for name in ("NOPE", "", "1", "DLT_EN10MB", "en10mb", "DOCSIS")),
            ["-y", "NOPE", "-b", "packets:1"],
        ]:
            passed.append(same([*read, *args], tshark=copy))
        for path in [f"{directory}/no/such/file"]:
            passed.append(same(["-r", str(PCAP), "-w", path], tshark=copy))
        # The addresses of the table are the same in both runs, the port of the sender is not.
        rows = [
            (code, len(out.splitlines()), said)
            for code, out, said in (run(tool, [*three, *stat]) for tool in ("tshark", CLI))
        ]
        passed.append(rows[0] == rows[1])
        if not passed[-1]:
            print(f"differs: {stat} {rows}")
        for data in (PCAP.read_bytes(), b"", b"this is not a capture"):
            passed.append(same(["-i", "-", *FIELDS], input=data))
        passed.append(same(["-i", "-", "-c", "2", *FIELDS], input=PCAP.read_bytes()))

        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            ends = [until_signal(tool, [*only, *FIELDS], sig) for tool in ("tshark", CLI)]
            passed.append(ends[0] == ends[1] and ends[1][1])
            if not passed[-1]:
                print(f"differs: {sig!r} {ends}")

        ends = [with_ignored_hangup(tool, [*only, *FIELDS]) for tool in ("tshark", CLI)]
        passed.append(ends[0] == ends[1])
        if not passed[-1]:
            print(f"differs: ignored SIGHUP {ends}")

        for args in [
            three,
            [*three, "-F", "pcap"],
            # pcapng, because dumpcap writes no pcap for several interfaces. Both have the filter: a
            # packet of another program on the interface would be in one of the files only (#1293).
            [*only, *three, "-F", "pcap"],
            *([] if OLD else [[*three, "-F", "nsecpcap"]]),
            [*only, "-b", "packets:2", "-b", "nametimenum:2", "-c", "3"],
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
    # Some CI runners have an RDMA device: it comes last, and AppArmor hides it from tshark.
    ours, theirs = (run(tool, ["-D"])[1].splitlines() for tool in (CLI, "tshark"))
    rdma = Path("/sys/class/infiniband")
    while ours and rdma.is_dir() and ours[-1].split(". ", 1)[1] in os.listdir(rdma):
        ours.pop()
    passed.append(bool(ours) and theirs[: len(ours)] == ours)
    if not passed[-1]:
        print(f"differs: -D\n  tshark   {theirs}\n  oxishark {ours}")
    left = subprocess.run(["pgrep", "-P", str(os.getpid())], capture_output=True, check=False)
    passed.append(len(left.stdout.split()) <= 1)  # pgrep itself
    if not passed[-1]:
        print(f"differs: processes left {left.stdout}")
    print(f"live capture: {sum(passed)}/{len(passed)} cases agree")
    return passed.count(False) != 0


if __name__ == "__main__":
    sys.exit(main())
