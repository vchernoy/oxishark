"""TCP state that did not fit (#330, #339): a small A/B/A capture read with room for one
conversation, then with room for both.

Conversation A sends the first half of an HTTP request, conversation B opens, then A sends the
second half and gets its answer. With `OXISHARK_MAX_FLOWS=1` the state of A is dropped when B
starts and the state of B when A returns. Checked here:

- `oxishark summary` counts two evictions in the first run and none in the second;
- the second run prints the rows of tshark, the first one does not;
- fields read from the packet alone are the same in both runs and in tshark;
- a capture that is cut short is told apart: the export itself fails with an exit status.

The capture is docs/samples/tcp_eviction.pcap; `eviction.py --write` regenerates it.
"""

import json
import os
import struct
import subprocess
import sys
from ipaddress import ip_address
from pathlib import Path

import tshark_table
from first_dns import checksum

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "docs/samples/tcp_eviction.pcap"
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
A, B, SERVER = ("192.0.2.10", 40001), ("192.0.2.20", 40002), ("192.0.2.80", 80)
SYN, PSH, ACK = 2, 8, 16
FIRST, SECOND = b"GET /report HTTP/1.1\r\nHost: a.exa", b"mple\r\n\r\n"
REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

# What a user sees with these columns; `-` stands for an empty one.
STATEFUL = [
    "frame.number",
    "tcp.stream",
    "tcp.seq",
    "tcp.analysis.initial_rtt",
    "http.host",
    "http.response.code",
]
ONE = """\
1 0 0 - - -
2 0 0 - - -
3 0 1 0.020000000 - -
4 0 1 0.020000000 - -
5 1 0 - - -
6 1 0 - - -
7 1 1 0.020000000 - -
8 2 1 - - -
9 2 1 - - 200
10 2 9 - - -
"""
BOTH = """\
1 0 0 - - -
2 0 0 - - -
3 0 1 0.020000000 - -
4 0 1 0.020000000 - -
5 1 0 - - -
6 1 0 - - -
7 1 1 0.020000000 - -
8 0 34 0.020000000 a.example -
9 0 1 0.020000000 - 200
10 0 42 0.020000000 - -
"""
LOCAL = ["frame.number", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.seq_raw"]
LOCAL += ["tcp.ack_raw", "tcp.flags", "tcp.len"]


def segment(src, dst, seq, ack, flags, payload=b""):
    options = bytes.fromhex("020405b401030307") if flags & SYN else b""
    size = 20 + len(options)
    addresses = ip_address(src[0]).packed + ip_address(dst[0]).packed
    tcp = struct.pack(">HHIIBBHHH", src[1], dst[1], seq, ack, size // 4 << 4, flags, 8192, 0, 0)
    tcp += options + payload
    pseudo = addresses + struct.pack(">HH", 6, len(tcp))
    tcp = tcp[:16] + struct.pack(">H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack(">HHHHBB", 0x4500, 20 + len(tcp), 0, 0x4000, 64, 6)
    ip += struct.pack(">H", checksum(ip + bytes(2) + addresses)) + addresses
    return bytes.fromhex("0200000000020200000000010800") + ip + tcp


def handshake(client, seq, answer):
    return [
        segment(client, SERVER, seq, 0, SYN),
        segment(SERVER, client, answer, seq + 1, SYN | ACK),
        segment(client, SERVER, seq + 1, answer + 1, ACK),
    ]


def capture():
    end = 1001 + len(FIRST)
    done = end + len(SECOND)
    frames = [
        *handshake(A, 1000, 5000),
        segment(A, SERVER, 1001, 5001, PSH | ACK, FIRST),
        *handshake(B, 2000, 7000),
        segment(A, SERVER, end, 5001, PSH | ACK, SECOND),
        segment(SERVER, A, 5001, done, PSH | ACK, REPLY),
        segment(A, SERVER, done, 5001 + len(REPLY), ACK),
    ]
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        out += struct.pack("<4I", 1700000000, i * 10000, len(frame), len(frame)) + frame
    return out


def fields(tool, data, names, env):
    args = [tool, "-r", "-", "-T", "fields", *[x for n in names for x in ("-e", n)]]
    rows = subprocess.check_output(args, input=data, env=env).decode().splitlines()
    return "".join(" ".join(v or "-" for v in row.split("\t")) + "\n" for row in rows)


def summary(data, env):
    return json.loads(subprocess.check_output([CLI, "summary", "-"], input=data, env=env))


def expect(what, got, want):
    if got != want:
        raise SystemExit(f"{what}:\n{got}\nexpected:\n{want}")


def check():
    data = capture()
    expect("committed sample", SAMPLE.read_bytes() == data, True)
    env = {k: v for k, v in tshark_table.our_env().items() if not k.startswith("OXISHARK_MAX_")}
    one, both = [dict(env, OXISHARK_MAX_FLOWS=n) for n in ("1", "2")]
    release = env["OXISHARK_COMPAT"]
    expect("evictions, room for one", summary(data, one)["flow_evictions"], 2)
    for name, limits in (("two", both), ("the default", env)):
        expect(f"evictions, room for {name}", summary(data, limits)["flow_evictions"], 0)
        expect(f"rows, room for {name}", fields(CLI, data, STATEFUL, limits), BOTH)
    expect("rows, room for one", fields(CLI, data, STATEFUL, one), ONE)
    expect(f"rows of tshark {release}", fields("tshark", data, STATEFUL, env), BOTH)
    local = fields("tshark", data, LOCAL, env)
    for limits in (one, both):
        expect("packet fields", fields(CLI, data, LOCAL, limits), local)
    export = [CLI, "-r", "-", "-T", "fields", "-e", "tcp.stream"]
    strict = [CLI, "--ox-strict", *export[1:]]
    # (exit status class, "forgot 2 TCP conversations" on the standard error, "cut short" there).
    # Strict mode turns a successful run that forgot history into status 20; a capture that is cut
    # short keeps its own failure status (2 or 14).
    for what, command, body, env_, want in (
        ("evicted", export, data, one, ("ok", True, False)),
        ("evicted, strict", strict, data, one, ("lost", True, False)),
        ("room, strict", strict, data, both, ("ok", False, False)),
        ("cut short", export, data[:-3], one, ("failed", True, True)),
        ("cut short, strict", strict, data[:-3], one, ("failed", True, True)),
    ):
        run = subprocess.run(command, input=body, env=env_, capture_output=True, check=False)
        text = run.stderr.decode()
        code = {0: "ok", 20: "lost"}.get(run.returncode, "failed")
        got = (code, "forgot 2 TCP conversations" in text, "cut short" in text)
        expect(f"{what}: status and diagnostic", got, want)
        if want[1] is False:
            expect(f"{what}: quiet", text, "")
    print(f"TCP eviction: 2 evictions, then 0 and the rows of tshark {release}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        SAMPLE.write_bytes(capture())
    else:
        check()
