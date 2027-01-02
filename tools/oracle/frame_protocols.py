#!/usr/bin/env python3
"""`frame.protocols` against tshark (issue #1241).

`oxishark -T fields -e frame.protocols` puts `[oxishark] ` in front of the value of a frame whose
layers tshark may list otherwise (data that another dissector may take, the body of an HTTP message,
the protocols of a certificate, and so on). The check is on the others: in every capture of the
corpora and in the ones that `packet_list.py` builds, a value without the mark must be equal to
tshark's, and a display filter on the field (`-Y 'frame.protocols contains "http"'`) may
select other frames than tshark's only among the marked ones. The share of frames without the mark
must not fall either.

  frame_protocols.py [name]    only captures whose name contains this
"""

import os
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(__file__))
import packet_list
import tshark_table

MARK = packet_list.MARK
CLI = packet_list.CLI
FIELD = ["-T", "fields", "-e", "frame.protocols"]
# Filters on the layers: by the field, and by the protocol of the data that nobody took.
FILTERS = (
    'frame.protocols contains "http"',
    'frame.protocols matches "tcp:(data|http)$"',
    'frame.protocols == "eth:ethertype:ip:tcp"',
    'len(frame.protocols) > 24 && !(frame.protocols contains "icmp")',
)
# Preferences other than tshark's defaults change the layers of TCP.
PREFERENCES = [f"tcp.{name}" for name in ("desegment_tcp_streams", "analyze_sequence_numbers")]
# The share of the frames without the mark, in a hundred.
LEAST = {"ordinary": 60.0, "all": 40.0}


# tshark and oxishark end a read of a damaged or cut capture with 2 and print the frames before it.
# Any other status (4: the command line or the file is refused) is a failure of the check.
STATUS = (0, 2)


class Failed(Exception):
    """A command did not do what the check needs of it."""


def run(exe, data, env, args):
    """The status and the lines of a command; a status that is not expected is an error."""
    done = subprocess.run([exe, *args], input=data, env=env, capture_output=True, check=False)
    if done.returncode not in STATUS:
        message = done.stderr.decode(errors="replace").strip()[:200]
        raise Failed(f"{exe} {args} ended with status {done.returncode}: {message}")
    return done.returncode, done.stdout.split(b"\n")


def both(data, env, args):
    """What tshark and oxishark print for `args`, which must end alike."""
    (a, want), (b, got) = run("tshark", data, env, args), run(CLI, data, env, args)
    if a != b:
        raise Failed(f"{args}: tshark ended with status {a}, oxishark with {b}")
    return want, got


def numbers(lines):
    return {int(line) for line in lines if line.strip().isdigit()}


def compare(name, make, env):
    """Returns the name, the frames, the frames with the mark and the differences."""
    try:
        return check(name, make(), env)
    except Failed as error:
        return name, 0, 0, [("command", str(error), "")]


def check(name, data, env):
    runs = [["-nr", "-"]]
    if name.startswith("corpus/tcp_cases") or name in packet_list.ORDINARY_TCP:
        runs += [["-nr", "-", "-o", f"{preference}:FALSE"] for preference in PREFERENCES]
    count = marked = 0
    wrong = []
    for args in runs:
        want, got = both(data, env, [*args, *FIELD])
        if len(want) != len(got):
            return name, 0, 0, [(args, len(want), len(got))]
        unsure = set()
        for number, (a, b) in enumerate(zip(want, got, strict=True), 1):
            if b.startswith(MARK):
                unsure.add(number)
            elif a != b:
                wrong.append((args, a, b))
        if args is runs[0]:
            count, marked = len(got) - 1, len(unsure)
            if not count and name != packet_list.DAMAGED:
                raise Failed(f"{name}: no frames")
        if "-o" in args:
            continue
        for text in FILTERS:
            asked = ["-nr", "-", "-Y", text, "-T", "fields", "-e", "frame.number"]
            want, got = both(data, env, asked)
            seen = numbers(want) ^ numbers(got)
            wrong += [
                ((*args, "-Y", text), number, "selected by one only") for number in seen - unsure
            ]
    return name, count, marked, wrong


PORTS = (43, 79, 323, 389, 427, 443, 564, 647, 988, 1065, 1090, 1433, 1521, 3268, 5432, 5672, 8443)


def extension(kind, data):
    return struct.pack(">HH", kind, len(data)) + data


def hello_records():
    """A ClientHello (server name, versions, key share) and the ServerHello that answers it."""
    name = b"example.com"
    server_name = b"\x00" + struct.pack(">H", len(name)) + name
    client_extensions = (
        extension(0, struct.pack(">H", len(server_name)) + server_name)
        + extension(43, b"\x04\x03\x04\x03\x03")
        + extension(10, b"\x00\x04\x00\x1d\x00\x17")
        + extension(13, b"\x00\x04\x04\x03\x08\x04")
        + extension(51, struct.pack(">HHH", 36, 29, 32) + b"\x05" * 32)
    )
    client = (
        b"\x03\x03"
        + b"\x07" * 32
        + b"\x20"
        + b"\x09" * 32
        + struct.pack(">H", 4)
        + b"\x13\x01\x13\x02"
        + b"\x01\x00"
        + struct.pack(">H", len(client_extensions))
        + client_extensions
    )
    server_extensions = extension(43, b"\x03\x04") + extension(
        51, struct.pack(">HH", 29, 32) + b"\x06" * 32
    )
    server = (
        b"\x03\x03"
        + b"\x08" * 32
        + b"\x20"
        + b"\x09" * 32
        + b"\x13\x01\x00"
        + struct.pack(">H", len(server_extensions))
        + server_extensions
    )

    def record(kind, body):
        message = bytes([kind]) + struct.pack(">I", len(body))[1:] + body
        return b"\x16\x03\x01" + struct.pack(">H", len(message)) + message

    return record(1, client), record(2, server)


def decode_ports():
    """The TCP ports of this tshark's decode table, each with its neighbors."""
    out = subprocess.run(["tshark", "-G", "decodes"], capture_output=True, text=True, check=True)
    ports = set(PORTS)
    for line in out.stdout.splitlines():
        table, _, rest = line.partition("\t")
        if table == "tcp.port":
            port = int(rest.partition("\t")[0])
            ports.update(range(max(port - 1, 1), min(port + 1, 65535) + 1))
    return sorted(ports)


def bare_tls():
    """TLS records on ports of other protocols, with and without a handshake in the frame: tshark
    shows `tcp` alone, or `tcp:tds:tls` on 1433, where the TLS dissector does not take the stream.
    A sweep of the ports that the decode table of tshark has and their neighbors, each as the port
    of the server and as the port of the client: application data, an alert, a ClientHello, a
    ServerHello, a record and a hello in one segment, and data after a handshake."""
    pcap = packet_list.Pcap()
    data = bytes.fromhex("1703030005") + b"hello"
    alert = bytes.fromhex("1503030002") + bytes([1, 0])
    change = bytes.fromhex("1403030001") + bytes([1])
    client, server = hello_records()
    for port in decode_ports():
        for record in (data, alert):
            pcap.tcp(port, ("c", record), ("s", record))
        pcap.tcp(port, ("c", client), ("s", server))
        pcap.tcp(port, ("s", client), ("c", server))
        pcap.tcp(port, ("c", change + client), ("s", server))
        pcap.tcp(port, ("c", client), ("s", server), ("c", data), ("s", data))
    return bytes(pcap.out)


def main():
    env = tshark_table.our_env()
    release = env["OXISHARK_COMPAT"]
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    captures = [*packet_list.captures(), ("bare tls records", bare_tls)]
    todo = [(name, make) for name, make in captures if only in name]
    totals = {"ordinary": [0, 0], "all": [0, 0]}
    failed = 0
    with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        for name, count, marked, wrong in pool.map(lambda c: compare(*c, env), todo):
            ordinary = name.startswith(packet_list.ORDINARY) and name != packet_list.DAMAGED
            for kind in ["all"] + ["ordinary"] * ordinary:
                totals[kind][0] += count
                totals[kind][1] += marked
            failed += len(wrong)
            if wrong:
                print(f"{name}: {len(wrong)} values without the mark differ")
            for args, a, b in wrong[:3]:
                print(f"  {args}\n  tshark   {a!r}\n  oxishark {b!r}")
    for kind, (count, marked) in totals.items():
        if not count:
            continue
        share = 100 * (count - marked) / count
        print(
            f"frame.protocols, {kind}: {count} frames, {share:.2f}% without the mark, on {release}"
        )
        if not only and share < LEAST[kind] and not release.startswith("4.0"):
            failed += 1
            print(f"  fewer than {LEAST[kind]}%")
    if failed:
        raise SystemExit("frame.protocols differs from tshark's")


if __name__ == "__main__":
    main()
