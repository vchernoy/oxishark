"""TLS that is cut or damaged, and `tls.resumed` (#1269, #1290, #1292, #1298, #1305).

Generated conversations. Compared frame by frame with tshark: every `tls.*` field that both know,
the frames that are `tls`, `_ws.short` and `_ws.malformed`; and the protocol hierarchy (not of
the random conversations: 4.4 takes some of their bytes without TLS for a protocol of its own).

- every cut: each kind of record, cut at every byte, in a conversation of its own that stands at
  a certain point (nothing before it, after the ClientHello, after the ServerHello ...), and one
  whole segment behind it;
- pieces: a handshake message over two records whose first or second one is cut;
- conversations: whole sessions (fixed seeds) in segments of 3 to 1400 bytes, some or all cut;
- resumed: what the server sends behind its ServerHello;
- every length: each handshake message, whole records with a message that is shorter than its
  fields say or a little longer, after the ServerHellos of several cipher suites;
- short records: records of zero to a few bytes, alone and with another record behind them;
- extensions: hellos of the drafts of TLS 1.3, lists in extensions with a wrong length, and lists
  of offered versions in records of several versions (also for the protocol in the packet list).

    tls_cuts.py            the gate of `make oracle`
    tls_cuts.py --show N   print N frames that differ for each part
"""

import argparse
import difflib
import itertools
import os
import random
import struct
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
NO_REASSEMBLY = ["-o", "tcp.desegment_tcp_streams:FALSE"]
HEADERS = 40  # of IPv4 and TCP


def record(kind, body, version=0x0303):
    return struct.pack(">BHH", kind, version, len(body)) + body


def message(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def with_length(body, size=2):
    return len(body).to_bytes(size, "big") + body


def extension(kind, body):
    return struct.pack(">H", kind) + with_length(body)


def element(tag, *parts):
    body = b"".join(parts)
    assert len(body) < 0x100
    return bytes([tag, *([0x81] if len(body) > 0x7F else []), len(body)]) + body


def certificate():
    """A small certificate (its signature is no signature)."""
    name = element(0x31, element(0x30, bytes.fromhex("0603550403"), element(0x0C, b"example")))
    rsa = element(0x30, bytes.fromhex("06092a864886f70d01010b0500"))
    key = element(0x30, bytes.fromhex("06032b6570"))
    body = element(
        0x30,
        bytes.fromhex("a003020102020107"),
        rsa,
        element(0x30, name),
        element(0x30, element(0x17, b"250101000000Z"), element(0x17, b"350101000000Z")),
        element(0x30, name),
        element(0x30, key, element(3, b"\0" + b"\7" * 32)),
    )
    return element(0x30, body, rsa, element(3, b"\0" + b"\x5a" * 16))


def client_hello(session=b"\7" * 32):
    share = struct.pack(">H", 0x1D) + with_length(b"\6" * 32)
    extensions = [
        extension(0, with_length(b"\0" + with_length(b"a.example"))),
        extension(11, b"\3\0\1\2"),
        extension(10, with_length(b"\0\x1d\0\x17")),
        extension(16, with_length(b"\2h2")),
        extension(43, b"\4\3\4\3\3"),
        extension(13, with_length(b"\4\3\x08\4")),
        extension(51, with_length(share)),
    ]
    head = b"\3\3" + bytes(range(32)) + with_length(session, 1)
    ciphers = with_length(b"\x13\1\xc0\x2f")
    return message(1, head + ciphers + b"\1\0" + with_length(b"".join(extensions)))


def server_hello(suite, extensions=None, session=b""):
    head = b"\3\3" + b"\5" * 32 + with_length(session, 1) + struct.pack(">H", suite) + b"\0"
    return message(2, head + (b"" if extensions is None else with_length(extensions)))


ALPN = extension(0xFF01, b"\0") + extension(16, b"\0\3\2h2")
TLS13 = extension(43, b"\3\4") + extension(51, b"\0\x1d" + with_length(b"\6" * 32))
SIGNATURE = b"\4\3" + with_length(b"\1" * 40)
HELLO = client_hello()
CERTIFICATE = certificate()
MESSAGES = {
    "server hello": server_hello(0xC02F, ALPN),
    "server hello without extensions": server_hello(0xC02F, session=b"\7" * 32),
    "certificate": message(11, with_length(with_length(CERTIFICATE, 3) * 2, 3)),
    "server key exchange": message(12, b"\3\0\x1d" + with_length(b"\4" * 32, 1) + SIGNATURE),
    "client key exchange": message(16, with_length(b"\4" * 32, 1)),
    "certificate request": message(13, b"\2\1\x40" + with_length(b"\4\3\x08\4") + b"\0\0"),
    "certificate verify": message(15, SIGNATURE),
    "ticket": message(4, bytes([0, 0, 1, 44]) + with_length(b"\2" * 40)),
    "server hello done": message(14, b""),
}
CCS, FINISHED, DATA = record(20, b"\1"), record(22, b"\x99" * 40), record(23, b"\x99" * 60)
HEARTBEAT = b"\1\0\5hello" + b"p" * 16
RECORDS = {
    "client hello": record(22, HELLO, 0x0301),
    **{name: record(22, body) for name, body in MESSAGES.items()},
    "server hello 1.3": record(22, server_hello(0x1301, TLS13, b"\7" * 32)),
    "flight": record(22, MESSAGES["server hello"])
    + record(22, MESSAGES["certificate"] + MESSAGES["server hello done"]),
    "end": record(22, MESSAGES["client key exchange"]) + CCS + FINISHED + DATA,
    "change cipher spec": CCS,
    "finished": FINISHED,
    "alert": record(21, b"\2\x28"),
    "encrypted alert": record(21, b"\x99" * 26),
    "data": DATA + DATA,
    "heartbeat": record(24, HEARTBEAT),
    "no record": b"\x99" * 40,
}
BEFORE = {
    "nothing": [],
    "client hello": ["client hello"],
    "server hello": ["client hello", "server hello"],
    "change cipher spec": ["client hello", "server hello", "change cipher spec"],
    "server hello 1.3": ["client hello", "server hello 1.3"],
}
# The messages of TLS 1.2 whose layout is another one in TLS 1.3 are left out there.
NOT_13 = (
    *("certificate", "certificate request", "ticket", "flight"),
    *("server key exchange", "client key exchange", "end"),
)


class Capture:
    """A capture of raw IPv4 packets, and what every frame is."""

    def __init__(self):
        self.packets, self.names, self.conversation = [], [], 0

    def begin(self, port):
        """A new conversation, with the next byte of the client and of the server."""
        self.port, self.seq = port, [1000, 1]
        self.conversation += 1

    def add(self, name, side, data, captured=None):
        number = self.conversation
        client = (bytes([10, 1, number >> 8 & 255, number & 255]), 50001 + number % 10000)
        ends = [client, (bytes([10, 0, 0, 2]), self.port)]
        (src, sport), (dst, dport) = ends[side], ends[1 - side]
        seq, ack = self.seq[side], self.seq[1 - side]
        tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 0x50, 0x18, 0xFFFF, 0, 0)
        head = struct.pack(">BBHHHBBH", 0x45, 0, HEADERS + len(data), 1, 0, 64, 6, 0)
        packet = head + src + dst + tcp + data
        size = len(packet) if captured is None else HEADERS + captured
        self.packets.append((packet[:size], len(packet)))
        self.names.append(name)
        self.seq[side] += len(data)

    def data(self):
        out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for k, (packet, size) in enumerate(self.packets):
            stamp = 1 + k // 1000, k % 1000 * 1000
            out += struct.pack("<4I", *stamp, len(packet), size) + packet
        return bytes(out)


def every_cut():
    out = Capture()
    for (point, before), port in itertools.product(BEFORE.items(), (443, 5001)):
        if port == 5001 and point not in ("client hello", "server hello"):
            continue
        for (name, data), side in itertools.product(RECORDS.items(), (0, 1)):
            if point == "server hello 1.3" and name in NOT_13:
                continue
            for cut in range(len(data) + 1):
                what = f"{name} from side {side} on port {port} cut at {cut} after {point}"
                out.begin(port)
                for k, earlier in enumerate(before):
                    out.add(point, int(k > 0), RECORDS[earlier])
                out.add(what, side, data, cut)
                out.add(f"behind {what}", side, RECORDS["server hello done"] if side else DATA)
    return out


def pieces():
    out, done = Capture(), MESSAGES["server hello done"]
    for size, side, hello in itertools.product((3, 20, 60), (0, 1), (False, True)):
        first, second = record(22, HELLO[:size]), record(22, HELLO[size:] + done)
        for segments in ([first, second], [first + second], [first, DATA + second]):
            for number, cut in ((n, c) for n, s in enumerate(segments) for c in range(len(s))):
                out.begin(443)
                if hello:
                    out.add("client hello", 0, RECORDS["client hello"])
                for k, data in enumerate([*segments, DATA]):
                    what = f"piece {k} of {size} bytes, side {side}, piece {number} cut at {cut}"
                    out.add(what, side, data, cut if k == number else None)
    return out


def conversations(seed, count=1200):
    rng, out = random.Random(seed), Capture()
    data = lambda: record(23, b"\x99" * rng.choice([1, 20, 60, 200, 1400]))  # noqa: E731
    for _ in range(count):
        out.begin(rng.choice([443, 443, 993, 5001]))
        alert = [RECORDS["encrypted alert"]] * (rng.random() < 0.3)
        client = [RECORDS["client hello"]]
        if rng.random() < 0.3:
            client += [CCS, *(data() for _ in range(rng.randint(1, 4))), *alert]
            server = [RECORDS["server hello 1.3"], CCS, *(data() for _ in range(rng.randint(1, 6)))]
        else:
            client += [RECORDS["end"], *(data() for _ in range(rng.randint(0, 4))), *alert]
            names = ["server hello", "certificate", "server key exchange", "server hello done"]
            if rng.random() < 0.3:
                server = [record(22, b"".join(MESSAGES[n] for n in names))]
            else:
                server = [RECORDS[n] for n in names]
            server += [RECORDS["ticket"]] * (rng.random() < 0.4) + [CCS, FINISHED]
            server += [data() for _ in range(rng.randint(0, 5))]
        streams, sent = [b"".join(client), b"".join(server)], [0, 0]
        share, snapshot = rng.choice([0, 0.2, 0.5, 1]), rng.choice([20, 60, 100, 200, 400])
        while sent[0] < len(streams[0]) or sent[1] < len(streams[1]):
            if sent[1] >= len(streams[1]) or sent[0] < len(client[0]):
                side = 0
            else:
                side = 1 if sent[0] >= len(streams[0]) else rng.randint(0, 1)
            size = rng.choice([3, 5, 20, 50, 100, 300, 600, 1400])
            part = streams[side][sent[side] : sent[side] + size]
            captured = len(part)
            if rng.random() < share:
                captured = min(snapshot if rng.random() < 0.7 else rng.randint(0, 1400), captured)
            out.add(f"bytes {sent[side]} to {sent[side] + len(part)}", side, part, captured)
            sent[side] += len(part)
    return out


def resumed():
    out, session = Capture(), b"\7" * 32
    hello = record(22, server_hello(0xC02F, session=session))
    done, sealed = RECORDS["server hello done"], CCS + FINISHED
    for before in ([], [client_hello(session)], [client_hello(b"")]):
        for first in ([], [hello]):
            for name, data in {
                "server hello": hello,
                "and the end": hello + sealed,
                "the end": sealed,
                "and done": hello + done,
                "and a certificate": hello + RECORDS["certificate"],
                "and a certificate, done and the end": RECORDS["flight"] + sealed,
                "a certificate and the end": RECORDS["certificate"] + sealed,
                "a ticket and the end": RECORDS["ticket"] + sealed,
                "and a ticket and the end": hello + RECORDS["ticket"] + sealed,
                "done and the end": done + sealed,
            }.items():
                for side in (0, 1):
                    out.begin(443)
                    for body in before:
                        out.add("client hello", 0, record(22, body))
                    for body in first:
                        out.add("server hello", 1, body)
                    out.add(f"{name} from side {side}", side, data)
                    out.add(f"behind {name} from side {side}", side, sealed)
    return out


def every_length():
    """The capture is whole; a message that ends early is read on in what is behind it."""
    out = Capture()
    messages = MESSAGES | {
        "client hello": HELLO,
        "server hello 1.3": server_hello(0x1301, TLS13, b"\7" * 32),
        "finished": message(20, b"\1" * 12),
        "key update": message(24, b"\0"),
        "RSA key exchange": message(16, with_length(b"\3" * 48)),
        "DHE parameters": message(
            12, with_length(b"\5" * 16) + with_length(b"\2") + with_length(b"\6" * 16) + SIGNATURE
        ),
    }
    suites = (0xC02F, 0x009C, 0x009E, 0x0003, 0x008C, 0x0090, 0xC035)
    before = {"nothing": [], "client hello": [HELLO]}
    before |= {f"suite {suite:#06x}": [HELLO, server_hello(suite)] for suite in suites}
    before["TLS 1.3"] = [HELLO, messages["server hello 1.3"]]
    for (point, earlier), (name, whole) in itertools.product(before.items(), messages.items()):
        length = len(whole) - 4
        for size in range(length + 4):
            if 140 < size < length - 8 and size % 7:
                continue
            body = (whole[4:] + b"\0\1\2\3")[:size]
            for behind in (b"", DATA):
                out.begin(443)
                for k, data in enumerate(earlier):
                    out.add(point, int(k > 0), record(22, data))
                what = f"{size} of {length} bytes of {name} after {point}"
                out.add(what, 1, record(22, message(whole[0], body)) + behind)
    return out


def short_records():
    out = Capture()
    heartbeats = [b"", b"\0", b"\3\0", b"\xf5", b"\xf5\0", b"\xf5\0\0", b"\1", b"\1\0", b"\2\0\1"]
    heartbeats += [b"\1\0\2ab" + b"p" * 16, b"\1\0\2ab" + b"p" * 15]
    firsts = [record(24, body) for body in heartbeats]
    firsts += [record(kind, b"\1" * size) for kind in (20, 21, 22, 23) for size in range(4)]
    empty = [record(kind, b"") for kind in (20, 21, 22, 23, 24)]
    behind = [b"", DATA, *empty, *(e + DATA for e in empty)]
    for (point, before), port in itertools.product(BEFORE.items(), (443, 5001)):
        if port == 5001 and point == "nothing":
            continue
        for first, second, side in itertools.product(firsts, behind, (0, 1)):
            out.begin(port)
            for k, earlier in enumerate(before):
                out.add(point, int(k > 0), RECORDS[earlier])
            what = f"{first.hex()} and {second[:5].hex()} from side {side} on port {port}"
            out.add(f"{what} after {point}", side, first + second)
            out.add(f"behind {what}", side, DATA)
    return out


def extensions():
    out = Capture()
    after, head, share = extension(23, b""), bytes([5]) * 32, extension(51, b"\0\x1d\0\1\7")

    def client(name, body, legacy=0x0303, version=0x0303):
        rest = b"\0\0\2\x13\1\1\0" + with_length(body)
        out.begin(443)
        out.add(name, 0, record(22, message(1, struct.pack("!H", legacy) + head + rest), version))

    for draft in (*range(0x7F0E, 0x7F20), 0xFB17, 0xFB1A):
        for between in (b"\x13\1", b"\0\x13\1\0"):
            out.begin(443)
            out.add("client hello", 0, record(22, HELLO))
            hello = struct.pack("!H", draft) + head + between + with_length(share)
            out.add(f"draft {draft:#06x} with {between.hex()}", 1, record(22, message(2, hello)))
            out.add("behind it", 1, DATA)
    # ALPN, ALPS, point formats, timestamps, certificate compression, authorities, versions, ECH.
    for kind, body in (
        *((kind, b"\0\3\5h2") for kind in (16, 17513)),
        *((kind, b"\0\5\2h2\1") for kind in (16, 17513)),
        *((11, bytes([size, 0, 1])) for size in range(5)),
        (18, b"\0\1\0\0"),
        (27, b"\1\0\2"),
        (27, b"\2\0\2"),
        (47, b"\0\2\0\0"),
        *((43, bytes([size, 3, 4, 3])) for size in range(6)),
        (0xFE0D, b"\0\0\1\0\1\7\0\0\0\2\x09\x09"),
    ):
        client(f"extension {kind} of {body.hex()}", extension(kind, body) + after)
    # The encrypted server name of an early draft, in both hellos.
    esni = b"\x13\1\0\x1d\0\2kk" + with_length(b"digest") + with_length(b"name")
    for body in (esni, esni[:-1], esni[:10] + b"\0\0" * 2):
        client(f"encrypted server name {body.hex()}", extension(65486, body) + after)
        out.begin(443)
        out.add("client hello", 0, record(22, HELLO))
        hello = b"\3\3" + head + b"\0\xc0\x2f\0" + with_length(extension(65486, body) + after)
        out.add("the same in a server hello", 1, record(22, message(2, hello)))
    chosen = extension(43, b"\3\4")
    for order in ((chosen, share), (share, chosen)):
        for d in range(-15, 9):
            size = struct.pack("!H", max(0, len(chosen + share) + d))
            body = b"\3\3" + head + b"\0\x13\1\0" + size + b"".join(order)
            out.begin(443)
            out.add("client hello", 0, record(22, HELLO))
            out.add(f"server hello, list {d:+} bytes", 1, record(22, message(2, body)))
            out.add("behind it", 1, DATA)
    for legacy in (0x0301, 0x0302, 0x0303, 0x0304, 0x7F12, 0xFEFC, 0xFEFD, 0xFEFF):
        body = struct.pack("!H", legacy) + head + b"\0\x13\1\0" + with_length(chosen)
        out.begin(443)
        out.add("client hello", 0, record(22, HELLO))
        out.add(f"server hello with version {legacy:#06x}", 1, record(22, message(2, body)))
        out.add("behind it", 1, DATA)
    known = (0x0002, 0x0200, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0xFEFC, 0xFEFD, 0xFEFF)
    versions = (0, 0x0100, 0x0305, 0x0A0A, 0x7F12, 0x7F1C, 0xFB17, 0xFB1A, 0xFFFF, *known)
    offers = [(), *((v,) for v in versions), *itertools.product(versions, (0x0301, 0x0303, 0x0304))]
    for (legacy, version), offer in itertools.product(
        ((0x0303, 0x0301), (0x0303, 0x0303), (0x0301, 0x0301), (0x7F12, 0x0300)), offers
    ):
        listed = b"".join(struct.pack("!H", v) for v in offer)
        name = f"{legacy:#06x} in a record of {version:#06x} offers {listed.hex()}"
        listed = extension(43, bytes([len(listed)]) + listed) if offer else after
        client(name, listed, legacy, version)
    return out


CHOSEN = ("tls", "_ws.short", "_ws.malformed")


def hierarchy(tool, data, options, env):
    args = [tool, "-r", "-", "-n", *options, "-q", "-z", "io,phs"]
    return subprocess.check_output(args, input=data, env=env).decode()


def rows(tool, data, options, names, env, packet_list):
    args = [tool, "-r", "-", "-n", *options]
    run = lambda *more: subprocess.check_output([*args, *more], input=data, env=env).decode()  # noqa: E731
    fields = [arg for name in names for arg in ("-e", name)]
    chosen = [set(run("-Y", what, "-T", "fields", "-e", "frame.number").split()) for what in CHOSEN]
    table = [line.split("\t") for line in run("-T", "fields", *fields).splitlines()]
    table = [(*row, *("yes" if row[0] in frames else "" for frames in chosen)) for row in table]
    if packet_list:  # number, time, source, arrow, destination, protocol
        protocols = [line.split()[5] for line in run().splitlines()]
        table = [(*row, protocol) for row, protocol in zip(table, protocols, strict=True)]
    return table


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--show", type=int, default=3)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    env, known = tshark_table.our_env(), tshark_table.known_fields()
    ours = subprocess.check_output([CLI, "--list-output-fields"], text=True).split()
    names = ["frame.number", *(n for n in ours if n.startswith("tls.") and n in known)]
    failed = False
    for part, capture, options in (
        ("every cut", every_cut(), []),
        ("every cut", every_cut(), NO_REASSEMBLY),
        ("pieces", pieces(), []),
        ("conversations", conversations(a.seed), []),
        ("conversations", conversations(a.seed + 1), NO_REASSEMBLY),
        ("resumed", resumed(), []),
        ("every length", every_length(), []),
        ("every length", every_length(), NO_REASSEMBLY),
        ("short records", short_records(), []),
        ("short records", short_records(), NO_REASSEMBLY),
        ("extensions", extensions(), []),
    ):
        data = capture.data()
        packet_list = part == "extensions"
        want, got = (rows(tool, data, options, names, env, packet_list) for tool in ("tshark", CLI))
        if not len(want) == len(got) == len(capture.names):
            raise SystemExit(f"{len(want)} and {len(got)} rows for {len(capture.names)} frames")
        differ = [k for k in range(len(want)) if want[k] != got[k]]
        failed |= bool(differ)
        name = f"{part}{', no reassembly' if options else ''}"
        print(
            f"TLS cuts, {name}: {len(differ)} of {len(want)} frames differ"
            f" ({len(names) - 1} fields, tshark {tshark_table.version()})"
        )
        trees = [hierarchy(tool, data, options, env) for tool in ("tshark", CLI)]
        if trees[0] != trees[1] and part != "conversations":
            failed = True
            print("  the protocol hierarchy differs:")
            print("\n".join(difflib.unified_diff(*map(str.splitlines, trees), lineterm="", n=1)))
        for k in differ[: a.show]:
            print(f"  frame {k + 1}: {capture.names[k]}")
            columns = zip([*names, *CHOSEN, "protocol"], want[k], got[k], strict=False)
            wrong = [column for column in columns if column[1] != column[2]]
            for column, one, two in wrong[:5]:
                print(f"    {column}: tshark {one[:60]!r}, oxishark {two[:60]!r}")
            if len(wrong) > 5:
                print(f"    and {len(wrong) - 5} more fields")
    if failed:
        raise SystemExit("cut or damaged TLS differs")


if __name__ == "__main__":
    main()
