"""Compare selected JSON and EK fields, structurally and byte for byte (issue #77).

Use json_output.py rather than json.py to avoid shadowing Python's JSON parser.
"""

import json
import struct
import subprocess
from pathlib import Path

import tshark_table
from fields import KEY, PROTOCOLS, TSHARK_OPTS_STAGE0

ROOT = Path(__file__).resolve().parents[2]


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def packets(fmt, data):
    if fmt == "json":
        return json.loads(data, object_pairs_hook=unique)
    lines = data.split(b"\n")
    if lines.pop() or len(lines) % 2:
        raise ValueError("EK requires newline-terminated pairs")
    items = [json.loads(line, object_pairs_hook=unique) for line in lines]
    return list(zip(items[::2], items[1::2], strict=True))


def repeated():
    """An ICMP error with two distinct ip.src values, a single value and neither."""

    def ip(src, proto, body):
        return (
            struct.pack(">BBHHHBBH", 69, 0, 20 + len(body), 0, 0, 64, proto, 0)
            + bytes([192, 0, 2, src, 192, 0, 2, 3])
            + body
        )

    inner = ip(2, 17, struct.pack(">HHHH", 40000, 40001, 8, 0))
    header = bytes(12) + b"\x08\x00"
    packets = [header + ip(1, 1, b"\x03\x03" + bytes(6) + inner), header + inner, header]
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(
        struct.pack("<IIII", t, 0, len(p), len(p)) + p for t, p in enumerate(packets, 1)
    )


def captures():
    for name in ("synthetic", "loopback", "generated"):
        for p in sorted((ROOT / "corpus" / name).glob("*.pcap*")):
            yield p.name, p.read_bytes()
    http = (ROOT / "corpus/synthetic/tcp_http.pcap").read_bytes()
    for i, host in enumerate([b'a"b\\c', b"a\tb", b"x\xffy", b"", b"a</b/c<<//z"]):
        yield f"host-{i}", http.replace(b"example.com", host.ljust(11))
    yield "truncated", http[:-3]
    yield "no packets", http[:24]


def compare(name, data, fmt, args):
    env = {**tshark_table.our_env(), "TZ": "UTC"}

    def run(binary):
        return subprocess.run(
            [binary, "-r", "-", "-n", "-T", fmt, *args],
            env=env,
            input=data,
            capture_output=True,
            check=False,
        )

    ref = run("tshark")
    got = run(ROOT / "target/release/oxishark")
    if ref.returncode != got.returncode or (ref.returncode and name != "truncated"):
        raise ValueError((name, fmt, ref.stderr[:200], got.stderr[:200]))
    left, right = packets(fmt, ref.stdout), packets(fmt, got.stdout)
    if len(left) != len(right):
        raise ValueError((name, fmt, len(left), len(right)))
    known = []
    for i, (a, b) in enumerate(zip(left, right, strict=True), 1):
        if a == b:
            continue
        # Only a generated response URI absent from our dissection (#64).
        la, lb = [p["_source"]["layers"] if fmt == "json" else p[1]["layers"] for p in (a, b)]
        uri, code = (
            ("http.request.uri", "http.response.code")
            if fmt == "json"
            else ("http_request_uri", "http_response_code")
        )
        if code in la and uri in la and uri not in lb:
            del la[uri]
            if a == b:
                known.append(i)
                continue
        raise ValueError(
            (
                name,
                fmt,
                i,
                {
                    k: (la.get(k), lb.get(k))
                    for k in la.keys() | lb.keys()
                    if la.get(k) != lb.get(k)
                },
            )
        )
    if known:
        print(f"  {name} {fmt}: #64 generated response URI on {known}")
        # Re-run without the generated URI so one exception cannot mask formatting
        # differences elsewhere in a capture.
        pos = args.index("http.request.uri")
        compare(name, data, fmt, args[: pos - 1] + args[pos + 1 :])
    elif ref.stdout != got.stdout:
        raise ValueError((name, fmt, "structure matches but bytes differ"))
    return len(left), len(known)


def main():
    registered = tshark_table.known_fields()
    names = [KEY, *(n for group in PROTOCOLS.values() for n in group if n in registered)]
    args = [*TSHARK_OPTS_STAGE0, *[x for n in names for x in ("-e", n)]]
    for fmt in ("json", "ek"):
        sample = (ROOT / "corpus/synthetic/tcp_http.pcap").read_bytes()
        for layer in ("-j", "-J"):
            extra = ["--no-duplicate-keys"] if fmt == "json" else []
            compare(
                "selectors",
                sample,
                fmt,
                [
                    "-eip.src",
                    "-eframe.number",
                    "-eip.src",
                    layer,
                    "tcp",
                    "-Y",
                    "frame.number == 2",
                    *extra,
                ],
            )
        # Repeating the selector is different from multiple values in one frame.
        selectors = ["-eip.src", "-eframe.number", "-eip.src", "-eudp.dstport"]
        for occurrence in ("a", "f", "l"):
            flags = [*selectors, "-E", f"occurrence={occurrence}"]
            compare("quoted", repeated(), fmt, flags)
            if fmt == "json":
                compare("quoted", repeated(), fmt, [*flags, "--no-duplicate-keys"])
        frames = excluded = 0
        for name, data in captures():
            n, k = compare(name, data, fmt, args)
            frames += n
            excluded += k
        print(f"{fmt}: {frames - excluded}/{frames} exact structures, {excluded} known differences")


if __name__ == "__main__":
    main()
