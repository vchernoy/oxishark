"""tcp.reassembled_in: the segments of a message with -2 (#89), the late ones in one pass too.

The frame that ends a message is known on the earlier segments only after a first pass over the
file, on a segment that comes when the message is finished also without one. Compared
with tshark frame by frame on generated TLS conversations (in order, damaged) and on every
capture of the corpus that is a plain file, through `-T fields -e tcp.reassembled_in`. Also
check filter-only selection on a known HTTP capture in fields, JSON and EK.

    tcp_reassembled_in.py            the gate of `make oracle`
    tcp_reassembled_in.py --show N   print N conversations that differ, frame by frame
"""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import json_output
import tls_segments
import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
TSHARK = os.getenv("TSHARK", "tshark")
FIELDS = ["frame.number", "tcp.reassembled_in"]
TWO = ["-2"]
PASSES = (TWO, [])
MODES = (
    # What differs: a message that ends the capture unfinished (tshark names its last segment)
    # and the segments of a message that arrive out of order or twice (as in tls_segments.py).
    ("in order", TWO, 99.9),
    ("in order", [*TWO, *tls_segments.NO_REASSEMBLY], 100.0),
    ("clean", TWO, 98.5),
    ("garbage", TWO, 98.5),
    ("in order", [], 100.0),
    ("clean", [], 99.0),
    ("garbage", [], 99.0),
)


def run(tool, path, options, env, filters=()):
    command = [tool, "-n", "-r", str(path), *options, *filters, "-T", "fields"]
    for name in FIELDS:
        command += ["-e", name]
    result = subprocess.run(command, capture_output=True, env=env, check=False)
    return (
        result.returncode,
        result.stdout.decode().splitlines(),
        result.stderr.decode(),
    )


# The completing frame is not one of its earlier contributing segments. The HTTP fixture's
# reassembly rows are already covered by the unfiltered corpus comparison and the native tests.
FILTER_CASES = (
    ("tcp.reassembled_in", ("4", "5", "9", "10", "12", "13", "15", "18", "19", "23")),
    ("tcp.reassembled_in == 7", ("4", "5")),
    ("tcp.reassembled_in == 7 && frame.time_relative > 0.035", ("5",)),
    ("tcp.reassembled_in == 999999", ()),
)


def frame_numbers(fmt, data):
    """Read only the selected frame numbers; reject malformed or incomplete projections."""
    if fmt == "fields":
        numbers = data.decode().splitlines()
        if data and not data.endswith(b"\n"):
            raise ValueError("incomplete fields row")
    else:
        packets = json_output.packets(fmt, data)
        if not isinstance(packets, list):
            raise ValueError("expected a packet list")
        numbers = []
        key = "frame.number" if fmt == "json" else "frame_number"
        for packet in packets:
            if fmt == "ek":
                index, event = packet
                if not isinstance(index.get("index"), dict):
                    raise ValueError("missing EK index")
                layers = event["layers"]
            else:
                layers = packet["_source"]["layers"]
            if not isinstance(layers, dict) or set(layers) != {key}:
                raise ValueError("expected only selected frame.number")
            values = layers[key]
            if not isinstance(values, list) or len(values) != 1:
                raise ValueError("expected one frame number")
            numbers.extend(values)
    if any(
        not isinstance(n, str) or not n.isascii() or not n.isdecimal() or n.startswith("0")
        for n in numbers
    ):
        raise ValueError("invalid frame number")
    return tuple(numbers)


def filter_only_projections(folder, env):
    """Gate filter-only planning, including selected JSON/EK, without relaxing the corpus gate."""
    path = Path(folder) / "filter-only-http.pcap"
    shutil.copyfile(ROOT / "corpus/synthetic/http_reassembly.pcap", path)
    commands = (
        ("tshark", [TSHARK], None),
        ("oxishark", [CLI], env),
        ("oxishark --reference", [CLI, "--reference"], env),
    )
    for expr, expected in FILTER_CASES:
        for fmt in ("fields", "json", "ek"):
            for label, tool, run_env in commands:
                command = [
                    *tool,
                    "-n",
                    "-2",
                    "-r",
                    str(path),
                    "-Y",
                    expr,
                    "-T",
                    fmt,
                    "-e",
                    "frame.number",
                ]
                result = subprocess.run(command, capture_output=True, env=run_env, check=False)
                diagnostic = f"tcp.reassembled_in filter-only {label}, {fmt}, {expr!r}"
                if result.returncode:
                    error = result.stderr.decode(errors="replace").strip()[-300:]
                    raise SystemExit(f"{diagnostic}: exit {result.returncode}: {error}")
                try:
                    actual = frame_numbers(fmt, result.stdout)
                except (ValueError, KeyError, TypeError, AttributeError) as error:
                    raise SystemExit(f"{diagnostic}: invalid output: {error}") from error
                if actual != expected:
                    raise SystemExit(f"{diagnostic}: expected {expected}, got {actual}")
    print(
        "tcp.reassembled_in: 12 filter-only projections agree with fixed frame IDs (3 evaluators)"
    )


def corpus_agrees(folder, env, options, old):
    """Plain files of the corpus: the same rows."""
    two = "-2" in options
    folders = ["synthetic", "loopback", "tls_reasm"]
    if not two:
        # (in two passes tshark names a frame on a segment whose bytes conflict, too)
        folders += ["overlap", "http_header", "reasm_edge"]
    corpus = sorted(p for sub in folders for p in (ROOT / "corpus" / sub).glob("*.pcap"))
    known = set()
    if two:
        known = {"tcp_back_fast.pcap", "tcp_back_fast_fwd.pcap"}
        known |= {"dns_tcp_retrans.pcap", "edge_seed100.pcap"} if old else set()
    passes = "two passes" if two else "one pass"
    same = 0
    for path in corpus:
        if path.name in known:
            print(f"tcp.reassembled_in: skipped {path.name} (known difference, see the docs)")
            same += 1
            continue
        # Ubuntu's AppArmor profile for tshark denies files outside a few locations (see
        # tshark_table.run, which pipes them); `-2` cannot read a pipe, so, as ip_defrag.py
        # does, both programs read a copy in a temporary directory.
        copy = Path(folder) / path.name
        shutil.copyfile(path, copy)
        (tcode, want, terror), (code, got, error) = (
            run(TSHARK, copy, options, None),
            run(CLI, copy, options, env),
        )
        if tcode != 0:
            print(
                f"tcp.reassembled_in: tshark failed on {path.name} (exit {tcode}): "
                f"{terror.strip()[-300:]}"
            )
        elif code != 0:
            print(
                f"tcp.reassembled_in: oxishark failed on {path.name} (exit {code}): "
                f"{error.strip()[-300:]}"
            )
        elif want == got:
            same += 1
        else:
            rows = [k for k, (a, b) in enumerate(zip(want, got, strict=False)) if a != b][:3]
            print(f"tcp.reassembled_in differs on {path.name}, {passes}: {error.strip()}")
            print(f"  tshark: {len(want)} rows, {[want[k] for k in rows]}")
            print(f"  ours:   {len(got)} rows, {[got[k] for k in rows]}")
    agree = same - sum(p.name in known for p in corpus)
    print(f"tcp.reassembled_in: {agree} corpus captures agree, {passes}")
    return same == len(corpus)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    env = tshark_table.our_env()
    # tshark 4.0 shows no segments for some messages that are damaged (as in tls_segments.py).
    banner = subprocess.run([TSHARK, "-v"], capture_output=True, check=True).stdout.decode()
    full = banner.split("TShark (Wireshark) ")[1].split()[0].rstrip(".")
    old = tuple(int(n) for n in full.split(".")[:2]) < (4, 2)
    env["OXISHARK_COMPAT"] = full
    failed = False
    with tempfile.TemporaryDirectory() as folder:
        for mode, options, least in MODES:
            data, owner = tls_segments.capture(a.seed, mode)
            path = Path(folder) / "case.pcap"
            path.write_bytes(data)
            (tcode, want, terror), (code, got, _) = (
                run(TSHARK, path, options, None),
                run(CLI, path, options, env),
            )
            if tcode != 0:
                raise SystemExit(f"tshark failed on {mode} (exit {tcode}): {terror.strip()[-300:]}")
            if code != 0 or not len(want) == len(got) == len(owner):
                raise SystemExit(f"{len(want)} and {len(got)} rows for {len(owner)} frames")
            differ = [k for k in range(len(want)) if want[k] != got[k]]
            share = 100 * (1 - len(differ) / len(want))
            ok = share >= (96.0 if old and least < 99 else least)
            failed |= not ok
            name = f"{mode}, {'two passes' if '-2' in options else 'one pass'}"
            name += ", no reassembly" if len(options) > 1 else ""
            print(
                f"tcp.reassembled_in, {name}: {len(differ)} of {len(want)} frames differ"
                f"{'' if ok else f' (at least {least}% must agree)'}"
            )
            for number in sorted({owner[k] for k in differ})[: a.show]:
                print(f"  conversation {number}")
                for k, own in enumerate(owner):
                    if own == number and want[k] != got[k]:
                        print("    tshark:", want[k].replace("\t", " | "))
                        print("    ours:  ", got[k].replace("\t", " | "))
        for options in PASSES:
            failed |= not corpus_agrees(folder, env, options, old)
        filter_only_projections(folder, env)
    if failed:
        raise SystemExit("tcp.reassembled_in differs")


if __name__ == "__main__":
    main()
