"""Bare protocol filters (`-Y proto`) over the whole corpus: tshark's frames against ours (#43).

Every protocol name that tshark reports in `frame.protocols` and that oxishark accepts as a bare
filter is compared frame by frame, so a protocol that ran without producing a field must still
select the frame. The few differences that belong to other issues are pinned in EXPECTED with the
exact frames, per tshark release: a new difference fails, and so does an entry that no longer
differs (the issue was fixed: remove the entry). tshark 4.0.17 is not part of this oracle (#1030).

`--dump` prints the differences found as JSON, for updating EXPECTED.
"""

import glob
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
DIRS = ["synthetic", "generated", "loopback", "tls_reasm"]

# (file, protocol) -> (issue, {release: (frames only we select, frames only tshark selects)}).
# The release is the full version when listed, else its first two numbers.
EXPECTED = {
    ("edge_seed1.pcap", "http"): (
        264,
        {
            "4.2": ([], [1504, 1524, 1630, 1704]),
            "4.4": ([], [1504, 1524, 1630, 1704]),
            "4.6": ([], [1504, 1524, 1630, 1704, 1760, 3510]),
        },
    ),
    ("edge_seed2.pcap", "http"): (
        264,
        {
            "4.2": ([], [1507, 1551, 1724]),
            "4.4": ([], [1507, 1551, 1724]),
            "4.6": ([], [1507, 1551, 1724, 1769, 3510]),
        },
    ),
    ("flows_seed1.pcap", "tls"): (
        796,
        {
            "4.2": ([886, 887], []),
            "4.4": ([886, 887], []),
            "4.6": ([886, 887], []),
        },
    ),
    ("flows_seed2.pcap", "http"): (
        264,
        {
            "4.2": ([], [1015, 1209, 1520]),
            "4.4": ([], [1015, 1209, 1520]),
            "4.6": ([], [1015, 1209, 1520]),
        },
    ),
    ("flows_seed2.pcap", "tls"): (
        796,
        {
            "4.2": ([150, 213, 1949, 1950, 1952, 1956, 1988], []),
            "4.4": ([150, 213, 1949, 1950, 1952, 1956, 1988], []),
            "4.6": ([150, 213, 1949, 1950, 1952, 1956, 1988], []),
        },
    ),
    ("http_seed1.pcap", "http"): (
        264,
        {
            "4.2": (
                [],
                [
                    52,
                    136,
                    179,
                    181,
                    249,
                    253,
                    265,
                    305,
                    371,
                    447,
                    469,
                    613,
                    632,
                    738,
                    799,
                    855,
                    899,
                    938,
                    1367,
                ],
            ),
            "4.4": (
                [],
                [
                    52,
                    136,
                    179,
                    181,
                    249,
                    253,
                    265,
                    305,
                    371,
                    447,
                    469,
                    613,
                    632,
                    738,
                    799,
                    855,
                    899,
                    938,
                    1367,
                ],
            ),
            "4.6": (
                [],
                [
                    52,
                    136,
                    179,
                    181,
                    249,
                    253,
                    265,
                    305,
                    371,
                    447,
                    469,
                    613,
                    632,
                    738,
                    799,
                    855,
                    899,
                    938,
                    1367,
                ],
            ),
        },
    ),
    ("http_seed2.pcap", "http"): (
        264,
        {
            "4.2": (
                [],
                [
                    42,
                    47,
                    79,
                    214,
                    355,
                    500,
                    519,
                    523,
                    657,
                    692,
                    731,
                    848,
                    969,
                    984,
                    997,
                    1051,
                    1059,
                    1066,
                    1089,
                    1198,
                    1201,
                    1224,
                    1243,
                    1291,
                    1337,
                    1356,
                    1365,
                    1452,
                ],
            ),
            "4.4": (
                [],
                [
                    42,
                    47,
                    79,
                    214,
                    355,
                    500,
                    519,
                    523,
                    657,
                    692,
                    731,
                    848,
                    969,
                    984,
                    997,
                    1051,
                    1059,
                    1066,
                    1089,
                    1198,
                    1201,
                    1224,
                    1243,
                    1291,
                    1337,
                    1356,
                    1365,
                    1452,
                ],
            ),
            "4.6": (
                [],
                [
                    42,
                    47,
                    79,
                    214,
                    355,
                    500,
                    519,
                    523,
                    657,
                    692,
                    731,
                    848,
                    969,
                    984,
                    997,
                    1051,
                    1059,
                    1066,
                    1089,
                    1198,
                    1201,
                    1224,
                    1243,
                    1291,
                    1337,
                    1356,
                    1365,
                    1452,
                ],
            ),
        },
    ),
    ("http_seed1.pcap", "http"): (
        1241,
        {
            "4.2": (
                [],
                [
                    136,
                    249,
                    265,
                    305,
                    371,
                    469,
                    632,
                    738,
                    799,
                    899,
                    938,
                    1367,
                ],
            ),
            "4.4": (
                [],
                [
                    136,
                    249,
                    265,
                    305,
                    371,
                    469,
                    632,
                    738,
                    799,
                    899,
                    938,
                    1367,
                ],
            ),
            "4.6": (
                [],
                [
                    136,
                    249,
                    265,
                    305,
                    371,
                    469,
                    632,
                    738,
                    799,
                    899,
                    938,
                    1367,
                ],
            ),
        },
    ),
    ("http_seed2.pcap", "http"): (
        1241,
        {
            "4.2": (
                [],
                [
                    42,
                    79,
                    214,
                    355,
                    500,
                    519,
                    523,
                    657,
                    692,
                    731,
                    848,
                    969,
                    984,
                    997,
                    1059,
                    1066,
                    1089,
                    1198,
                    1201,
                    1243,
                    1291,
                    1356,
                    1365,
                    1452,
                ],
            ),
            "4.4": (
                [],
                [
                    42,
                    79,
                    214,
                    355,
                    500,
                    519,
                    523,
                    657,
                    692,
                    731,
                    848,
                    969,
                    984,
                    997,
                    1059,
                    1066,
                    1089,
                    1198,
                    1201,
                    1243,
                    1291,
                    1356,
                    1365,
                    1452,
                ],
            ),
            "4.6": (
                [],
                [
                    42,
                    79,
                    214,
                    355,
                    500,
                    519,
                    523,
                    657,
                    692,
                    731,
                    848,
                    969,
                    984,
                    997,
                    1059,
                    1066,
                    1089,
                    1198,
                    1201,
                    1243,
                    1291,
                    1356,
                    1365,
                    1452,
                ],
            ),
        },
    ),
    ("icmp_types.pcap", "udp"): (
        934,
        {
            "4.2": ([60], []),
            "4.4": ([60], []),
            "4.6": ([60], []),
        },
    ),
}


def run(exe, path, args, env):
    """Runs `exe -nr - args` with the capture on stdin: the Ubuntu tshark has an AppArmor profile
    that denies reading a checkout by path (see tshark_table.run)."""
    with open(path, "rb") as capture:
        return subprocess.run(
            [exe, "-nr", "-", *args],
            stdin=capture,
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )


def fail(what, r):
    sys.exit(f"{what} failed ({r.returncode}):\n{r.stderr[-600:]}")


def frames(exe, path, name, env):
    """The frames `-Y name` selects; None when the filter is not accepted (a tshark that cannot
    run at all is an error)."""
    r = run(exe, path, ["-Y", name, "-Tfields", "-e", "frame.number"], env)
    if r.returncode:
        if exe == "tshark" and "isn't a valid display filter" not in r.stderr:
            fail(f"tshark -Y {name} on {path}", r)
        return None
    return set(map(int, r.stdout.split()))


def listed(path):
    r = run("tshark", path, ["-Tfields", "-e", "frame.protocols"], os.environ)
    if r.returncode:
        fail(f"tshark on {path}", r)
    return {n for line in r.stdout.splitlines() for n in line.split(":") if n}


def compare(args):
    path, name, env = args
    ours = frames(CLI, path, name, env)
    if ours is None:
        return path, name, None
    theirs = frames("tshark", path, name, os.environ)
    if theirs is None:
        return path, name, False
    return path, name, (sorted(ours - theirs), sorted(theirs - ours))


def expected(version, entry):
    _, by_release = entry
    minor = ".".join(version.split(".")[:2])
    return by_release.get(version) or by_release.get(minor)


def main():
    env = tshark_table.our_env()
    version = tshark_table.version()
    files = sorted(f for d in DIRS for f in glob.glob(str(ROOT / "corpus" / d / "*.pcap*")))
    with ThreadPoolExecutor(max_workers=8) as pool:
        names = list(pool.map(listed, files))
        # A name oxishark does not accept as a filter is left out for every file.
        probe = {}
        for path, found in zip(files, names, strict=True):
            for name in found:
                probe.setdefault(name, path)
        supported = {
            name
            for name, ok in zip(
                probe,
                pool.map(lambda n: frames(CLI, probe[n], n, env) is not None, probe),
                strict=True,
            )
            if ok
        }
        jobs = [
            (path, name, env)
            for path, found in zip(files, names, strict=True)
            for name in sorted(found & supported)
        ]
        results = list(pool.map(compare, jobs))
    compared, differing = 0, {}
    if not results:
        sys.exit("no protocol to compare: the corpus or tshark is missing")
    for path, name, result in results:
        if result is None or result is False:
            continue
        compared += 1
        if result != ([], []):
            differing[(Path(path).name, name)] = result
    if "--dump" in sys.argv:
        print(json.dumps({f"{k[0]} {k[1]}": v for k, v in sorted(differing.items())}, indent=1))
        return 0
    bad, known = [], 0
    for key, (ours, theirs) in sorted(differing.items()):
        entry = EXPECTED.get(key)
        want = entry and expected(version, entry)
        if want is not None and (ours, theirs) == tuple(map(list, want)):
            known += 1
            print(f"known #{entry[0]}: {key[0]} {key[1]}: only ours {ours}, only tshark {theirs}")
        else:
            bad.append(f"DIFF {key[0]} {key[1]}: only ours {ours}, only tshark {theirs}")
    for key, entry in sorted(EXPECTED.items()):
        if expected(version, entry) is not None and key not in differing:
            bad.append(f"STALE {key[0]} {key[1]} (#{entry[0]}) no longer differs: remove it")
    if compared == 0:
        sys.exit("presence: no protocol/file pair could be compared")
    print(*bad, sep="\n")
    print(
        f"Presence: {compared} protocol/file pairs, {known} known differences, "
        f"{len(bad)} unexpected, on {version}"
    )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
