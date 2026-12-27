"""Bare protocol filters (`-Y proto`) over the whole corpus: tshark's frames against ours (#43).

Every protocol name that tshark reports in `frame.protocols` and that oxishark accepts as a bare
filter is compared frame by frame, so a protocol that ran without producing a field must still
select the frame. Differences that belong to other issues are listed in KNOWN with their issue
number; anything else fails.
"""

import glob
import os
import subprocess
import sys
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
DIRS = ["synthetic", "generated", "loopback", "tls_reasm"]

# protocol -> (issue, files); the differing frames of these files are not counted.
KNOWN = {
    # TCP continuation segments tshark hands to HTTP without any field.
    "http": (264, None),
    # Data on a TLS port that is not TLS.
    "tls": (796, {"flows_seed1.pcap", "flows_seed2.pcap"}),
    # The ICMP error that completes a fragmented datagram (#934).
    "udp": (934, {"icmp_types.pcap"}),
}


def frames(exe, path, name, env):
    r = subprocess.run(
        [exe, "-nr", path, "-Y", name, "-Tfields", "-e", "frame.number"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    return None if r.returncode else set(r.stdout.split())


def main():
    env = tshark_table.our_env()
    files = sorted(f for d in DIRS for f in glob.glob(str(ROOT / "corpus" / d / "*.pcap*")))
    unsupported, compared, known, bad = set(), 0, 0, []
    for path in files:
        listing = subprocess.run(
            ["tshark", "-nr", path, "-Tfields", "-e", "frame.protocols"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        names = {n for line in listing.splitlines() for n in line.split(":") if n}
        for name in sorted(names - unsupported):
            ours = frames(CLI, path, name, env)
            if ours is None:
                unsupported.add(name)
                continue
            theirs = frames("tshark", path, name, os.environ)
            if theirs is None:
                continue
            compared += 1
            if ours == theirs:
                continue
            issue, only = KNOWN.get(name, (None, None))
            if issue and (only is None or Path(path).name in only):
                known += 1
            else:
                bad.append((Path(path).name, name, sorted(ours ^ theirs, key=int)[:8]))
    for item in bad:
        print("DIFF", *item)
    print(
        f"Presence: {compared} protocol/file pairs, {known} known differences, "
        f"{len(bad)} unexpected, on {tshark_table.version()}"
    )
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
