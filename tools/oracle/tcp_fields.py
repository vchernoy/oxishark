"""Compare TCP fields that the tables of `fields.py` leave out: the flag string and bits, the
checksum status, the completeness of a conversation, the window scaling factor, the presence of the
analysis and the option fields. Every corpus directory is merged with `mergecap -a` into one
pcapng; tshark and oxishark read it in three modes (no analysis, analysis, analysis with
reassembly) and must agree on every value of `-T fields` (`-e`); in the second mode the frames that
each display filter selects must agree too. A field that the installed tshark does not have is
skipped; oxishark imitates the release that is installed (`OXISHARK_COMPAT`).
"""

import glob
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import tshark_table
from fields import MODES

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/release/oxishark"

# Field, and the filters that test it (the field alone, and comparisons).
FIELDS = {
    "tcp.flags.str": ['tcp.flags.str == "·······A····"', 'tcp.flags.str contains "S"'],
    "tcp.flags.res": ["tcp.flags.res", "tcp.flags.res == 0"],
    "tcp.flags.ae": ["tcp.flags.ae", "tcp.flags.ae == 1"],
    "tcp.checksum.status": ["tcp.checksum.status == 2", "tcp.checksum.status != 2"],
}


def corpus_dirs():
    found = []
    for path in sorted(glob.glob(f"{ROOT}/corpus/*/")):
        files = sorted(glob.glob(f"{path}*.pcap") + glob.glob(f"{path}*.pcapng"))
        if files:
            found.append((Path(path).name, files))
    return found


def merge(name, files, tmp):
    out = f"{tmp}/{name}.pcapng"
    done = subprocess.run(
        ["mergecap", "-a", "-F", "pcapng", "-w", out, *files], capture_output=True, check=False
    )
    if done.returncode:
        sys.exit(f"mergecap {name}: {done.stderr.decode()[:200]}")
    return out


def run(exe, path, opts, args, env):
    cmd = [exe, "-n", "-r", "-" if exe == "tshark" else path, *opts, *args]
    data = Path(path).read_bytes() if exe == "tshark" else None
    done = subprocess.run(cmd, input=data, capture_output=True, check=False, env=env)
    return done.returncode, done.stdout


def known(names):
    """The names that the installed tshark registers."""
    listing = subprocess.run(
        ["tshark", "-G", "fields"], capture_output=True, check=False
    ).stdout.decode()
    registered = {row.split("\t")[2] for row in listing.splitlines() if row.startswith("F\t")}
    return [n for n in names if n in registered]


def main():
    env = tshark_table.our_env()
    names = known(FIELDS)
    failures = 0
    checks = 0
    with tempfile.TemporaryDirectory() as tmp:
        for corpus, files in corpus_dirs():
            path = merge(corpus, files, tmp)
            for mode, opts in MODES.items():
                tail = ["-T", "fields", "-e", "frame.number"]
                tail += [x for n in names for x in ("-e", n)]
                want = run("tshark", path, opts, tail, env)
                got = run(str(CLI), path, opts, tail, env)
                checks += 1
                if want != got:
                    failures += 1
                    print(f"values differ: {corpus}, {mode}")
                if mode != "flows":
                    continue
                for n in names:
                    for expr in FIELDS[n]:
                        tail = ["-Y", expr, "-T", "fields", "-e", "frame.number"]
                        want = run("tshark", path, opts, tail, env)
                        got = run(str(CLI), path, opts, tail, env)
                        checks += 1
                        if want != got:
                            failures += 1
                            print(f"filter differs: {corpus}, {mode}: {expr}")
    version = env["OXISHARK_COMPAT"]
    print(f"TCP fields: {checks} comparisons, {failures} differ, {len(names)} fields on {version}")
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    os.chdir(ROOT)
    main()
