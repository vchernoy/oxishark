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
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import tshark_table
from fields import MODES

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/release/oxishark"
# Corpora whose frames are many: their values are compared, but no filter runs on them.
BIG = ("generated",)

# The fields of this check. One that oxishark does not list in `-G fields` yet, or that the
# installed tshark does not have, is left out; so the list can run ahead of the code.
NAMES = [
    "tcp.flags.str",
    "tcp.flags.res",
    "tcp.flags.ae",
    "tcp.flags.ece",
    "tcp.flags.cwr",
    "tcp.flags.ace",
    "tcp.checksum.status",
    "tcp.analysis",
    "tcp.completeness",
    "tcp.completeness.syn",
    "tcp.completeness.syn-ack",
    "tcp.completeness.ack",
    "tcp.completeness.data",
    "tcp.completeness.fin",
    "tcp.completeness.rst",
    "tcp.completeness.str",
    "tcp.window_size_scalefactor",
    "tcp.options",
    "tcp.option_kind",
    "tcp.option_len",
    "tcp.option.len.invalid",
    "tcp.options.wscale.multiplier",
    "tcp.options.wscale.shift.invalid",
    "tcp.options.timestamp.tsecr",
    "tcp.options.mss.present",
    "tcp.options.mss.absent",
    "tcp.options.sack_perm.present",
    "tcp.options.sack_perm.absent",
    "tcp.options.sack.count",
    "tcp.options.sack_le",
    "tcp.options.sack_re",
    "tcp.options.sack.dsack_le",
    "tcp.options.sack.dsack_re",
    "tcp.segment_data",
]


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


def listed(exe, env):
    """The field names that `exe -G fields` lists."""
    done = subprocess.run([exe, "-G", "fields"], capture_output=True, check=False, env=env)
    rows = done.stdout.decode(errors="replace").splitlines()
    return {row.split("\t")[2] for row in rows if row.startswith("F\t")}


def selected(env):
    """The names both programs list."""
    both = listed("tshark", env) & listed(str(CLI), env)
    return [n for n in NAMES if n in both]


def expressions(name, values):
    """Display filters for a field, from the values tshark shows: the field alone, and equal to the
    first value and to one that is not the first."""
    found = sorted({v for v in values if v}, key=values.index)
    out = [name]
    for value in found[:2]:
        if value in ("True", "False"):
            out.append(f"{name} == {1 if value == 'True' else 0}")
        elif re.fullmatch(r"-?[0-9]+", value):
            out.append(f"{name} == {value}")
        elif "," not in value:
            out.append(f'{name} == "{value}"')
    return out


def columns(output, names):
    """The rows of a `-T fields` output as {name: [value per frame]}."""
    rows = [line.split("\t") for line in output.decode(errors="replace").split("\n") if line]
    return {n: [r[i] if i < len(r) else "" for r in rows] for i, n in enumerate(["frame", *names])}


def main():
    env = tshark_table.our_env()
    names = selected(env)
    failures = checks = 0
    small = []
    with tempfile.TemporaryDirectory() as tmp:
        for corpus, files in corpus_dirs():
            path = merge(corpus, files, tmp)
            if corpus not in BIG:
                small.append(path)
            for mode, opts in MODES.items():
                tail = ["-T", "fields", "-e", "frame.number"]
                tail += [x for n in names for x in ("-e", n)]
                want = run("tshark", path, opts, tail, env)
                got = run(str(CLI), path, opts, tail, env)
                checks += 1
                if want == got:
                    continue
                failures += 1
                if want[0] != got[0]:
                    print(f"{corpus}, {mode}: exit status {want[0]} against {got[0]}")
                    continue
                ours, theirs = columns(got[1], names), columns(want[1], names)
                for n in names:
                    wrong = [
                        i
                        for i, (a, b) in enumerate(zip(theirs[n], ours[n], strict=False))
                        if a != b
                    ]
                    if wrong or len(theirs[n]) != len(ours[n]):
                        frame = theirs["frame"][wrong[0]] if wrong else "?"
                        print(f"{corpus}, {mode}: {n}: {len(wrong)} frames differ, first {frame}")
        # The filters run on the small corpora together (one tshark run for each expression).
        merged = f"{tmp}/filters.pcapng"
        done = subprocess.run(
            ["mergecap", "-a", "-F", "pcapng", "-w", merged, *small],
            capture_output=True,
            check=False,
        )
        if done.returncode:
            sys.exit(f"mergecap: {done.stderr.decode()[:200]}")
        opts = MODES["flows"]
        tail = ["-T", "fields", "-e", "frame.number"]
        tail += [x for n in names for x in ("-e", n)]
        _, shown = run("tshark", merged, opts, tail, env)
        seen = columns(shown, names)
        for n in names:
            for expr in expressions(n, seen[n]):
                tail = ["-Y", expr, "-T", "fields", "-e", "frame.number"]
                want = run("tshark", merged, opts, tail, env)
                got = run(str(CLI), merged, opts, tail, env)
                checks += 1
                if want != got:
                    failures += 1
                    lines = (want[1].count(b"\n"), got[1].count(b"\n"))
                    print(f"filter {expr}: {lines[0]} frames against {lines[1]}")
    version = env["OXISHARK_COMPAT"]
    print(f"TCP fields: {checks} comparisons, {failures} differ, {len(names)} fields on {version}")
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    os.chdir(ROOT)
    main()
