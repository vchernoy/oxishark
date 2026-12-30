#!/usr/bin/env python3
"""Reproducible benchmark: tshark vs oxishark, same `-T fields` output, TCP sessions on or off.

usage: repro.py [--captures gen10,gen100,loop20,bigflows,file:PATH,...] [--repeats 5]
                [--oxishark PATH] [--tshark PATH] [--released PATH]
                [--no-trimmed]

Captures (all go to bench-data/, which is in .gitignore; nothing is committed):
  gen10 gen100 gen500  seeded well-formed HTTP/DNS/ICMP/ARP of that many MB (gen_proto.py)
  loop20 loop300       real Linux loopback traffic, HTTP from 16 clients plus DNS (gen_loopback.py;
                       needs root and tshark; not byte-reproducible, the kernel decides timing)
  bigflows             the public Tcpreplay bigFlows.pcap, SHA-256 checked, cut to whole HTTP, DNS,
                       ICMP and ARP conversations (bigflows.py); `bigflows=PATH` takes your copy
  file:PATH            any capture of yours (classic pcap or pcapng)

Method: the capture is on stdin (`-r -`), `-n`, LC_ALL=C. For every capture and mode, three programs
run: tshark, tshark "trimmed" (--disable-protocol ALL --enable-protocol
frame,eth,ethertype,ip,ipv6,arp,icmp,tcp,udp,dns,http) and oxishark. One untimed run writes the
output to a local temporary file (this also warms the page cache) and defines the expected SHA-256.
Each timed repeat also writes to a temporary file, hashed outside the measured interval and then
removed. Allow disk space for the warm-ups plus one full fields output. The median of
`--repeats` timed runs (3 for captures over 200 MB) is taken. Wall time includes writing to the
local file (not fsync or hashing), unlike historical /dev/null timings. Peak RSS and times come
from wait4() of the child, so they are those of the program alone.
Mode ON: -o tcp.desegment_tcp_streams:TRUE -o tcp.analyze_sequence_numbers:TRUE
-o tcp.relative_sequence_numbers:TRUE -o ip.defragment:FALSE, 38 fields. Mode OFF: the same with
FALSE, 29 base fields. Ratios require complete, nonempty output identical to full tshark and every
timed repeat matching its warm-up. The report compares each candidate independently, including the
downloaded release.
Without --oxishark the script builds this tree first, so the commit it prints is the one measured.
--no-trimmed leaves out the trimmed tshark (a third less time).
--released PATH also times a second oxishark binary (a downloaded release) on the same input.
Prints markdown, with the commit and the build of what was measured. Runs on Linux and macOS.
No network access except the bigFlows download on demand.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, f"{ROOT}/tools")
import bigflows  # noqa: E402

import compare_capture as cc  # noqa: E402

DATA = f"{ROOT}/bench-data"
TRIM = [
    "--disable-protocol",
    "ALL",
    "--enable-protocol",
    "frame,eth,ethertype,ip,ipv6,arp,icmp,tcp,udp,dns,http",
]
PROGRAMS = ["tshark", "tshark-trimmed", "oxishark"]
RSS_UNIT = 1 << 20 if sys.platform == "darwin" else 1 << 10  # ru_maxrss: bytes there, KiB here

# A tiny fresh interpreter forks the tool, so that its peak RSS is not inflated by this script.
HELPER = (
    "import os,subprocess,sys,time\n"
    "t=time.perf_counter()\n"
    "p=subprocess.Popen(sys.argv[1:],stderr=subprocess.DEVNULL)\n"
    "_,st,ru=os.wait4(p.pid,0)\n"
    "print(time.perf_counter()-t,ru.ru_maxrss,os.waitstatus_to_exitcode(st),file=sys.stderr)\n"
)


def make_capture(capture):
    """Returns the path of the named capture, creating it when needed."""
    kind, _, arg = capture.partition(":")
    if kind == "file":
        return arg
    if capture.startswith("bigflows"):
        return bigflows.prepare(capture.partition("=")[2] or None)
    path = f"{DATA}/{capture}.pcap"
    if os.path.exists(path):
        return path
    os.makedirs(DATA, exist_ok=True)
    m = re.fullmatch(r"(gen|loop)(\d+)", capture)
    if not m:
        sys.exit(f"unknown capture {capture}")
    script = "gen_proto.py" if m[1] == "gen" else "gen_loopback.py"
    extra = ["1"] if m[1] == "gen" else []
    print(f"generating {path} ...", file=sys.stderr)
    subprocess.run([sys.executable, f"{HERE}/{script}", path, m[2], *extra], check=True)
    return path


def cmd(prog, tools, mode):
    opts, fields = cc.MODES[mode]
    extra = TRIM if prog == "tshark-trimmed" else []
    exe = tools[prog if prog in tools else "tshark"]
    c = cc.command(exe, opts, fields)
    return c[:1] + extra + c[1:]


def run(command, path, out, env):
    with open(path, "rb") as fin:
        r = subprocess.run(
            [sys.executable, "-I", "-S", "-c", HELPER, *command],
            stdin=fin,
            stdout=out,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            check=True,
        )
    wall, rss, code = r.stderr.split()
    if int(code) != 0:
        sys.exit(f"{command[0]} exited with {code}")
    return float(wall), int(rss) / RSS_UNIT


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def timed_repeats(command, path, env, warmup, scratch, reps):
    """Measure the same local-file output for every program, then verify it outside the timer."""
    expected = sha(warmup)
    runs, changed = [], []
    for number in range(1, reps + 1):
        with open(scratch, "wb") as out:
            runs.append(run(command, path, out, env))
        if sha(scratch) != expected:
            changed.append(number)
        os.unlink(scratch)
    return runs, changed


def full_output(*command):
    """What a command prints, empty if it fails."""
    try:
        r = subprocess.run(command, capture_output=True, text=True, check=False, cwd=ROOT)
    except OSError:
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def output(*command):
    """The first line a command prints, or None."""
    return next(iter(full_output(*command).splitlines()), None)


def build():
    """Builds this tree; returns the binary and what it is. A result is worth nothing without it."""
    command = ["cargo", "build", "--release", "--locked", "-p", "oxishark"]
    subprocess.run(command, cwd=ROOT, check=True)
    commit = output("git", "rev-parse", "--short=8", "HEAD") or "unknown"
    sources = ["crates", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo"]
    dirty = output("git", "status", "--porcelain", "--", *sources)
    host = next(iter(re.findall(r"host: (\S+)", full_output("rustc", "-vV"))), "?")
    label = (
        f"commit {commit}{' with local changes' if dirty else ''}, `cargo build --release`, "
        f"{output('rustc', '--version')}, {host}"
    )
    target = os.environ.get("CARGO_TARGET_DIR", f"{ROOT}/target")
    return f"{target}/release/oxishark", label


def given(path):
    """What is known of a binary that was not built here."""
    return f"{output(path, '--version')}, not built by this script"


def capture_summary(binary, path, env):
    """Count input frames and TCP evictions independently of the timed fields queries."""
    command = [binary, "summary", path]
    r = subprocess.run(command, capture_output=True, text=True, env=env, check=True)
    data = json.loads(r.stdout)
    frames = data["capture"]["frames"]
    if type(frames) is not int or frames < 0:
        sys.exit("invalid summary frame count")
    return frames, data["flow_evictions"]


def machine(tools, label):
    if sys.platform == "darwin":
        cpu = output("sysctl", "-n", "machdep.cpu.brand_string")
        mem = int(output("sysctl", "-n", "hw.memsize") or 0) >> 20
        system = f"macOS {platform.mac_ver()[0]}"
    else:
        with open("/proc/cpuinfo") as f:
            found = re.search(r"model name\s*:\s*(.*)", f.read())
        cpu = found[1] if found else None
        with open("/proc/meminfo") as f:
            mem = int(re.search(r"MemTotal:\s+(\d+)", f.read())[1]) // 1024
        system = f"Linux {platform.release()}"
    compat, nb = cc.tshark_compat(tools["tshark"]), len(cc.BASE_FIELDS)
    lines = [
        f"- CPU: {cpu or '?'} ({platform.machine()}), {os.cpu_count()} logical CPUs",
        f"- RAM: {mem} MiB; {system}; Python {platform.python_version()}",
        f"- tshark: {output(tools['tshark'], '-v')}",
        f"- oxishark: {label}; OXISHARK_COMPAT={compat}",
        f"- fields: {nb} base, {nb + len(cc.FLOW_FIELDS)} with the 9 flow fields",
    ]
    if "released" in tools:
        lines.insert(4, f"- released: {given(tools['released'])}")
    # Resolve PATH names just as subprocess does; do not report a truncated binary identity.
    for name, command in tools.items():
        path = shutil.which(command)
        lines.append(f"- {name} executable SHA-256: {sha(path) if path else 'unavailable'}")
    return lines


def inspect_output(path, width, expected):
    """An unfiltered fields query must emit one full TSV row per input frame."""
    digest = hashlib.sha256()
    count = 0
    valid = True
    populated = [0] * width
    with open(path, "rb") as stream:
        for count, row in enumerate(stream, 1):
            digest.update(row)
            # frame.number is the join key. Require frame.len and frame.time_epoch
            # too, so a pair of identical empty projections cannot earn a ratio.
            cells = row.removesuffix(b"\n").split(b"\t")
            if (
                len(cells) != width
                or not row.endswith(b"\n")
                or cells[0] != str(count).encode()
                or not cells[1].isdigit()
                or not cells[2].strip()
            ):
                valid = False
                continue
            for i, cell in enumerate(cells):
                if cell:
                    populated[i] += 1
    return digest.digest(), count, valid and count == expected and count > 0, populated


def compare_warmups(outs, fields, expected, label, notes):
    """Gate every ratio on the full reference, never on another candidate."""
    info = {p: inspect_output(path, len(fields), expected) for p, path in outs.items()}
    reference, rows, complete, ref_populated = info["tshark"]
    if not complete:
        notes.append(f"- {label}: incomplete tshark reference ({rows}/{expected} rows).")
    else:
        observed = sum(n > 0 for n in ref_populated)
        notes.append(
            f"- {label} tshark: {rows}/{expected} rows; "
            f"{observed}/{len(fields)} selected fields observed (including frame.number)."
        )
    status = {}
    comparisons = {}
    for prog, (digest, count, valid, candidate_populated) in info.items():
        if prog == "tshark":
            continue
        if not complete or not valid:
            status[prog] = "incomplete"
            notes.append(
                f"- {label} {prog}: {count}/{expected} rows, reference {rows}. "
                "Check row count, frame order, TSV width and mandatory fields."
            )
            continue
        status[prog] = "yes" if digest == reference else "NO"
        # Identical candidates share one untimed, streaming comparison.
        if digest not in comparisons:
            comparisons[digest] = cc.compare_outputs(fields, outs["tshark"], outs[prog], 0)
        stats = comparisons[digest]
        matched, populated = stats.total()
        blank = count * (len(fields) - 1) - populated
        differences = [
            f"{f} {stats.cells[f] - stats.agree[f]}"
            for f in fields[1:]
            if stats.cells[f] != stats.agree[f]
        ]
        notes.append(
            f"- {label} {prog}: {count}/{expected} rows, {matched}/{populated} populated "
            f"cells match, {blank} blank on both sides."
            + (" Differences: " + ", ".join(differences) if differences else "")
        )
        observed = sum(n > 0 for n in candidate_populated)
        notes.append(
            f"  {observed}/{len(fields)} selected fields observed in {prog}; "
            "populated rows per field (tshark/candidate): "
            + ", ".join(
                f"`{f}` {r}/{c}"
                for f, r, c in zip(fields, ref_populated, candidate_populated, strict=True)
            )
            + ". A 0/0 field is unobserved, not a verified field."
        )
    same_build = "incomplete"
    if "released" in info and info["released"][2] and info["oxishark"][2]:
        same_build = "yes" if info["released"][0] == info["oxishark"][0] else "NO"
    return status, same_build


def gate_timed(status, same_build, changed, label, notes):
    """Do not certify comparisons involving a program with unstable timed output."""
    unstable = {prog for prog, repetitions in changed.items() if repetitions}
    for prog, repetitions in changed.items():
        if repetitions:
            numbers = ", ".join(map(str, repetitions))
            notes.append(f"- {label} {prog}: timed output differs from warm-up in runs {numbers}.")
    status = {
        prog: "unstable" if "tshark" in unstable or prog in unstable else value
        for prog, value in status.items()
    }
    if "released" in status and unstable & {"oxishark", "released"}:
        same_build = "unstable"
    return status, same_build


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--captures", default="gen10,gen100,loop20,bigflows")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--oxishark", help="time this binary; default: build this tree")
    ap.add_argument("--tshark", default="tshark")
    ap.add_argument("--released", help="also time this oxishark binary")
    ap.add_argument("--no-trimmed", action="store_true", help="leave out the trimmed tshark")
    a = ap.parse_args()
    if a.oxishark:
        binary = os.path.abspath(a.oxishark)
        label = given(binary)
    else:
        binary, label = build()
    tshark = os.path.abspath(a.tshark) if os.sep in a.tshark else a.tshark
    tools = {"oxishark": binary, "tshark": tshark}
    programs = [p for p in PROGRAMS if not (a.no_trimmed and p == "tshark-trimmed")]
    if a.released:
        tools["released"] = os.path.abspath(a.released)
        programs.append("released")
    env = dict(os.environ, LC_ALL="C")
    compat = cc.tshark_compat(tshark)
    if compat:
        env["OXISHARK_COMPAT"] = compat
    print("\n".join(machine(tools, label)) + "\n")
    print("Exact query arguments (input on stdin; LC_ALL=C):")
    for mode, (opts, fields) in cc.MODES.items():
        print(
            f"- {mode} ({len(fields)} fields): `{shlex.join(cc.command('TOOL', opts, fields)[1:])}`"
        )
    if not a.no_trimmed:
        print(f"- trimmed tshark additional arguments: `{shlex.join(TRIM)}`")
    print()
    time_rows, mem_rows, notes, spread = [], [], [], 0.0
    released_rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for name in a.captures.split(","):
            path = make_capture(name)
            size = os.path.getsize(path)
            mb = size / 1e6
            capture_digest = sha(path)
            notes.append(f"- {name}: {size} input bytes, SHA-256 {capture_digest}.")
            frames, evicted = capture_summary(binary, path, env)
            reps = a.repeats if mb <= 200 else min(a.repeats, 3)
            for mode in cc.MODES:
                res, outs, changed = {}, {}, {}
                for prog in programs:
                    command = cmd(prog, tools, mode)
                    outs[prog] = f"{tmp}/{prog}.out"
                    with open(outs[prog], "wb") as o:
                        run(command, path, o, env)  # warm-up and output
                    runs, changed[prog] = timed_repeats(
                        command, path, env, outs[prog], f"{tmp}/timed.out", reps
                    )
                    ws = [r[0] for r in runs]
                    med = statistics.median(ws)
                    spread = max(spread, (max(ws) - min(ws)) / med)
                    res[prog] = (med, min(ws), max(ws), statistics.median(r[1] for r in runs))
                    print(f"# {name} {mode} {prog}: {med:.3f} s", file=sys.stderr, flush=True)
                status, same_build = compare_warmups(
                    outs, cc.MODES[mode][1], frames, f"{name} {mode}", notes
                )
                status, same_build = gate_timed(
                    status, same_build, changed, f"{name} {mode}", notes
                )
                eq = status["oxishark"] == "yes"
                trimmed = "tshark-trimmed" in programs
                eqt = status.get("tshark-trimmed") == "yes"
                t, o = res["tshark"][0], res["oxishark"][0]
                speed = f"{t / o:.1f}x" if eq else "n/a"
                vs_trimmed = "-" if not trimmed else "n/a"
                if eq and eqt:
                    vs_trimmed = f"{res['tshark-trimmed'][0] / o:.1f}x"
                time_rows.append(
                    f"| {name} | {mb:.0f} | {frames} | {mode} | "
                    + " | ".join(
                        f"{res[p][0]:.2f} ({res[p][1]:.2f}-{res[p][2]:.2f})" if p in res else "-"
                        for p in PROGRAMS
                    )
                    + f" | {speed} | {vs_trimmed} |"
                )
                rt, ro = res["tshark"][3], res["oxishark"][3]
                memory = f"{rt / ro:.0f}x" if eq else "n/a"
                mem_rows.append(
                    f"| {name} | {mode} | {rt:.0f} "
                    + (f"| {res['tshark-trimmed'][3]:.0f} " if trimmed else "| - ")
                    + f"| {ro:.1f} | {memory} | {status['oxishark']} "
                    + f"| {status.get('tshark-trimmed', '-')} "
                    # (without sessions there are no conversations to forget)
                    + f"| {evicted if mode == 'sessions-on' else '-'} |"
                )
                if a.released:
                    w = res["released"]
                    same = status["released"]
                    speed = f"{t / w[0]:.1f}x" if same == "yes" else "n/a"
                    released_rows.append(
                        f"| {name} | {mode} | {w[0]:.2f} ({w[1]:.2f}-{w[2]:.2f}) | {o:.2f} "
                        f"| {speed} | {w[3]:.1f} | {same} | {same_build} |"
                    )
                for p in outs.values():
                    os.unlink(p)
            if os.path.getsize(path) != size or sha(path) != capture_digest:
                sys.exit(f"{name}: capture changed during the benchmark; no comparable result")
    print(
        "Wall time, median s (min-max), including local temporary-file output, "
        "excluding verification. Speedup = tshark time / oxishark time. "
        "Not comparable to historical /dev/null timings.\n"
    )
    print(
        "| capture | MB | frames | mode | tshark | tshark trimmed | oxishark "
        "| speedup vs tshark | vs trimmed |"
    )
    print("|---|---:|---:|---|---|---|---|---:|---:|")
    print("\n".join(time_rows))
    print(
        "\nPeak RSS, MiB (median; includes ~10 MiB of the measuring helper) "
        "and warm-up/timed output identity.\n"
    )
    print(
        "| capture | mode | tshark | tshark trimmed | oxishark | memory ratio "
        "| sha256 equal (oxishark) | sha256 equal (trimmed) | build TCP evictions |"
    )
    print("|---|---|---:|---:|---:|---:|---|---|---:|")
    print("\n".join(mem_rows))
    if released_rows:
        print("\nThe released binary next to this build.\n")
        print(
            "| capture | mode | released, s | this build, s | released vs tshark "
            "| released peak RSS, MiB | same as full tshark | same as this build |"
        )
        print("|---|---|---|---:|---:|---:|---|---|")
        print("\n".join(released_rows))
    print(f"\nLargest (max-min)/median spread of any cell: {100 * spread:.0f}%.")
    if notes:
        print(
            "\nWarm-up vs full tshark (normalized cells excluding frame.number). "
            "Observation counts include frame.number and cover only these selected fields; "
            "they are not registered-field support denominators. "
            "Ratios require complete, nonempty, byte-identical output "
            "and every timed repeat matching its warm-up.\n"
        )
        print("\n".join(notes))


if __name__ == "__main__":
    main()
