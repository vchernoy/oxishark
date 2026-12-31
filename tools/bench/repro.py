#!/usr/bin/env python3
"""Reproducible benchmark: tshark vs oxishark, same `-T fields` output, TCP sessions on or off.

usage: repro.py [--captures gen10,gen100,loop20,bigflows,file:PATH,...] [--repeats 5]
                [--oxishark PATH] [--tshark PATH] [--released PATH]
                [--no-trimmed] [--require-comparable] [--expected-frames N] [--timeout SECONDS]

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
--require-comparable fails after reporting if any pair is incomplete, unequal or unstable,
if either OxiShark candidate lacks valid zero-loss summary counters or selected declarations.
Each candidate is gated separately. Nonzero tool stderr or an execution failure in a timed
query stops the run immediately. Executable paths are resolved once, and their hashes and
file identities are rechecked after measurement; changed or unavailable identities invalidate
the report before any timing ratios are printed.
--expected-frames N independently checks the summary count for a single capture.
--timeout SECONDS bounds each summary, warm-up and timed analysis invocation (default 1800).
On timeout, kill the measurement process group and fail without publishing result tables,
even if the command already wrote matching output. This is not a total setup/run deadline.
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
import signal
import statistics
import subprocess
import sys
import tempfile
from contextlib import suppress

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, f"{ROOT}/tools")
import bigflows  # noqa: E402
import large_gzip  # noqa: E402

import compare_capture as cc  # noqa: E402

DATA = f"{ROOT}/bench-data"
TRIM = [
    "--disable-protocol",
    "ALL",
    "--enable-protocol",
    "frame,eth,ethertype,ip,ipv6,arp,icmp,tcp,udp,dns,http",
]
PROGRAMS = ["tshark", "tshark-trimmed", "oxishark"]
DEFAULT_TIMEOUT = 1800
RSS_UNIT = 1 << 20 if sys.platform == "darwin" else 1 << 10  # ru_maxrss: bytes there, KiB here

# A tiny fresh interpreter forks the tool, so that its peak RSS is not inflated by this script.
HELPER = (
    "import os,subprocess,sys,tempfile,time\n"
    "with tempfile.TemporaryFile() as err:\n"
    " t=time.perf_counter()\n"
    " p=subprocess.Popen(sys.argv[2:],stderr=err if sys.argv[1] == '1' else subprocess.DEVNULL)\n"
    " _,st,ru=os.wait4(p.pid,0)\n"
    " wall=time.perf_counter()-t\n"
    " print(wall,ru.ru_maxrss,os.waitstatus_to_exitcode(st),err.tell(),file=sys.stderr)\n"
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


class AnalysisTimeout(RuntimeError):
    """A timed-out measurement cannot be used in a comparable report."""


class ProcessTerminated(BaseException):
    """A signal-driven exit must not be converted into a released-summary failure."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def bounded_process(command, *, timeout, label, **kwargs):
    # The timing interpreter has a native child of its own. Killing just that
    # interpreter (as subprocess.run(timeout=...) would) can leave the child
    # running and writing to the output after the measurement has failed.
    with subprocess.Popen(command, start_new_session=True, **kwargs) as proc:
        try:
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise AnalysisTimeout(
                    f"{label}: timed out after {timeout:g} s; "
                    "incomplete benchmark, no comparable result"
                ) from exc
        except BaseException:
            # Also clean up on Ctrl+C or an outer workflow timeout's SIGTERM.
            # A new session does not receive the parent's process-group signal.
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise
        result = subprocess.CompletedProcess(command, proc.returncode, stdout, stderr)
        result.check_returncode()
        return result


def run(command, path, out, env, *, require_clean=False, timeout=DEFAULT_TIMEOUT, phase="query"):
    with open(path, "rb") as fin:
        r = bounded_process(
            [sys.executable, "-I", "-S", "-c", HELPER, str(int(require_clean)), *command],
            stdin=fin,
            stdout=out,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=timeout,
            label=f"{command[0]} ({phase})",
        )
    wall, rss, code, diagnostics = r.stderr.split()
    if int(code) != 0:
        sys.exit(f"{command[0]} exited with {code}")
    if require_clean and int(diagnostics):
        sys.exit(f"{command[0]} reported {diagnostics} stderr bytes; no comparable result")
    return float(wall), int(rss) / RSS_UNIT


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def timed_repeats(
    command,
    path,
    env,
    warmup,
    scratch,
    reps,
    *,
    require_clean=False,
    timeout=DEFAULT_TIMEOUT,
    label="query",
):
    """Measure the same local-file output for every program, then verify it outside the timer."""
    expected = sha(warmup)
    runs, changed = [], []
    for number in range(1, reps + 1):
        with open(scratch, "wb") as out:
            runs.append(
                run(
                    command,
                    path,
                    out,
                    env,
                    require_clean=require_clean,
                    timeout=timeout,
                    phase=f"{label} timed repeat {number}/{reps}",
                )
            )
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


def capture_summary(binary, path, env, *, timeout=DEFAULT_TIMEOUT):
    """Count input frames and TCP evictions independently of the timed fields queries."""
    command = [binary, "summary", path]
    r = bounded_process(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        timeout=timeout,
        label=f"{binary} (summary of {path})",
    )
    data = json.loads(r.stdout)
    frames = data["capture"]["frames"]
    if type(frames) is not int or frames < 0:
        sys.exit("invalid summary frame count")
    return frames, data["flow_evictions"], data, len(r.stderr)


def summary_gate(data, diagnostics, expected, notes, *, label="Source"):
    """Check loss counters, separate from bounded summary presentation and timed row checks."""
    failures = []
    capture = data.get("capture", {})
    if data.get("schema_version") != "1":
        failures.append("missing or unsupported summary schema")
    if expected is not None and capture.get("frames") != expected:
        failures.append(f"summary input count {capture.get('frames')} does not match {expected}")
    if diagnostics:
        failures.append(f"summary reported {diagnostics} stderr bytes")
    lost = data.get("lost_state")
    if not isinstance(lost, dict) or not set(large_gzip.LOST_COUNTERS) <= lost.keys():
        failures.append("modern lost-state counters missing")
        lost = lost if isinstance(lost, dict) else {}
    if not lost or any(not large_gzip.is_count(v) or v != 0 for v in lost.values()):
        failures.append("invalid or nonzero lost-state counter")
    evicted = data.get("flow_evictions")
    if not large_gzip.is_count(evicted) or evicted != 0 or evicted != lost.get("tcp_conversations"):
        failures.append("invalid, inconsistent or nonzero TCP eviction count")
    # The summary only lists the first 100 streams/conversations/events. These omissions
    # are display limits, not discarded analysis state or missing timed output rows.
    omissions = [data.get("omitted_tcp_frames"), data.get("omitted_udp_datagrams")]
    events = data.get("events")
    count = data.get("event_count")
    clipped = (
        count - len(events) if large_gzip.is_count(count) and isinstance(events, list) else None
    )
    if not all(large_gzip.is_count(v) for v in [*omissions, clipped]):
        failures.append("missing or invalid summary presentation counts")
    elif data.get("truncated") is not bool(any([*omissions, clipped])):
        failures.append("inconsistent summary presentation truncation flag")
    notes.append(
        f"- {label} summary (separate untimed scan): {capture.get('frames')} frames, "
        f"expected {expected if expected is not None else 'not independently supplied'}, "
        f"lost_state={json.dumps(lost, sort_keys=True)}, flow_evictions={evicted}; "
        f"bounded summary list omissions (not timed output): TCP frames {omissions[0]}, "
        f"UDP datagrams {omissions[1]}, events {clipped}, truncated={data.get('truncated')}."
    )
    return failures


def registry_report(tools, env, notes):
    """Check the actual matched-profile declarations of each OxiShark candidate."""
    reference, ambiguous_ref = large_gzip.registry(tools["tshark"], env)
    failures = {}
    for prog in ("oxishark", "released"):
        if prog not in tools:
            continue
        failures[prog] = []
        try:
            candidate, ambiguous_oxi = large_gzip.registry(tools[prog], env)
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            failures[prog].append(f"registry unavailable ({type(exc).__name__})")
            continue
        notes.append(
            f"- Registry ({prog}): distinct declared field names from actual binaries' "
            "-G fields; reference protocol ownership, aliases counted as distinct registered "
            "names, ambiguous ownership excluded "
            f"(reference {len(ambiguous_ref)}, candidate {len(ambiguous_oxi)}); "
            "declaration counts are not correctness."
        )
        for mode, (_, fields) in cc.MODES.items():
            missing = sorted(set(fields) - (reference.keys() & candidate.keys()))
            if missing:
                failures[prog].append(
                    f"{mode}: selected declarations missing: {', '.join(missing)}"
                )
            coverage = large_gzip.coverage(candidate, reference, fields)
            prefix = f"{prog} " if prog == "released" else ""
            notes.extend(
                f"- {prefix}{mode} {owner}: {row['declared_supported']}/{row['registered']} "
                f"declared supported/registered; {row['registered_unsupported']} unsupported, "
                f"{row['selected_count']} selected, {row['supported_not_selected']} "
                f"supported not selected."
                for owner, row in coverage.items()
                if row["selected_count"]
            )
    return failures


def released_summary_gate(binary, path, env, expected, notes, *, timeout=DEFAULT_TIMEOUT):
    """Old or damaged packages without modern summary evidence cannot certify a ratio."""
    try:
        _, _, summary, diagnostics = capture_summary(binary, path, env, timeout=timeout)
    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        TypeError,
        SystemExit,
    ) as exc:
        return [f"summary unavailable ({type(exc).__name__})"]
    return summary_gate(summary, diagnostics, expected, notes, label="Released")


def pin_executables(tools):
    """Resolve PATH once so version, registry, summary and timed queries use the same paths."""
    resolved = {}
    for name, command in tools.items():
        path = shutil.which(command)
        if path is None:
            sys.exit(f"{name}: executable unavailable; no comparable result")
        resolved[name] = os.path.abspath(path)
    return resolved


def file_identity(path):
    def identity(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_mode,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    # Detect ordinary replacements of either the selected symlink or its target.
    return identity(os.lstat(path)), identity(os.stat(path))


def executable_identities(tools):
    """Hash each executable outside the timed intervals, rejecting unstable reads."""
    identities = {}
    for name, path in tools.items():
        try:
            before = file_identity(path)
            digest = sha(path)
            after = file_identity(path)
        except OSError:
            sys.exit(f"{name}: executable identity unavailable; no comparable result")
        if before != after:
            sys.exit(f"{name}: executable changed while hashing; no comparable result")
        identities[name] = (digest, after)
    return identities


def verify_executables(tools, initial):
    current = executable_identities(tools)
    for name in tools:
        if current[name] != initial[name]:
            sys.exit(
                f"{name}: executable identity changed during the benchmark; no comparable result"
            )


def machine(tools, label, identities):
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
    # Report the snapshot that will be rechecked before any result table is emitted.
    for name, (digest, _) in identities.items():
        lines.append(f"- {name} executable SHA-256: {digest}")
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
    ap.add_argument(
        "--require-comparable",
        action="store_true",
        help="fail on unequal, incomplete or unstable output, missing declarations or lost state",
    )
    ap.add_argument(
        "--expected-frames",
        type=int,
        help="independently known frame count for a single capture",
    )
    ap.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="maximum seconds per summary, warm-up or timed query (default: %(default)s)",
    )
    a = ap.parse_args()
    if not 1 <= a.timeout <= 3600:
        ap.error("--timeout must be 1..3600 seconds")
    if a.repeats < 1:
        ap.error("--repeats must be positive")
    if a.expected_frames is not None and (
        a.expected_frames < 1 or "," in a.captures or not a.require_comparable
    ):
        ap.error(
            "--expected-frames requires one capture, a positive count and --require-comparable"
        )
    if a.oxishark:
        binary = os.path.abspath(a.oxishark)
    else:
        binary, label = build()
    tshark = os.path.abspath(a.tshark) if os.sep in a.tshark else a.tshark
    tools = {"oxishark": binary, "tshark": tshark}
    programs = [p for p in PROGRAMS if not (a.no_trimmed and p == "tshark-trimmed")]
    if a.released:
        tools["released"] = os.path.abspath(a.released)
        programs.append("released")
    tools = pin_executables(tools)
    identities = executable_identities(tools)
    binary, tshark = tools["oxishark"], tools["tshark"]
    if a.oxishark:
        label = given(binary)
    env = dict(os.environ, LC_ALL="C")
    compat = cc.tshark_compat(tshark)
    if compat:
        env["OXISHARK_COMPAT"] = compat
    elif a.require_comparable:
        sys.exit("cannot identify the reference compatibility version; no comparable result")
    print("\n".join(machine(tools, label, identities)) + "\n")
    print(f"Analysis timeout: {a.timeout} s per summary, warm-up or timed query.")
    print("Exact query arguments (input on stdin; LC_ALL=C):")
    for mode, (opts, fields) in cc.MODES.items():
        print(
            f"- {mode} ({len(fields)} fields): `{shlex.join(cc.command('TOOL', opts, fields)[1:])}`"
        )
    if not a.no_trimmed:
        print(f"- trimmed tshark additional arguments: `{shlex.join(TRIM)}`")
    print()
    time_rows, mem_rows, notes, spread = [], [], [], 0.0
    released_rows, failures = [], []
    registry_failures = registry_report(tools, env, notes) if a.require_comparable else {}
    failures.extend(
        f"{prog}: {failure}" for prog, errors in registry_failures.items() for failure in errors
    )
    with tempfile.TemporaryDirectory() as tmp:
        for name in a.captures.split(","):
            path = make_capture(name)
            size = os.path.getsize(path)
            mb = size / 1e6
            capture_digest = sha(path)
            notes.append(f"- {name}: {size} input bytes, SHA-256 {capture_digest}.")
            frames, evicted, summary, diagnostics = capture_summary(
                binary, path, env, timeout=a.timeout
            )
            expected = a.expected_frames if a.expected_frames is not None else frames
            input_failures = {}
            if a.require_comparable:
                input_failures["oxishark"] = summary_gate(
                    summary, diagnostics, a.expected_frames, notes
                )
                if a.released:
                    if a.expected_frames is None:
                        notes.append(
                            f"- {name}: released row count checked against source summary."
                        )
                    input_failures["released"] = released_summary_gate(
                        tools["released"], path, env, expected, notes, timeout=a.timeout
                    )
                failures.extend(
                    f"{name} {prog}: {failure}"
                    for prog, errors in input_failures.items()
                    for failure in errors
                )
            # A released package must pass its own registry/summary checks even if the
            # source binary's rows match. Keep otherwise valid comparisons independent.
            comparable = {
                prog: not input_failures.get(prog) and not registry_failures.get(prog)
                for prog in ("oxishark", "released")
            }
            reps = a.repeats if mb <= 200 else min(a.repeats, 3)
            notes.append(f"- {name}: one warm-up and {reps} timed repetitions per program/mode.")
            for mode in cc.MODES:
                res, outs, changed = {}, {}, {}
                for prog in programs:
                    command = cmd(prog, tools, mode)
                    outs[prog] = f"{tmp}/{prog}.out"
                    with open(outs[prog], "wb") as o:
                        run(
                            command,
                            path,
                            o,
                            env,
                            require_clean=a.require_comparable,
                            timeout=a.timeout,
                            phase=f"{name} {mode} {prog} warm-up",
                        )
                    runs, changed[prog] = timed_repeats(
                        command,
                        path,
                        env,
                        outs[prog],
                        f"{tmp}/timed.out",
                        reps,
                        require_clean=a.require_comparable,
                        timeout=a.timeout,
                        label=f"{name} {mode} {prog}",
                    )
                    ws = [r[0] for r in runs]
                    med = statistics.median(ws)
                    spread = max(spread, (max(ws) - min(ws)) / med)
                    res[prog] = (med, min(ws), max(ws), statistics.median(r[1] for r in runs))
                    print(f"# {name} {mode} {prog}: {med:.3f} s", file=sys.stderr, flush=True)
                status, same_build = compare_warmups(
                    outs, cc.MODES[mode][1], expected, f"{name} {mode}", notes
                )
                status, same_build = gate_timed(
                    status, same_build, changed, f"{name} {mode}", notes
                )
                if a.require_comparable:
                    failures.extend(
                        f"{name} {mode} {prog}: {value}"
                        for prog, value in status.items()
                        if value != "yes"
                    )
                # Preserve measured row identity; separately gate the performance ratios.
                eq = status["oxishark"] == "yes" and comparable["oxishark"]
                trimmed = "tshark-trimmed" in programs
                eqt = status.get("tshark-trimmed") == "yes"
                t, o = res["tshark"][0], res["oxishark"][0]
                speed = f"{t / o:.1f}x" if eq else "n/a"
                vs_trimmed = "-" if not trimmed else "n/a"
                if eq and eqt:
                    vs_trimmed = f"{res['tshark-trimmed'][0] / o:.1f}x"
                time_rows.append(
                    f"| {name} | {mb:.0f} | {expected} | {mode} | "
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
                    speed = (
                        f"{t / w[0]:.1f}x" if same == "yes" and comparable["released"] else "n/a"
                    )
                    released_rows.append(
                        f"| {name} | {mode} | {w[0]:.2f} ({w[1]:.2f}-{w[2]:.2f}) | {o:.2f} "
                        f"| {speed} | {w[3]:.1f} | {same} | {same_build} |"
                    )
                for p in outs.values():
                    os.unlink(p)
            if os.path.getsize(path) != size or sha(path) != capture_digest:
                sys.exit(f"{name}: capture changed during the benchmark; no comparable result")
            # Even identical warm-up/timed rows cannot identify a replaced executable.
            # This detects ordinary file drift; it is not protection against a hostile
            # process which swaps and restores executables between identity checks.
            verify_executables(tools, identities)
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
    if a.require_comparable:
        print("\nStrict comparison status: " + ("INCOMPLETE" if failures else "complete"))
        for failure in failures:
            print(f"- {failure}")
        if failures:
            sys.exit(1)


def terminate(signum, _frame):
    # Turn SIGTERM into normal stack unwinding so bounded_process kills its group.
    raise ProcessTerminated(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    try:
        main()
    except AnalysisTimeout as exc:
        sys.exit(str(exc))
    except ProcessTerminated as exc:
        sys.exit(exc.code)
