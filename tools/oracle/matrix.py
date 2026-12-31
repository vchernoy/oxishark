#!/usr/bin/env python3
"""The compatibility matrix docs/compatibility.md (#330, #339): parsing, filters, field extraction,
JSON output and reassembly, against every tshark release at hand.

Every check gives the same arguments to tshark and to oxishark and compares what they print. The
inputs are the tracked captures and the seeded ones of `make corpus`. Unlike `make oracle` nothing
is excluded as a known difference and nothing is gated: the page shows the counts as they are.

  matrix.py [--dir DIR] [--json PATH] [--md PATH] [--only VERSION ...]
            [--corpus-manifest PATH]
  matrix.py --from-json PATH ... --md PATH    render the page from earlier runs, one per release set

Releases are the system `tshark` plus <DIR>/<version>/root made by fetch_tshark.py.
The `tshark versions (manual)` workflow runs this and uploads the page and the JSON.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import zip_longest
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import filters
import metrics
from fields import MODES
from matrix_page import EXCEPTIONS, group, render
from versions import OURS, ROOT, discover, vkey

SEP = "\x1f"  # no value in the inputs contains it, so rows always split into their columns
DEFAULTS = []  # tshark's own preferences: analysis, TCP reassembly and IP defragmentation on
WORKERS = os.cpu_count() or 4

# (title, corpus directories, preferences)
FIELD_CHECKS = [
    ("Each packet on its own", ["synthetic", "loopback", "generated"], MODES["stage0"]),
    ("TCP analysis and reassembly", ["synthetic", "loopback", "generated"], MODES["reasm"]),
    ("Default preferences", ["synthetic", "loopback", "generated"], DEFAULTS),
]
REASSEMBLY = [
    ("HTTP over several segments, no loss", ["reasm"]),
    ("HTTP with pipelining, loss, reordering, repeats, tiny segments", ["reasm_edge"]),
    ("Segments that overlap", ["overlap"]),
    ("Header ends, FIN placement, long chunked bodies", ["http_header", "tcp_cases"]),
    ("HTTP and DNS found by content, ports of other protocols", ["detect", "payload_ports"]),
    ("HTTP next to HART-IP", ["hart"]),
    ("TLS records split over segments", ["tls_reasm"]),
    ("HTTP on a real loopback connection", ["loopback"]),
]
# Every capture above, for the checks that make no such distinction.
ALL_INPUTS = list(dict.fromkeys(n for c in [*FIELD_CHECKS, *REASSEMBLY] for n in c[1]))
FILTER_INPUTS = ("synthetic", "loopback", "generated")
REFUSED = 4  # exit status of oxishark for a filter it does not accept


def inputs(names):
    """Tracked captures, plus the generated ones where the directory is not tracked."""
    tracked = metrics.tracked()
    out = []
    for name in names:
        found = [p for p in tracked if p.parent.name == name]
        found = found or sorted((Path(ROOT) / "corpus" / name).glob("*.pcap*"))
        if not found:
            sys.exit(f"corpus/{name} is empty: prepare the required matrix inputs")
        out += found
    return out


def registry(kind="F"):
    """Names oxishark knows: fields, or protocols with kind "P"."""
    out = subprocess.check_output([OURS, "-G", "fields"], text=True)
    return [ln.split("\t")[2] for ln in out.splitlines() if ln.startswith(kind + "\t")]


class Release:
    """One tshark and oxishark imitating it."""

    def __init__(self, version):
        self.version = version
        self.name = version.name
        version.env.update(TZ="UTC", LC_ALL="C")
        self.env = {k: v for k, v in version.env.items() if not k.startswith("OXISHARK_")}
        self.env.pop("LD_LIBRARY_PATH", None)
        self.env["OXISHARK_COMPAT"] = version.name
        listing = subprocess.check_output([version.exe, "-G", "fields"], env=version.env)
        known = {ln.split(b"\t")[2] for ln in listing.splitlines() if ln.startswith(b"F\t")}
        self.fields = [n for n in registry() if n.encode() in known]
        protocols = {ln.split(b"\t")[2] for ln in listing.splitlines() if ln.startswith(b"P\t")}
        # (pkixalgs has a filter name since tshark 4.6)
        self.protocols = [n for n in registry("P") if n.encode() in protocols]
        self.unregistered = [n for n in registry() if n.encode() not in known]
        self.failures = []

    def both(self, path, args):
        """What the two programs print for a capture on standard input."""
        data = path.read_bytes()
        rc, ref, err = self.version.run(["-n", *args], data)
        got = subprocess.run(
            [OURS, "-r", "-", "-n", *args],
            input=data,
            env=self.env,
            capture_output=True,
            check=False,
        )
        # Field/JSON measurements require two successful reads. Even matching
        # partial output (or two empty outputs) is not compatibility evidence.
        if rc or got.returncode:
            raise RuntimeError(
                (self.name, path.name, args[:4], rc, got.returncode, err[-300:], got.stderr[-300:])
            )
        return ref, got.stdout

    def each(self, pool, check, paths):
        """`check` over the captures; one that fails is listed on the page, not counted."""

        def run(path):
            try:
                return check(self, path)
            except (RuntimeError, ValueError, subprocess.SubprocessError) as e:
                self.failures.append(f"{path.parent.name}/{path.name}: {str(e)[:200]}")
                return None

        return [part for part in pool.map(run, paths) if part is not None]


def selection(names):
    return [x for n in names for x in ("-e", n)]


def compare_fields(release, path, prefs):
    """Per field: values printed by tshark, cells filled on either side, differing cells."""
    names = release.fields
    args = [*prefs, "-T", "fields", "-E", f"separator={SEP}", *selection(names)]
    ref, got = release.both(path, args)
    seen, cells, wrong = Counter(), Counter(), Counter()
    rows = same = 0
    sep = SEP.encode()
    for a, b in zip_longest(ref.split(b"\n")[:-1], got.split(b"\n")[:-1]):
        rows += 1
        same += a == b
        left, right = [ln.split(sep) if ln is not None else [b""] * len(names) for ln in (a, b)]
        if len(left) != len(names) or len(right) != len(names):
            raise RuntimeError((release.name, path.name, "row width"))
        for name, x, y in zip(names, left, right, strict=True):
            if x or y:
                cells[name] += 1
                seen[name] += bool(x)
                wrong[name] += x != y
    return {"rows": rows, "same": same, "seen": seen, "cells": cells, "wrong": wrong}


def add(zero, counters, parts):
    """The sum of the partial results of single captures."""
    out = zero | {name: Counter() for name in counters}
    for part in parts:
        for key, value in part.items():
            out[key] += value
        out["files"] += 1
    return out


def layers(fmt, text):
    if fmt == "json":
        return [p["_source"]["layers"] for p in parse(text)]
    return [parse(ln)["layers"] for ln in text.splitlines()[1::2]]


def parse(text):
    """tshark 4.0 also writes text as it is in the packet, valid UTF-8 or not."""
    return json.loads(text.decode(errors="surrogateescape"))


def compare_json(release, path, fmt):
    """Whole output and, packet by packet, the values of each protocol."""
    ref, got = release.both(path, ["-T", fmt, *selection(release.fields)])
    names = {n if fmt == "json" else n.replace(".", "_"): group(n) for n in release.fields}
    present, wrong = Counter(), Counter()
    packets = same = 0
    for a, b in zip_longest(layers(fmt, ref), layers(fmt, got), fillvalue={}):
        packets += 1
        same += a == b
        both = a.keys() | b.keys()
        present.update({names[k] for k in both})
        wrong.update({names[k] for k in both if a.get(k) != b.get(k)})
    return {
        "exact": int(ref == got),
        "packets": packets,
        "same": same,
        "present": present,
        "wrong": wrong,
    }


def warning_layer(rows, frame):
    """Use the same reference context for both directions, even for an oxishark-only mark."""
    if not 1 <= frame <= len(rows):
        return "no reference row"
    skip = (b"", b"frame", b"data", b"ethertype", b"raw")
    for layer in reversed(rows[frame - 1][0].split(b":")):
        if layer not in skip and not layer.startswith(b"_ws."):
            return layer.decode()
    return "unknown"


def compare_protocols(release, path):
    """Per protocol, in how many frames tshark finds it, in how many either program does, and on
    how many they disagree. tshark prints them as columns, oxishark gets one filter for each."""
    names = release.protocols
    data = path.read_bytes()
    args = ["-n", "-T", "fields", "-E", f"separator={SEP}", "-e", "frame.protocols"]
    rc, out, err = release.version.run([*args, *selection(names)], data)
    if rc:
        raise RuntimeError((release.name, path.name, err[-300:]))
    rows = [ln.split(SEP.encode()) for ln in out.split(b"\n")[:-1]]
    others = Counter()
    registered = set(registry("P"))
    for row in rows:
        others.update({p.decode() for p in row[0].split(b":")} - registered)
    result = {"frames": len(rows), "seen": Counter(), "either": Counter()}
    result |= {"wrong": Counter(), "others": others, "refused": Counter()}
    result["warnings"] = Counter()
    for column, name in enumerate(names, 1):
        want = {i for i, row in enumerate(rows, 1) if row[column]}
        cmd = [OURS, "-r", "-", "-n", "-Y", name, "-T", "fields", "-e", "frame.number"]
        run = subprocess.run(cmd, input=data, env=release.env, capture_output=True, check=False)
        have = {int(n) for n in run.stdout.split()}
        result["seen"][name] = len(want)
        result["either"][name] = len(want | have)
        if run.returncode not in (0, REFUSED):
            raise RuntimeError((release.name, path.name, name, run.returncode, run.stderr[-300:]))
        result["refused"][name] = int(run.returncode == REFUSED)
        result["wrong"][name] = len(want ^ have)
        if name in EXCEPTIONS and run.returncode == 0:
            groups = {"both": want & have, "missed": want - have, "extra": have - want}
            for side, frames in groups.items():
                for frame in frames:
                    result["warnings"][name, warning_layer(rows, frame), side] += 1
    return result


def protocol_totals(parts):
    counters = ("seen", "either", "wrong", "others", "refused", "warnings")
    totals = add({"files": 0, "frames": 0}, counters, parts)
    # Keep an empty mapping for a measured filter without examples. An absent
    # filter was unavailable or refused and must not look like perfect agreement.
    measured = {
        name: {}
        for name in EXCEPTIONS
        if parts and name in parts[0]["seen"] and not totals["refused"][name]
    }
    for (name, layer, side), count in totals["warnings"].items():
        if name in measured:
            measured[name].setdefault(layer, {})[side] = count
    totals["warnings"] = measured
    return totals


def compare_filters(release, shim):
    """The fixed expressions of filters.py, through its own report."""
    env = {**os.environ, "PATH": f"{shim}:{os.environ['PATH']}"}
    out = {}
    for corpus in FILTER_INPUTS:
        cmd = [sys.executable, f"{ROOT}/tools/oracle/filters.py", "fixed", corpus, "0"]
        text = subprocess.check_output(cmd, env=env, text=True)
        m = re.search(
            r": (\d+)/(\d+) agree .*non-empty results: (\d+), known .*: (\d+)$", text, re.M
        )
        if not m:
            sys.exit(f"filters.py {corpus}: {text[-500:]}")
        ok, counted, hits, known = map(int, m.groups())
        out[corpus] = {"ok": ok, "of": counted + known, "hits": hits}
    return out


def measure(release, pool, shim):
    """All checks against one release, as plain dictionaries for the JSON file."""

    def fields(names, prefs):
        parts = release.each(pool, lambda r, p: compare_fields(r, p, prefs), inputs(names))
        return add({"files": 0, "rows": 0, "same": 0}, ("seen", "cells", "wrong"), parts)

    result = {"unregistered": release.unregistered, "selected": len(release.fields)}
    result["fields"] = {title: fields(names, prefs) for title, names, prefs in FIELD_CHECKS}
    result["reassembly"] = {title: fields(names, DEFAULTS) for title, names in REASSEMBLY}
    result["json"] = {}
    for fmt in ("json", "ek"):
        parts = release.each(pool, lambda r, p, f=fmt: compare_json(r, p, f), inputs(ALL_INPUTS))
        zero = {"files": 0, "exact": 0, "packets": 0, "same": 0}
        result["json"][fmt] = add(zero, ("present", "wrong"), parts)
    parts = release.each(pool, compare_protocols, inputs(ALL_INPUTS))
    result["protocols"] = protocol_totals(parts)
    result["filters"] = compare_filters(release, shim)
    result["failures"] = sorted(release.failures)
    print(release.name, "done", file=sys.stderr)
    return result


def make_shim(directory, release):
    """A `tshark` that filters.py finds first on PATH."""
    path = Path(directory) / release.name
    path.mkdir()
    lib = release.version.env.get("LD_LIBRARY_PATH", "")
    exe = release.version.exe
    if exe == "tshark":
        exe = subprocess.check_output(["which", "tshark"], text=True).strip()
    script = path / "tshark"
    setting = f"LD_LIBRARY_PATH='{lib}' " if lib else ""
    script.write_text(f"#!/bin/sh\n{setting}exec '{exe}' \"$@\"\n")
    script.chmod(0o755)
    return path


def fingerprint(manifest=None):
    """Identify the actual matrix paths and bytes; optionally verify the preparation manifest."""
    h = hashlib.sha256()
    paths = inputs(sorted(ALL_INPUTS))
    # filters.py merges all .pcap/.pcapng files in the tracked directories, not just
    # git-tracked captures. Do not count additional local inputs outside this fingerprint.
    for corpus in FILTER_INPUTS:
        extra = {Path(p) for p in filters.corpus_files(corpus)} - set(paths)
        if extra:
            names = sorted(p.relative_to(ROOT).as_posix() for p in extra)
            raise ValueError(f"Filter inputs outside matrix corpus: {names}")
    hashes = {}
    for p in paths:
        data = p.read_bytes()
        h.update(data)
        hashes[p.relative_to(ROOT).as_posix()] = hashlib.sha256(data).hexdigest()
    if len(hashes) != len(paths):
        raise ValueError("Duplicate paths in matrix inputs")
    # Keep the historical concatenated-byte digest, but also bind each path to its bytes.
    canonical = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()
    result = {
        "files": len(paths),
        "sha256": h.hexdigest(),
        "paths_sha256": hashlib.sha256(canonical).hexdigest(),
    }
    if manifest is not None:
        raw = Path(manifest).read_bytes()
        recorded = json.loads(raw)
        if (
            not isinstance(recorded, dict)
            or recorded.get("schema") != 1
            or not isinstance(recorded.get("sha256"), dict)
            or recorded.get("count") != len(recorded["sha256"])
        ):
            raise ValueError("Invalid matrix corpus manifest (schema, count or hashes)")
        expected = recorded["sha256"]
        missing = sorted(expected.keys() - hashes.keys())
        extra = sorted(hashes.keys() - expected.keys())
        changed = sorted(p for p in hashes.keys() & expected.keys() if hashes[p] != expected[p])
        if missing or extra or changed:
            raise ValueError(
                f"Matrix corpus manifest mismatch: missing={missing}, extra={extra}, "
                f"changed={changed}"
            )
        result["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    return result


def checked_fingerprint(manifest):
    try:
        return fingerprint(manifest)
    except (OSError, ValueError) as exc:
        sys.exit(f"Cannot identify matrix corpus: {exc}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    default = os.getenv("TSHARK_VERSIONS_DIR", f"{ROOT}/target/tshark-versions")
    ap.add_argument("--dir", default=default)
    ap.add_argument("--json", default=f"{ROOT}/target/oracle/matrix.json")
    ap.add_argument("--md", help="write the page here (docs/compatibility.md)")
    ap.add_argument("--only", nargs="*", help="these releases only")
    ap.add_argument("--from-json", nargs="+", help="render from these files instead of running")
    ap.add_argument(
        "--corpus-manifest", help="verify the prepared capture paths and SHA-256 hashes"
    )
    a = ap.parse_args()
    if a.from_json and a.corpus_manifest:
        ap.error("--corpus-manifest applies to new measurements, not --from-json")
    if a.from_json:
        data = json.loads(Path(a.from_json[0]).read_text())
        for other in a.from_json[1:]:
            more = json.loads(Path(other).read_text())
            if (more["inputs"], more["revision"]) != (data["inputs"], data["revision"]):
                sys.exit(f"{other} was measured on other inputs or another revision")
            data["releases"].update(more["releases"])
    else:
        versions = discover(a.dir)
        if a.only:
            versions = {n: v for n, v in versions.items() if n in a.only}
        if not versions:
            sys.exit("no tshark found")
        # The last commit that changed the program, not the one that changed this script.
        git = ["git", "-C", ROOT, "log", "-1", "--format=%H", "--", "crates", "Cargo.lock"]
        identity = checked_fingerprint(a.corpus_manifest)
        changed = ["git", "-C", ROOT, "status", "--porcelain", "--", "crates", "Cargo.lock"]
        if subprocess.check_output(changed):
            sys.exit("crates/ has uncommitted changes: the page would name the wrong revision")
        data = {
            "revision": subprocess.check_output(git, text=True).strip(),
            "date": datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
            "inputs": identity,
            "registry": registry(),
            "filter_expressions": len(filters.FIXED) + len(filters.BAD),
            "computed_expressions": len(filters.COMPUTED),
            "unfiltered": unfiltered(),
            "protocols": registry("P"),
            "releases": {},
        }
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(WORKERS) as pool:
            for name, version in versions.items():
                release = Release(version)
                data["releases"][name] = measure(release, pool, make_shim(tmp, release))
        if checked_fingerprint(a.corpus_manifest) != identity:
            sys.exit("Matrix inputs changed during measurement; no new report written")
        Path(a.json).parent.mkdir(parents=True, exist_ok=True)
        Path(a.json).write_text(json.dumps(data, indent=1, default=str))
    data = json.loads(json.dumps(data))
    data["releases"] = dict(sorted(data["releases"].items(), key=lambda kv: vkey(kv[0])))
    if a.md:
        Path(a.md).write_text(render(data))


def unfiltered():
    """Fields that no fixed filter expression names."""
    text = " ".join(filters.FIXED + filters.COMPUTED).lower()
    used = set(re.findall(r"[a-z0-9_]+(?:\.[a-z0-9_]+)+", text))
    return [n for n in registry() if n.lower() not in used]


if __name__ == "__main__":
    main()
