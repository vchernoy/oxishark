"""Compare oxiwatch's logs with Zeek's logs for the same captures.

Zeek is the reference (it is not shipped or called by oxiwatch). The work directory holds one
subdirectory per capture: the capture as `in.pcap`, Zeek's logs (made with `zeek -C -r in.pcap`)
beside it, and oxiwatch's logs in `oxiwatch/`. There are three ways to fill it:

- a directory prepared by hand (one subdirectory per capture with `in.pcap` and Zeek's logs);
- `--captures PATH...` copies captures (files, or directories searched recursively) into the
  work directory, one subdirectory each, named after the path (`corpus/a/b.pcap` becomes
  `corpus_a_b.pcap`); gzip-compressed captures are unpacked, since Zeek reads only pcap/pcapng;
- `--zeek-image IMAGE` then runs Zeek in Docker once for all captures (in parallel), or
  `--zeek "<command>"` runs a command in every subdirectory, for example
  `--zeek "docker run --rm -v {dir}:/w -w /w zeek/zeek:9.0.2 zeek -C -r in.pcap"`.

With `--json`, the reference logs are Zeek's JSON logs (`zeek -C -r in.pcap LogAscii::use_json=T`,
which `--zeek-image` then runs) and oxiwatch runs with `--json`: numbers are compared as written
(the same digits), strings by their text, and a column that one side leaves out (unset) and the
other writes counts as a difference.

Rows are matched on the key columns of the log (KEYS below; `--key` overrides them). `uid` and
any column that holds uids or file ids (`uids`, `conn_uids`, `fuid`, `orig_fuids`, `resp_fuids`) are
never compared (Zeek's are random), and neither are the `#open`/`#close` stamps. Add a log's key
here when you add the log.

Two numbers are measured for each log of each capture: `cells`, the share of equal cells in the
rows found on both sides, and `rows`, the share of rows found on both sides among all rows
(matched, missing in oxiwatch, extra in oxiwatch). With `--thresholds FILE`
(tools/zeek/thresholds.json in CI) the logs listed there are compared, and the exit code is 1 when
a capture's number is below its threshold in the file. Thresholds are kept per capture, so a new
capture is only reported until `--update` records it, and a regression names its capture. The
thresholds only go up: `--update` raises them to the measured numbers (adding new captures and
dropping removed ones), and `--not-below BASE` fails when the file lowers or drops a threshold of
BASE (the file on the base branch) for a capture that is still compared.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import math
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Iterable

IGNORED = {"uid", "fuid", "uids", "conn_uids", "orig_fuids", "resp_fuids"}
# Set-valued columns: Zeek writes a set's elements in no fixed order, so they are compared as sets.
SETS = {"proxied", "tags", "tunnel_parents"}
ID = ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")
KEYS = {
    "conn": ("proto", *ID, "ts"),
    "dns": ("ts", *ID, "trans_id"),
    "ssl": (*ID, "ts"),
    "x509": ("ts", "fingerprint", "host_cert", "client_cert"),
    "http": ("ts", *ID, "trans_depth"),
    "dhcp": ("ts", "msg_types"),
    "ssh": (*ID, "ts"),
    "ftp": ("ts", *ID, "command", "arg"),
    "files": ("ts", *ID, "is_orig", "seen_bytes"),
    "ntp": ("ts", *ID, "mode"),
    "ntp_control": ("ts", *ID, "sequence"),
    "ntp_private": ("ts", *ID, "req_code"),
}
KEY = KEYS["conn"]
METRICS = ("cells", "rows")
# Captures Zeek can read after this script unpacks them (zstd and LZ4 need modules outside the
# standard library; the repository's zstd capture is a copy of a gzip one).
CAPTURE = re.compile(r"\.(pcap|pcapng|cap)(\.gz)?$")
OURS = "oxiwatch"


def parse(text: str) -> list[dict[str, str]]:
    fields: list[str] = []
    rows = []
    for line in text.splitlines():
        if line.startswith("#fields\t"):
            fields = line.split("\t")[1:]
        elif line and not line.startswith("#"):
            rows.append(dict(zip(fields, line.split("\t"), strict=False)))
    return rows


class Num(str):
    """A JSON number kept as the text it was written with."""


def canon(v: object, sort: bool = False) -> str:
    """A JSON value as comparable text: numbers as written, strings by their decoded text."""
    if isinstance(v, Num):
        return str(v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        items = [canon(x) for x in v]
        return "[" + ",".join(sorted(items) if sort else items) + "]"
    return json.dumps(v, ensure_ascii=False)


def parse_json(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        if line.strip():
            obj = json.loads(line, parse_float=Num, parse_int=Num)
            rows.append({k: canon(v, k in SETS) for k, v in obj.items()})
    return rows


def key(row: dict[str, str]) -> tuple[str, ...]:
    return tuple(row.get(k, "") for k in KEY)


def set_key(log: str, override: str | None) -> None:
    global KEY
    if override:
        KEY = tuple(override.split(","))
    elif log in KEYS:
        KEY = KEYS[log]
    else:
        KEY = ("ts", *ID)


def compare(
    ours: list[dict[str, str]],
    theirs: list[dict[str, str]],
    name: str,
    stats,
    verbose: bool,
    json_mode: bool = False,
) -> None:
    mine = {key(r): r for r in ours}
    ref = {key(r): r for r in theirs}
    for k in ref.keys() - mine.keys():
        stats["missing rows"] += 1
        if verbose:
            print(f"{name}: missing {' '.join(k)}")
    for k in mine.keys() - ref.keys():
        stats["extra rows"] += 1
        if verbose:
            print(f"{name}: extra {' '.join(k)}")
    for k in ref.keys() & mine.keys():
        stats["matched rows"] += 1
        a, b = mine[k], ref[k]
        # A JSON row leaves unset columns out: compare the columns of either side.
        fields = list(b) + [f for f in a if f not in b] if json_mode else list(b)
        for f in fields:
            v = b.get(f)
            if f in IGNORED:
                continue
            stats["cells"] += 1
            mine_v, ref_v = a.get(f), v
            if f in SETS and mine_v is not None and ref_v is not None and not json_mode:
                mine_v = ",".join(sorted(mine_v.split(",")))
                ref_v = ",".join(sorted(v.split(",")))
            if mine_v == ref_v:
                stats["equal"] += 1
            else:
                stats[f"diff {f}"] += 1
                if verbose:
                    print(f"{name}: {' '.join(k[:5])} {f}: ours {a.get(f)!r}, zeek {v!r}")


def measure(stats: collections.Counter[str]) -> dict[str, float | None]:
    """The two numbers of a log, in percent (None when there is nothing to count)."""
    rows = stats["matched rows"] + stats["missing rows"] + stats["extra rows"]
    return {
        "cells": 100 * stats["equal"] / stats["cells"] if stats["cells"] else None,
        "rows": 100 * stats["matched rows"] / rows if rows else None,
    }


def floor2(value: float) -> float:
    """Rounds down to two decimals, so a threshold made from a measurement never exceeds it."""
    return math.floor(value * 100 + 1e-9) / 100


def case_name(path: pathlib.Path, root: pathlib.Path) -> str:
    try:
        rel = path.resolve().relative_to(root.resolve())
    except ValueError:
        rel = pathlib.Path(path.name)
    return rel.as_posix().replace("/", "_")


def find_captures(paths: Iterable[pathlib.Path]) -> list[pathlib.Path]:
    found = []
    for p in paths:
        if p.is_dir():
            found += [f for f in p.rglob("*") if f.is_file() and CAPTURE.search(f.name)]
        elif p.is_file():
            found.append(p)
    return sorted(set(found))


def prepare(work: pathlib.Path, captures: list[pathlib.Path]) -> None:
    """Fills `work` with one subdirectory per capture, holding the capture as `in.pcap`."""
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    root = pathlib.Path.cwd()
    for capture in captures:
        case = work / case_name(capture, root)
        case.mkdir()
        if capture.name.endswith(".gz"):
            (case / "in.pcap").write_bytes(gzip.decompress(capture.read_bytes()))
        else:
            shutil.copyfile(capture, case / "in.pcap")


def run_zeek_image(work: pathlib.Path, image: str, jobs: int, json_mode: bool = False) -> None:
    """Runs Zeek in one container for every capture, `jobs` at a time."""
    zeek = "zeek -C -r in.pcap" + (" LogAscii::use_json=T" if json_mode else "")
    script = (
        f"ls -d */ | xargs -P {jobs} -I{{}} sh -c "
        f"'cd {{}} && {zeek} > zeek.out 2>&1 || echo \"zeek exited non-zero in {{}}\"'"
    )
    user = [] if os.name != "posix" else ["--user", f"{os.getuid()}:{os.getgid()}"]
    cmd = ["docker", "run", "--rm", *user, "-v", f"{work.resolve()}:/w", "-w", "/w"]
    subprocess.run([*cmd, image, "sh", "-c", script], check=True)


def cases(work: pathlib.Path) -> list[pathlib.Path]:
    return sorted(p for p in work.iterdir() if (p / "in.pcap").exists())


def zeek_failed(case: pathlib.Path) -> str | None:
    """Zeek's fatal error for a capture it could not read (no reference to compare with)."""
    for name in ("zeek.out", "err.txt"):
        path = case / name
        if path.exists():
            for line in path.read_text(errors="replace").splitlines():
                if line.startswith("fatal error"):
                    return line
    return None


def run_oxiwatch(
    case: pathlib.Path, oxiwatch: str, checksums: bool, json_mode: bool = False
) -> str | None:
    """Writes oxiwatch's logs for one capture into `case/oxiwatch`; returns an error, if any."""
    out = case / OURS
    if out.exists():
        shutil.rmtree(out)
    out.mkdir()
    cmd = [oxiwatch, "-r", str(case / "in.pcap"), "-d", str(out)]
    done = subprocess.run(
        cmd + (["--checksums"] if checksums else []) + (["--json"] if json_mode else []),
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode:
        return f"exit {done.returncode}: {done.stderr.strip()[:200]}"
    return None


def read(path: pathlib.Path, json_mode: bool = False) -> list[dict[str, str]]:
    if not path.exists():
        return []
    return (parse_json if json_mode else parse)(path.read_text())


def compare_log(
    log: str,
    work: list[pathlib.Path],
    key_override: str | None,
    verbose: bool,
    json_mode: bool = False,
) -> tuple[collections.Counter[str], dict[str, collections.Counter[str]]]:
    """Totals of one log over all captures, and the counts of each capture that has rows."""
    set_key(log, key_override)
    stats: collections.Counter[str] = collections.Counter()
    per_case = {}
    for case in work:
        theirs = read(case / f"{log}.log", json_mode)
        ours = read(case / OURS / f"{log}.log", json_mode)
        one: collections.Counter[str] = collections.Counter()
        compare(ours, theirs, case.name, one, verbose, json_mode)
        one["rows (zeek)"] += len(theirs)
        one["rows (oxiwatch)"] += len(ours)
        stats.update(one)
        if theirs or ours:
            per_case[case.name] = one
    return stats, per_case


def numbers(stats: collections.Counter[str]) -> dict[str, float]:
    """The numbers of one capture's log that can be measured, floored to 0.01%."""
    return {m: floor2(v) for m, v in measure(stats).items() if v is not None}


def load_thresholds(path: pathlib.Path) -> dict:
    return json.loads(path.read_text())


def dump_thresholds(thresholds: dict) -> str:
    """JSON with one line per capture, so a change shows as a one-line diff."""
    head = {k: v for k, v in thresholds.items() if k != "captures"}
    text = json.dumps(head, indent=2)[: -len("\n}")]
    lines = [
        f"    {json.dumps(name)}: {json.dumps(logs, sort_keys=True)}"
        for name, logs in sorted(thresholds.get("captures", {}).items())
    ]
    return text + ',\n  "captures": {\n' + ",\n".join(lines) + "\n  }\n}\n"


def check(
    results: dict[str, dict[str, dict[str, float]]], thresholds: dict, present: set[str]
) -> tuple[list[str], list[str]]:
    """Failures (a number below its threshold) and notes (captures without thresholds)."""
    failures, notes = [], []
    for case, logs in sorted(thresholds.get("captures", {}).items()):
        if case not in present:
            notes.append(f"{case}: has thresholds but was not compared (--update drops it)")
            continue
        for log, minimum in logs.items():
            got = results.get(case, {}).get(log, {})
            for metric, want in minimum.items():
                # Nothing on either side counts as full agreement; no matched rows leaves
                # `cells` unmeasured, and then `rows` has dropped and fails.
                value = got.get(metric, 100.0 if metric == "rows" and not got else None)
                if value is not None and value + 1e-9 < want:
                    failures.append(f"{case}: {log}.log {metric} {value:.2f}% < threshold {want}%")
    for case, logs in sorted(results.items()):
        for log in logs:
            if log not in thresholds.get("captures", {}).get(case, {}):
                notes.append(f"{case}: {log}.log has no threshold yet (--update adds it)")
    return failures, notes


def raised(
    results: dict[str, dict[str, dict[str, float]]], thresholds: dict, present: set[str]
) -> dict:
    """The thresholds raised to the measured numbers (never lowered), new captures added and
    captures that were not compared dropped."""
    out = json.loads(json.dumps(thresholds))
    old = out.get("captures", {})
    new: dict[str, dict[str, dict[str, float]]] = {}
    for case in sorted(present):
        logs = {log: dict(m) for log, m in old.get(case, {}).items()}
        for log, got in results.get(case, {}).items():
            minimum = logs.setdefault(log, {})
            for metric, value in got.items():
                minimum[metric] = max(minimum.get(metric, 0.0), value)
        if logs:
            new[case] = logs
    out["captures"] = new
    return out


def lowered(current: dict, base: dict, present: set[str]) -> list[str]:
    """Failures: a threshold of `base` that `current` lowers or drops, for a capture that is
    still compared (a capture that was removed or that Zeek cannot read may lose its entry)."""
    failures = []
    for log in base.get("logs", []):
        if log not in current.get("logs", []):
            failures.append(f"{log}.log is no longer compared")
    for case, logs in sorted(base.get("captures", {}).items()):
        if case not in present:
            continue
        now = current.get("captures", {}).get(case, {})
        for log, minimum in logs.items():
            for metric, want in minimum.items():
                value = now.get(log, {}).get(metric)
                if value is None:
                    failures.append(f"{case}: {log}.log {metric} threshold removed")
                elif value < want:
                    failures.append(f"{case}: {log}.log {metric} threshold lowered from {want}")
    return failures


def markdown(totals: dict, failures: list[str]) -> str:
    def pct(v):
        if v is None:
            return "-"
        text = f"{v:.2f}%"
        # Never print an unqualified 100% for a result below it.
        return ">99.99%" if v < 100 and text == "100.00%" else text

    lines = ["| log | rows matched | cells equal |", "|---|---|---|"]
    for log, stats in totals.items():
        rows = stats["matched rows"] + stats["missing rows"] + stats["extra rows"]
        got = measure(stats)
        lines.append(
            f"| {log} | {stats['matched rows']}/{rows} ({pct(got['rows'])}) |"
            f" {stats['equal']}/{stats['cells']} ({pct(got['cells'])}) |"
        )
    if failures:
        lines += ["", "**Below the thresholds or lowered:**", ""]
        lines += [f"- {f}" for f in failures]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "work", type=pathlib.Path, help="one subdirectory per capture: in.pcap and Zeek's logs"
    )
    ap.add_argument(
        "--captures",
        nargs="+",
        type=pathlib.Path,
        help="fill the work directory (emptied first) with these captures or directories",
    )
    ap.add_argument("--zeek-image", help="run Zeek from this Docker image on every capture first")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2, help="parallel Zeek runs")
    ap.add_argument("--zeek", help="command that writes Zeek's logs in {dir}; run before comparing")
    ap.add_argument(
        "--log",
        action="append",
        help="a log to compare (conn, dns, http, ...); may repeat; default: the logs of"
        " --thresholds, else conn",
    )
    ap.add_argument("--key", help="comma-separated key columns, instead of the log's default")
    ap.add_argument("--oxiwatch", default="target/release/oxiwatch")
    ap.add_argument(
        "--checksums",
        action="store_true",
        help="run oxiwatch with --checksums (for Zeek logs made without -C)",
    )
    ap.add_argument("--thresholds", type=pathlib.Path, help="JSON file of minimum percentages")
    ap.add_argument(
        "--update", action="store_true", help="raise --thresholds to the measured numbers"
    )
    ap.add_argument(
        "--not-below",
        type=pathlib.Path,
        help="fail when --thresholds lowers or drops a threshold of this file",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="compare JSON logs: Zeek's made with LogAscii::use_json=T, oxiwatch run with --json",
    )
    ap.add_argument("--report", type=pathlib.Path, help="write the measurements as JSON here")
    ap.add_argument("--markdown", type=pathlib.Path, help="append a Markdown table here")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    thresholds = load_thresholds(args.thresholds) if args.thresholds else None
    failures: list[str] = []

    if args.captures:
        captures = find_captures(args.captures)
        prepare(args.work, captures)
        print(f"{len(captures)} captures in {args.work}")
    if args.zeek_image:
        run_zeek_image(args.work, args.zeek_image, args.jobs, args.json)
    work = []
    skipped = []
    errors = 0
    for case in cases(args.work):
        if args.zeek:
            cmd = args.zeek.replace("{dir}", str(case.resolve()))
            subprocess.run(shlex.split(cmd), cwd=case, check=True, capture_output=True)
        fatal = zeek_failed(case)
        if fatal:
            print(f"{case.name}: skipped, Zeek could not read it ({fatal})")
            skipped.append(case.name)
            continue
        work.append(case)
        error = run_oxiwatch(case, args.oxiwatch, args.checksums, args.json)
        if error:
            errors += 1
            print(f"{case.name}: oxiwatch {error}")
    present = {case.name for case in work}

    logs = args.log or (list(thresholds["logs"]) if thresholds else ["conn"])
    written = {p.stem for case in work for p in (case / OURS).glob("*.log")}
    for log in sorted(written - set(logs)):
        print(f"::warning::{log}.log is written by oxiwatch but not compared with Zeek")

    totals = {}
    results: dict[str, dict[str, dict[str, float]]] = collections.defaultdict(dict)
    report: dict = {
        "captures": len(work),
        "skipped (zeek could not read)": skipped,
        "oxiwatch errors": errors,
        "logs": {},
    }
    for log in logs:
        stats, per_case = compare_log(log, work, args.key, args.verbose, args.json)
        totals[log] = stats
        for name, one in per_case.items():
            results[name][log] = numbers(one)
        got = measure(stats)
        print(f"== {log}.log")
        for k in sorted(stats):
            print(f"{k}: {stats[k]}")
        if got["cells"] is not None:
            print(f"agreement: {got['cells']:.2f}% of cells in matched rows")
        if got["rows"] is not None:
            print(f"rows: {got['rows']:.2f}% matched")
        report["logs"][log] = {
            **got,
            "counts": dict(sorted(stats.items())),
            "captures": {n: dict(sorted(c.items())) for n, c in per_case.items()},
        }

    if thresholds is not None:
        new = raised(results, thresholds, present)
        if args.update:
            args.thresholds.write_text(dump_thresholds(new))
            print(f"updated {args.thresholds}")
        else:
            bad, notes = check(results, thresholds, present)
            failures += bad
            for note in notes:
                print(f"::notice::{note}")
            if dump_thresholds(new) != dump_thresholds(raised({}, thresholds, present)):
                print("numbers above their thresholds or without one: record them with --update")
        if args.not_below and args.not_below.exists():
            failures += lowered(thresholds, load_thresholds(args.not_below), present)
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    if args.markdown:
        with args.markdown.open("a") as f:
            f.write(markdown(totals, failures))
    for failure in failures:
        print(f"FAIL: {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
