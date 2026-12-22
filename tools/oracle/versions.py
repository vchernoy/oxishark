#!/usr/bin/env python3
"""Compare oxishark with SEVERAL tshark versions (issue #37).

For every corpus (synthetic, loopback, generated) the script runs each tshark version and
oxishark, then looks at WHERE they disagree, not only at the percentage:

  * table cells: (file, frame, field) for the fields oxishark supports, the same `-T fields`
    table that `run_all.py compare` uses;
  * flag cases: (file, argument list) from flags.py, compared as exact stdout plus exit code.

Each cell is put in one class:
  all-agree          every version and oxishark give the same value
  we-differ          every version agrees with the others, oxishark does not: most likely OUR bug
  disputed-we-match  versions disagree among themselves, oxishark equals one of them
  disputed-we-differ versions disagree and oxishark equals none of them

"Natural noise" is the pairwise disagreement between versions on the same cells; it is the yardstick
for the disagreement between oxishark and each version.

  versions.py [--dir DIR] [--json PATH] [--md PATH] [--corpus synthetic loopback ...]

Versions are the system `tshark` plus every <DIR>/<version>/root made by fetch_tshark.py. Captures
go to tshark through stdin (AppArmor), and the downloaded binaries run only with LD_LIBRARY_PATH.
"""

import argparse
import concurrent.futures
import glob
import itertools
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import compare
import flags
import metrics
import tshark_table
from fields import KEY, PROTOCOLS, TSHARK_OPTS_STAGE0

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OURS = f"{ROOT}/target/release/oxishark"
CORPORA = ["synthetic", "loopback", "generated"]
CLASSES = ["all-agree", "we-differ", "disputed-we-match", "disputed-we-differ"]
WORKERS = os.cpu_count() or 4
SOURCES = {
    "4.0.17": "Debian 12 (bookworm) 4.0.17-0+deb12u3, deb.debian.org",
    "4.2.2": "Ubuntu 24.04 apt 4.2.2-1.1build3 (the version the project is pinned to)",
    "4.2.6": "Debian sid 4.2.6-1 from snapshot.debian.org (+ libnghttp3 from Debian 13)",
    "4.4.19": "Debian 13 (trixie) 4.4.19-0+deb13u1, deb.debian.org (+ libnghttp3)",
    "4.6.10": "Wireshark stable PPA (ppa:wireshark-dev/stable, noble) 4.6.10-1~ubuntu24.04.0~ppa2",
}


class Version:
    """One tshark: an executable plus the environment it needs."""

    def __init__(self, name, exe, libdir=None):
        self.name = name
        self.exe = exe
        self.env = dict(os.environ)
        if libdir:
            self.env["LD_LIBRARY_PATH"] = libdir
        self._doubles = None

    def run(self, args, data):
        r = subprocess.run(
            [self.exe, "-r", "-", *args],
            input=data,
            capture_output=True,
            check=False,
            env=self.env,
        )
        return r.returncode, r.stdout, r.stderr

    def doubles_backslashes(self):
        """4.6 doubles every backslash in `-T fields` output (see tshark_table)."""
        if self._doubles is None:
            args = ["-T", "fields", "-e", "dns.qry.name"]
            _, out, _ = self.run(args, tshark_table._probe_capture())
            self._doubles = out.strip() == b"\\\\"
        return self._doubles


def vkey(name):
    return tuple(int(x) for x in name.split("."))


def discover(dirname):
    out = subprocess.run(["tshark", "-v"], capture_output=True, text=True, check=False).stdout
    m = re.match(r"TShark \(Wireshark\) (\d+\.\d+\.\d+)", out)
    found = {}
    if m:
        found[m.group(1)] = Version(m.group(1), "tshark")
    for tshark in sorted(glob.glob(f"{dirname}/*/root/usr/bin/tshark")):
        name = tshark.split("/")[-5]
        lib = os.path.join(os.path.dirname(os.path.dirname(tshark)), "lib/x86_64-linux-gnu")
        found.setdefault(name, Version(name, tshark, lib))
    return dict(sorted(found.items(), key=lambda kv: vkey(kv[0])))


def table(version, pcap_data, cols):
    """(rows, unsupported): the `tshark_table` table from one version. Fields the version does not
    know are dropped (it refuses to start with them) and reported as unsupported."""
    cols = list(cols)
    unsupported = set()
    while True:
        cmd = [
            *("-T", "fields", "-E", "header=y", "-E", "separator=/t"),
            *("-E", "occurrence=a", "-E", "aggregator=|", "-E", "quote=n"),
            *TSHARK_OPTS_STAGE0,
        ]
        for c in cols:
            cmd += ["-e", c]
        rc, out, err = version.run(cmd, pcap_data)
        if rc == 0:
            break
        bad = set(re.findall(r"^\t(\S+)$", err.decode(errors="replace"), re.M)) & set(cols)
        if not bad:
            sys.exit(f"tshark {version.name} failed ({rc}): {err[:300]!r}")
        unsupported |= bad
        cols = [c for c in cols if c not in bad]
    text = out.decode(errors="replace")
    if version.doubles_backslashes():
        text = tshark_table.unescape(text)
    rows = []
    for ln in text.split("\n")[1:-1]:
        vals = ln.split("\t")
        vals += [""] * (len(cols) - len(vals))
        row = dict(zip(cols, vals, strict=False))
        if row.get("http.response.code") and not row.get("http.request.method"):
            row["http.request.uri"] = ""  # 4.6 copies the request URI onto responses
        rows.append(row)
    return rows, unsupported


def our_env(version):
    """oxishark imitates the release it is compared with (OXISHARK_COMPAT, by full version)."""
    return {**os.environ, "OXISHARK_COMPAT": version}


def our_table(pcap, version):
    r = subprocess.run(
        [OURS, "table", pcap],
        capture_output=True,
        text=True,
        check=False,
        env=our_env(version),
    )
    if r.returncode != 0:
        sys.exit(f"oxishark failed on {pcap}: {r.stderr.strip()}")
    tmp = f"{ROOT}/target/oracle/versions-ours-{version}.tsv"
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    Path(tmp).write_text(r.stdout)
    return compare.read_tsv(tmp)


def ours_view(ours_by):
    """One value if oxishark gives the same under every imitated release, else one per release."""
    if len(set(ours_by.values())) == 1:
        return {"oxishark": next(iter(ours_by.values()))}
    return {f"oxishark@{v}": o for v, o in ours_by.items()}


def classify(values, ours_by):
    """values: {version: comparable value}; ours_by: {version: our value imitating that version}."""
    distinct = set(values.values())
    if len(distinct) == 1:
        ok = all(o in distinct for o in ours_by.values())
        return "all-agree" if ok else "we-differ"
    match = any(ours_by[v] == x for v, x in values.items() if v in ours_by)
    return "disputed-we-match" if match else "disputed-we-differ"


class Pairs:
    """Disagreement counts between every two participants (versions and 'oxishark')."""

    def __init__(self, names):
        self.names = names
        self.diff = Counter()
        self.total = Counter()

    def add(self, vals, ours_by):
        """oxishark against a version is measured with oxishark imitating that very version."""
        both = {**vals, "oxishark": None}
        for a, b in itertools.combinations(self.names, 2):
            if a in vals and b in vals:
                self.total[a, b] += 1
                self.diff[a, b] += vals[a] != vals[b]
            elif b == "oxishark" and a in both and a in ours_by:
                self.total[a, b] += 1
                self.diff[a, b] += vals[a] != ours_by[a]

    def pct(self, a, b):
        key = (a, b) if (a, b) in self.total else (b, a)
        return 100 * self.diff[key] / self.total[key] if self.total[key] else 0.0

    @classmethod
    def from_dict(cls, names, d):
        p = cls(names)
        for key, v in d.items():
            a, b = key.split("|")
            p.diff[a, b], p.total[a, b] = v["diff"], v["total"]
        return p

    def as_dict(self):
        return {
            f"{a}|{b}": {"diff": self.diff[a, b], "total": self.total[a, b]}
            for a, b in itertools.combinations(self.names, 2)
        }


def corpus_files(corpus):
    return sorted(
        glob.glob(f"{ROOT}/corpus/{corpus}/*.pcap") + glob.glob(f"{ROOT}/corpus/{corpus}/*.pcapng")
    )


def collect_cells(versions, corpora):
    pairs = Pairs([*versions, "oxishark"])
    classes = Counter()
    by_field = defaultdict(Counter)
    examples = defaultdict(list)  # class -> [(field, file, frame, {who: value})]
    per_corpus = {}
    unsupported = defaultdict(set)
    for corpus in corpora:
        cc = Counter()
        files = corpus_files(corpus)
        for f in files:
            data = Path(f).read_bytes()
            otabs = {}
            for ver in versions:
                ocols, orows = our_table(f, ver)
                otabs[ver] = {r[KEY]: r for r in orows}
            fields = [x for p in PROTOCOLS for x in PROTOCOLS[p] if x in ocols]
            tabs = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
                futs = {n: ex.submit(table, v, data, [KEY, *fields]) for n, v in versions.items()}
                for n, fut in futs.items():
                    rows, unsup = fut.result()
                    tabs[n] = {r[KEY]: r for r in rows}
                    unsupported[n] |= unsup
            frames = sorted(set().union(*tabs.values()), key=int)
            for fld in fields:
                for n in frames:
                    vals = {
                        ver: compare.norm(t.get(n, {}).get(fld, ""))
                        for ver, t in tabs.items()
                        if fld not in unsupported[ver]
                    }
                    ours_by = {v: compare.norm(otabs[v].get(n, {}).get(fld, "")) for v in versions}
                    if not vals or all(x == "" for x in [*vals.values(), *ours_by.values()]):
                        continue
                    both = {**vals, **ours_view(ours_by)}
                    cls = classify(vals, ours_by)
                    cc[cls] += 1
                    classes[cls] += 1
                    by_field[fld][cls] += 1
                    pairs.add(vals, ours_by)
                    if cls != "all-agree" and len(examples[cls]) < 2000:
                        examples[cls].append((fld, os.path.basename(f), n, both))
        per_corpus[corpus] = {"classes": dict(cc), "files": len(files)}
    return (
        {
            "classes": dict(classes),
            "pairs": pairs.as_dict(),
            "by_field": {k: dict(v) for k, v in by_field.items()},
            "per_corpus": per_corpus,
            "unsupported": {k: sorted(v) for k, v in unsupported.items() if v},
        },
        examples,
        pairs,
    )


def collect_flags(versions, corpora):
    pairs = Pairs([*versions, "oxishark"])
    classes = Counter()
    per_corpus = defaultdict(Counter)
    examples = defaultdict(list)
    jobs = []
    for corpus in corpora:
        for f in corpus_files(corpus):
            data = Path(f).read_bytes()
            jobs += [(corpus, f, data, a, "out") for a in flags.CASES + flags.QUIRKS]
            jobs += [(corpus, f, data, a, "bad") for a in flags.BAD_ARGS]

    def work(job):
        _corpus, f, data, args, _kind = job
        outs = {}
        for n, v in versions.items():
            rc, out, _ = v.run(args, data)
            outs[n] = (rc, out)
        for n in versions:
            r = subprocess.run(
                [OURS, "-r", f, *args], capture_output=True, check=False, env=our_env(n)
            )
            outs[f"oxishark@{n}"] = (r.returncode, r.stdout)
        return job, outs

    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
        results = list(ex.map(work, jobs))
    for (corpus, f, _data, args, kind), outs in results:
        if kind == "bad":
            # Only "failed with empty stdout" is compared: error texts are not ours to copy.
            allv = {n: (rc != 0, out == b"") for n, (rc, out) in outs.items()}
        else:
            allv = dict(outs)
        vals = {n: allv[n] for n in versions}
        ours_by = {n: allv[f"oxishark@{n}"] for n in versions}
        cls = classify(vals, ours_by)
        classes[cls] += 1
        per_corpus[corpus][cls] += 1
        pairs.add(vals, ours_by)
        if cls != "all-agree" and len(examples[cls]) < 2000:
            view = {**vals, **ours_view(ours_by)}
            shown = {n: repr(v[1][:60]) if kind == "out" else v for n, v in view.items()}
            examples[cls].append((" ".join(args)[:110], os.path.basename(f), kind, shown))
    return (
        {
            "classes": dict(classes),
            "pairs": pairs.as_dict(),
            "per_corpus": {k: dict(v) for k, v in per_corpus.items()},
            "cases": len(results),
        },
        examples,
        pairs,
    )


def tshark_info(versions):
    out = {}
    for n, v in versions.items():
        _, o, _ = v.run(["-v"], b"")
        text = o.decode(errors="replace")
        m = re.search(r"\(Git [^)]*\)", text)
        out[n] = m.group(0) if m else "(upstream build)"
    return out


def pct(a, b):
    return f"{100 * a / b:.2f}%" if b else "n/a"


def matrix_md(pairs, names):
    lines = ["| |" + "|".join(f" {n} " for n in names) + "|", "|---|" + "---|" * len(names)]
    for a in names:
        row = [f"**{a}**"] + ["" if a == b else f"{pairs.pct(a, b):.2f}" for b in names]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def noise_line(pairs, names):
    ver = [n for n in names if n != "oxishark"]
    vv = [pairs.pct(a, b) for a, b in itertools.combinations(ver, 2)]
    ov = [pairs.pct("oxishark", v) for v in ver]
    return (
        f"Between versions: mean {sum(vv) / max(len(vv), 1):.2f}%, max {max(vv, default=0):.2f}%. "
        f"Oxishark against a version: mean {sum(ov) / max(len(ov), 1):.2f}%, "
        f"min {min(ov, default=0):.2f}%, max {max(ov, default=0):.2f}%."
    )


def classes_md(classes, corp):
    total = sum(classes.values())
    lines = ["| class | all | " + " | ".join(corp) + " |", "|---|---|" + "---|" * len(corp)]
    for c in CLASSES:
        row = [c, f"{classes.get(c, 0)} ({pct(classes.get(c, 0), total)})"]
        row += [str(corp[k].get(c, 0)) for k in corp]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def example_md(rows, per_field):
    seen = defaultdict(list)
    for fld, f, n, vals in rows:
        if len(seen[fld]) < per_field:
            seen[fld].append((f, n, vals))
    out = ["Examples (file, frame: value per participant, `-` is empty):", ""]
    for fld, items in seen.items():
        for f, n, vals in items:
            shown = ", ".join(f"{k} `{v or '-'}`" for k, v in vals.items())
            out.append(f"- `{fld}` {f} #{n}: {shown}")
    return [*out, ""]


def flag_examples_md(rows, limit=25):
    seen = {}
    for args, f, kind, shown in rows:
        seen.setdefault(args, (f, kind, shown))
    out = [f"{len(seen)} distinct argument lists (one example file each, first {limit}):", ""]
    for args, (f, kind, shown) in list(seen.items())[:limit]:
        out.append(
            f"- `{args}` on `{f}` ({kind}): " + "; ".join(f"{k}={v}" for k, v in shown.items())
        )
    return [*out, ""]


def render(meta, info, cells, cell_ex, cell_pairs, fl, fl_ex, fl_pairs):
    names = [*info, "oxishark"]
    out = [
        "# oxishark against several tshark versions",
        "",
        "<!-- generated by tools/oracle/versions.py (make oracle-versions); do not edit -->",
        "",
        "Issue #37. The same corpora are run through every tshark version and through oxishark. "
        "The question is not only how often we differ but where: a cell on which all versions "
        "agree and we differ is most likely our bug; a cell on which the versions disagree "
        "among themselves is disputed, and chasing it is pointless.",
        "",
        *([meta["compatibility"], ""] if "compatibility" in meta else []),
        "## Versions",
        "",
        "| version | source | build |",
        "|---|---|---|",
        *[f"| {n} | {SOURCES.get(n, '')} | {info[n]} |" for n in info],
        "",
        "How they are obtained: `tools/oracle/fetch_tshark.py` downloads .deb files into "
        "`target/tshark-versions/` (nothing is installed: `dpkg-deb -x`, run with "
        "`LD_LIBRARY_PATH`), checks each against the SHA-256 of the repository index (SHA-1 on "
        "snapshot.debian.org). Index signatures are not verified (no keyring). The Wireshark PPA "
        "deletes superseded builds, so only its newest version (4.6.10) is there; the other "
        "branches come from Debian. Every capture goes to tshark through stdin.",
        "",
        "## Method",
        "",
        "- Table cells: `(file, frame, field)` for every field oxishark supports (`fields.py`), "
        "values normalised as in `run_all.py compare`; cells where everyone is empty are "
        "dropped. A field a version does not know is left out for that version.",
        "- Flag cases: every case of `flags.py` (including the 4.2.2-specific ones), exact "
        "stdout and exit status; for invalid-argument cases only 'failed with empty stdout'.",
        "- oxishark runs once per version with `OXISHARK_COMPAT=<that version>` (it imitates the "
        "release it is compared with), so each version is measured against its own imitation.",
        "- Classes: `all-agree`, `we-differ` (all versions agree, we differ: likely our bug), "
        "`disputed-we-match` (versions disagree, we equal one of them), `disputed-we-differ`.",
        f"- Corpora: {', '.join(meta['corpora'])}; {meta['files']} files.",
        "",
        "## Table cells",
        "",
        classes_md(cells["classes"], {k: v["classes"] for k, v in cells["per_corpus"].items()}),
        "",
        "Pairwise disagreement, % of cells where either side is non-empty (version-to-version "
        "is the natural noise; the oxishark row is our distance):",
        "",
        matrix_md(cell_pairs, names),
        "",
        noise_line(cell_pairs, names),
        "",
    ]
    if cells["unsupported"]:
        out += ["Fields a version does not know: " + json.dumps(cells["unsupported"]), ""]
    out += ["### Where all versions agree and we differ (likely our bugs)", ""]
    bad = sorted(
        ((f, c["we-differ"]) for f, c in cells["by_field"].items() if c.get("we-differ")),
        key=lambda x: -x[1],
    )
    if bad:
        out += ["| field | cells |", "|---|---|", *[f"| `{f}` | {n} |" for f, n in bad], ""]
        out += example_md(cell_ex.get("we-differ", []), 3)
    else:
        out += ["None.", ""]
    out += ["### Disputed fields (the versions disagree among themselves)", ""]
    dis = sorted(
        (
            (
                f,
                c.get("disputed-we-match", 0) + c.get("disputed-we-differ", 0),
                c.get("disputed-we-match", 0),
            )
            for f, c in cells["by_field"].items()
            if c.get("disputed-we-match") or c.get("disputed-we-differ")
        ),
        key=lambda x: -x[1],
    )
    if dis:
        out += ["| field | disputed cells | we match some version |", "|---|---|---|"]
        out += [f"| `{f}` | {n} | {m} |" for f, n, m in dis] + [""]
        out += example_md(cell_ex.get("disputed-we-match", []), 2)
    else:
        out += ["None.", ""]
    out += [
        "## Flags",
        "",
        f"{fl['cases']} (file, case) runs per participant.",
        "",
        classes_md(fl["classes"], fl["per_corpus"]),
        "",
        "Pairwise disagreement, % of runs:",
        "",
        matrix_md(fl_pairs, names),
        "",
        noise_line(fl_pairs, names),
        "",
    ]
    for cls, title in (
        ("we-differ", "Flag cases where all versions agree and we differ"),
        ("disputed-we-differ", "Flag cases where the versions disagree and we match none"),
    ):
        out += [f"### {title}", ""]
        out += flag_examples_md(fl_ex[cls]) if fl_ex.get(cls) else ["None.", ""]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "--dir", default=os.getenv("TSHARK_VERSIONS_DIR", f"{ROOT}/target/tshark-versions")
    )
    ap.add_argument("--json", default=f"{ROOT}/target/oracle/versions.json")
    ap.add_argument("--md", default=None, help="write the markdown report here (docs/...)")
    ap.add_argument("--corpus", nargs="*", default=CORPORA)
    ap.add_argument("--from-json", help="render --md from an earlier --json instead of running")
    ap.add_argument("--min-versions", type=int, default=3)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--metrics-only", action="store_true", help="refresh only the counts")
    mode.add_argument(
        "--check-metrics", action="store_true", help="check the counts with system tshark"
    )
    a = ap.parse_args()
    if a.check_metrics:
        metrics.check_live(Version(tshark_table.version(), "tshark"))
        return
    if a.metrics_only:
        metrics.refresh(discover(a.dir), a.corpus)
        return
    if a.from_json:
        d = json.loads(Path(a.from_json).read_text())
        names = [*d["versions"], "oxishark"]
        md = render(
            d["meta"],
            d["versions"],
            d["cells"],
            d["cell_examples"],
            Pairs.from_dict(names, d["cells"]["pairs"]),
            d["flags"],
            d["flag_examples"],
            Pairs.from_dict(names, d["flags"]["pairs"]),
        )
        if a.md:
            Path(a.md).write_text(md + "\n")
        print(md)
        return
    if not os.path.exists(OURS):
        sys.exit("no binary: cargo build --release")
    versions = discover(a.dir)
    if len(versions) < a.min_versions:
        sys.exit(
            f"only {len(versions)} tshark versions ({', '.join(versions)}): run fetch_tshark.py"
        )
    corpora = [c for c in a.corpus if os.path.isdir(f"{ROOT}/corpus/{c}")]
    print("versions:", ", ".join(versions), "; corpora:", ", ".join(corpora), file=sys.stderr)
    cells, cell_ex, cell_pairs = collect_cells(versions, corpora)
    print("cells done", file=sys.stderr)
    fl, fl_ex, fl_pairs = collect_flags(versions, corpora)
    info = tshark_info(versions)
    meta = {"corpora": corpora, "files": sum(v["files"] for v in cells["per_corpus"].values())}
    meta["compatibility"] = metrics.section(metrics.collect(versions, corpora))
    Path(a.json).parent.mkdir(parents=True, exist_ok=True)
    Path(a.json).write_text(
        json.dumps(
            {
                "versions": info,
                "meta": meta,
                "cells": cells,
                "flags": fl,
                "cell_examples": {k: v[:200] for k, v in cell_ex.items()},
                "flag_examples": {k: v[:200] for k, v in fl_ex.items()},
            },
            indent=1,
            ensure_ascii=False,
            default=str,
        )
    )
    md = render(meta, info, cells, cell_ex, cell_pairs, fl, fl_ex, fl_pairs)
    if a.md:
        Path(a.md).write_text(md + "\n")
    print(md)


if __name__ == "__main__":
    main()
