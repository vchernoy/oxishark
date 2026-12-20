"""Independent denominators for the raw stage-0 CLI output (issue #76)."""

import hashlib
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from itertools import zip_longest
from pathlib import Path

from fields import KEY, PROTOCOLS, TSHARK_OPTS_STAGE0

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs/tshark-versions.md"
START = "## Compatibility counts"
END = "<!-- end compatibility counts -->"
FIELDS = [KEY, *(name for group in PROTOCOLS.values() for name in group)]


def tracked():
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "corpus/*/*.pcap", "corpus/*/*.pcapng"], cwd=ROOT
    )
    return [ROOT / p for p in paths.decode().split("\0") if p]


def digest(body):
    h = hashlib.sha256(body.encode())
    for p in [Path(__file__), ROOT / "tools/oracle/fields.py", *tracked()]:
        h.update(p.relative_to(ROOT).as_posix().encode() + b"\0")
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def counts(left, right, width):
    """Count exact rows and non-empty cells, including missing or extra rows."""
    same = rows = equal = cells = 0
    for a, b in zip_longest(left.splitlines(keepends=True), right.splitlines(keepends=True)):
        same += a == b
        rows += 1
        pair = [
            line.removesuffix(b"\n").split(b"\t") if line is not None else [b""] * width
            for line in (a, b)
        ]
        if any(len(row) != width for row in pair):
            raise ValueError("unexpected -T fields row width")
        for x, y in zip(*pair, strict=True):
            if x or y:
                cells += 1
                equal += x == y
    return equal, cells, same, rows


def ratio(a, b):
    if not b:
        return "0/0 (n/a)"
    pct = f"{100 * a / b:.2f}%"
    if a < b and pct == "100.00%":
        pct = ">99.99%"
    return f"{a}/{b} ({pct})"


def measure(version, groups):
    registry = subprocess.check_output([version.exe, "-G", "fields"], env=version.env)
    known = {line.split(b"\t")[2] for line in registry.splitlines() if line.startswith(b"F\t")}
    names = [n for n in FIELDS if n.encode() in known]
    args = ["-n", *TSHARK_OPTS_STAGE0, "-T", "fields", *[x for n in names for x in ("-e", n)]]
    ours = [ROOT / "target/release/oxishark", "-r", "-", *args]
    out = []
    for corpus, files in groups.items():
        seen = set()
        totals = [0] * 4
        for file in files:
            data = file.read_bytes()
            # PDML also contains synthetic geninfo keys and unnamed display text.
            # Only registered, observed field names belong in the denominator.
            rc, xml, err = version.run(["-n", *TSHARK_OPTS_STAGE0, "-T", "pdml"], data)
            if rc:
                raise RuntimeError(f"{file}: {err[:300]!r}")
            seen.update(re.findall(rb'<field name="([^"]+)"', xml))
            del xml
            rc, ref, err = version.run(args, data)
            if rc:
                raise RuntimeError(f"{file}: {err[:300]!r}")
            got = subprocess.check_output(
                ours, input=data, env={**os.environ, "OXISHARK_COMPAT": version.name}
            )
            for i, value in enumerate(counts(ref, got, len(names))):
                totals[i] += value
        observed = seen & known
        coverage = ratio(len(observed.intersection(n.encode() for n in names)), len(observed))
        out.append(
            f"| {corpus} | {version.name} | {len(files)} | {coverage} |"
            f" {ratio(*totals[:2])} | {ratio(*totals[2:])} |"
        )
    return out


def collect(versions, corpora):
    files = tracked()
    groups = {}
    for c in corpora:
        group = [f for f in files if f.parent.name == c]
        if c == "generated":
            group = sorted((ROOT / "corpus/generated").glob("*.pcap*"))
        if group:
            groups[c] = group
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = pool.map(lambda v: measure(v, groups), versions.values())
        return [row for result in results for row in result]


def section(rows):
    links = ", ".join(
        f"[#{n}](https://github.com/vchernoy/oxishark/issues/{n})" for n in (44, 45, 64, 68)
    )
    body = f"""{START}

Stage 0, with reassembly and sequence analysis off. Each run uses the matching
`OXISHARK_COMPAT` profile and the same `-n -T fields -e …` selection on both sides.

- **Field coverage** counts distinct registered field names observed in tshark PDML
  that oxishark implements, divided by all observed registered names across the capture set.
- **Non-empty cells** counts byte-identical values among cells populated on either side.
- **Exact rows** counts byte-identical lines among all rows, including missing or extra rows.
  Both comparisons include `frame.number` and all shared fields from `tools/oracle/fields.py`.
  They preserve repeats, escaping and generated values, including response URIs.

| Corpus | tshark | Files | Field coverage | Non-empty cells | Exact rows |
|---|---|---:|---:|---:|---:|
{chr(10).join(rows)}

Known differences and version history (DNS records, names, HTTP URIs and escaping): {links}.
Synthetic and loopback use tracked captures only. Generated results use the local
seeded corpus when present. The historical version matrix below can cover a different
set of files. To refresh these counts, run `make oracle-metrics` with the desired
system tshark and downloaded binaries under `target/tshark-versions` or `TSHARK_VERSIONS_DIR`.
Run `make oracle-versions` for the full report. CI verifies the tracked captures and
report digest and reruns both tracked sets for the installed release when available.
"""
    return f"{body}\n<!-- inputs and results: {digest(body)} -->\n{END}"


def check_page():
    current = PAGE.read_text().partition(START)[2].partition(END)[0]
    saved = [line for line in current.splitlines() if line.startswith("| ")][1:]
    if not saved or section(saved) != START + current + END:
        raise SystemExit("Stale compatibility counts. Run make oracle-metrics.")
    return saved


def check_live(version):
    saved = check_page()
    for row in collect({version.name: version}, ["synthetic", "loopback"]):
        print(row)
        if any(r.split("|")[2].strip() == version.name for r in saved) and row not in saved:
            raise SystemExit("Compatibility counts changed. Run make oracle-metrics.")


def refresh(versions, corpora):
    if not versions:
        raise SystemExit("No tshark versions found")
    before, _, rest = PAGE.read_text().partition(START)
    after = rest.partition(END)[2]
    if not after:
        raise SystemExit("Missing report markers. Run make oracle-versions.")
    PAGE.write_text(before + section(collect(versions, corpora)) + after)


if __name__ == "__main__":
    check_page()
