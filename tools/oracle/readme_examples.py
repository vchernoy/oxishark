"""Run the README quick-start queries: tshark and oxishark must both print the published rows."""

import os
import re
import shlex
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
RAW = "https://raw.githubusercontent.com/vchernoy/oxishark/main/"
SECTION = re.compile(r"^## First result in under a minute\n(.*?)^## ", re.M | re.S)
BLOCK = re.compile(r"^```(\w+)\n(.*?)^```$", re.M | re.S)


def examples(section):
    """Yield (query, downloads, expected rows); a `text` block belongs to the queries above it."""
    downloads, queries = {}, []
    for language, body in BLOCK.findall(section):
        if language == "text":
            for query in queries:
                yield query, downloads, body
            queries = []
            continue
        for line in body.splitlines():
            words = shlex.split(line)
            if not words:
                continue
            if words[0] == "oxishark":
                queries.append(words[1:])
            elif words[-1].startswith(RAW):
                path = ROOT / words[-1].removeprefix(RAW)
                downloads[path.name] = path


def main():
    section = SECTION.search((ROOT / "README.md").read_text())
    if not section:
        raise SystemExit("README.md: quick-start section not found")
    env = dict(tshark_table.our_env(), TZ="UTC")
    count = 0
    for query, downloads, expected in examples(section[1]):
        # On standard input, because a packaged tshark may be denied files under the checkout.
        capture = next(downloads[word] for word in query if word in downloads)
        args = ["-" if word == capture.name else word for word in query]
        for tool in ("tshark", CLI):
            with capture.open("rb") as stdin:
                rows = subprocess.check_output([tool, *args], stdin=stdin, env=env, text=True)
            if rows != expected:
                raise SystemExit(f"README: {tool} {shlex.join(query)}\n{rows}expected:\n{expected}")
        count += 1
    # Linux/macOS and Windows variants of the DNS query, and the split HTTP request.
    if count != 3:
        raise SystemExit(f"README: expected 3 quick-start queries, found {count}")
    print(f"README quick start: {count} queries on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    main()
