#!/usr/bin/env python3
"""Checks that the Web sample inventory agrees everywhere it is listed (#966).

The files in web/examples/*.pcap are the manifest. The same set must appear in:

- the `data-example` buttons of web/index.html (one per file);
- the imports and the `samples` map of web/app.js;
- the build check in tools/wasm/build.sh and the case list of tools/wasm/browser.mjs;
- the names in the usage text of tools/corpus/gen_examples.py;
- docs/wasm.md: the layout line, the table of examples (one row per file) and the
  regeneration list, and the number of buttons spelled out in words.

Usage: python3 tools/ci/check_examples.py   (exit status 1 and one line per disagreement)
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORDS = dict(
    enumerate(
        [
            "zero",
            "one",
            "two",
            "three",
            "four",
            "five",
            "six",
            "seven",
            "eight",
            "nine",
            "ten",
            "eleven",
            "twelve",
            "thirteen",
            "fourteen",
            "fifteen",
            "sixteen",
            "seventeen",
            "eighteen",
            "nineteen",
            "twenty",
        ]
    )
)


def read(rel):
    return (ROOT / rel).read_text()


def inventory():
    """Name (without .pcap) of every example, from the files in git."""
    return {p.stem for p in (ROOT / "web/examples").glob("*.pcap")}


def sources():
    html = read("web/index.html")
    app = read("web/app.js")
    wasm = read("docs/wasm.md")
    readme = read("README.md")
    build = read("tools/wasm/build.sh")
    browser = read("tools/wasm/browser.mjs")
    gen = read("tools/corpus/gen_examples.py")
    out = {
        "web/index.html buttons": set(re.findall(r'data-example="([^"]+)\.pcap"', html)),
        "web/app.js imports": set(re.findall(r'from "\./examples/([^"]+)\.pcap"', app)),
        "web/app.js samples map": set(
            re.findall(r'"([a-z]+)\.pcap":', re.search(r"const samples = \{.*?\};", app).group(0))
        ),
        "tools/wasm/build.sh": set(re.search(r"for f in ([a-z ]+); do", build).group(1).split()),
        "tools/wasm/browser.mjs cases": set(
            re.findall(
                r'"([a-z]+)"',
                re.search(r"const cases = examples\s*\?\s*\[(.*?)\]", browser, re.S).group(1),
            )
        ),
        "tools/corpus/gen_examples.py usage": set(
            re.search(r"names: ([a-z \n]+)\n\"\"\"", gen).group(1).split()
        ),
        "docs/wasm.md layout": set(
            re.findall(
                r"(\w+)\.pcap",
                re.search(r"web/examples/ +\w+ built-in examples:(.*)", wasm).group(1),
            )
        ),
        "docs/wasm.md table": set(re.findall(r"^\| `(\w+)\.pcap` \|", wasm, re.M)),
        "docs/wasm.md regeneration list": set(
            re.findall(
                r"`(\w+)`", re.search(r"with one of the names (.*?) after", wasm, re.S).group(1)
            )
        ),
    }
    return out, html, wasm, readme


def main():
    want = inventory()
    got, html, wasm, readme = sources()
    problems = []
    for where, names in got.items():
        if names != want:
            if want - names:
                problems.append(f"{where}: missing {', '.join(sorted(want - names))}")
            if names - want:
                problems.append(f"{where}: unknown {', '.join(sorted(names - want))}")
    buttons = len(re.findall(r'data-example="', html))
    if buttons != len(want):
        problems.append(f"web/index.html has {buttons} buttons for {len(want)} files")
    word = WORDS.get(len(want), str(len(want)))
    for line in wasm.splitlines():
        for m in re.finditer(
            r"(?:^web/examples/ +|^The )(\w+) (?:built-in examples|buttons above the table)", line
        ):
            if m.group(1).lower() not in (word, str(len(want))):
                problems.append(f"docs/wasm.md says {m.group(1)!r} where the count is {len(want)}")
    for m in re.finditer(r"(\w+) examples for the buttons on the page", readme):
        if m.group(1).lower() not in (word, str(len(want))):
            problems.append(
                f"README.md says {m.group(1)!r} examples where the count is {len(want)}"
            )
    for m in re.finditer(r"clicks all (\w+) example buttons", wasm):
        if m.group(1) not in (word, str(len(want))):
            problems.append(f"docs/wasm.md says 'all {m.group(1)} example buttons'")
    for p in problems:
        print(p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
