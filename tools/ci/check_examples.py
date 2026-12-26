#!/usr/bin/env python3
"""Checks that the Web sample inventory agrees everywhere it is listed (#966).

The files in web/examples/*.pcap are the manifest. The same set must appear in:

- the `data-example` buttons of web/index.html (one per file);
- the imports and the `samples` map of web/app.js;
- the build check in tools/wasm/build.sh and the case list of tools/wasm/browser.mjs;
- the names in the usage text of tools/corpus/gen_examples.py;
- docs/wasm.md: the layout line, the table of examples (one row per file) and the
  regeneration list, and the number of buttons spelled out in words.
- web/exercises.json: a subset of these IDs; exercise titles match buttons and
  frame expectations fit the documented capture sizes.

Usage: python3 tools/ci/check_examples.py   (exit status 1 and one line per disagreement)
"""

import json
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


def exercise_catalog_problems(want, html, wasm, catalog):
    """Check exercise IDs, labels and frame bounds against the built-in inventory."""
    if not isinstance(catalog, dict):
        return ["web/exercises.json: expected an object keyed by built-in example IDs"]

    problems = []
    required = {"nxdomain", "retransmission", "reassembly"}
    for name in sorted(required - catalog.keys()):
        problems.append(f"web/exercises.json: missing {name}")
    for name, exercise in catalog.items():
        prefix = f"web/exercises.json {name}: "
        if name not in want or not re.fullmatch(r"[a-z]+", name):
            problems.append(prefix + "unknown built-in example")
            continue
        if not isinstance(exercise, dict) or set(exercise) != {
            "title",
            "question",
            "hint",
            "explanation",
            "selections",
        }:
            problems.append(prefix + "invalid exercise shape")
            continue
        title = re.search(
            rf'data-example="{re.escape(name)}\.pcap"[^>]*>((?:(?!</button>).)*)</button>',
            html,
            re.S,
        )
        label = re.search(r"<strong>([^<]+)</strong>", title.group(1)) if title else None
        if not label or exercise["title"] != label.group(1):
            problems.append(prefix + "title differs from the example button")
        for field in ("title", "question", "hint", "explanation"):
            if not isinstance(exercise[field], str) or not exercise[field].strip():
                problems.append(prefix + f"missing {field}")
        row = re.search(rf"^\| `{re.escape(name)}\.pcap` \|[^|]*, (\d+) frames \|", wasm, re.M)
        if row is None:
            problems.append(prefix + "missing documented frame count")
            continue
        count = int(row.group(1))
        selections = exercise["selections"]
        if not isinstance(selections, list) or not selections:
            problems.append(prefix + "missing selections")
            continue
        filters = set()
        for selection in selections:
            if not isinstance(selection, dict) or set(selection) != {"label", "filter", "frames"}:
                problems.append(prefix + "invalid selection shape")
                continue
            label, expression, frames = (selection[k] for k in ("label", "filter", "frames"))
            if not isinstance(label, str) or not label.strip():
                problems.append(prefix + "missing selection label")
            if not isinstance(expression, str) or not expression.strip() or expression in filters:
                problems.append(prefix + "empty or duplicate filter")
            else:
                filters.add(expression)
            if (
                not isinstance(frames, list)
                or not frames
                or any(
                    not isinstance(frame, int) or isinstance(frame, bool) or not 1 <= frame <= count
                    for frame in frames
                )
                or frames != sorted(set(frames))
            ):
                problems.append(prefix + "invalid answer frames")
    return problems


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
    try:
        catalog = json.loads(read("web/exercises.json"))
        problems.extend(exercise_catalog_problems(want, html, wasm, catalog))
    except (ValueError, OSError) as exc:
        problems.append(f"web/exercises.json: {exc}")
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
