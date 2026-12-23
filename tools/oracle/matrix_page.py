"""The page of matrix.py: turns its counts into docs/compatibility.md.

The counts are measured. The list of known differences and the scope notes are written by hand;
every difference names its issue.
"""

from collections import Counter

REPO = "https://github.com/vchernoy/oxishark"
EXCEPTIONS = ("_ws.short", "_ws.malformed")

# (what differs, issues)
KNOWN = []

# What the page does not say anything about, next to the measured gaps.
OUT_OF_SCOPE = []


def group(name):
    """The row of the per-protocol tables that a field belongs to."""
    if name.startswith("tcp.analysis."):
        return "tcp.analysis"
    if name.startswith(("tcp.segment", "tcp.reassembled")):
        return "tcp.segment, tcp.reassembled"
    return name.split(".")[0]


def share(wrong, of):
    """The share that agrees, never rounded up to 100%."""
    if not of:
        return "no example"
    pct = 100 * (of - wrong) / of
    text = f"{pct:.2f}%"
    if wrong and text == "100.00%":
        text = ">99.99%"
    return "100%" if not wrong else text


def ratio(wrong, of):
    return f"{share(wrong, of)} ({wrong:,} of {of:,})" if of else "no example"


def differing(wrong, of):
    return f"{wrong:,} / {of:,}" if of else "no example"


def table(header, rows, right=True):
    lines = [f"| {' | '.join(header)} |"]
    lines.append("|---|" + ("---:|" if right else "---|") * (len(header) - 1))
    return "\n".join(lines + [f"| {' | '.join(map(str, row))} |" for row in rows])


def names(items):
    return ", ".join(f"`{n}`" for n in items) or "none"


def by_group(cells, wrong, of):
    """Counts per field name added up per protocol."""
    out = {}
    for name, count in cells.items():
        entry = out.setdefault(of(name), [0, 0])
        entry[0] += wrong.get(name, 0)
        entry[1] += count
    return out


def issues(numbers):
    return ", ".join(f"[#{n}]({REPO}/issues/{n})" for n in numbers)


def summary(releases):
    def row(title, get):
        return [title, *(ratio(*get(r)) for r in releases.values())]

    def protocols(r, exceptions):
        p = r["protocols"]
        chosen = [n for n in p["either"] if (n in EXCEPTIONS) == exceptions]
        chosen = [n for n in chosen if n not in p["refused"]]
        return sum(p["wrong"].get(n, 0) for n in chosen), sum(p["either"][n] for n in chosen)

    def cells(x):
        return sum(x["wrong"].values()), sum(x["cells"].values())

    def merged(parts):
        parts = list(parts)
        return sum(p[0] for p in parts), sum(p[1] for p in parts)

    def expressions(r):
        return merged((f["of"] - f["ok"], f["of"]) for f in r["filters"].values())

    lossy = "HTTP with pipelining, loss, reordering, repeats, tiny segments"
    rows = [
        row("Parsing: frames of each protocol", lambda r: protocols(r, False)),
        row("Parsing: frames marked malformed or cut short", lambda r: protocols(r, True)),
        row("Filters: expressions that select the same frames", expressions),
    ]
    for title in next(iter(releases.values()))["fields"]:
        rows.append(row(f"Fields: {title.lower()}", lambda r, t=title: cells(r["fields"][t])))
    for fmt, title in (("json", "JSON"), ("ek", "EK (Elasticsearch JSON)")):
        rows.append(
            row(
                f"{title}: equal packets",
                lambda r, f=fmt: (
                    r["json"][f]["packets"] - r["json"][f]["same"],
                    r["json"][f]["packets"],
                ),
            )
        )
    rows += [
        row(
            "Reassembly: all scenarios without loss",
            lambda r: merged(cells(x) for t, x in r["reassembly"].items() if t != lossy),
        ),
        row("Reassembly: pipelining, loss, reordering", lambda r: cells(r["reassembly"][lossy])),
    ]
    return table(["", *releases], rows)


def protocol_table(data):
    releases = data["releases"]
    rows = []
    for name in data["protocols"]:
        row = [f"`{name}`"]
        for r in releases.values():
            p = r["protocols"]
            either = p["either"].get(name, 0)
            refused = p["refused"].get(name)
            row.append("not a filter" if refused else differing(p["wrong"].get(name, 0), either))
        if any(r["protocols"]["either"].get(name) for r in releases.values()):
            rows.append(row)
    return table(["Protocol", *releases], rows)


def group_table(title, releases, get):
    groups = {}
    for v, r in releases.items():
        for name, (wrong, of) in get(r).items():
            groups.setdefault(name, {})[v] = differing(wrong, of)
    rows = [[f"`{n}`", *(g.get(v, "no example") for v in releases)] for n, g in groups.items()]
    return table([title, *releases], sorted(rows))


def reassembly_table(releases):
    rows = []
    for title, x in next(iter(releases.values()))["reassembly"].items():
        row = [title, f"{x['rows']:,}"]
        for r in releases.values():
            y = r["reassembly"][title]
            row.append(ratio(sum(y["wrong"].values()), sum(y["cells"].values())))
        rows.append(row)
    return table(["Scenario", "Frames", *releases], rows)


def difference_table(releases, limit=8):
    rows = []
    for v, r in releases.items():
        for title, x in [*r["fields"].items(), *r["reassembly"].items()]:
            top = Counter(x["wrong"]).most_common()
            if top:
                shown = ", ".join(f"`{n}` {c:,}" for n, c in top[:limit])
                more = f" and {len(top) - limit} more fields" if len(top) > limit else ""
                rows.append([v, title, shown + more])
    return table(["tshark", "Check", "Differing cells by field"], rows, right=False)


def untested(data):
    releases = data["releases"]
    seen = set()
    for r in releases.values():
        for x in [*r["fields"].values(), *r["reassembly"].values()]:
            seen |= {n for n, c in x["seen"].items() if c}
    silent = [n for n in data["registry"] if n not in seen]
    quiet = [
        n
        for n in data["protocols"]
        if not any(r["protocols"]["seen"].get(n) for r in releases.values())
    ]
    others = Counter()
    for r in releases.values():
        for n, c in r["protocols"]["others"].items():
            others[n] = max(others[n], c)
    # Not protocols of a packet: how the link type was found, bytes nobody claims, text bodies.
    for n in ("", "ethertype", "data", "raw", "data-text-lines", "wlan_radio"):
        others.pop(n, None)
    return silent, quiet, others


def field_section(releases):
    def counts(r):
        x = r["fields"]["Default preferences"]
        return by_group(x["cells"], x["wrong"], group)

    return group_table("Protocol", releases, counts)


def json_section(releases):
    def counts(r):
        x = r["json"]["json"]
        return {n: [x["wrong"].get(n, 0), c] for n, c in x["present"].items()}

    same = [
        f"{r['json']['json']['exact']} of {r['json']['json']['files']} ({v})"
        for v, r in releases.items()
    ]
    text = f"Files whose whole JSON output is the same byte for byte: {', '.join(same)}."
    return group_table("Protocol", releases, counts), text


def gaps(data):
    """The list of what was not tried."""
    releases = data["releases"]
    silent, quiet, others = untested(data)
    refused = sorted({n for r in releases.values() for n in r["protocols"]["refused"]})
    others = [n for n, _ in sorted(others.items(), key=lambda x: (-x[1], x[0]))]
    out = [
        f"**Fields without an example.** tshark never printed these {len(silent)} fields, so this "
        f"page says nothing about them: {names(silent)}.",
        f"**Protocols without an example:** {names(quiet)}. `make oracle` compares them on "
        "packets built in memory.",
        f"**Listed, but not accepted as a filter:** {names(refused)} ({issues([797])}).",
        "**Not decoded.** tshark also found these in the same captures, oxishark does not know "
        f"them: {names(others)}.",
        *OUT_OF_SCOPE,
    ]
    for v, r in releases.items():
        if r["unregistered"]:
            out.append(f"tshark {v} does not have {names(r['unregistered'])}; left out there.")
        out += [f"tshark {v}, capture not compared: {f}" for f in r["failures"]]
    return "\n".join(f"- {line}" for line in out)


def render(data):
    releases = data["releases"]
    revision, inputs = data["revision"], data["inputs"]
    count, unused = len(data["registry"]), len(data["unfiltered"])
    first = next(iter(releases.values()))
    default = first["fields"]["Default preferences"]
    json_table, json_text = json_section(releases)
    known = "\n".join(f"- {text} ({issues(numbers)})" for text, numbers in KNOWN)
    return f"""# Compatibility matrix

<!-- generated by tools/oracle/matrix.py (make oracle-matrix); edit tools/oracle/matrix_page.py -->

How closely oxishark follows tshark, measured on {data["date"]} at
[{revision[:7]}]({REPO}/commit/{revision})
with tshark {", ".join(releases)}. Both programs get the same
capture and the same arguments, and their output is compared. oxishark imitates each release in
turn (`OXISHARK_COMPAT=<version>`).

The {inputs["files"]} captures are made for this project: tidy conversations, and seeded random and
damaged packets. So a share below tells how much of a hard test agrees, not how much of your
traffic. Results on other people's captures are in [blind-checks.md](blind-checks.md).

## At a glance

Each cell is the share that agrees, then how many differ out of how many compared. No known
difference is left out.

{summary(releases)}

- **Each packet on its own** is without TCP analysis, TCP reassembly and IP defragmentation.
- **TCP analysis and reassembly** adds these two, still without IP defragmentation.
- **Default preferences** is what a plain command does in both programs.

## Parsing

In how many frames the two programs disagree about a protocol, out of the frames where either
finds it (`-Y <protocol>`, default preferences, {first["protocols"]["frames"]:,} frames).

{protocol_table(data)}

## Filters

{data["filter_expressions"]} fixed display filters on three sets of captures. Some are invalid on
purpose, and both programs must refuse those. The filters name {count - unused} of the {count}
fields; the other {unused} are not tried in a filter here.

{filter_table(releases)}

## Fields

`-T fields` with all {count} fields of oxishark, default preferences, {default["files"]} captures,
{default["rows"]:,} frames. Each cell: differing values out of the values printed by either program.

{field_section(releases)}

## JSON

`-T json` with the same fields. Each cell: packets where a value of the protocol differs, out of
the packets that have one. The first table has the totals for `-T ek` too.

{json_table}

{json_text}
JSON without `-e`, the full packet tree, is not supported yet.

## Reassembly

HTTP, DNS and TLS messages that span TCP segments, default preferences. Each cell counts all
fields of all frames of the scenario.

{reassembly_table(releases)}

oxishark keeps a limited amount of TCP history. [tcp-history.md](tcp-history.md) shows how to see
that a capture did not fit, and which fields that affects.

## Known differences

{known}

<details>
<summary>Differing values by field</summary>

{difference_table(releases)}

</details>

## Not tested here

{gaps(data)}

## Repeat the measurement

```sh
make corpus           # the seeded captures
make oracle-matrix    # downloads the tshark releases into target/ and rewrites this page
```

The [tshark versions workflow](../.github/workflows/tshark-versions.yml) does the same on GitHub.
The page is a snapshot, refreshed for a release and not on every change. What CI checks on every
change is in [testing.md](testing.md); older counts per field are in
[tshark-versions.md](tshark-versions.md). SHA-256 of the captures, in order:
`{inputs["sha256"]}`.
"""


def filter_table(releases):
    rows = []
    for corpus in next(iter(releases.values()))["filters"]:
        row = [corpus]
        for r in releases.values():
            f = r["filters"][corpus]
            row.append(f"{f['ok']:,} of {f['of']:,}, {f['hits']:,} with matches")
        rows.append(row)
    return table(["Captures", *releases], rows)
