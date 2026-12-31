"""The page of matrix.py: turns its counts into docs/compatibility.md.

The counts are measured. The list of known differences and the scope notes are written by hand;
every difference names its issue.
"""

from collections import Counter

from fetch_tshark import DEFAULT_VERSIONS

REPO = "https://github.com/vchernoy/oxishark"
EXCEPTIONS = ("_ws.short", "_ws.malformed")
LOSSY = "HTTP with pipelining, loss, reordering, repeats, tiny segments"
# The fields that reassembly fills; the other columns of a frame would only dilute the share.
MESSAGE = ("http", "dns", "tls", "tcp.segment, tcp.reassembled")

# (what differs, issues)
# Where the releases of the present snapshot come from, if not from fetch_tshark.py.
ORIGIN = "Here 4.2.2, 4.4.7 and 4.6.4 are the Ubuntu packages of 24.04, 25.10 and 26.04."

KNOWN = [
    (
        "**Filters by protocol name.** Field values agree far better than the names `http`, `tls`, "
        "`_ws.malformed` and `_ws.short` do, so filter on a field where you can, for example "
        "`tls.record.content_type`. `http`: a few cut segments, and segments quoted in an ICMP "
        "error",
        [264],
    ),
    (
        "`tls`: an SSL 2 header at the start of a conversation, and rare cases after repeated or "
        "late segments",
        [796, 836],
    ),
    ("`_ws.malformed` and `_ws.short`: which damaged or cut-short packets are marked", [726]),
    ("HTTP messages with lost, repeated or reordered segments", [720]),
    ("tshark 4.6 reads HTTP in some retransmitted segments with damaged TCP headers", [728]),
    (
        "IPv4 fragments: a first fragment quoted in an ICMP error, a ping reply in fragments, TCP "
        "inside fragments. An extra quoted packet also shifts later `tcp.stream` and `udp.stream` "
        "numbers of the capture",
        [693, 775, 691],
    ),
    ("Two 802.1ad tags in one frame", [792]),
    ("tshark 4.2 prints BEL and a few other control characters as they are", [686]),
    ("The reserved DHCP flags are printed as `0`, not `0x0000`", [793]),
    (
        "Ethernet padding and trailers that tshark gives to another protocol, since 4.4 mostly to "
        "PRP",
        [682, 794],
    ),
]

# What the page does not say anything about, next to the measured gaps.
OUT_OF_SCOPE = [
    "**Other output.** Text, PDML, hex dumps, `-z` statistics, saved captures, `-2`, name "
    "resolution and Decode As are compared by `make oracle`, not here.",
    "**Other systems.** Everything here ran on Linux. The macOS and Windows programs are only "
    "checked on the small DNS samples ([dns-compatibility.md](dns-compatibility.md)).",
    f"**Encrypted content.** Decryption is not supported ([#49]({REPO}/issues/49)).",
]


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


def message_cells(x):
    groups = by_group(x["cells"], x["wrong"], group)
    chosen = [groups[g] for g in MESSAGE if g in groups]
    return sum(w for w, _ in chosen), sum(c for _, c in chosen)


def issues(numbers):
    return ", ".join(f"[#{n}]({REPO}/issues/{n})" for n in numbers)


def summary(releases):
    def row(title, get):
        return [title, *(ratio(*get(r)) for r in releases.values())]

    def protocols(r, exceptions):
        p = r["protocols"]
        # Every packet is a `frame`, which would only dilute the share.
        chosen = [n for n in p["either"] if (n in EXCEPTIONS) == exceptions and n != "frame"]
        return sum(p["wrong"].get(n, 0) for n in chosen), sum(p["either"][n] for n in chosen)

    def cells(x):
        return sum(x["wrong"].values()), sum(x["cells"].values())

    def messages(titles):
        return lambda r: merged(message_cells(r["reassembly"][t]) for t in titles)

    def merged(parts):
        parts = list(parts)
        return sum(p[0] for p in parts), sum(p[1] for p in parts)

    def expressions(r):
        return merged((f["of"] - f["ok"], f["of"]) for f in r["filters"].values())

    rows = [
        row("Parsing: frames of each protocol", lambda r: protocols(r, False)),
        row("Parsing: frames marked malformed or cut short", lambda r: protocols(r, True)),
        row("Filters: expressions that select the same frames", expressions),
    ]
    for title in next(iter(releases.values()))["fields"]:
        rows.append(row(f"Fields: {title}", lambda r, t=title: cells(r["fields"][t])))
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
    scenarios = list(next(iter(releases.values()))["reassembly"])
    rows += [
        row(
            "Reassembly: all scenarios without loss", messages([t for t in scenarios if t != LOSSY])
        ),
        row("Reassembly: pipelining, loss, reordering", messages([LOSSY])),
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
            cell = differing(p["wrong"].get(name, 0), either)
            row.append(cell + " (refused)" if p["refused"].get(name) else cell)
        if any(r["protocols"]["either"].get(name) for r in releases.values()):
            rows.append(row)
    return table(["Protocol", *releases], rows)


def warning_values(counts):
    return [f"{counts.get(k, 0):,}" for k in ("both", "missed", "extra")]


def warning_section(releases):
    """Older --from-json inputs only have the symmetric difference."""
    if not any("warnings" in r["protocols"] for r in releases.values()):
        return ""
    rows, notes = [], []
    for version, release in releases.items():
        p = release["protocols"]
        if "warnings" not in p:
            notes.append(f"{version}: no breakdown in this snapshot.")
            continue
        for name in EXCEPTIONS:
            if name not in p["warnings"]:
                reason = "refused" if p["refused"].get(name) else "not measured"
                notes.append(f"{version}: `{name}` {reason}.")
                continue
            layers = p["warnings"][name]
            if not layers:
                notes.append(f"{version}: `{name}` had no examples.")
                continue
            total = Counter()
            for counts in layers.values():
                total.update(counts)
            rows.append([version, f"`{name}`", "All", *warning_values(total)])
            for layer, counts in sorted(layers.items()):
                if counts.get("missed") or counts.get("extra"):
                    rows.append([version, f"`{name}`", f"`{layer}`", *warning_values(counts)])

    text = """### Malformed and short frames

The table shows totals and groups with differences. **Both** counts frames marked by both programs,
**Missed** by tshark alone and **Extra** by oxishark alone. Count each filter separately.
The group is the last protocol in tshark's `frame.protocols` after ignoring `_ws.*`,
`frame`, `data`, `ethertype` and `raw`. This context alone cannot establish the cause.
"""
    if rows:
        header = ["tshark", "Filter", "Last protocol", "Both", "Missed", "Extra"]
        text += "\n" + table(header, rows) + "\n"
    if notes:
        text += "\n" + "\n".join(f"- {note}" for note in notes) + "\n"
    return text + "\n"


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
            row.append(ratio(*message_cells(r["reassembly"][title])))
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
    sizes = Counter(group(n) for n in silent)
    per_protocol = ", ".join(f"`{n}` {c}" for n, c in sorted(sizes.items()))
    out = [
        f"**Fields without an example.** tshark never printed {len(silent)} of the fields, so this "
        f"page says nothing about them: {per_protocol}. [All names](#fields-without-an-example).",
        "**Protocols without an example** (no frame matches the name as a filter in tshark "
        f"either): {names(quiet)}. `make oracle` compares most of these and the DHCP options on "
        "packets built in memory; the certificate protocols have their fields in the table above.",
        f"**Listed, but not accepted as a filter:** {names(refused)} ({issues([797])}).",
        "**Not decoded.** tshark also found these in the same captures, oxishark does not know "
        f"them: {names(others)}.",
        *OUT_OF_SCOPE,
    ]
    absent = [v for v in DEFAULT_VERSIONS if v not in releases]
    if absent:
        out.append(
            f"**Other releases.** tshark {', '.join(sorted(absent))} are not in this snapshot. The "
            "[tshark versions workflow](../.github/workflows/tshark-versions.yml) measures them "
            "and shows the page with them in its summary."
        )
    for v, r in releases.items():
        if r["unregistered"]:
            out.append(f"tshark {v} does not have {names(r['unregistered'])}; left out there.")
        out += [f"tshark {v}, capture not compared: {f}" for f in r["failures"]]
    return "\n".join(f"- {line}" for line in out)


def coverage_notice(releases):
    """Do not present successful subsets as a complete matrix."""
    failed = [
        f"tshark {version}: {len(result['failures'])}"
        for version, result in releases.items()
        if result["failures"]
    ]
    if not failed:
        return ""
    return (
        "**Partial measurement.** Failed capture/check attempts ("
        + "; ".join(failed)
        + ") are excluded from the comparison denominators below. "
        "See [Not tested here](#not-tested-here) for the failures. "
        "These results do not establish agreement on the entire intended corpus.\n\n"
    )


def render(data):
    releases = data["releases"]
    revision, inputs = data["revision"], data["inputs"]
    count, unused = len(data["registry"]), len(data["unfiltered"])
    first = next(iter(releases.values()))
    default = first["fields"]["Default preferences"]
    json_table, json_text = json_section(releases)
    known = "\n".join(f"- {text} ({issues(numbers)})." for text, numbers in KNOWN)
    notice = coverage_notice(releases)
    identity = ""
    if "paths_sha256" in inputs:
        identity += f"\nSHA-256 of the canonical path-to-hash map: `{inputs['paths_sha256']}`.\n"
    if "manifest_sha256" in inputs:
        identity += f"Prepared corpus manifest SHA-256: `{inputs['manifest_sha256']}`.\n"
    return f"""# Compatibility matrix

How closely oxishark follows tshark, measured on {data["date"]} at
[{revision[:7]}]({REPO}/commit/{revision})
with tshark {", ".join(releases)}.
Both programs get the same capture and the same arguments, and their output is compared. oxishark
imitates each release in turn (`OXISHARK_COMPAT=<version>`).

The {inputs["files"]} captures are made for this project: tidy conversations, and seeded random and
damaged packets. So a share below tells how much of a hard test agrees, not how much of your
traffic. Results on other people's captures are in [blind-checks.md](blind-checks.md).

## At a glance

{notice}Each cell is the share that agrees, then how many differ out of how many compared. No known
difference is left out.

{summary(releases)}

- **Each packet on its own** is without TCP analysis, TCP reassembly and IP defragmentation.
- **TCP analysis and reassembly** adds these two, still without IP defragmentation.
- **Default preferences** is what a plain command does in both programs.

## Parsing

In how many frames the two programs disagree about a protocol, out of the frames where either
finds it (`-Y <protocol>`, default preferences, {first["protocols"]["frames"]:,} frames).
"Refused" means that oxishark does not accept the name as a filter; all its frames count as
differing.

{protocol_table(data)}

{warning_section(releases)}## Filters

{data["filter_expressions"]} fixed display filters on three sets of captures. Some are invalid on
purpose, and both programs must refuse those. The filters name {count - unused} of the {count}
fields; the other {unused} are not tried in a filter here. TCP reassembly and IP defragmentation are
off, and of the generated captures five are used, each with all expressions. The synthetic captures
and two of the generated ones get {data["computed_expressions"]} more, which compute something:
slices, `len()`, `count()`, masks and the like.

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

HTTP, DNS and TLS messages that span TCP segments, default preferences. Each cell counts the
fields that reassembly fills: `http.*`, `dns.*`, `tls.*`, `tcp.segment*` and `tcp.reassembled.*`.

{reassembly_table(releases)}

oxishark keeps a limited amount of TCP history. [tcp-history.md](tcp-history.md) shows how to see
that a capture did not fit, and which fields that affects.

## Known differences

The causes found so far:

{known}

The fields behind these counts are [at the end](#differing-values-by-field) of the page.

## Not tested here

{gaps(data)}

## Repeat the measurement

```sh
make corpus           # the seeded captures
make oracle-matrix    # the installed tshark and four downloaded ones; rewrites this page
```

`fetch_tshark.py` downloads {", ".join(sorted(DEFAULT_VERSIONS))}. Any other
release is measured too when it is unpacked as `target/tshark-versions/<version>/root`. {ORIGIN}
The page is written by `tools/oracle/matrix_page.py`, so edit the text there. It is a snapshot,
refreshed for a release and not on every change. What CI checks on every
change is in [testing.md](testing.md); older counts per field are in
[tshark-versions.md](tshark-versions.md). SHA-256 of the captures, in order:
`{inputs["sha256"]}`.
{identity}
## Differing values by field

{difference_table(releases)}

## Fields without an example

{names(untested(data)[0])}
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
