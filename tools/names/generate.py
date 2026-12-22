#!/usr/bin/env python3
"""Regenerate the name resolution tables in crates/oxishark-core/src/names/ (#52, #705).

Sources (public registries only; never Wireshark's data files):

  IEEE Registration Authority public listings (MA-L, MA-M, MA-S and the older IAB):
    https://standards-oui.ieee.org/oui/oui.csv
    https://standards-oui.ieee.org/oui28/mam.csv
    https://standards-oui.ieee.org/oui36/oui36.csv
    https://standards-oui.ieee.org/iab/iab.csv
  IANA Service Name and Transport Protocol Port Number Registry:
    https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv

With no arguments the files are downloaded. `--ieee-dir DIR` reads the four IEEE CSV files
from DIR instead (for example /usr/share/ieee-data from the Debian/Ubuntu ieee-data package,
which ships the IEEE files unchanged). `--iana-csv FILE` reads the IANA CSV from FILE.
`--port-numbers-json FILE` reads the index.json of the npm package port-numbers (BSD-2-Clause,
compiled from the same IANA registry) when iana.org cannot be reached; it keeps the last name
of a port, so `--iana-order FILE` (index of the npm package service-names-port-numbers, a full
2015 copy of the registry rows) restores IANA's first name where the kept one is an alias.

Short vendor names are derived from the IEEE organization names by fixed rules (see `short`);
port names are the first service name IANA lists for a single port and transport (ranges are
skipped). Both tables are written as compact byte strings that the Rust code decodes on first use.

  python3 tools/names/generate.py [--ieee-dir DIR]
      [--iana-csv FILE | --port-numbers-json FILE [--iana-order FILE]]
"""

import argparse
import collections
import csv
import datetime
import hashlib
import io
import json
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "oxishark-core", "src", "names")
IEEE = {
    "oui.csv": "https://standards-oui.ieee.org/oui/oui.csv",
    "mam.csv": "https://standards-oui.ieee.org/oui28/mam.csv",
    "oui36.csv": "https://standards-oui.ieee.org/oui36/oui36.csv",
    "iab.csv": "https://standards-oui.ieee.org/iab/iab.csv",
}
IANA = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv"
TRANSPORTS = {"tcp": 1, "udp": 2, "sctp": 4, "dccp": 8}
# Legal forms and other generic words left out of labels after the first word.
GENERIC = {
    "a", "ab", "ag", "an", "as", "asa", "bv", "co", "company", "corp", "corporation", "gmbh",
    "holding", "holdings", "inc", "incorporated", "kft", "kg", "kk", "limited", "llc", "llp",
    "lp", "ltd", "ltda", "nv", "of", "oy", "oyj", "plc", "pte", "pty", "sa", "sarl", "sl",
    "spa", "srl", "sro", "systems", "the", "zoo",
}  # fmt: skip
# Leading place names left out of labels (tshark omits these in every label observed).
PLACES = {"beijing", "chengdu", "guangdong", "hangzhou", "shanghai", "shenzhen", "wuhan"}
SHORT_MAX = 12


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "oxishark-names-generator"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def short(org):
    """A vendor label of at most 12 characters: generic words dropped, words joined.

    Text in parentheses and full stops are removed; words are the runs of letters, digits,
    `&` and `@`, and a lone `&` is dropped. An organization written entirely in capitals is
    changed to title case. A leading "The" or Chinese place name (PLACES) is dropped, and so is
    every later word in GENERIC (legal forms, "Systems", "of"), as long as one word remains.
    """
    org = re.sub(r"\([^)]*\)", " ", org.strip()).replace(".", "").strip()
    if org.lower() == "private":
        return ""
    words = [w for w in re.split(r"[^\w&@]+|_", org) if w.strip("&")]
    if not words:
        return ""
    if not any(c.islower() for c in org):
        words = [w.title() for w in words]
    if len(words) > 1 and words[0].lower() in PLACES | {"the"}:
        words.pop(0)
    words = words[:1] + [w for w in words[1:] if w.lower() not in GENERIC]
    return "".join(words)[:SHORT_MAX]


def ieee_rows(name, data):
    text = data.decode("utf-8-sig")
    for row in csv.DictReader(io.StringIO(text)):
        assignment = (row.get("Assignment") or "").strip().upper()
        if re.fullmatch(r"[0-9A-F]+", assignment):
            yield assignment, short(row.get("Organization Name") or "")


def iana_rows(data):
    text = data.decode("utf-8-sig")
    for row in csv.DictReader(io.StringIO(text)):
        name = (row.get("Service Name") or "").strip()
        port = (row.get("Port Number") or "").strip()
        proto = (row.get("Transport Protocol") or "").strip().lower()
        if name and port.isdigit() and proto in TRANSPORTS:
            yield int(port), proto, name


def port_numbers_rows(data, order=None):
    """Rows of port-numbers' index.json, which keeps the last name IANA lists for a port.

    `order` maps (port, transport) to the names in IANA's order from an older full copy of
    the registry; when the kept name is a later alias there, the first name is used instead.
    """
    for key, value in json.loads(data).items():
        port, _, proto = key.partition("/")
        name = (value[0] if value else "").strip()
        if name and port.isdigit() and proto in TRANSPORTS:
            names = (order or {}).get((int(port), proto), [])
            if name in names:
                name = names[0]
            yield int(port), proto, name


def iana_order(data):
    """(port, transport) -> service names in registry order, from the JSON rows of the npm
    package service-names-port-numbers (the IANA CSV rows with their column names)."""
    order = collections.defaultdict(list)
    for row in json.loads(data):
        name = (row.get("ServiceName") or "").strip()
        port = (row.get("PortNumber") or "").strip()
        proto = (row.get("TransportProtocol") or "").strip().lower()
        if name and port.isdigit() and proto in TRANSPORTS:
            order[(int(port), proto)].append(name)
    return order


def varint(n, out):
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return


def name_index(counts):
    """Most frequent names first, so that they take one-byte indices; "" (private) is 0."""
    names = [""] + sorted((n for n in counts if n), key=lambda n: (-counts[n], n))
    return names, {n: i for i, n in enumerate(names)}


def rust_bytes(data):
    """A byte string literal, wrapped with line continuations (no literal whitespace)."""
    out, line = [], 'b"'
    for b in data:
        c = chr(b)
        piece = f"\\x{b:02x}" if c in '"\\' or not 33 <= b < 127 else c
        if len(line) + len(piece) > 98:
            out.append(line + "\\")
            line = ""
        line += piece
    out.append(line + '"')
    return "\n".join(out)


def rust_str(names):
    text = "\n".join(names)
    assert '"' not in text and "\\" not in text
    lines, line = [], '"'
    for name in names:
        piece = name + "\\n"
        if len(line) + len(piece) > 98:
            lines.append(line + "\\")
            line = ""
        line += piece
    lines.append(line + '"')
    return "\n".join(lines)


def header(title, sources, terms):
    lines = [
        f"//! {title}",
        "//!",
        "//! Generated by `tools/names/generate.py`; do not edit by hand.",
        "//!",
    ]
    lines += [f"//! {s}" for s in sources]
    lines.append("//!")
    lines += [f"//! {t}" for t in terms]
    return "\n".join(lines) + "\n\n"


def write_oui(tables, sources):
    counts = collections.Counter(n for t in tables.values() for n in t.values())
    names, index = name_index(counts)
    parts = []
    for bits, name in ((24, "MA_L"), (28, "MA_M"), (36, "MA_S")):
        out, prev = bytearray(), 0
        for prefix in sorted(tables[bits]):
            varint(prefix - prev, out)
            varint(index[tables[bits][prefix]], out)
            prev = prefix
        parts.append(
            f"/// {len(tables[bits])} {bits}-bit prefixes: delta of the prefix, name index"
            f" (varints).\npub(super) const {name}: &[u8] = {rust_bytes(out)};\n"
        )
    text = header(
        "Vendor labels for MAC address prefixes (IEEE Registration Authority).",
        sources,
        [
            "IEEE does not assert copyright in the public OUI listings or restrict their",
            "distribution. Labels are shortened from the organization names by fixed rules;",
            '"Private" registrations have the empty label and resolve to no name.',
        ],
    )
    text += "/// Labels, one per line; line 0 is empty.\n"
    text += f"pub(super) const NAMES: &str = {rust_str(names)};\n\n"
    text += "\n".join(parts)
    with open(os.path.join(OUT, "oui_data.rs"), "w", encoding="utf-8") as f:
        f.write(text)
    return len(names)


def write_services(rows, sources, terms):
    first = {}
    for port, proto, name in rows:
        first.setdefault((port, proto), name)
    grouped = collections.defaultdict(int)
    for (port, proto), name in first.items():
        grouped[(port, name)] |= TRANSPORTS[proto]
    counts = collections.Counter(name for _, name in grouped)
    names, index = name_index(counts)
    out, prev = bytearray(), 0
    for (port, name), mask in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[1])):
        varint(port - prev, out)
        out.append(mask)
        varint(index[name], out)
        prev = port
    text = header("Service names for transport ports (IANA).", sources, terms)
    text += "/// Names, one per line; line 0 is empty.\n"
    text += f"pub(super) const NAMES: &str = {rust_str(names)};\n\n"
    text += (
        f"/// {len(grouped)} records: delta of the port (varint), transports (1 TCP, 2 UDP,"
        f" 4 SCTP, 8 DCCP), name index (varint).\n"
        f"pub(super) const PORTS: &[u8] = {rust_bytes(out)};\n"
    )
    with open(os.path.join(OUT, "services_data.rs"), "w", encoding="utf-8") as f:
        f.write(text)
    return len(grouped)


def package_version(args):
    meta = os.path.join(os.path.dirname(args.port_numbers_json), "package.json")
    if not os.path.exists(meta):
        return ""
    with open(meta, encoding="utf-8") as f:
        return " " + json.load(f).get("version", "")


def describe(label, data, origin):
    digest = hashlib.sha256(data).hexdigest()
    return f"- {label}: {origin}, sha256 {digest}"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ieee-dir")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--iana-csv")
    group.add_argument("--port-numbers-json")
    ap.add_argument("--iana-order", help="service-names-port-numbers JSON (with the fallback)")
    args = ap.parse_args()
    today = datetime.date.today().isoformat()

    sources = [f"Sources (read {today}):"]
    tables = {24: {}, 28: {}, 36: {}}
    for file, url in IEEE.items():
        if args.ieee_dir:
            path = os.path.join(args.ieee_dir, file)
            with open(path, "rb") as f:
                data = f.read()
            stamp = os.path.join(args.ieee_dir, ".lastupdate")
            when = ""
            if os.path.exists(stamp):
                with open(stamp, encoding="ascii") as f:
                    epoch = int(f.read().strip() or 0)
                when = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).date()
                when = f", listing of {when}"
            origin = f"<{url}> (local copy{when})"
        else:
            data = fetch(url)
            origin = f"<{url}>"
        sources.append(describe(f"IEEE {file}", data, origin))
        for assignment, label in ieee_rows(file, data):
            bits = len(assignment) * 4
            value = int(assignment, 16)
            # IAB blocks are 36-bit prefixes too; an MA-S registration takes precedence.
            if bits in tables and not (file == "iab.csv" and value in tables[bits]):
                tables[bits][value] = label
    if args.port_numbers_json:
        with open(args.port_numbers_json, "rb") as f:
            data = f.read()
        order = None
        if args.iana_order:
            with open(args.iana_order, "rb") as f:
                extra = f.read()
            order = iana_order(extra)
            sources.append(
                describe(
                    "IANA name order",
                    extra,
                    "full registry rows as compiled by the npm package"
                    " service-names-port-numbers 2.0.0 (2015)",
                )
            )
        rows = list(port_numbers_rows(data, order))
        sources.append(
            describe(
                "IANA ports",
                data,
                f"<{IANA}> as compiled by the npm package port-numbers{package_version(args)}",
            )
        )
        terms = [
            "IANA registries are published for unrestricted use. The port-numbers compilation is",
            "Copyright (c) silverwind, BSD-2-Clause (see docs/name-resolution.md).",
        ]
        if args.iana_order:
            terms.append("The service-names-port-numbers compilation is MIT-licensed (kapetan).")
    else:
        if args.iana_csv:
            with open(args.iana_csv, "rb") as f:
                data = f.read()
            origin = f"<{IANA}> (local copy)"
        else:
            data = fetch(IANA)
            origin = f"<{IANA}>"
        rows = list(iana_rows(data))
        sources.append(describe("IANA ports", data, origin))
        terms = ["IANA registries are published for unrestricted use."]
    os.makedirs(OUT, exist_ok=True)
    labels = write_oui(tables, sources[:5])
    records = write_services(rows, sources[:1] + sources[5:], terms)
    sizes = {k: len(v) for k, v in tables.items()}
    print(f"prefixes {sizes}, {labels} labels, {records} port records", file=sys.stderr)


if __name__ == "__main__":
    main()
