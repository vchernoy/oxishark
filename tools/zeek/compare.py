"""Compare one of oxiwatch's logs (conn.log by default) with Zeek's log for the same captures.

Zeek is the reference (it is not shipped or called by oxiwatch). Pass a directory of Zeek logs made
with `zeek -C -r <capture>` (one subdirectory per capture, holding the capture as `in.pcap` and
Zeek's `conn.log`), or let the script run Zeek itself with `--zeek "<command>"`, for example
`--zeek "docker run --rm -v {dir}:/w -w /w zeek/zeek:latest zeek -C -r in.pcap"`.

With `--json`, the reference logs are Zeek's JSON logs (`zeek -C -r in.pcap LogAscii::use_json=T`)
and oxiwatch runs with `--json`: numbers are compared as written (the same digits), strings by
their text, and a column that one side leaves out (unset) and the other writes counts as a
difference.

Rows are matched on the key columns of the log (KEYS below; `--key` overrides them). `uid` and
any column that holds uids or file ids (`uids`, `conn_uids`, `orig_fuids`, `resp_fuids`) are
never compared (Zeek's are random), and neither are the `#open`/`#close` stamps. Add a log's key
here when you add the log.
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import shlex
import subprocess
import sys

IGNORED = {"uid", "uids", "conn_uids", "orig_fuids", "resp_fuids"}
# Set-valued columns: Zeek writes a set's elements in no fixed order, so they are compared as sets.
SETS = {"proxied", "tags", "tunnel_parents"}
ID = ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")
KEYS = {
    "conn": ("proto", *ID, "ts"),
    "dns": ("ts", *ID, "trans_id"),
    "ssl": (*ID, "ts"),
    "http": ("ts", *ID, "trans_depth"),
    "dhcp": ("ts", "msg_types"),
    "ssh": (*ID, "ts"),
    "ntp": ("ts", *ID, "mode"),
    "ntp_control": ("ts", *ID, "sequence"),
    "ntp_private": ("ts", *ID, "req_code"),
}
KEY = KEYS["conn"]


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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "refdir", type=pathlib.Path, help="one subdirectory per capture: in.pcap and conn.log"
    )
    ap.add_argument("--log", default="conn", help="which log to compare (conn, dns, http, ...)")
    ap.add_argument("--key", help="comma-separated key columns, instead of the log's default")
    ap.add_argument("--oxiwatch", default="target/release/oxiwatch")
    ap.add_argument(
        "--checksums",
        action="store_true",
        help="run oxiwatch with --checksums (for Zeek logs made without -C)",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="compare JSON logs: Zeek's made with LogAscii::use_json=T, oxiwatch run with --json",
    )
    ap.add_argument("--zeek", help="command that writes Zeek's logs in {dir}; run before comparing")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    set_key(args.log, args.key)
    stats: collections.Counter[str] = collections.Counter()
    for case in sorted(p for p in args.refdir.iterdir() if (p / "in.pcap").exists()):
        if args.zeek:
            cmd = args.zeek.replace("{dir}", str(case.resolve()))
            subprocess.run(shlex.split(cmd), cwd=case, check=True, capture_output=True)
        ref = case / f"{args.log}.log"
        read = parse_json if args.json else parse
        theirs = read(ref.read_text()) if ref.exists() else []
        out = subprocess.run(
            [args.oxiwatch, "-r", str(case / "in.pcap"), "--stdout", "--log", args.log]
            + (["--checksums"] if args.checksums else [])
            + (["--json"] if args.json else []),
            capture_output=True,
            text=True,
            check=False,
        )
        compare(read(out.stdout), theirs, case.name, stats, args.verbose, args.json)
        stats["rows (zeek)"] += len(theirs)
    for k in sorted(stats):
        print(f"{k}: {stats[k]}")
    if stats["cells"]:
        print(f"agreement: {100 * stats['equal'] / stats['cells']:.2f}% of cells in matched rows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
