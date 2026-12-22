#!/usr/bin/env python3
"""Print `fields.txt` and `values.txt` rows for some fields, as the installed tshark lists them.

Usage: glossary_rows.py FIELD_OR_PREFIX... (a name ending in `.` selects every field below it)

Runs `tshark -G fields` and `tshark -G values` of each version directory under `--dir` (default
`~/tshark-dl/v`, made by fetch_tshark.py) and groups equal rows into a version column: `*` when all
versions agree, else a comma list such as `4.2,4.4,4.6`.
"""

import argparse
import os
import subprocess

FAMILY = {"4.0": "4.0.17", "4.2": "4.2.6", "4.4": "4.4.19", "4.6": "4.6.10"}


def run(directory, version, report):
    root = f"{directory}/{FAMILY[version]}/root"
    env = dict(os.environ, LD_LIBRARY_PATH=f"{root}/usr/lib/x86_64-linux-gnu")
    out = subprocess.run(
        [f"{root}/usr/bin/tshark", "-G", report],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    ).stdout
    return out.split("\n")


def selected(row, names):
    parts = row.split("\t")
    kind = parts[0]
    if kind == "F":
        field = parts[2] if len(parts) > 2 else ""
    elif kind in "VETR":
        field = parts[1] if len(parts) > 1 else ""
    else:
        return False
    return any(field == n or (n.endswith(".") and field.startswith(n)) for n in names)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default=os.path.expanduser("~/tshark-dl/v"))
    parser.add_argument("names", nargs="+")
    args = parser.parse_args()
    for report in ("fields", "values"):
        rows = {}
        order = []
        for version in FAMILY:
            for row in run(args.dir, version, report):
                if selected(row, args.names):
                    key = row
                    if key not in rows:
                        rows[key] = []
                        order.append(key)
                    rows[key].append(version)
        print(f"# {report}")
        for key in order:
            versions = rows[key]
            column = "*" if len(versions) == len(FAMILY) else ",".join(versions)
            print(f"{column}|{key.replace(chr(9), '|')}")


if __name__ == "__main__":
    main()
