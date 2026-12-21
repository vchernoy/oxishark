"""Compare supported -G rows, and save the missing field names for inspection."""

import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/release/oxishark"


def report(args):
    return subprocess.check_output(args, env=tshark_table.our_env()).splitlines()


def dispatch():
    selectors = {
        b"ethertype": {0x0800, 0x0806, 0x86DD},
        b"gre.proto": {0x0800, 0x6558, 0x86DD},
        b"ip.proto": {1, 4, 6, 17, 41, 47, 58},
        b"null.type": {2, 24, 28, 30},
        b"ppp.protocol": {0x21, 0x57},
        b"tcp.port": {53, 80, 8080},
        b"udp.port": {53, 4789, 8472},
        b"wtap_encap": {1},
    }
    tables = report(["tshark", "-G", "dissector-tables"])
    decodes = report(["tshark", "-G", "decodes"])
    selected = []
    for row in decodes:
        table, value, *_ = row.split(b"\t")
        if table in selectors and int(value, 0) in selectors[table]:
            selected.append((table, int(value, 0), row))
    print(f"Dispatch {len(selectors)}/{len(tables)} tables, {len(selected)}/{len(decodes)} decodes")
    return [
        ("dissector-tables", [r for r in tables if r.split(b"\t")[0] in selectors]),
        ("decodes", [row for _, _, row in sorted(selected)]),
    ]


def check():
    names = set(report([CLI, "--list-output-fields"]))
    rows = report(["tshark", "-G", "fields"])
    fields = {r.split(b"\t")[2] for r in rows if r.startswith(b"F\t")}
    supported = names & fields
    parents = {
        r.split(b"\t")[4] for r in rows if r.startswith(b"F\t") and r.split(b"\t")[2] in supported
    }
    expected = [
        r
        for r in rows
        if (r.startswith(b"F\t") and r.split(b"\t")[2] in supported)
        or (r.startswith(b"P\t") and r.split(b"\t")[2] in parents)
    ]
    protocols = [r for r in report(["tshark", "-G", "protocols"]) if r.split(b"\t")[2] in parents]
    types = report(["tshark", "-G", "ftypes"])
    values = [
        r
        for r in report(["tshark", "-G", "values"])
        if r.partition(b"\t")[2].partition(b"\t")[0] in supported
    ]
    for name, want in [
        ("fields", expected),
        ("values", values),
        ("protocols", protocols),
        ("ftypes", types),
        *dispatch(),
    ]:
        got = report([CLI, "-G", name])
        if got != want:
            for index, (a, b) in enumerate(zip(got, want, strict=False)):
                if a != b:
                    raise SystemExit(f"{name} row {index}: {a!r} != {b!r}")
            raise SystemExit(f"{name}: got {len(got)} rows, expected {len(want)}")
    missing = ROOT / "target/oracle/missing-fields.txt"
    missing.parent.mkdir(parents=True, exist_ok=True)
    missing.write_bytes(b"".join(n + b"\n" for n in sorted(fields - names)))
    print(
        f"tshark {tshark_table.version()}: {len(values)} value rows, "
        f"{len(types)} types, {len(parents)} protocols, "
        f"{len(supported)}/{len(fields)} fields "
        f"({len(supported) / len(fields):.3%}), missing names in {missing}"
    )


if __name__ == "__main__":
    check()
