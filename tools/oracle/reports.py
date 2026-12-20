"""Compare supported -G rows, and save the missing field names for inspection."""

import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/release/oxishark"


def report(args):
    return subprocess.check_output(args, env=tshark_table.our_env()).splitlines()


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
    for name, want in [("fields", expected), ("protocols", protocols), ("ftypes", types)]:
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
        f"tshark {tshark_table.version()}: {len(types)} types, {len(parents)} protocols, "
        f"{len(supported)}/{len(fields)} fields "
        f"({len(supported) / len(fields):.3%}), missing names in {missing}"
    )


if __name__ == "__main__":
    check()
