"""Compare supported -G rows, and save the missing field names for inspection."""

import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/release/oxishark"


def report(args):
    return subprocess.check_output(args, env=tshark_table.our_env()).splitlines()


def services(selected):
    env = tshark_table.our_env()
    ports = {(t.split(b".")[0], str(n).encode()) for t, n, _ in selected if t.endswith(b".port")}
    for args in (["-G", "services"], ["-Gservices"]):
        ref, got = [
            subprocess.run([exe, *args], capture_output=True, env=env, check=False)
            for exe in ("tshark", CLI)
        ]
        if ref.returncode != got.returncode:
            raise SystemExit(f"Service report status differs for {args}")
        if ref.returncode:
            if got.stdout != ref.stdout:
                raise SystemExit("Unexpected service output")
            continue
        rows = []
        for row in ref.stdout.splitlines(True):
            _, port, protocol, *_ = row.split(b"\t")
            if (protocol, port) in ports:
                rows.append(row)
        if len(rows) != len(ports) or got.stdout != b"".join(rows):
            raise SystemExit(f"Service rows differ for {args} on {env['OXISHARK_COMPAT']}")


def dispatch():
    selectors = {
        b"ethertype": {0x0800, 0x0806, 0x86DD, 0x8847, 0x8848, 0x88CC, 0x8942},
        b"gre.proto": {0x0800, 0x6558, 0x86DD},
        b"ip.proto": {1, 2, 4, 6, 17, 33, 41, 47, 50, 51, 58, 89, 112, 132},
        b"null.type": {2, 24, 28, 30},
        b"ppp.protocol": {0x21, 0x57},
        b"tcp.port": {53, 80, 123, 1900, 5353, 8080},
        b"udp.port": {53, 67, 68, 123, 546, 547, 1900, 4789, 5353, 5355, 8472},
        b"wtap_encap": {1},
    }
    tables = report(["tshark", "-G", "dissector-tables"])
    decodes = report(["tshark", "-G", "decodes"])
    selected = []
    for row in decodes:
        table, value, *_ = row.split(b"\t")
        if table in selectors and int(value, 0) in selectors[table]:
            selected.append((table, int(value, 0), row))
    services(selected)
    print(f"Dispatch {len(selectors)}/{len(tables)} tables, {len(selected)}/{len(decodes)} decodes")
    return [
        ("dissector-tables", [r for r in tables if r.split(b"\t")[0] in selectors]),
        ("decodes", [row for _, _, row in sorted(selected)]),
    ]


def registry(rows, names, directory):
    """Count field abbreviations once per registered parent, regardless of prefix."""
    by_parent = defaultdict(set)
    fields = set()
    protocols = set()
    for row in rows:
        if row.startswith(b"P\t"):
            protocols.add(row.split(b"\t")[2])
        elif row.startswith(b"F\t"):
            _, _, field, _, parent, *_ = row.split(b"\t", 5)
            by_parent[parent].add(field)
            fields.add(field)
    protocol_only = (names & protocols) - fields
    directory.mkdir(parents=True, exist_ok=True)
    for filename, gap in [
        ("missing-fields.txt", fields - names),
        ("protocol-selectors.txt", protocol_only),
        ("unregistered-fields.txt", names - fields - protocol_only),
    ]:
        (directory / filename).write_bytes(b"".join(n + b"\n" for n in sorted(gap)))
    # Protocol selectors can share another protocol's fields, e.g. mdns.
    selectors = names | set(report([CLI, "--list-fields"]))
    parents = selectors & protocols
    with (directory / "registry.tsv").open("wb") as out:
        out.write(b"protocol\tsupported\tregistered\tcoverage\n")
        for parent, group in sorted(by_parent.items()):
            count = len(group & names)
            if count:
                parents.add(parent)
            out.write(parent + f"\t{count}\t{len(group)}\t{count / len(group):.3%}\n".encode())
    return fields, parents, protocol_only


def compact_fields(names):
    env = tshark_table.our_env()
    for prefix in (
        "",
        "ntp",
        "ntp.",
        "mdns",
        "llmnr",
        "ssdp",
        "frame.number",
        "ip.sr",
        "IP.SRC",
        "no_such_name",
    ):
        args = ["-G", f"fields,{prefix}"]
        ref, got = [
            subprocess.run([cmd, *args], env=env, capture_output=True, check=False)
            for cmd in ("tshark", CLI)
        ]
        expected = [row for row in ref.stdout.splitlines() if row.partition(b"\t")[0] in names]
        if ref.returncode != got.returncode or expected != got.stdout.splitlines():
            raise SystemExit(f"compact glossary differs for {args}: {len(expected)} rows expected")


def named_dissectors(protocols):
    names = {r.split(b"\t")[1] for r in protocols}
    for args in (["-G", "dissectors"], ["-Gdissectors"]):
        ref, got = [
            subprocess.run(
                [cmd, *args], env=tshark_table.our_env(), capture_output=True, check=False
            )
            for cmd in ("tshark", CLI)
        ]
        expected = [r for r in ref.stdout.splitlines() if r.partition(b"\t")[2] in names]
        if ref.returncode != got.returncode or got.stdout.splitlines() != expected:
            raise SystemExit(f"named dissectors differ for {args}")
        if ref.returncode and ref.stderr.split(b"tshark: ")[-1] != got.stderr.removeprefix(
            b"oxishark: "
        ):
            raise SystemExit(f"named dissector diagnostic differs for {args}")


def field_count():
    # Registry size and storage differ. Verify the report layout and the
    # actual protocol count against each program's own active glossary.
    outputs = []
    for tool in ("tshark", CLI):
        rows = report([tool, "-G", "fieldcount"])
        protocols = report([tool, "-G", "protocols"])
        if rows[2] != f"\t{len(protocols)} are protocols".encode():
            raise SystemExit(f"wrong protocol count from {tool}")
        outputs.append([re.sub(rb"[0-9]+", b"#", row) for row in rows])
    if outputs[0] != outputs[1]:
        raise SystemExit("fieldcount layout mismatch")


def column_formats():
    # Only the reference rows are portable. The prose below them includes
    # commands using TShark preferences and the current user profile.
    env = tshark_table.our_env()
    for name in ("column-formats", "plugins"):
        for args in (["-G", name], ["-G" + name]):
            ref, got = [
                subprocess.run([exe, *args], capture_output=True, env=env, check=False)
                for exe in ("tshark", CLI)
            ]
            want = b""
            if name == "column-formats":
                want = b"".join(r for r in ref.stdout.splitlines(True) if r.startswith(b"%"))
                if not ref.returncode and not want:
                    raise SystemExit("Missing reference column rows")
            if ref.returncode != got.returncode or got.stdout != want:
                raise SystemExit(f"Local report differs for {args} on {env['OXISHARK_COMPAT']}")


def discovery():
    env = tshark_table.our_env()
    names = set(report([CLI, "--complete-reports"])) - {b"help"}

    def advertised(rows):
        return [
            row.split()[1].split(b"[")[0].rstrip(b",") for row in rows if row.startswith(b"  -G ")
        ]

    reference = advertised(report(["tshark", "-G", "help"]))
    ours = advertised(report([CLI, "-G", "help"]))
    if set(ours) != names or ours != [name for name in reference if name in names]:
        raise SystemExit("Report list differs from help or shell completion")
    for args in (
        ["-G", "?"],
        ["-Ghelp"],
        ["-G", "HELP"],
        ["-G", ""],
        ["-G", "unknown"],
        ["-Gftypes"],
    ):
        ref, got = [
            subprocess.run([exe, *args], capture_output=True, env=env, check=False)
            for exe in ("tshark", CLI)
        ]
        if ref.returncode != got.returncode:
            raise SystemExit(f"Report status differs for {args}")
        if ref.returncode:
            message = ref.stderr[ref.stderr.rfind(b"tshark:") :].replace(b"tshark:", b"oxishark:")
            if got.stderr != message or got.stdout != ref.stdout:
                raise SystemExit(f"Report diagnostic differs for {args}")
        elif args == ["-Gftypes"]:
            if got.stdout != ref.stdout:
                raise SystemExit("Attached type report differs")
        elif (
            advertised(got.stdout.splitlines()) != ours
            or advertised(ref.stdout.splitlines()) != reference
        ):
            raise SystemExit(f"Help alias differs for {args}")
    print(f"Report discovery: {len(ours)} supported reports on {env['OXISHARK_COMPAT']}")


def elastic_mapping():
    env = tshark_table.our_env()
    report_args = ["-G", "elastic-mapping"]
    keys = defaultdict(set)
    for line in report([CLI, "-G", "fields"]):
        parts = line.decode().split("\t")
        if parts[0] == "F":
            proto = parts[4]
            keys[proto].add(proto.replace(".", "_") + "_" + parts[2].replace(".", "_"))

    # 4.6 can list several objects with the same protocol name. Collect
    # every property before projecting to the locally declared glossary.
    def groups(pairs):
        result = {}
        for name, value in pairs:
            if name in result and isinstance(value, dict) and "properties" in value:
                result[name]["properties"].update(value["properties"])
            else:
                result[name] = value
        return result

    flag = "--elastic-mapping-filter"
    for protocols in (None, "udp,ospf", "UDP,missing", "dns, dns,udp,udp"):
        selection = ",".join(keys) if protocols is None else protocols
        raw = subprocess.check_output(["tshark", *report_args, flag, selection])
        expected = json.loads(raw, object_pairs_hook=groups)
        layers = expected["mappings"]["properties"]["layers"]["properties"]
        for protocol, layer in list(layers.items()):
            props = layer["properties"]
            layer["properties"] = {k: v for k, v in props.items() if k in keys[protocol]}
            if not layer["properties"]:
                del layers[protocol]
        opts = [] if protocols is None else [f"{flag}={selection}"]
        got = subprocess.check_output([CLI, *report_args, *opts], env=env)
        if json.loads(got) != expected:
            raise SystemExit(f"Elastic mapping differs on {env['OXISHARK_COMPAT']}: {protocols}")
        if protocols:
            before = [flag, selection, *report_args]
            results = [
                subprocess.run([exe, *before], env=env, capture_output=True, check=False)
                for exe in ("tshark", CLI)
            ]
            if results[0].returncode != results[1].returncode or (
                not results[0].returncode and results[1].stdout != got
            ):
                raise SystemExit("Elastic mapping option order differs")
    print(f"Elastic mapping: glossary and three filters on {env['OXISHARK_COMPAT']}")


# Rows of `-G values` that one release of a family lacks although the others have them (by exact
# release), and tables whose order differs between releases of a family (by family); see
# docs/tshark-behaviour.md, "Release differences of -G values". Nothing else is skipped.
VALUE_ROWS_MISSING = {
    "4.2.6": {
        b"V\ttls.handshake.sig_hash_hash\t7\tSM3",
        b"V\ttls.handshake.sig_hash_sig\t4\tSM2",
    },
}
VALUE_TABLES_UNORDERED = {
    "4.4": {
        b"tls.handshake.extensions_supported_group",
        b"tls.handshake.extensions_key_share_group",
        b"tls.handshake.extensions_key_share_selected_group",
        b"tls.handshake.server_named_curve",
    },
}


def unordered_tables(rows, names):
    """The rows with the rows of each table in `names` sorted among their own places."""
    rows = list(rows)
    for name in names:
        places = [i for i, r in enumerate(rows) if r.split(b"\t")[1] == name]
        for i, r in zip(places, sorted(rows[i] for i in places), strict=True):
            rows[i] = r
    return rows


def check():
    elastic_mapping()
    field_count()
    column_formats()
    discovery()
    names = set(report([CLI, "--list-output-fields"]))
    rows = report(["tshark", "-G", "fields"])
    directory = ROOT / "target/oracle"
    fields, parents, protocol_only = registry(rows, names, directory)
    supported = names & fields
    expected = [
        r
        for r in rows
        if (r.startswith(b"F\t") and r.split(b"\t")[2] in supported)
        or (r.startswith(b"P\t") and r.split(b"\t")[2] in parents)
    ]
    compact_fields(supported | parents)
    protocols = [r for r in report(["tshark", "-G", "protocols"]) if r.split(b"\t")[2] in parents]
    named_dissectors(protocols)
    heuristics = sorted(
        r for r in report(["tshark", "-G", "heuristic-decodes"]) if r.split(b"\t")[1] in parents
    )
    types = report(["tshark", "-G", "ftypes"])
    values = [
        r
        for r in report(["tshark", "-G", "values"])
        if r.partition(b"\t")[2].partition(b"\t")[0] in supported
    ]
    for name, tshark_rows in [
        ("fields", expected),
        ("values", values),
        ("protocols", protocols),
        ("heuristic-decodes", heuristics),
        ("ftypes", types),
        *dispatch(),
    ]:
        got = report([CLI, "-G", name])
        want = tshark_rows
        if name == "values":
            skipped = VALUE_ROWS_MISSING.get(tshark_table.version(), set())
            got = [r for r in got if r not in skipped]
            family = ".".join(tshark_table.version().split(".")[:2])
            loose = VALUE_TABLES_UNORDERED.get(family, set())
            got, want = unordered_tables(got, loose), unordered_tables(want, loose)
        if got != want:
            for index, (a, b) in enumerate(zip(got, want, strict=False)):
                if a != b:
                    raise SystemExit(f"{name} row {index}: {a!r} != {b!r}")
            raise SystemExit(f"{name}: got {len(got)} rows, expected {len(want)}")
    print(
        f"tshark {tshark_table.version()}: {len(values)} value rows, "
        f"{len(types)} types, {len(parents)} protocols, "
        f"{len(supported)}/{len(fields)} fields "
        f"({len(supported) / len(fields):.3%}), {len(protocol_only)} protocol selectors, "
        f"{len(names - fields - protocol_only)} unregistered selectors, "
        f"see {directory}/registry.tsv, missing-fields.txt, protocol-selectors.txt "
        "and unregistered-fields.txt"
    )


if __name__ == "__main__":
    check()
