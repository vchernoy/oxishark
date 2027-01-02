#!/usr/bin/env python3
"""Display filters on the fields that `-e` emits but `-Y` used to refuse (#1548).

The table `crates/oxishark-filter/src/emitted.txt` lists each of these fields with its type
(`bytes`, `str`, `none`, `abstime`, `reltime`, `bool`). For every line this oracle checks, on
tshark and on oxishark, for the release of tshark that is installed:

  type      the type of `tshark -G fields` is the one of the table (a field that this release does
            not have is skipped);
  presence  `field`, `!field` and `not field` select the same frames;
  value     a test of a value that the field has in a capture (`==`, `!=`, `contains`, `matches`,
            `any`, `all`, `in`, or a comparison of times, as the type allows) selects the same
            frames.

The captures are the tracked corpora and, when present, the generated ones. A field is tested on
the (at most two) captures that carry it most often. A filter that tshark refuses must be refused
by oxishark as well (exit status 4); one that tshark accepts must be accepted.
"""

import glob
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import tshark_table
from fields import TSHARK_OPTS_FLOWS

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
TABLE = ROOT / "crates/oxishark-filter/src/emitted.txt"
DIRS = ("corpus/synthetic", "corpus/loopback", "corpus/tls_reasm", "corpus/generated")
REFUSED = 4  # exit status of oxishark for a filter it does not accept
PER_FIELD = 2  # captures on which a field is tested
LONGEST = 200  # the most bytes of a value that a test spells out

TYPES = {
    "bytes": {"FT_BYTES"},
    "str": {"FT_STRING", "FT_STRINGZ"},
    "none": {"FT_NONE"},
    "abstime": {"FT_ABSOLUTE_TIME"},
    "reltime": {"FT_RELATIVE_TIME"},
    "bool": {"FT_BOOLEAN"},
}
# Fields of the table that no capture of the corpus carries (only the type is checked for them).
# (The generated corpus carries some of them; a new field without a capture must not be added.)
UNSEEN = {
    "arp.dst.hw",
    "arp.src.hw",
    "dhcp.option.all_subnets_are_local",
    "dhcp.option.ethernet_encapsulation",
    "dhcp.option.ip_forwarding",
    "dhcp.option.mask_supplier",
    "dhcp.option.non_local_source_routing",
    "dhcp.option.perform_mask_discovery",
    "dhcp.option.perform_router_discover",
    "dhcp.option.tcp_keepalive_garbage",
    "dhcp.option.trailer_encapsulation",
    "icmp.int_ident.address",
    "icmp.mpls.data",
    "ip.fragments",
    "ip.reassembled.data",
    "ipv6.fragments",
    "ipv6.reassembled.data",
    "tls.ech.echconfigcontents.extensions",
    "tls.ech.hpke.keyconfig.public_key",
    "tls.handshake.certificate_request_context",
    "tls.handshake.cred.pubkey",
    "tls.handshake.cred.signature",
    "tls.handshake.exponent",
    "tls.handshake.extensions_alps.settings",
    "tls.handshake.modulus",
    "tls.handshake.session_ticket_nonce",
}


def table():
    """{name: kind} of emitted.txt."""
    return dict(line.split("|") for line in TABLE.read_text().split("\n") if line)


def tshark_types():
    """{name: type} of `tshark -G fields` for this release."""
    out = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True, check=False)
    types = {}
    for line in out.stdout.split("\n"):
        cells = line.split("\t")
        if cells[0] == "F" and len(cells) > 3:
            types.setdefault(cells[2], cells[3])
    return types


def captures():
    files = []
    for d in DIRS:
        files += sorted(glob.glob(str(ROOT / d / "*.pcap")) + glob.glob(str(ROOT / d / "*.pcapng")))
    return files


def run(exe, path, args, env):
    """`exe -nr - args` with the capture on stdin (tshark_table.run says why)."""
    with open(path, "rb") as capture:
        return subprocess.run(
            [exe, "-nr", "-", *TSHARK_OPTS_FLOWS, *args],
            stdin=capture,
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )


def frames(exe, path, expr, env):
    """(refused, frame numbers) for `-Y expr`; a failure other than a refusal stops the run."""
    r = run(exe, path, ["-Y", expr, "-T", "fields", "-e", "frame.number"], env)
    if r.returncode:
        refused = expr in r.stderr if exe == "tshark" else r.returncode == REFUSED
        if not refused:
            sys.exit(f"{Path(exe).name} -Y {expr!r} on {path} failed ({r.returncode}): {r.stderr}")
        return True, []
    return False, r.stdout.split()


def values(path, names, env):
    """{name: [first value of a frame, ...]} from oxishark's own `-e` (one entry per frame that
    has the field; an empty value counts as none) and the number of frames for each field."""
    args = []
    for n in names:
        args += ["-e", n]
    r = run(
        str(CLI), path, ["-T", "fields", "-E", "occurrence=a", "-E", "aggregator=|", *args], env
    )
    if r.returncode:
        sys.exit(f"oxishark -e on {path} failed: {r.stderr}")
    found = {n: [] for n in names}
    for line in r.stdout.split("\n"):
        cells = line.split("\t")
        for n, cell in zip(names, cells, strict=False):
            if cell:
                found[n].append(cell.split("|"))
    return found


def quote(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def regex(text):
    return re.sub(r"([\\.^$*+?()\[\]{}|])", r"\\\1", text)


def printable(text):
    return text.isascii() and all(c.isprintable() for c in text)


def tests(name, kind, found):
    """The filters for a field, from the values `found` for it in one capture."""
    out = [name, f"!{name}", f"not {name}"]
    firsts = [v for vs in found for v in vs if v != "<MISSING>"]
    if not firsts:
        return out
    v = firsts[0]
    if kind == "bytes":
        # (some dissectors write an address with colons: `02:00:00:00:00:01`)
        v = v.replace(":", "")
        if not re.fullmatch(r"([0-9a-f]{2})+", v):
            sys.exit(f"{name}: the value {v!r} is not bytes in hexadecimal: no literal for it")
        if len(v) // 2 > LONGEST:
            return out
        colon = ":".join(v[i : i + 2] for i in range(0, len(v), 2))
        head = colon[: 3 * 8 - 1]
        # (a set with a six-byte element and a shorter one is refused by tshark, see #1579)
        zeros = ":".join(["00"] * (len(v) // 2))
        out += [
            f"{name} == {colon}",
            f"{name} != {colon}",
            f"any {name} == {colon}",
            f"all {name} == {colon}",
            f"all {name} != {colon}",
            f"{name} contains {head}",
            f"{name} in {{{colon}, {zeros}}}",
            f'{name} matches "^.."',
            f'{name} matches "^.{{{len(v) // 2 + 1}}}"',
            f"{name} >= {colon}",
            f"{name} < {colon}",
        ]
    elif kind == "str":
        if not printable(v):
            return out
        out += [
            f"{name} == {quote(v)}",
            f"{name} != {quote(v)}",
            f"any {name} == {quote(v)}",
            f"all {name} == {quote(v)}",
            f"all {name} != {quote(v)}",
            f"{name} contains {quote(v[:3])}",
            f"{name} matches {quote('^' + regex(v[:2]))}",
            f"{name} matches {quote(regex(v[-2:]) + '$')}",
            f'{name} in {{{quote(v)}, "x"}}',
            f"{name} >= {quote(v)}",
        ]
    elif kind in ("abstime", "reltime"):
        date = kind == "abstime"
        out += [f"{name} == {quote(v.replace('+0000', 'Z')) if date else v}"]
        # tshark orders a date before 1970 or after 2038 in its own way (#1561): such a field is
        # tested for equality only.
        years = [int(y) for vs in found for x in vs for y in re.findall(r"\b(\d{4})\b", x)]
        if date and not all(1971 <= y <= 2037 for y in years):
            return out
        out += (
            [
                f"{name} >= {quote('2025-01-01T00:00:00Z')}",
                f"{name} < {quote('2025-01-01T00:00:00Z')}",
                f"any {name} > {quote('1990-01-01T00:00:00Z')}",
                f"all {name} < {quote('2030-01-01T00:00:00Z')}",
                f"{name} != {quote('2025-01-01T00:00:00Z')}",
            ]
            if date
            else [f"{name} > 0.005", f"{name} <= 0.01", f"any {name} == 0", f"all {name} >= 0"]
        )
    elif kind == "bool":
        out += [
            f"{name} == 1",
            f"{name} == 0",
            f"{name} == true",
            f"{name} != 0",
            f"all {name} == 1",
        ]
    return out


def check_one(job):
    name, path, expr, env = job
    t_refused, theirs = frames("tshark", path, expr, os.environ)
    o_refused, ours = frames(str(CLI), path, expr, env)
    if t_refused and o_refused:
        # every filter is made from a value that the field has: tshark must take it
        return name, f"{Path(path).name}: {expr}: both refuse it, so nothing is compared"
    if t_refused != o_refused:
        return (
            name,
            f"{Path(path).name}: {expr}: tshark {'refuses' if t_refused else 'accepts'}, "
            "oxishark the opposite",
        )
    if theirs != ours:
        only_t = sorted(set(theirs) - set(ours), key=int)[:5]
        only_o = sorted(set(ours) - set(theirs), key=int)[:5]
        return name, f"{Path(path).name}: {expr}: only tshark {only_t}, only oxishark {only_o}"
    return None


def main():
    env = tshark_table.our_env()
    kinds = table()
    if len(sys.argv) > 1:  # a regular expression of the names to test, to save time when debugging
        kinds = {n: k for n, k in kinds.items() if re.search(sys.argv[1], n)}
    types = tshark_types()
    problems = []
    failed = []
    names = []
    for name, kind in kinds.items():
        if name not in types:
            continue  # a field that this release does not have
        if types[name] not in TYPES[kind]:
            problems.append(f"{name}: tshark says {types[name]}, emitted.txt says {kind}")
        else:
            names.append(name)
    files = captures()
    if not files:
        sys.exit("no captures found")
    # Where each field is carried, and how often.
    seen = {}
    for path in files:
        for name, vs in values(path, names, env).items():
            if vs:
                seen.setdefault(name, []).append((len(vs), path, vs))
    jobs = []
    for name in names:
        best = sorted(seen.get(name, []), key=lambda s: (-s[0], s[1]))[:PER_FIELD]
        for _, path, vs in best:
            jobs += [(name, path, expr, env) for expr in tests(name, kinds[name], vs)]
    unseen = {n for n in names if n not in seen}
    with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        failed = [p for p in pool.map(check_one, jobs) if p]
    problems += [m for _, m in failed]
    new = sorted(unseen - UNSEEN)
    if new:
        problems.append(f"no capture of the corpus carries these fields: {new}")
    if problems:
        # the first three problems of each field
        count, shown = {}, []
        for n, m in failed:
            count[n] = count.get(n, 0) + 1
            if count[n] <= 3:
                shown.append(m)
        print("\n".join(shown + [p for p in problems if p not in [m for _, m in failed]]))
        print(f"{len(count)} fields differ: {sorted(count)}")
        sys.exit(f"{len(problems)} problems with filters on emitted fields")
    print(
        f"Filters on emitted fields: {len(names)} of {len(kinds)} fields in this release, "
        f"{len(names) - len(unseen)} seen in {len(files)} captures, {len(jobs)} filters equal"
    )


if __name__ == "__main__":
    main()
