#!/usr/bin/env python3
"""pcap -> table (TSV) of reference values from tshark (-T fields)."""

import argparse
import functools
import os
import struct
import subprocess
import sys

from fields import KEY, PROTOCOLS, TSHARK_OPTS_STAGE0


def _probe_capture():
    """One DNS query for the name `\\` (a single backslash label), as a classic pcap."""
    dns = bytes.fromhex("000101000001000000000000") + b"\x01\\\x00" + bytes.fromhex("00010001")
    udp = struct.pack(">HHHH", 40000, 53, 8 + len(dns), 0) + dns
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes(4), bytes(4))
    frame = bytes(12) + b"\x08\x00" + ip + udp
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return header + struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame


@functools.cache
def doubles_backslashes():
    """tshark 4.6 doubles every backslash in `-T fields` output (4.2 does not): ask it."""
    r = subprocess.run(
        ["tshark", "-r", "-", "-T", "fields", "-e", "dns.qry.name"],
        input=_probe_capture(),
        capture_output=True,
        check=False,
    )
    return r.stdout.strip() == b"\\\\"


@functools.cache
def version():
    """`4.2.2` for tshark 4.2.2 (the first number after the program name in `tshark -v`)."""
    out = subprocess.run(["tshark", "-v"], capture_output=True, text=True, check=False).stdout
    return out.split()[2].rstrip(".") if out.startswith("TShark") else "?"


def our_env():
    """Environment for oxishark: imitate the tshark release compared against (by full version)."""
    env = dict(os.environ)
    env["OXISHARK_COMPAT"] = version()
    return env


@functools.cache
def known_fields():
    """The field names this tshark release has (`tshark -G fields`)."""
    out = subprocess.run(["tshark", "-G", "fields"], capture_output=True, text=True, check=False)
    return {ln.split("\t")[2] for ln in out.stdout.split("\n") if ln.startswith("F\t")}


def field_list(protocols):
    """The fields to ask tshark for: all of ours that this tshark release knows (a field added in
    a later release, such as `tcp.analysis.partial_ack` in 4.6, makes `-e` fail on an older one;
    for such a release the reference column is empty, as the field does not exist there)."""
    known = known_fields()
    out = [KEY]
    for p in protocols:
        out += [f for f in PROTOCOLS[p] if f in known]
    return out


CONTROLS = {"a": "\x07", "b": "\x08", "t": "\t", "n": "\n", "v": "\x0b", "f": "\x0c", "r": "\r"}


def unescape(text):
    """Undoes the escaping of tshark 4.4 and 4.6 in `-T fields` output: a doubled backslash is
    one backslash, and a backslash with a letter is the control character BEL to CR."""
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        nxt = text[i + 1 : i + 2]
        if c == "\\" and nxt == "\\":
            out.append("\\")
            i += 2
        elif c == "\\" and nxt in CONTROLS:
            out.append(CONTROLS[nxt])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def drop_copied_uris(row, requested):
    """tshark 4.4 and 4.6 copy the URI of the request onto the response that answers it, as a
    generated `http.request.uri` (a known difference, #64); 4.2 does not. It is not in the bytes of
    the frame, so it is dropped from the reference: all of them in a frame with no request, and
    otherwise one for each URI more than there are requests, always one that an earlier request of
    the conversation had. `requested`: those, by `tcp.stream` (empty before the first row)."""
    earlier = requested.setdefault(row.get("tcp.stream", ""), set())
    methods = [m for m in row.get("http.request.method", "").split("|") if m]
    if not methods:
        if row.get("http.response.code") or row.get("http.response"):
            row["http.request.uri"] = ""
        return
    uris, kept = row["http.request.uri"].split("|"), []
    copies = len(uris) - len(methods)
    for uri in uris:
        if copies > 0 and uri in earlier:
            copies -= 1
            continue
        kept.append(uri)
        earlier.add(uri)
    row["http.request.uri"] = "|".join(kept)


def run(pcap, protocols=None, extra_opts=None):
    """Returns (columns, rows); rows is a list of field->string dicts ('' if absent)."""
    protocols = protocols or list(PROTOCOLS)
    cols = field_list(protocols)
    cmd = [
        "tshark",
        "-r",
        "-",  # read the capture from stdin, see below
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=|",
        "-E",
        "quote=n",
    ]
    cmd += TSHARK_OPTS_STAGE0 if extra_opts is None else extra_opts
    for c in cols:
        cmd += ["-e", c]
    # The capture goes in through stdin on purpose: Ubuntu ships an AppArmor profile for tshark
    # that denies reading files outside a few locations ("You don't have permission to read the
    # file"), which breaks any checkout path. A pipe is not subject to it.
    with open(pcap, "rb") as capture:
        r = subprocess.run(cmd, stdin=capture, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        sys.exit(f"tshark failed ({r.returncode}):\n{r.stderr}")
    if doubles_backslashes():
        r.stdout = unescape(r.stdout)
    lines = r.stdout.split("\n")[:-1]  # not splitlines(): U+2028 and friends may sit in a name
    header = lines[0].split("\t")
    assert header == cols, (header, cols)
    rows = []
    requested = {}
    for ln in lines[1:]:
        vals = ln.split("\t")
        vals += [""] * (len(cols) - len(vals))
        row = dict(zip(cols, vals, strict=False))
        drop_copied_uris(row, requested)
        rows.append(row)
    return cols, rows


def write_tsv(path, cols, rows):
    with open(path, "w") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows:
            f.write("\t".join(r.get(c, "") for c in cols) + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("-p", "--protocols", nargs="*")
    ap.add_argument("-o", "--out", default="-")
    a = ap.parse_args()
    cols, rows = run(a.pcap, a.protocols)
    if a.out == "-":
        write_tsv("/dev/stdout", cols, rows)
    else:
        write_tsv(a.out, cols, rows)
