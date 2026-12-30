"""The tool `packets` of oxishark-mcp gives the cells of `oxishark -Y .. -T fields`.

    python3 tools/agents/packets.py

On every capture of the repository, with several filters, page by page. Then with each option that
says how packets are decoded, given to both programs; it has to change some cells.
"""

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.getenv("OXISHARK_BIN_DIR", ROOT / "target/release"))
FOLDERS = ["web/examples", "corpus", "docs/samples", "crates/oxiwatch/tests/data"]
FIELDS = [
    "frame.number",
    "frame.len",
    "frame.time_epoch",
    "frame.time_relative",
    "frame.time_delta",
    "frame.time_delta_displayed",
    "eth.src",
    "ip.src",
    "ip.dst",
    "ip.flags.df",
    "ipv6.src",
    "icmp.type",
    "tcp.stream",
    "tcp.srcport",
    "tcp.seq",
    "tcp.ack",
    "tcp.flags",
    "tcp.flags.syn",
    "tcp.analysis.retransmission",
    "udp.stream",
    "udp.dstport",
    "dns.qry.name",
    "dns.flags.response",
    "http.request.method",
    "http.response.code",
    "http.host",
    "tls.handshake.type",
    "tls.handshake.extensions_server_name",
    "dhcp.option.dhcp",
    "ntp.stratum",
    "sll.pkttype",
    "ip.reassembled.length",
    "ipv6.fragment.count",
    "tcp.reassembled.length",
]
FILTERS = [
    "",
    "tcp.flags.syn == 1 || udp",
    "dns || http || tls",
    "frame.time_delta_displayed > 0.01",
]
OPTIONS = [
    ["-o", "ip.defragment:FALSE"],
    ["-o", "ipv6.defragment:FALSE"],
    ["-o", "tcp.desegment_tcp_streams:FALSE"],
    ["-o", "tcp.analyze_sequence_numbers:FALSE"],
    ["-o", "tcp.relative_sequence_numbers:FALSE"],
    ["-d", "udp.port==53,data"],
    ["-d", "udp.port==1000-65535,ntp", "-d", "udp.port==5353:1,dns"],
    ["-dudp.port==53,ssdp"],
    ["--compat", "4.0"],
    ["--compat", "4.2.2"],
    ["--compat", "4.4", "-o", "tcp.desegment_tcp_streams:FALSE"],
    ["--compat", "4.6.4"],
]
SEPARATOR = "|"
# The CLI shows another cell here than tshark and the server do.
KNOWN = {("tls_ocsp.pcap", "tls.handshake.type")}  # #954


def cli(capture, display_filter, options):
    """Rows of cells, as the CLI prints them."""
    command = [BIN / "oxishark", "-r", capture, "-T", "fields", "-E", f"aggregator={SEPARATOR}"]
    release = options[1] if options[:1] == ["--compat"] else ""  # a variable for the CLI
    command += options[2:] if release else options
    if display_filter:
        command += ["-Y", display_filter]
    command += [word for field in FIELDS for word in ("-e", field)]
    env = dict(os.environ, OXISHARK_COMPAT=release)
    done = subprocess.run(
        command, capture_output=True, text=True, errors="replace", env=env, check=False
    )
    # 1 and 2: the capture is damaged, which has rows up to there and is wanted here.
    if done.returncode not in (0, 1, 2):
        raise SystemExit(f"{capture} {display_filter!r}: oxishark ended with {done.returncode}")
    return [line.split("\t") for line in done.stdout.split("\n")[:-1]]


def text(value, flags):
    if value is None:
        return ""
    if isinstance(value, list):
        return SEPARATOR.join(text(one, flags) for one in value)
    return flags[value] if isinstance(value, bool) else str(value)


def server(capture, display_filter, options):
    """The same rows from the server, on all pages."""
    asked = {"capture": capture.name, "filter": display_filter, "fields": FIELDS}
    asked |= {"limit": 200, "max_bytes": 65536}
    rows = []
    flags = ("0", "1") if "4.0" in options else ("False", "True")
    while True:
        command = [BIN / "oxishark-mcp", "--root", capture.parent, *options, "call", "packets"]
        done = subprocess.run(
            [*command, json.dumps(asked)], capture_output=True, text=True, check=False
        )
        if done.returncode:
            raise SystemExit(f"{capture}: {done.stderr}")
        answer = json.loads(done.stdout)
        rows += [[text(value, flags) for value in row] for row in answer["rows"]]
        if not answer["next_cursor"]:
            return rows
        asked["cursor"] = answer["next_cursor"]


def plain(cell):
    """Long texts are cut by the server and odd characters written out, on purpose."""
    return len(cell) < 200 and cell.isprintable() and cell.isascii() and "\\" not in cell


def compare(capture, display_filter, options=()):
    """Compare all cells of a capture; gives the rows."""
    options = list(options)
    want, got = (rows(capture, display_filter, options) for rows in (cli, server))
    place = " ".join([str(capture), repr(display_filter), *options])
    if len(want) != len(got):
        raise SystemExit(f"{place}: {len(got)} rows, not {len(want)}")
    for want_row, got_row in zip(want, got, strict=True):
        for field, a, b in zip(FIELDS, want_row, got_row, strict=True):
            if a != b and plain(a) and (capture.name, field) not in KNOWN:
                raise SystemExit(f"{place} frame {want_row[0]} {field}: {b!r}, not {a!r}")
    return got


def main():
    captures = [
        path
        for folder in FOLDERS
        for path in sorted((ROOT / folder).rglob("*"))
        # Larger ones take many pages, and each page reads the file again.
        if path.suffix in (".pcap", ".pcapng") and path.stat().st_size < 300_000
    ]
    cells = 0
    usual = {}
    for capture in captures:
        for display_filter in FILTERS:
            rows = compare(capture, display_filter)
            usual.setdefault(capture, rows)
            cells += len(rows) * len(FIELDS)
    if cells < 500_000:
        raise SystemExit(f"only {cells} cells on {len(captures)} captures were compared")
    print(f"packets: {cells} cells equal on {len(captures)} captures")
    for options in OPTIONS:
        changed = sum(compare(capture, "", options) != usual[capture] for capture in captures)
        if not changed:
            raise SystemExit(f"{' '.join(options)} changes nothing")
        print(f"packets: equal with {' '.join(options)}, which changes {changed} captures")


if __name__ == "__main__":
    main()
