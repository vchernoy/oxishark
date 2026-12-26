"""The tool `packets` of oxishark-mcp gives the cells of `oxishark -Y .. -T fields`.

    python3 tools/agents/packets.py

On every capture of the repository, with several filters, page by page.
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
]
FILTERS = [
    "",
    "tcp.flags.syn == 1 || udp",
    "dns || http || tls",
    "frame.time_delta_displayed > 0.01",
]
SEPARATOR = "|"
# The CLI shows another cell here than tshark and the server do.
KNOWN = {("tls_ocsp.pcap", "tls.handshake.type")}  # #954


def cli(capture, display_filter):
    """Rows of cells, as the CLI prints them."""
    command = [BIN / "oxishark", "-r", capture, "-T", "fields", "-E", f"aggregator={SEPARATOR}"]
    if display_filter:
        command += ["-Y", display_filter]
    command += [word for field in FIELDS for word in ("-e", field)]
    env = {k: v for k, v in os.environ.items() if k != "OXISHARK_COMPAT"}
    done = subprocess.run(
        command, capture_output=True, text=True, errors="replace", env=env, check=False
    )
    # 1 and 2: the capture is damaged, which has rows up to there and is wanted here.
    if done.returncode not in (0, 1, 2):
        raise SystemExit(f"{capture} {display_filter!r}: oxishark ended with {done.returncode}")
    return [line.split("\t") for line in done.stdout.split("\n")[:-1]]


def text(value):
    if value is None:
        return ""
    if isinstance(value, list):
        return SEPARATOR.join(map(text, value))
    return str(value)


def server(capture, display_filter):
    """The same rows from the server, on all pages."""
    asked = {"capture": capture.name, "filter": display_filter, "fields": FIELDS}
    asked |= {"limit": 200, "max_bytes": 65536}
    rows = []
    while True:
        command = [BIN / "oxishark-mcp", "--root", capture.parent, "call", "packets"]
        done = subprocess.run(
            [*command, json.dumps(asked)], capture_output=True, text=True, check=False
        )
        if done.returncode:
            raise SystemExit(f"{capture}: {done.stderr}")
        answer = json.loads(done.stdout)
        rows += [[text(value) for value in row] for row in answer["rows"]]
        if not answer["next_cursor"]:
            return rows
        asked["cursor"] = answer["next_cursor"]


def plain(cell):
    """Long texts are cut by the server and odd characters written out, on purpose."""
    return len(cell) < 200 and cell.isprintable() and cell.isascii() and "\\" not in cell


def main():
    captures = [
        path
        for folder in FOLDERS
        for path in sorted((ROOT / folder).rglob("*"))
        # Larger ones take many pages, and each page reads the file again.
        if path.suffix in (".pcap", ".pcapng") and path.stat().st_size < 300_000
    ]
    cells = 0
    for capture in captures:
        for display_filter in FILTERS:
            want, got = cli(capture, display_filter), server(capture, display_filter)
            if len(want) != len(got):
                rows = f"{len(got)} rows, not {len(want)}"
                raise SystemExit(f"{capture} {display_filter!r}: {rows}")
            for want_row, got_row in zip(want, got, strict=True):
                for field, a, b in zip(FIELDS, want_row, got_row, strict=True):
                    cells += 1
                    if a != b and plain(a) and (capture.name, field) not in KNOWN:
                        place = f"{capture} {display_filter!r} frame {want_row[0]} {field}"
                        raise SystemExit(f"{place}: {b!r}, not {a!r}")
    if cells < 500_000:
        raise SystemExit(f"only {cells} cells on {len(captures)} captures were compared")
    print(f"packets: {cells} cells equal on {len(captures)} captures")


if __name__ == "__main__":
    main()
