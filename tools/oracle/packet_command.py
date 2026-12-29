"""Exact reference evidence for a candidate packet-command TSV subset (#969).

Run only on the committed synthetic samples. This is not a promise that every
filter, field, compatibility profile or capture has matching TShark output.
"""

import os
import subprocess
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")

# The first two cases match the browser command's existing native CLI test.
# The third exercises occurrence=a and a non-default repeated-value separator.
CASES = (
    (
        "nxdomain.pcap",
        "dns.flags.rcode == 3",
        ("dns.qry.name", "frame.number"),
        b"dns.qry.name\tframe.number\n"
        b"wwww.example.com\t4\nnosuchhost.example.org\t8\n"
        b"_ldap._tcp.example.invalid\t16\n",
    ),
    (
        "reassembly.pcap",
        "http.request.method",
        ("http.request.uri", "frame.number", "http.request.method"),
        b"http.request.uri\tframe.number\thttp.request.method\n"
        b"/reports/summary.html\t7\tGET\n/reports/archive\t21\tPOST\n",
    ),
    (
        "reassembly.pcap",
        "http.request.method",
        ("frame.number", "tcp.segment", "http.request.method"),
        b"frame.number\ttcp.segment\thttp.request.method\n7\t4|5|7\tGET\n21\t18|19|21\tPOST\n",
    ),
)


def query(expr, columns):
    # Match the candidate copied raw TSV command, adding -n to prevent name
    # resolution. Substitute stdin for the shell-quoted local capture path.
    args = [
        "-n",
        "-r",
        "-",
        "-Y",
        expr,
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
    for field in columns:
        args.extend(("-e", field))
    return args


def main():
    env = tshark_table.our_env()
    for name, expr, columns, expected in CASES:
        data = (ROOT / "web/examples" / name).read_bytes()
        for binary in ("tshark", CLI):
            actual = subprocess.check_output([binary, *query(expr, columns)], input=data, env=env)
            if actual != expected:
                raise SystemExit(
                    f"{binary}: packet command {name} {columns}\n"
                    f"expected {expected!r}\nactual   {actual!r}"
                )
    print(f"Packet command TSV: {len(CASES)} exact reference queries on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    main()
