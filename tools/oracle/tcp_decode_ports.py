#!/usr/bin/env python3
"""The TCP ports that any release registers for a dissector other than TLS (`tshark -G decodes`).

`crates/oxishark-core/src/dissect/tcp_ports.rs` is this list. A TLS record on one of these ports is
often shown by tshark as `tcp` alone (the dissector of the port takes the stream), and oxishark
marks such a frame in `frame.protocols` by the port table, not by the exact behaviour (#1241).

  tcp_decode_ports.py TSHARK...     print the Rust file for the union of these executables
"""

import subprocess
import sys


def ports(exe):
    out = subprocess.run([exe, "-G", "decodes"], capture_output=True, text=True, check=True).stdout
    found = set()
    for line in out.splitlines():
        table, _, rest = line.partition("\t")
        port, _, name = rest.partition("\t")
        if table == "tcp.port" and name not in ("tls", "ssl"):
            found.add(int(port))
    return found


def main():
    union = sorted(set().union(*(ports(exe) for exe in sys.argv[1:])))
    for line in (
        "//! The TCP ports that a release of tshark registers for a dissector other than TLS,",
        "//! made by `tools/oracle/tcp_decode_ports.py` from `tshark -G decodes` of 4.0.17,",
        "//! 4.2.2, 4.4.19, 4.6.4, 4.6.10 and 5.0.1. Sorted.",
        "",
    ):
        print(line)
    print(f"pub(super) const TCP_DECODE_PORTS: [u16; {len(union)}] = [")
    for at in range(0, len(union), 12):
        print("    " + ", ".join(map(str, union[at : at + 12])) + ",")
    print("];")


if __name__ == "__main__":
    main()
