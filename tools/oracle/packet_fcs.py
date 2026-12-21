"""Compare Ethernet payload bounds with pcapng packet flags (#472)."""

import struct
import subprocess

import tshark_table
from raw_json import CLI, pcapng


def sample(order, kind, fcs, cut=0, extra=0):
    options = struct.pack(order + "HHI", 2, 4, fcs << 5) + bytes(4)
    data = bytearray(pcapng(order, sequence=[kind], options=options))
    # Section header (28), two IDBs (32 each), packet prefix (28).
    size = struct.unpack_from(order + "I", data, 112)[0]
    captured = size - cut
    struct.pack_into(order + "II", data, 112, captured, size + extra)
    data[120 + captured : 120 + size + (-size % 4)] = bytes(-captured % 4)
    for at in (96, len(data) - 4):
        struct.pack_into(order + "I", data, at, len(data) - 92)
    return data


def check():
    env = tshark_table.our_env()
    fields = [
        "-Tfields",
        "-eframe.number",
        "-eframe.len",
        "-eframe.cap_len",
        "-eframe.packet_flags_fcs_length",
        "-eip.len",
        "-eudp.length",
        "-edns.id",
        "-edns.qry.name",
    ]
    count = 0
    for order in ("<", ">"):
        for kind in (6, 2):
            samples = [sample(order, kind, length) for length in range(16)]
            # A three-byte trailer can trigger a separate PRP heuristic (#477).
            hierarchy = b"".join(frame for n, frame in enumerate(samples) if n != 3)
            data = b"".join(samples)
            cuts = b"".join(sample(order, kind, 4, cut=i) for i in range(1, 8))
            cuts += b"".join(sample(order, kind, 4, extra=i) for i in range(1, 8))
            for opts in (
                fields,
                ["-Y", "dns.qry.name", *fields],
                ["-q", "-z", "io,phs"],
                ["-q", "-z", "io,phs,not dns.qry.name"],
                ["-q", "-z", "follow,udp,raw,0"],
            ):
                args = ["-nr-", *opts]
                capture = (hierarchy if opts[-1].startswith("io,phs") else data) + cuts
                want, got = [
                    subprocess.check_output([exe, *args], input=capture, env=env)
                    for exe in ("tshark", CLI)
                ]
                if want != got:
                    raise SystemExit(f"Packet FCS differs for {order}, block {kind}, {opts}")
                count += 1
    print(f"Packet FCS: {count} exact cases on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
