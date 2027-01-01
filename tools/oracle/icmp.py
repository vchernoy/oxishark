"""Compare ICMP and ICMPv6 fields on the generated message types, cut at every length.

Each frame of `tools/corpus/gen_icmp.py` is sent three ways: whole, cut by the snapshot length
at every byte of the message (the frame stays long on the wire), and cut on the wire (the IP
length shrinks with it, so the message itself is short). tshark and oxishark must print the same
`-T fields` row for every one of them, and select the same frames with a few display filters.
"""

import os
import struct
import subprocess
import sys
from pathlib import Path

import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
sys.path.insert(0, str(ROOT / "tools/corpus"))

import gen_icmp  # noqa: E402

V4 = [
    "ip.src",
    "ipv6.src",
    "udp.srcport",
    "tcp.srcport",
    "icmp.type",
    "icmp.code",
    "icmp.checksum",
    "icmp.checksum.status",
    "icmp.checksum_bad",
    "icmp.ident",
    "icmp.ident_le",
    "icmp.seq",
    "icmp.seq_le",
    "icmp.unused",
    "icmp.mtu",
    "icmp.pointer",
    "icmp.redir_gw",
    "icmp.originate_timestamp",
    "icmp.receive_timestamp",
    "icmp.transmit_timestamp",
    "icmp.address_mask",
    "icmp.num_addrs",
    "icmp.addr_entry_size",
    "icmp.lifetime",
    "icmp.router_address",
    "icmp.pref_level",
    "icmp.length",
    "icmp.length.original_datagram",
    "icmp.ext",
    "icmp.ext.version",
    "icmp.ext.res",
    "icmp.ext.checksum",
    "icmp.ext.checksum.status",
    "icmp.ext.checksum_bad",
    "icmp.ext.length",
    "icmp.ext.class",
    "icmp.ext.ctype",
    "icmp.ext.data",
    "icmp.mpls.label",
    "icmp.mpls.exp",
    "icmp.mpls.s",
    "icmp.mpls.ttl",
    "icmp.mpls.data",
    "icmp.int_info.role",
    "icmp.int_info.reserved",
    "icmp.int_info.ifindex",
    "icmp.int_info.ipaddr",
    "icmp.int_info.name_present",
    "icmp.int_info.mtu_present",
    "icmp.int_info.index",
    "icmp.int_info.afi",
    "icmp.int_info.ipv4",
    "icmp.int_info.ipv6",
    "icmp.int_info.name_length",
    "icmp.int_info.name",
    "icmp.int_info.mtu",
    "icmp.int_ident.name",
    "icmp.int_ident.index",
    "icmp.int_ident.afi",
    "icmp.int_ident.addr_length",
    "icmp.int_ident.reserved",
    "icmp.int_ident.ipv4",
    "icmp.int_ident.ipv6",
    "icmp.int_ident.address",
]
V6 = [
    "icmpv6.type",
    "icmpv6.code",
    "icmpv6.checksum",
    "icmpv6.checksum.status",
    "icmpv6.checksum_bad.expert",
    "icmpv6.echo.identifier",
    "icmpv6.echo.sequence_number",
    "icmpv6.reserved",
    "icmpv6.nd.ra.cur_hop_limit",
    "icmpv6.nd.ra.flag",
    "icmpv6.nd.ra.flag.m",
    "icmpv6.nd.ra.flag.o",
    "icmpv6.nd.ra.flag.h",
    "icmpv6.nd.ra.flag.prf",
    "icmpv6.nd.ra.flag.p",
    "icmpv6.nd.ra.flag.s",
    "icmpv6.nd.ra.flag.rsv",
    "icmpv6.nd.ra.router_lifetime",
    "icmpv6.nd.ra.reachable_time",
    "icmpv6.nd.ra.retrans_timer",
    "icmpv6.nd.ns.target_address",
    "icmpv6.nd.na.flag",
    "icmpv6.nd.na.flag.r",
    "icmpv6.nd.na.flag.s",
    "icmpv6.nd.na.flag.o",
    "icmpv6.nd.na.flag.rsv",
    "icmpv6.nd.na.target_address",
    "icmpv6.nd.rd.target_address",
    "icmpv6.rd.na.destination_address",
    "icmpv6.opt",
    "icmpv6.opt.type",
    "icmpv6.opt.length",
    "icmpv6.opt.reserved",
    "icmpv6.opt.linkaddr",
    "icmpv6.opt.src_linkaddr",
    "icmpv6.opt.target_linkaddr",
    "icmpv6.opt.prefix.length",
    "icmpv6.opt.prefix.flag",
    "icmpv6.opt.prefix.flag.l",
    "icmpv6.opt.prefix.flag.a",
    "icmpv6.opt.prefix.flag.r",
    "icmpv6.opt.prefix.flag.p",
    "icmpv6.opt.prefix.flag.reserved",
    "icmpv6.opt.prefix.valid_lifetime",
    "icmpv6.opt.prefix.preferred_lifetime",
    "icmpv6.opt.prefix",
    "icmpv6.opt.route_info.flag",
    "icmpv6.opt.route_info.flag.route_preference",
    "icmpv6.opt.route_info.flag.reserved",
    "icmpv6.opt.route_lifetime",
    "icmpv6.opt.mtu",
    "icmpv6.opt.advertisement_interval",
    "icmpv6.opt.rdnss.lifetime",
    "icmpv6.opt.rdnss",
    "icmpv6.opt.dnssl.lifetime",
    "icmpv6.opt.dnssl",
    "icmpv6.unknown_data.expert",
    "icmpv6.undecoded.option",
    "icmpv6.mtu",
    "icmpv6.pointer",
    "icmpv6.mld.maximum_response_delay",
    "icmpv6.mld.multicast_address",
    "icmpv6.mld.maximum_response_code",
    "icmpv6.mld.flag",
    "icmpv6.mld.flag.s",
    "icmpv6.mld.flag.qrv",
    "icmpv6.mld.flag.reserved",
    "icmpv6.mld.qqi",
    "icmpv6.mld.nb_sources",
    "icmpv6.mld.source_address",
    "icmpv6.mldr.nb_mcast_records",
    "icmpv6.mldr.mar",
    "icmpv6.mldr.mar.record_type",
    "icmpv6.mldr.mar.aux_data_len",
    "icmpv6.mldr.mar.nb_sources",
    "icmpv6.mldr.mar.multicast_address",
    "icmpv6.mldr.mar.source_address",
    "icmpv6.mldr.mar.auxiliary_data",
    "icmpv6.opt.home_agent_preference",
    "icmpv6.opt.home_agent_lifetime",
    "icmpv6.opt.captive_portal",
    "icmpv6.opt.pref64.scaled_lifetime",
    "icmpv6.opt.pref64.plc",
    "icmpv6.opt.pref64.prefix",
]

NESTED = [
    "ip.src",
    "ip.proto",
    "ipv6.src",
    "ipv6.nxt",
    "icmp.type",
    "icmpv6.type",
    "udp.srcport",
    "dns.id",
    "dns.qry.name",
]
QUOTED = [
    "ip.src",
    "ipv6.src",
    "udp.srcport",
    "udp.length",
    "udp.checksum",
    "tcp.srcport",
    "tcp.seq",
    "tcp.ack",
    "tcp.flags",
    "tcp.window_size_value",
    "tcp.checksum",
    "icmp.type",
    "icmp.ident",
    "icmp.length",
    "sctp.srcport",
]
FILTERS = ["icmp", "icmpv6", "icmp.type == 8", "icmp.ext", "icmp.checksum_bad"]


def known(names):
    have = tshark_table.known_fields()
    return [n for n in names if n in have]


def records(frames, v6):
    """Whole, snapshot-cut and wire-cut copies of every frame, as pcap records."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    start = 14 + (40 if v6 else 20)
    count = 0

    def add(data, orig):
        nonlocal count
        count += 1
        out.extend(struct.pack("<IIII", 1700000000 + count, 0, len(data), orig))
        out.extend(data)

    for frame in frames:
        add(frame, len(frame))
        for cut in range(14, len(frame)):
            add(frame[:cut], len(frame))
        # A message cut on the wire inside an extension object is not compared: tshark reads
        # past the object there (#TBD).
        for cut in range(start, len(frame) if len(frame) - start <= 136 else 0):
            wire = bytearray(frame[:cut])
            if v6:
                wire[18:20] = struct.pack(">H", cut - start)
            else:
                wire[16:18] = struct.pack(">H", cut - 14)
            add(bytes(wire), cut)
    return bytes(out)


def check(label, frames, v6, fields, options=(), filters=FILTERS):
    data = records(frames, v6)
    env = tshark_table.our_env()
    columns = ["frame.number", "frame.cap_len", "frame.len", *known(fields)]
    for expr in ["", *filters]:
        args = ["-nr", "-", *options, "-Tfields", "-Eaggregator=|", "-Eoccurrence=a"]
        args += [f"-e{name}" for name in columns]
        if expr:
            args += ["-Y", expr]
        ref, got = [
            subprocess.run([tool, *args], input=data, env=env, capture_output=True, check=False)
            for tool in ("tshark", CLI)
        ]
        if ref.stdout != got.stdout:
            a, b = ref.stdout.split(b"\n"), got.stdout.split(b"\n")
            for x, y in zip(a, b, strict=False):
                if x != y:
                    cells = x.split(b"\t")
                    names = [
                        f"{n}: tshark {p.decode()!r} oxishark {q.decode()!r}"
                        for n, p, q in zip(columns, cells, y.split(b"\t"), strict=False)
                        if p != q
                    ]
                    where = f"frame {cells[0].decode()} (captured {cells[1].decode()})"
                    sys.exit(f"{label} differs for {expr!r} in {where}:\n" + "\n".join(names))
            sys.exit(f"{label} differs for {expr!r}: {len(a)} against {len(b)} rows")
    print(f"{label}: {len(frames)} messages, {len(filters) + 1} selections, identical rows")


def check_short_quotes():
    """The snapshot cuts the quoted IPv4 or IPv6 packet at every byte (#726)."""
    data = (ROOT / "corpus/synthetic/edge_seed100.pcap").read_bytes()
    expected = [*range(918, 946), *range(994, 1042)]
    scope = (
        "(frame.number >= 918 && frame.number <= 945) || "
        "(frame.number >= 994 && frame.number <= 1041)"
    )
    args = ["-nr-", "-Y", f"({scope}) && _ws.short", "-Tfields", "-eframe.number"]
    env = tshark_table.our_env()
    for cmd in (["tshark"], [CLI], [CLI, "--reference"]):
        result = subprocess.check_output([*cmd, *args], input=data, env=env)
        if list(map(int, result.split())) != expected:
            sys.exit(f"short ICMP quotes: {cmd} selected {result!r}")
    print(f"ICMP quotes: {len(expected)} short frames match tshark with both evaluators")


def check_lengths(v6):
    """Lengths of the original datagram around the end of an error (#1242): which frames are
    malformed, also when the snapshot cuts them behind the quote, their fields, the protocol
    hierarchy and the packet list."""
    label = "ICMPv6 lengths" if v6 else "ICMP lengths"
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    count = 0
    for frame, quoted in gen_icmp.length_errors(v6):
        for cut in sorted({min(quoted, len(frame)), len(frame) - 1, len(frame)}):
            count += 1
            data += struct.pack("<IIII", 1700000000 + count, 0, cut, len(frame)) + frame[:cut]

    def run(cmd, args):
        return subprocess.check_output([*cmd, "-nr-", *args], input=bytes(data), env=env)

    malformed = ["-Y", "_ws.malformed", "-Tfields", "-eframe.number"]
    fields = ["-Eaggregator=|", "-Eoccurrence=a", *(f"-e{n}" for n in known(V6 if v6 else V4))]
    found = len(run(["tshark"], malformed).split())
    for args in (malformed, [*malformed, *fields], ["-q", "-z", "io,phs,_ws.malformed"]):
        ref = run(["tshark"], args)
        for cmd in ([CLI], [CLI, "--reference"]):
            if not found or run(cmd, args) != ref:
                sys.exit(f"{label}: {cmd} differs from tshark for {args}")
    lines = list(zip(*(run([tool], []).split(b"\n") for tool in ("tshark", CLI)), strict=True))
    for ref, got in lines:
        if ref != got and b"[oxishark] " not in got:
            sys.exit(f"{label}: tshark lists {ref!r}, oxishark {got!r}")
    equal = sum(ref == got and ref.endswith(b"[Malformed Packet]") for ref, got in lines)
    if not equal:
        sys.exit(f"{label}: every malformed line has the mark")
    print(f"{label}: {count} frames, {found} malformed like tshark's, {equal} equal list lines")


def check_extensions():
    """Errors with an extension structure, whole and with the capture cut at every byte of the
    structure (#1387)."""
    frames = []
    for frame, start in gen_icmp.extension_errors():
        frames += [(frame, size) for size in range(start - 1, len(frame) + 1)]
    fields = [n for n in V4 if n.startswith(("icmp.ext", "icmp.mpls", "icmp.int_"))]
    check_marks("ICMP extensions", frames, fields)


def check_types():
    """Messages of every type, cut at every length by the capture and on the wire (#1389)."""
    frames = []
    for message in gen_icmp.type_messages():
        whole = bytes(gen_icmp.frame(gen_icmp.M2, gen_icmp.M1, gen_icmp.Raw(message)))
        for size in range(1, len(message)):
            cut = bytearray(whole[: 34 + size])
            cut[16:18], cut[24:26] = struct.pack(">H", 20 + size), b"\0\0"
            cut[24:26] = struct.pack(">H", gen_icmp.csum(bytes(cut[14:34])))
            frames += [(whole, 34 + size), (bytes(cut), len(cut))]
        frames.append((whole, len(whole)))
    check_marks("ICMP types", frames, V4)


def check_short_lengths():
    """A length of the original datagram that ends inside the quoted packet (#1274): how much of
    the packet is shown, the marks and the protocol hierarchy."""
    check_marks("ICMP short lengths", [(f, len(f)) for f in gen_icmp.short_lengths()], QUOTED)


def check_search_lists():
    """DNS search list options (#1103): `_ws.malformed` and `_ws.short` of every cut of the frames."""
    if tshark_table.version().startswith("4.0"):
        return  # a message cut right after the option header is marked differently (#1496)
    frames = [(f, n) for f in gen_icmp.dnssl_options() for n in range(14, len(f) + 1)]
    check_marks("ICMPv6 search lists", frames, V6)


def check_marks(label, frames, names):
    """Compare fields, marks and the protocol hierarchy of `frames`, each with how many bytes of
    it are captured."""
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for frame, size in frames:
        data += struct.pack("<IIII", 1700000000, 0, size, len(frame)) + frame[:size]

    def run(cmd, args):
        return subprocess.check_output([*cmd, "-nr-", *args], input=bytes(data), env=env)

    fields = ["-Eaggregator=|", "-Eoccurrence=a", *(f"-e{n}" for n in known(names))]
    marks = [["-Y", m, "-Tfields", "-eframe.number"] for m in ("_ws.malformed", "_ws.short")]
    for args in (["-Tfields", *fields], *marks, ["-q", "-z", "io,phs"]):
        ref = run(["tshark"], args)
        for cmd in ([CLI], [CLI, "--reference"]):
            if (got := run(cmd, args)) != ref:
                pairs = enumerate(zip(ref.split(b"\n"), got.split(b"\n"), strict=False), 1)
                first = next((f"{n}: {a!r} {b!r}" for n, (a, b) in pairs if a != b), "length")
                sys.exit(f"{label}: {cmd} differs from tshark for {args}, line {first}")
    print(f"{label}: {len(frames)} frames with the fields and marks of tshark")


def first_fragment(frame, v6, number):
    """The frame as the first fragment of a longer datagram."""
    if not v6:
        header = bytearray(frame[14:34])
        header[6], header[10:12] = header[6] | 0x20, b"\0\0"
        header[10:12] = struct.pack(">H", gen_icmp.csum(bytes(header)))
        return frame[:14] + header + frame[34:]
    size = struct.unpack_from(">H", frame, 18)[0] + 8
    fragment = struct.pack(">BBHI", frame[20], 0, 1, number)
    return frame[:18] + struct.pack(">HB", size, 44) + frame[21:54] + fragment + frame[54:]


def check_first_fragments(v6):
    """The errors of `check_lengths()` in first fragments that are not put together: tshark calls
    those unreassembled, not malformed."""
    label = "ICMPv6 first fragments" if v6 else "ICMP first fragments"
    env = tshark_table.our_env()
    pieces = [
        first_fragment(frame, v6, i) for i, (frame, _) in enumerate(gen_icmp.length_errors(v6))
    ]
    option = f"-o{'ipv6' if v6 else 'ip'}.defragment:FALSE"

    def run(cmd, args, frames):
        data = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, piece in enumerate(frames):
            data += struct.pack("<IIII", 1700000000 + i, 0, len(piece), len(piece)) + piece
        cmd = [*cmd, "-nr-", option, *args]
        return subprocess.check_output(cmd, input=bytes(data), env=env)

    numbers = ["-Tfields", "-eframe.number"]
    found = [int(n) - 1 for n in run(["tshark"], ["-Y_ws.unreassembled", *numbers], pieces).split()]
    checks = [(["-Y_ws.malformed", *numbers], pieces)]
    if not v6:
        # Not for IPv6: io,phs does not take ipv6.defragment:FALSE.
        checks.append((["-q", "-zio,phs"], [pieces[i] for i in found]))
    for args, frames in checks:
        if not found or run([CLI], args, frames) != run(["tshark"], args, frames):
            sys.exit(f"{label}: oxishark differs from tshark for {args}")
    print(f"{label}: {len(pieces)} frames, {len(found)} unreassembled and none malformed")


def other_version(frames, v6):
    """The messages of `frames` (IPv6 if `v6`) behind a header of the other version of IP."""
    out = []
    for frame in frames:
        message = frame[54 if v6 else 34 :]
        if v6:
            head = bytearray(
                struct.pack(">BBHIBBH", 0x45, 0, 20 + len(message), 0, 64, 58, 0)
                + bytes([10, 0, 0, 1, 10, 0, 0, 2])
            )
            head[10:12] = struct.pack(">H", gen_icmp.csum(bytes(head)))
            out.append(frame[:12] + b"\x08\0" + head + message)
        else:
            head = struct.pack(">IHBB", 0x60000000, len(message), 1, 64)
            addresses = b"".join(b"\x20\x01" + bytes(13) + bytes([n]) for n in (1, 2))
            out.append(frame[:12] + b"\x86\xdd" + head + addresses + message)
    return out


if __name__ == "__main__":
    check_short_quotes()
    check_short_lengths()
    check_search_lists()
    check_extensions()
    check_types()
    for v6 in (False, True):
        check_lengths(v6)
        check_first_fragments(v6)
        label = "ICMPv6 errors in errors" if v6 else "ICMP errors in errors"
        check(label, gen_icmp.nested_errors(v6), v6, NESTED, filters=["udp", "dns", "icmpv6"])
    check("ICMP", gen_icmp.v4(), False, V4)
    # A quoted whole first fragment is dissected like any other quote without defragmentation.
    check("ICMP, no defragmentation", gen_icmp.v4(), False, V4, ["-o", "ip.defragment:FALSE"])
    if hasattr(gen_icmp, "v6"):
        check("ICMPv6", gen_icmp.v6() + gen_icmp.v6_options(), True, V6)
        check("ICMP over IPv6", other_version(gen_icmp.v4(), False), True, V4)
        check("ICMPv6 over IPv4", other_version(gen_icmp.v6(), True), False, V6)
