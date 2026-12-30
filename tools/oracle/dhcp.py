"""Compare DHCP over UDP: fields at each header cut, options, and which messages are short."""

import struct
import subprocess

import tshark_table
from ah import CLI
from ntp import packet


def controls(env, request):
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for src, dst in [
            (68, 67),
            (67, 68),
            (60000, 61000),
            (61000, 60000),
            (67, 60000),
            (60000, 68),
            (60001, 61000),
        ]:
            for cut in (6, None):
                data.extend(packet(v6, src, dst, request, cut))
    disable = ["--disable-protocol", "dhcp"]
    enable = ["--enable-protocol=dhcp"]
    bind = ["-d", "udp.port==60000-60001,dhcp"]
    rules = [
        bind,
        disable,
        [*disable, *bind],
        [*disable, *enable],
        [*enable, *disable],
        ["-d", "udp.port==67,data"],
        [*bind, "-d", "udp.port==60000,data"],
        ["--disable-protocol=dhcp,ntp"],
    ]
    for options in rules:
        for expr in ("", "dhcp", "not dhcp", "dhcp.id == 0x01223344"):
            args = ["-nr", "-", *options, "-Tfields", "-eframe.number", "-edhcp.id", "-edhcp.type"]
            if expr:
                args += ["-Y", expr]
            want = subprocess.check_output(["tshark", *args], input=data, env=env)
            for extra in ([], ["--reference"]):
                got = subprocess.check_output([CLI, *args, *extra], input=data, env=env)
                if want != got:
                    raise SystemExit(
                        f"DHCP control mismatch on {env['OXISHARK_COMPAT']} "
                        f"{options} {expr!r} {extra}: {want[:100]!r} vs {got[:100]!r}"
                    )


OPTION_FIELDS = [
    "dhcp.option.subnet_mask",
    "dhcp.option.router",
    "dhcp.option.time_server",
    "dhcp.option.name_server",
    "dhcp.option.domain_name_server",
    "dhcp.option.log_server",
    "dhcp.option.quotes_server",
    "dhcp.option.lpr_server",
    "dhcp.option.impress_server",
    "dhcp.option.resource_location_server",
    "dhcp.option.hostname",
    "dhcp.option.boot_file_size",
    "dhcp.option.merit_dump_file",
    "dhcp.option.domain_name",
    "dhcp.option.swap_server",
    "dhcp.option.root_path",
    "dhcp.option.extension_path",
    "dhcp.option.ip_forwarding",
    "dhcp.option.non_local_source_routing",
    "dhcp.option.policy_filter.ip",
    "dhcp.option.policy_filter.subnet_mask",
    "dhcp.option.max_datagram_reassembly_size",
    "dhcp.option.default_ip_ttl",
    "dhcp.option.path_mtu_aging_timeout",
    "dhcp.option.path_mtu_plateau_table_item",
    "dhcp.option.interface_mtu",
    "dhcp.option.all_subnets_are_local",
    "dhcp.option.broadcast_address",
    "dhcp.option.perform_mask_discovery",
    "dhcp.option.mask_supplier",
    "dhcp.option.perform_router_discover",
    "dhcp.option.router_solicitation_address",
    "dhcp.option.static_route.ip",
    "dhcp.option.static_route.router",
    "dhcp.option.trailer_encapsulation",
    "dhcp.option.arp_cache_timeout",
    "dhcp.option.ethernet_encapsulation",
    "dhcp.option.tcp_default_ttl",
    "dhcp.option.tcp_keepalive_interval",
    "dhcp.option.tcp_keepalive_garbage",
    "dhcp.option.nis_domain",
    "dhcp.option.nis_server",
    "dhcp.option.ntp_server",
    "dhcp.option.netbios_over_tcpip_name_server",
    "dhcp.option.netbios_over_tcpip_dd_name_server",
    "dhcp.option.netbios_over_tcpip_node_type",
    "dhcp.option.netbios_over_tcpip_scope",
    "dhcp.option.xwindows_system_font_server",
    "dhcp.option.xwindows_system_display_manager",
    "dhcp.option.requested_ip_address",
    "dhcp.option.ip_address_lease_time",
    "dhcp.option.option_overload",
    "dhcp.option.dhcp",
    "dhcp.option.dhcp_server_id",
    "dhcp.option.request_list_item",
    "dhcp.option.message",
    "dhcp.option.dhcp_max_message_size",
    "dhcp.option.renewal_time_value",
    "dhcp.option.rebinding_time_value",
    "dhcp.option.vendor_class_id",
    "dhcp.option.nis_plus_domain",
    "dhcp.option.nis_plus_server",
    "dhcp.option.tftp_server_name",
    "dhcp.option.bootfile_name",
    "dhcp.option.mobile_ip_home_agent",
    "dhcp.option.smtp_server",
    "dhcp.option.pop3_server",
    "dhcp.option.nntp_server",
    "dhcp.option.default_www_server",
    "dhcp.option.default_finger_server",
    "dhcp.option.default_irc_server",
    "dhcp.option.streettalk_server",
    "dhcp.option.streettalk_da_server",
    "dhcp.option.client_system_architecture",
    "dhcp.option.private_proxy_autodiscovery",
    "dhcp.secs",
    "dhcp.flags",
    "dhcp.server",
    "dhcp.file",
    "dhcp.cookie",
    "dhcp.option.type",
    "dhcp.option.end",
    "dhcp.option.length",
    "dhcp.fqdn.flags",
    "dhcp.fqdn.mbz",
    "dhcp.fqdn.n",
    "dhcp.fqdn.e",
    "dhcp.fqdn.o",
    "dhcp.fqdn.s",
    "dhcp.fqdn.rcode1",
    "dhcp.fqdn.rcode2",
    "dhcp.fqdn.name",
]


FQDN_BODIES = [
    b"",
    b"\x00",
    b"\x00\x00",
    b"\x00\x00\x00",
    b"\x01\x00\x00a.b",
    b"\x05\x00\x00host.example.com",
    b"\x0f\xff\x00x",
    b"\x04\x00\x00\x03abc\x00",
    b"\x00\x00\x00h\x00x",
    b"\x0a\x01\x02AB",
    b"\x0c\x00\x00\x04host\x07example\x03com\x00",
    b"\xf0\x00\x00z",
    b"\xa5\x00\x00\x01a\x01b",
    b"\x04\x00\x00\x01a\x01b",
    b"\x04\x00\x00\x00",
    b"\x04\x00\x00\x05ab",
    b"\x04\x00\x00\x03abc",
    b"\x04\x00\x00\x01a\x00\x01b",
]


def message(options, hw_type=1, hw_len=6, op=1, secs=0, flags=0, sname=b"", file=b"", cookie=True):
    chaddr = bytes(range(6)) + bytes(10)
    head = bytes([op, hw_type, hw_len, 0]) + bytes.fromhex("01223344")
    head += struct.pack(">HH", secs, flags) + bytes(16)
    tail = bytes([99, 130, 83, 99]) if cookie else bytes(4)
    return head + chaddr + sname.ljust(64, b"\0") + file.ljust(128, b"\0") + tail + options


def option_messages(version):
    """Every decoded option with bodies of nine lengths, plus structure around the options."""
    from_code = [
        *range(1, 77),
        93,
        252,
    ]
    out = []
    for code in from_code:
        # 43, 63, 77 and 82 hold sub-options. Option overload makes 4.6 read the file and server
        # name areas as options (#631).
        if code in (53, 61, 43, 63, 77, 82) or (code == 52 and version >= "4.6"):
            continue
        for length in range(10):
            for fill in (None, 0, 255):
                body = bytes(range(0x41, 0x41 + length)) if fill is None else bytes([fill]) * length
                out.append(bytes([code, length]) + body + bytes([255]))
    out.append(bytes([53, 1, 5, 255]))
    texts = [b"a\0b", "caf\u00e9".encode(), b"\xff\xfe", b"abc\0", b"\0", b'a"b\\c']
    if version < "4.4":
        # Newer releases escape a control character differently (#630).
        texts.append(b"a\tb")
    for text in texts:
        out.append(bytes([12, len(text)]) + text + bytes([255]))
    # Padding, trailing bytes, repeated and truncated options, a missing end.
    out += [
        bytes([0, 0, 0, 255, 0, 0]),
        bytes([255, 0, 0, 12, 2, 65, 66]),
        bytes([12, 1, 65, 12, 1, 66, 255]),
        bytes([3, 4, 1, 2, 3, 4, 3, 4, 5, 6, 7, 8, 255]),
        bytes([12, 5, 65]),
        bytes([12, 5]),
        bytes([12]),
        bytes([3, 8, 1, 2, 3, 4]),
        bytes([1, 4, 255, 255, 255, 0]),
        bytes([0, 12, 1, 65, 0, 255]),
        bytes([12, 1, 65, 1, 4, 1, 2, 3, 4, 12, 1, 66, 12, 1, 67, 255]),
        *[bytes([81, len(b)]) + b + bytes([255]) for b in FQDN_BODIES],
        bytes([3, 6, 1, 1, 1, 1, 65, 66, 3, 6, 67, 68, 2, 2, 2, 2, 255]),
        bytes([55, 2, 1, 2, 55, 1, 3, 255]),
        bytes([51, 2, 0, 0, 51, 2, 0, 5, 255]),
        bytes([12, 1, 65, 12, 1, 66, 12, 1, 67]),
        b"",
    ]
    return [message(options) for options in out]


def header_messages(version):
    out = []
    for secs, flags in [(0, 0), (5, 0x8000), (65535, 0xFFFF), (1, 0x7FFF), (300, 0x0001)]:
        out.append(message(bytes([255]), secs=secs, flags=flags))
    for sname, file in [
        (b"server1", b""),
        (b"", b"boot/pxe.0"),
        (b"a" * 64, b"b" * 128),
        (b"tab\there" if version < "4.4" else b"tab there", b"x\0y"),
        (b"\xc3\xa9", b"\xff"),
    ]:
        out.append(message(bytes([255]), sname=sname, file=file))
    out.append(message(bytes([255]), cookie=False))
    return out


def options_check(env):
    version = env["OXISHARK_COMPAT"]
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for payload in option_messages(version) + header_messages(version):
        data.extend(packet(False, 68, 67, payload))
    # Snapshot cuts through the fixed fields and the first options.
    for payload in header_messages(version)[:2] + option_messages(version)[40:42]:
        for cut in range(0, len(payload) + 1, 1):
            data.extend(packet(False, 68, 67, payload, cut))
    names = ["frame.number", "dhcp.type", *OPTION_FIELDS]
    args = ["-nr", "-", "-Tfields", "-Eoccurrence=a", "-Eaggregator=|"]
    args += ["-e" + name for name in names]
    want = subprocess.check_output(["tshark", *args], input=bytes(data), env=env)
    got = subprocess.check_output([CLI, *args], input=bytes(data), env=env)
    if want != got:
        diffs = []
        seen = set()
        for number, (a, b) in enumerate(zip(want.splitlines(), got.splitlines(), strict=False), 1):
            for name, x, y in zip(names, a.split(b"\t"), b.split(b"\t"), strict=False):
                if x != y and name not in seen:
                    seen.add(name)
                    diffs.append(f"frame {number} {name}: {x!r} vs {y!r}")
        raise SystemExit(f"DHCP options differ on {env['OXISHARK_COMPAT']}: " + "; ".join(diffs))
    print(f"DHCP options: {len(names)} fields on {env['OXISHARK_COMPAT']}", flush=True)


def malformed_options(env):
    """Complete wire option truncation: reference and both filter evaluators (#1145)."""
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for options in (
        bytes.fromhex("0c14616263"),  # declared body runs off the end
        bytes.fromhex("0c"),  # length byte missing
        bytes.fromhex("0c03616263ff"),  # exact body followed by end
        bytes.fromhex("ff0c"),  # trailing bytes after end are not options
        bytes.fromhex("0000ff"),  # pad options have no length
    ):
        data.extend(packet(False, 68, 67, message(options)))
    args = ["-nr", "-", "-Y", "_ws.malformed", "-Tfields", "-eframe.number"]
    want = subprocess.check_output(["tshark", *args], input=data, env=env)
    print(f"DHCP option truncation on {env['OXISHARK_COMPAT']}: {want!r}", flush=True)
    if env["OXISHARK_COMPAT"].startswith("4.2") and want != b"1\n2\n":
        raise SystemExit(f"DHCP 4.2 reproduction changed: {want!r}")
    for extra in ([], ["--reference"]):
        got = subprocess.check_output([CLI, *args, *extra], input=data, env=env)
        if want != got:
            raise SystemExit(f"DHCP malformed selection {extra}: {want!r} vs {got!r}")
    args = ["-nr", "-", "-q", "-z", "io,phs"]
    want = subprocess.check_output(["tshark", *args], input=data, env=env)
    got = subprocess.check_output([CLI, *args], input=data, env=env)
    if want != got:
        raise SystemExit(f"DHCP malformed hierarchy: {want!r} vs {got!r}")
    print("DHCP malformed options: exact hierarchy and both filter selections", flush=True)


def cut_messages(env):
    """Messages that end on the wire or in the capture: marks, hierarchy and fields (#1349)."""
    options = bytes.fromhex("35010137030103060c046e616d65350103")
    messages = [
        message(options + b"\xff" + bytes(50)),
        message(options, op=2, sname=b"server", file=b"boot"),
        message(options + b"\x0f\x20abc", op=2),  # a name that ends behind the message
        message(options + b"\xff", hw_len=0),
        message(options + b"\xff", hw_len=17),
        message(options + b"\xff", hw_len=16, op=2),
        # Without the cookie the options start behind 64 bytes.
        message(bytes(60) + options + b"\xff\0\0", cookie=False),
        message(bytes(60) + options, op=2, cookie=False),
    ]
    edges = (3, 4, 8, 12, 28, 34, 44, 45, 108, 109, 236, 240, 243, 250, 260, 300, 303)
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    count = 0
    for body in messages:
        near = {edge + step for edge in edges for step in (-1, 0, 1)} | {0, 1, len(body)}
        lengths = sorted(n for n in near if n <= len(body))
        for wire in lengths:
            for cut in lengths:
                if cut <= wire:
                    data.extend(packet(count % 2 == 1, 67, 68, body[:wire], cut))
                    count += 1
    names = ("dhcp.type", "dhcp.id", "dhcp.option.type", "dhcp.option.dhcp", "dhcp.option.hostname")
    for what in (
        ["-Tfields", "-eframe.number", "-Y_ws.short"],
        ["-Tfields", "-eframe.number", "-Y_ws.malformed"],
        ["-Tfields", "-eframe.number", *["-e" + name for name in names]],
        ["-q", "-zio,phs"],
    ):
        args = ["-nr", "-", *what]
        want = subprocess.check_output(["tshark", *args], input=data, env=env)
        got = subprocess.check_output([CLI, *args], input=data, env=env)
        if want != got or not want:
            raise SystemExit(f"cut DHCP messages differ on {env['OXISHARK_COMPAT']}: {what}")
    print(f"DHCP: {count} cut messages on {env['OXISHARK_COMPAT']}", flush=True)


def client_identifiers():
    """Option 61 bodies and hardware address shapes (#554)."""
    data = bytearray()
    chaddr = bytes(range(6)) + bytes(10)

    def message(options, hw_type=1, hw_len=6, op=1):
        head = bytes([op, hw_type, hw_len, 0]) + bytes.fromhex("01223344") + bytes(20)
        return head + chaddr + bytes(192) + bytes([99, 130, 83, 99]) + options

    # Every hardware type with the seven-byte body, then other body lengths.
    for kind in range(256):
        body = bytes([61, 7, kind]) + bytes(range(1, 7)) + bytes([255])
        data.extend(packet(False, 68, 67, message(body)))
    for kind in (0, 1, 2, 6, 32, 255):
        for length in range(0, 14):
            body = bytes([61, length]) + bytes([kind] * min(length, 1)) + bytes(range(1, length))
            data.extend(packet(False, 68, 67, message(body + bytes([255]))))
    # Two options, truncated bodies, padding, and options after a message type.
    for options in (
        bytes([53, 1, 1, 61, 7, 1, 0, 1, 2, 3, 4, 5, 61, 7, 1, 0, 1, 2, 3, 4, 6, 255]),
        bytes([61, 7, 1, 0, 1, 2]),
        bytes([61, 7]),
        bytes([61]),
        bytes([0, 0, 61, 7, 6, 9, 9, 9, 9, 9, 9, 0, 255]),
        bytes([61, 7, 1, 0, 1, 2, 3, 4, 5, 12, 5, 65]),
    ):
        data.extend(packet(False, 68, 67, message(options)))
    # The hardware address of the fixed header.
    for kind, length in [(1, 6), (6, 6), (2, 6), (0, 6), (1, 0), (1, 4), (1, 7), (1, 16), (1, 17)]:
        for op in (1, 2):
            payload = message(bytes([53, 1, 1, 255]), kind, length, op)
            for cut in (len(payload), 28, 30, 33, 34, 35, 43, 44, 100, 236, 240):
                data.extend(packet(False, 68, 67, payload, cut))
    return data


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    fixed = bytes.fromhex("0101060101223344000000000a0000010a0000020a0000030a000004") + bytes(208)
    request = fixed + bytes.fromhex("63825363350101ff")
    controls(env, request)
    options_check(env)
    malformed_options(env)
    cut_messages(env)
    for v6 in (False, True):
        for src, dst in [
            (68, 67),
            (67, 68),
            (67, 67),
            (68, 68),
            (40000, 67),
            (67, 40000),
            (40000, 68),
            (68, 40000),
            (40000, 40001),
        ]:
            data.extend(packet(v6, src, dst, request))
    data.extend(client_identifiers())
    for body in (request, bytes(244), bytes([2]) + fixed[1:] + bytes(8)):
        for cut in range(len(body) + 1):
            data.extend(packet(False, 68, 67, body, cut))
            data.extend(packet(False, 68, 67, body[:cut]))
    names = [
        "frame.number",
        "dhcp.type",
        "dhcp.hw.type",
        "dhcp.hw.len",
        "dhcp.hops",
        "dhcp.id",
        "dhcp.ip.client",
        "dhcp.ip.your",
        "dhcp.ip.server",
        "dhcp.ip.relay",
        "dhcp.hw.mac_addr",
    ]
    filters = (
        "",
        "dhcp",
        "not dhcp",
        "dhcp.type == 1",
        "dhcp.hw.type == 0x01",
        "dhcp.hw.len == 6",
        "dhcp.hops == 1",
        "dhcp.id == 0x01223344",
        "dhcp.ip.client == 10.0.0.1",
        "dhcp.ip.your == 10.0.0.2",
        "dhcp.ip.server == 10.0.0.3",
        "dhcp.ip.relay == 10.0.0.4",
        "dhcp.hw.mac_addr == 00:01:02:03:04:05",
        "dhcp.hw.mac_addr == 01:02:03:04:05:06",
        "dhcp.hw.type == 0x06",
        "dhcp.hw.type == 0x20",
    )
    for expr in filters:
        args = [
            "-nr",
            "-",
            "-Tfields",
            "-Eoccurrence=a",
            "-Eaggregator=|",
            *["-e" + name for name in names],
        ]
        if expr:
            args += ["-Y", expr]
        want, got = [
            subprocess.check_output([cmd, *args], input=data, env=env) for cmd in ("tshark", CLI)
        ]
        if want != got:
            raise SystemExit(f"DHCP differs on {env['OXISHARK_COMPAT']} for {expr!r}")
    print(f"DHCP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}", flush=True)


if __name__ == "__main__":
    check()
