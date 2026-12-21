"""Normalize producer metadata and compare selected-field PDML trees."""

import struct
import subprocess
import xml.etree.ElementTree as ET

import tshark_table
from raw_json import CLI, ROOT, pcapng


def cases():
    dns = (ROOT / "corpus/synthetic/dns_basic.pcap").read_bytes()
    fields = ["-eframe.number", "-eip.src", "-eudp.port", "-edns.qry.name", "-etcp.stream"]
    yield dns, fields
    for options in (
        ["-V"],
        ["-O", "ip,dns"],
        ["-Ounknown"],
        ["-Oframe", "-Odns"],
        ["-V", "-O", "frame"],
        ["-P"],
    ):
        yield dns, [*fields, *options]
    yield dns, [*fields, "-j", "tcp"]
    yield dns, ["-J", "ip.src udp", *fields, "-Eoccurrence=f"]
    yield dns, ["-jframe", *fields, "-Jdns", "-Y", "frame.number==2"]
    yield (
        dns,
        ["-eframe.time_relative", "-eframe.time_delta", "-eframe.time_delta_displayed", "-t", "dd"],
    )
    yield dns.replace(b"example", b'a&b<"c>'), fields
    yield dns, [*fields, "-eip.src", "-Eoccurrence=l"]
    yield dns, [*fields, "-Eoccurrence=f", "-Y", "frame.number==2"]
    yield dns, [*fields, "-Y", "frame.number==0"]
    yield dns[:32] + struct.pack("<II", 62, 123) + dns[40:102], ["-eframe.len", "-eframe.cap_len"]
    yield pcapng("<", sequence=[6, 3, 2]), ["-eframe.number", "-eframe.interface_id"]
    yield (ROOT / "web/examples/varied.pcap").read_bytes(), ["-eframe.number", "-c10"]


def normalized(tool, env, data, flags):
    args = [tool, "-nr", "-", "-Tpdml", *flags]
    xml = subprocess.check_output(args, input=data, env=env)
    root = ET.fromstring(xml)
    creator = root.attrib.pop("creator")
    if not root.attrib.pop("time") or not creator.startswith(
        "wireshark/" if tool == "tshark" else "oxishark/"
    ):
        raise SystemExit(f"invalid PDML metadata: {creator}")
    return ET.canonicalize(ET.tostring(root), strip_text=True)


def check():
    env = dict(tshark_table.our_env(), TZ="UTC", LC_ALL="C")
    for count, (data, flags) in enumerate(cases(), 1):
        if normalized("tshark", env, data, flags) != normalized(CLI, env, data, flags):
            raise SystemExit(f"PDML case {count} differs on {env['OXISHARK_COMPAT']}: {flags}")
    invalid = ["-nr", "-", "-Tpdml", "-eip.src", "-j", "no_such_layer"]
    data = next(cases())[0]
    for tool in ("tshark", CLI):
        result = subprocess.run(
            [tool, *invalid], input=data, capture_output=True, env=env, check=False
        )
        legacy = env["OXISHARK_COMPAT"].startswith("4.0.")
        if result.returncode != (0 if legacy else 1) or bool(result.stdout) != legacy:
            raise SystemExit(f"unexpected PDML layer validation: {tool}, {result.stderr}")
    for flags in (
        ["-x"],
        ["--hexdump", "frames"],
        ["--hexdump", "noascii"],
        ["-V", "-x"],
        ["-x", "-S", "__"],
    ):
        for args in (["-Tpdml", *flags], [*flags, "-Tpdml"]):
            ref, got = [
                subprocess.run(
                    [tool, "-nr", "-", *args, "-eframe.number"],
                    input=data,
                    capture_output=True,
                    env=env,
                    check=False,
                )
                for tool in ("tshark", CLI)
            ]
            if (ref.returncode, got.returncode, ref.stdout, got.stdout) != (
                1,
                1,
                b"",
                b"",
            ) or got.stderr != ref.stderr[ref.stderr.rfind(b"tshark:") :].replace(
                b"tshark:", b"oxishark:"
            ):
                raise SystemExit(f"PDML hex diagnostic differs for {args}")
    print(f"PDML: {count} exact trees on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
