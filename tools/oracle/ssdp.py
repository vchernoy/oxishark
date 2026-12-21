"""Compare hierarchy selection on fresh UDP port 1900 conversations (#272)."""

import struct
import subprocess

import tshark_table
from ntp import CLI, packet


def labels(data, env):
    for mode, expr in (("fields", []), ("json", ["-Y", "ssdp"]), ("ek", [])):
        args = ["-nr", "-", "-T", mode, "-eframe.number", "-essdp", *expr]
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=env)
        if actual != expected:
            raise SystemExit(f"SSDP {mode} labels differ on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-q", "-r", "-"]
    cases = [
        b"",
        b"hello",
        b"hello\r\n",
        b"M-SE",
        bytes(20),
        bytes(range(20)),
        b"\x1bm\x81\x80\0\x02" + bytes(48),
        b"M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n",
        b"M-SEARCH * HTTP/1.1\r\nH",
        b"NOTIFY * HTTP/1.1\r\nHost",
        b"NOTIFY * HTTP/1.1\r\nHost:",
        b"NOTIFY * HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"Host: a\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    ]
    samples = [(body, None) for body in cases] + [(bytes(20), n) for n in (0, 1, 2, 13)]
    samples.append((b"M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n", 22))
    number = 0
    for v6 in (False, True):
        for idx, (payload, cut) in enumerate(samples):
            for src, dst in ((61000 + idx, 1900), (1900, 62000 + idx)):
                data.extend(packet(v6, src, dst, payload, cut))
                number += 1
                args.extend(["-z", f"io,phs,frame.number=={number}"])
    labels(data, env)
    expected = subprocess.check_output(["tshark", *args], input=data)
    actual = subprocess.check_output([CLI, *args], input=data, env=env)
    if actual != expected or expected.count(b"Filter:") != number:
        raise SystemExit(f"SSDP hierarchy differs on {env['OXISHARK_COMPAT']}")
    print(f"SSDP hierarchy: {number} exact tables on {env['OXISHARK_COMPAT']}")


def conversations():
    env = tshark_table.our_env()
    messages = [
        b"GET / HTTP/1.1\r\n\r\n",
        b"M-SEARCH * HTTP/1.1\r\n\r\n",
        b"Host: a\r\n\r\n",
        bytes(20),
        b"NOTIFY * HTTP/1.1\r\n\r\n",
        b"SUBSCRIBE * HTTP/1.1\r\n\r\n",
        b"UNSUBSCRIBE * HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
    ]
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    args = ["-n", "-q", "-r", "-", "-z", "io,phs", "-z", "io,phs,ssdp"]
    number = 0
    for v6 in (False, True):
        for i, message in enumerate(messages):
            port = 61000 + i
            reply = bytearray(packet(v6, 1900, port, bytes(20)))
            start, width = (38, 16) if v6 else (42, 4)
            mid = start + width
            reply[start:mid], reply[mid : mid + width] = reply[mid : mid + width], reply[start:mid]
            for datagram in (
                packet(v6, port, 1900, bytes(20)),
                packet(v6, port, 1900, message),
                packet(v6, port, 1900, bytes(20)),
                reply,
                packet(v6, port, 1900, b""),
                packet(v6, port + 100, 1900, bytes(20)),
            ):
                data.extend(datagram)
                number += 1
                args.extend(["-z", f"io,phs,frame.number=={number}"])
    labels(data, env)
    expected = subprocess.check_output(["tshark", *args], input=data)
    actual = subprocess.check_output([CLI, *args], input=data, env=env)
    if actual != expected or expected.count(b"Filter:") != number + 2:
        raise SystemExit(f"SSDP conversation differs on {env['OXISHARK_COMPAT']}")
    limited = subprocess.run(
        [CLI, "-nr", "-", "-q", "-z", "io,phs"],
        input=data,
        capture_output=True,
        env={**env, "OXISHARK_MAX_FLOWS": "1"},
        check=False,
    )
    if limited.returncode != 2 or b"too many SSDP conversations" not in limited.stderr:
        raise SystemExit("SSDP flow limit was ignored")
    print(f"SSDP conversations: {number + 2} exact tables and flow limit")


def decode_as():
    env = tshark_table.our_env()
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    message = b"M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n"
    for v6 in (False, True):
        for src, dst in ((61000, 42000), (42001, 61001), (42002, 61002), (61003, 42003)):
            for payload in (bytes(20), message, bytes(20), b"HTTP/1.1 200 OK\r\n\r\n", b""):
                data.extend(packet(v6, src, dst, payload))
    count = 0
    for rules in (
        ["42000,ssdp"],
        ["42000-42002,ssdp"],
        ["42000:4,ssdp", "42001,data"],
        ["42000,data", "42000,ssdp"],
    ):
        args = ["-n", "-r", "-"]
        for rule in rules:
            args.extend(["-d", "udp.port==" + rule])
        for mode, expr in (
            ("fields", ""),
            ("fields", "ssdp"),
            ("fields", "http"),
            ("fields", "http.request.method"),
            ("json", "ssdp"),
            ("ek", "http.host"),
        ):
            cmd = [
                *args,
                "-T",
                mode,
                "-eframe.number",
                "-eudp.srcport",
                "-essdp",
                "-ehttp.request.method",
                "-ehttp.host",
                "-ehttp.response.code",
            ]
            if expr:
                cmd.extend(["-Y", expr])
            expected = subprocess.check_output(["tshark", *cmd], input=data)
            actual = subprocess.check_output([CLI, *cmd], input=data, env=env)
            if expected != actual:
                raise SystemExit(
                    f"SSDP Decode As differs for {rules} {mode} {expr} on {env['OXISHARK_COMPAT']}"
                )
            count += 1
    print(f"SSDP Decode As: {count} exact outputs")


if __name__ == "__main__":
    check()
    conversations()
    decode_as()
