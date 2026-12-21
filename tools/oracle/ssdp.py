"""Compare hierarchy selection on fresh UDP port 1900 conversations (#272)."""

import struct
import subprocess

import tshark_table
from ntp import CLI, packet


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
    expected = subprocess.check_output(["tshark", *args], input=data)
    actual = subprocess.check_output([CLI, *args], input=data, env=env)
    if actual != expected or expected.count(b"Filter:") != number:
        raise SystemExit(f"SSDP hierarchy differs on {env['OXISHARK_COMPAT']}")
    print(f"SSDP hierarchy: {number} exact tables on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
