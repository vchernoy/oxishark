"""Check only the public SPI and sequence number in RFC 4303 outer headers."""

import struct
import subprocess

import tshark_table
from ah import CLI, record


def check():
    data = bytearray(struct.pack("<IHH4I", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for v6 in (False, True):
        for spi, seq in ((1, 0), (0xFFFFFFFF, 0xFFFFFFFF)):
            header = struct.pack(">II", spi, seq)
            for cut in range(9):
                # Distinguish an actual short packet from a snap length cut.
                data.extend(record(v6, 50, header, cut))
                data.extend(record(v6, 50, header[:cut], cut))
            data.extend(record(v6, 253, header, 8))
    filters = [
        "",
        "esp",
        "not esp",
        "esp && !esp.spi",
        "esp.spi && !esp.sequence",
        "esp.spi == 0x00000001",
        "esp.sequence == 4294967295",
    ]
    env = tshark_table.our_env()
    for expr in filters:
        args = ["-nr", "-", "-Tfields", "-eframe.number", "-eesp.spi", "-eesp.sequence"]
        if expr:
            args.extend(["-Y", expr])
        want = subprocess.check_output(["tshark", *args], input=data, env=env)
        got = subprocess.check_output([CLI, *args], input=data, env=env)
        if got != want:
            raise SystemExit(
                f"ESP mismatch for {expr!r}: expected {want[:160]!r}, got {got[:160]!r}"
            )
    print(f"ESP: {len(filters)} exact selections on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
