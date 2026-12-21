"""Compare each radio hierarchy separately, including truncated headers."""

import struct
import subprocess

import tshark_table
from ah import CLI, ROOT


def main():
    data = (ROOT / "corpus/synthetic/radiotap.pcap").read_bytes()
    at = 24
    packets = []
    while at < len(data):
        size = struct.unpack_from("<I", data, at + 8)[0]
        packets.append(data[at + 16 : at + 16 + size])
        at += 16 + size
    count = len(packets)
    # Add SSID and supported rates to the incomplete beacon.
    packets[11] += bytes([0, 1, 65, 1, 1, 0x82])
    for n in (1, 2, 7, 9, 12, 13, 14):
        packet = packets[n - 1]
        for size in range(8, len(packet)):
            for reported in (size, len(packet)):
                data += struct.pack("<4I", 1, 0, size, reported) + packet[:size]
                count += 1
    for start in range(1, count + 1, 160):
        numbers = range(start, min(start + 160, count + 1))
        args = ["-n", "-q", "-r", "-"]
        for number in numbers:
            args.extend(["-z", f"io,phs,frame.number=={number}"])
        expected = subprocess.check_output(["tshark", *args], input=data)
        actual = subprocess.check_output([CLI, *args], input=data, env=tshark_table.our_env())
        assert expected.count(b"Filter:") == len(numbers)
        assert actual == expected, f"radiotap hierarchy mismatch in {numbers}"
    print(f"Radio hierarchy: {count} exact tables")


if __name__ == "__main__":
    main()
