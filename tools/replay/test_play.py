"""Tests of the player: python3 -m unittest discover -s tools/replay"""

import io
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path

from play import pcap_head, pcap_record, read_pcap

PLAY = Path(__file__).with_name("play.py")
PACKETS = [(7_000_000_000, b"first", 5), (7_100_000_000, b"second", 60)]


def capture(order="<", magic=0xA1B2C3D4, unit=1000):
    out = struct.pack(f"{order}IHHiIII", magic, 2, 4, 0, 0, 65535, 113)
    for at, data, wire in PACKETS:
        out += struct.pack(f"{order}IIII", at // 10**9, at % 10**9 // unit, len(data), wire) + data
    return out


def run(*args, data=None):
    done = subprocess.run(
        [sys.executable, PLAY, "-", *args],
        input=capture() if data is None else data,
        capture_output=True,
        check=False,
    )
    return done.returncode, done.stdout, done.stderr.decode()


def packets(out):
    return list(read_pcap(io.BytesIO(out))[1])


class Play(unittest.TestCase):
    def test_every_kind_of_pcap(self):
        for order in "<>":
            for magic, unit in ((0xA1B2C3D4, 1000), (0xA1B23C4D, 1)):
                link, found = read_pcap(io.BytesIO(capture(order, magic, unit)))
                self.assertEqual((link, list(found)), (113, PACKETS))

    def test_without_pauses(self):
        want = pcap_head(113) + b"".join(map(pcap_record, PACKETS))
        self.assertEqual(run("--speed", "0"), (0, want, ""))

    def test_the_times_move_with_the_speed(self):
        out = packets(run("--speed", "10")[1])
        self.assertEqual([at for at, _, _ in out], [7_000_000_000, 7_010_000_000])
        self.assertEqual(packets(run("--speed", "10", "--keep-times")[1]), PACKETS)

    def test_the_pauses_are_kept(self):
        start = time.monotonic()
        run("--hold", "0.3")
        self.assertGreater(time.monotonic() - start, 0.4)

    def test_again_and_again(self):
        out = packets(run("--speed", "0", "--repeat", "3", "--gap", "2")[1])
        times = [at // 10**8 for at, _, _ in out]
        self.assertEqual(times, [70, 71, 91, 92, 112, 113])

    def test_a_capture_that_is_cut_short(self):
        for cut in (3, 15):
            code, out, err = run("--speed", "0", data=capture()[:-cut])
            self.assertEqual((code, packets(out)), (0, PACKETS[:1]))
            self.assertIn("cut short", err)

    def test_mistakes(self):
        for args in (["--speed", "-1"], ["--speed", "nan"], ["--repeat", "0"], ["--hold", "inf"]):
            self.assertEqual(run(*args)[0], 2, args)
        self.assertIn("not a pcap", run(data=b"text")[2])
        done = subprocess.run([sys.executable, PLAY, "none.pcap"], capture_output=True, check=False)
        self.assertEqual(
            (done.returncode, done.stderr), (1, b"none.pcap: No such file or directory\n")
        )

    def test_a_reader_that_has_enough(self):
        script = f"'{sys.executable}' '{PLAY}' - --speed 0 --repeat 100000 | head -c 10 | wc -c"
        done = subprocess.run(
            ["sh", "-c", script], input=capture(), capture_output=True, check=True, timeout=30
        )
        self.assertEqual((done.stdout.strip(), done.stderr), (b"10", b""))


if __name__ == "__main__":
    unittest.main()
