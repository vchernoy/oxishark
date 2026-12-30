"""tcp.reassembled_in on the earlier segments of a message with -2 (#89).

Two passes over a file: the frame that ends a message is known only after the first pass. Compared
with tshark frame by frame on generated TLS conversations (in order, damaged) and on every
capture of the corpus that is a plain file, through `-T fields -e tcp.reassembled_in`.

    tcp_reassembled_in.py            the gate of `make oracle`
    tcp_reassembled_in.py --show N   print N conversations that differ, frame by frame
"""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import tls_segments
import tshark_table

ROOT = Path(__file__).resolve().parents[2]
CLI = os.getenv("OXISHARK", ROOT / "target/release/oxishark")
TSHARK = os.getenv("TSHARK", "tshark")
FIELDS = ["frame.number", "tcp.reassembled_in"]
MODES = (
    # What differs: a message that ends the capture unfinished (tshark names its last segment)
    # and the segments of a message that arrive out of order or twice (as in tls_segments.py).
    ("in order", [], 99.9),
    ("in order", tls_segments.NO_REASSEMBLY, 100.0),
    ("clean", [], 98.0),
    ("garbage", [], 98.0),
)


def run(tool, path, options, env, filters=()):
    command = [tool, "-n", "-2", "-r", str(path), *options, *filters, "-T", "fields"]
    for name in FIELDS:
        command += ["-e", name]
    result = subprocess.run(command, capture_output=True, env=env, check=False)
    return (
        result.returncode,
        result.stdout.decode().splitlines(),
        result.stderr.decode(),
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    env = tshark_table.our_env()
    # tshark 4.0 shows no segments for some messages that are damaged (as in tls_segments.py).
    banner = subprocess.run([TSHARK, "-v"], capture_output=True, check=True).stdout.decode()
    full = banner.split("TShark (Wireshark) ")[1].split()[0].rstrip(".")
    old = tuple(int(n) for n in full.split(".")[:2]) < (4, 2)
    env["OXISHARK_COMPAT"] = full
    failed = False
    with tempfile.TemporaryDirectory() as folder:
        for mode, options, least in MODES:
            data, owner = tls_segments.capture(a.seed, mode)
            path = Path(folder) / "case.pcap"
            path.write_bytes(data)
            (tcode, want, terror), (code, got, _) = (
                run(TSHARK, path, options, None),
                run(CLI, path, options, env),
            )
            if tcode != 0:
                raise SystemExit(f"tshark failed on {mode} (exit {tcode}): {terror.strip()[-300:]}")
            if code != 0 or not len(want) == len(got) == len(owner):
                raise SystemExit(f"{len(want)} and {len(got)} rows for {len(owner)} frames")
            differ = [k for k in range(len(want)) if want[k] != got[k]]
            share = 100 * (1 - len(differ) / len(want))
            ok = share >= (96.0 if old and least < 99 else least)
            failed |= not ok
            name = f"{mode}{', no reassembly' if options else ''}"
            print(
                f"tcp.reassembled_in, {name}: {len(differ)} of {len(want)} frames differ"
                f"{'' if ok else f' (at least {least}% must agree)'}"
            )
            for number in sorted({owner[k] for k in differ})[: a.show]:
                print(f"  conversation {number}")
                for k, own in enumerate(owner):
                    if own == number and want[k] != got[k]:
                        print("    tshark:", want[k].replace("\t", " | "))
                        print("    ours:  ", got[k].replace("\t", " | "))
        # Plain files of the corpus: the same rows.
        corpus = sorted(
            p
            for sub in ("synthetic", "loopback", "tls_reasm")
            for p in (ROOT / "corpus" / sub).glob("*.pcap")
        )
        known = {"dns_tcp_retrans.pcap", "edge_seed100.pcap"} if old else set()
        known |= {
            "tcp_back_fast.pcap",
            "tcp_back_fast_fwd.pcap",
            "tcp_retransmission.pcap",
        }
        same = 0
        for path in corpus:
            if path.name in known:
                print(f"tcp.reassembled_in: skipped {path.name} (known difference, see the docs)")
                continue
            # Ubuntu's AppArmor profile for tshark denies files outside a few locations (see
            # tshark_table.run, which pipes them); `-2` cannot read a pipe, so, as ip_defrag.py
            # does, both programs read a copy in a temporary directory.
            copy = Path(folder) / path.name
            shutil.copyfile(path, copy)
            (tcode, want, terror), (code, got, error) = (
                run(TSHARK, copy, [], None),
                run(CLI, copy, [], env),
            )
            if tcode != 0:
                failed = True
                print(
                    f"tcp.reassembled_in: tshark failed on {path.name} (exit {tcode}): "
                    f"{terror.strip()[-300:]}"
                )
            elif code != 0:
                failed = True
                print(
                    f"tcp.reassembled_in: oxishark failed on {path.name} (exit {code}): "
                    f"{error.strip()[-300:]}"
                )
            elif want == got:
                same += 1
            else:
                failed = True
                print(f"tcp.reassembled_in differs on {path.name} (exit {code}): {error.strip()}")
                print(f"  tshark (exit {tcode}): {want[:3]} {terror.strip()[-300:]}")
                print(f"  ours:   {got[:3]}")
        print(f"tcp.reassembled_in: {same} corpus captures agree")
    if failed:
        raise SystemExit("tcp.reassembled_in differs")


if __name__ == "__main__":
    main()
