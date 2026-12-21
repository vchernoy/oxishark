"""Compare integer io,stat columns on captures of several link types."""

import subprocess

import tshark_table
from ah import CLI, ROOT

CASES = {
    "arp_icmp": ["eth.type", "arp.opcode"],
    "sll": ["sll.pkttype", "sll.hatype", "sll.halen", "sll.etype", "sll.ltype"],
    "sll2": ["sll.ifindex", "sll.pkttype", "sll.hatype", "sll.halen", "sll.etype"],
    "null": ["null.family", "null.type"],
    "loop": ["null.family"],
    "ppp": ["ppp.address", "ppp.control", "ppp.protocol"],
    "radiotap": [
        "radiotap.version",
        "radiotap.length",
        "radiotap.flags",
    ],
}


def check():
    env = tshark_table.our_env()
    count = 0
    for sample, names in CASES.items():
        data = (ROOT / f"corpus/synthetic/{sample}.pcap").read_bytes()
        for name in names:
            cols = ",".join(f"{op}({name}){name}" for op in ("SUM", "MIN", "MAX", "AVG"))
            args = ["-n", "-q", "-r", "-", "-z", f"io,stat,0,{cols}"]
            reference = subprocess.check_output(["tshark", *args], input=data)
            actual = subprocess.check_output([CLI, *args], input=data, env=env)
            if actual != reference:
                raise SystemExit(f"{sample} {name}: {reference[-200:]!r} vs {actual[-200:]!r}")
            count += 1
    print(f"Link aggregates: {count} exact tables on {env['OXISHARK_COMPAT']}")


if __name__ == "__main__":
    check()
