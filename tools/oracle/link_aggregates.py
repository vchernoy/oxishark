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


def shared_lengths(env):
    """#227: ip.len can come from any filter or an output field."""
    varied = (ROOT / "web/examples/varied.pcap").read_bytes()
    sample = (ROOT / "docs/samples/dns_basic.pcap").read_bytes()
    base = "io,stat,0,SUM(ip.len)udp"
    cases = [
        (varied, ["-q", "-z", base + suffix])
        for suffix in (
            "",
            ",ip.len",
            ",SUM(ip.len)ip.len",
            ",ip.len == 0",
            ",ip",
            ",ip.ttl",
            ",AVG(ip.len)udp,MIN(ip.len)udp,MAX(ip.len)udp,COUNT(ip.len)udp",
            ",AVG(ip.len)udp,MIN(ip.len)udp,MAX(ip.len)udp,COUNT(ip.len)ip.len",
        )
    ]
    cases.extend(
        (sample, ["-q", "-z", base, *extra])
        for extra in (
            ["-z", "io,stat,0,ip.len"],
            ["-z", "io,phs,ip.len"],
            ["-z", "conv,ip,ip.len"],
            ["-Yip.len"],
            ["-zio,stat,0,ip.ttl"],
            ["-zio,stat,0,ip"],
            ["-Tfields", "-eip.len"],
            ["-Tfields", "-eip.ttl"],
            ["-Tjson", "-eip.len"],
            ["-Tek", "-eip.len"],
        )
    )
    cases.append((sample, ["-z", base, "-Tfields", "-eip.len"]))
    for data, flags in cases:
        args = ["-nr-", *flags]
        ref = subprocess.check_output(["tshark", *args], input=data, env=env)
        for extra in ([], ["--reference"]):
            got = subprocess.check_output([CLI, *args, *extra], input=data, env=env)
            if ref != got:
                raise SystemExit(f"Shared length {args} {extra}: {ref[-150:]!r} vs {got[-150:]!r}")
    print(f"Shared length: {len(cases)} exact comparisons on {env['OXISHARK_COMPAT']}")


def check():
    env = tshark_table.our_env()
    shared_lengths(env)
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
