"""One-off: the ports that other tshark releases give to a dissector, and their heuristic ones."""
import os, subprocess, sys
sys.path.insert(0, "tools/oracle")
import fetch_tshark
for v in ("4.0.17", "4.4.19", "4.6.10"):
    t, lib = fetch_tshark.fetch(v, os.path.abspath("target/tshark-versions"))
    env = dict(os.environ, HOME="/tmp/nohome")
    if lib: env["LD_LIBRARY_PATH"] = lib
    dec = subprocess.run([t, "-G", "decodes"], env=env, capture_output=True, text=True).stdout.split("\n")
    heu = subprocess.run([t, "-G", "heuristic-decodes"], env=env, capture_output=True, text=True).stdout.split("\n")
    for table in ("udp.port", "tcp.port"):
        ports = sorted({int(l.split("\t")[1]) for l in dec if l.startswith(table + "\t")})
        for i in range(0, len(ports), 300): print("PORTS", v, table, *ports[i:i + 300])
    for table in ("udp", "tcp"):
        print("HEUR", v, table, *[l.split("\t")[1] for l in heu if l.startswith(table + "\t") and l.rstrip().endswith("T")])
