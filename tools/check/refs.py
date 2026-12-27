"""One-off: how the summary lines of other tshark releases differ from 4.2.2 (not for main)."""
import collections, pathlib, re, subprocess, sys, os
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, "tools/oracle")
import fetch_tshark
files = sorted([*pathlib.Path("corpus").rglob("*.pcap*"), *pathlib.Path("web/examples").glob("*.pcap"), *pathlib.Path("docs/samples").glob("*.pcap*")])
def run(exe, lib, f, extra=()):
    env = dict(os.environ, HOME="/tmp/nohome")
    if lib: env["LD_LIBRARY_PATH"] = lib
    return subprocess.run([exe, "-nr", "-", "-T", "tabs", *extra], input=f.read_bytes(), env=env, capture_output=True).stdout.decode("utf8", "replace").split("\n")
pool = ThreadPoolExecutor(4)
base = dict(zip(files, pool.map(lambda f: run("tshark", None, f), files)))
def norm(s):
    return re.sub(r"0x[0-9a-f]+", "X", re.sub(r"\d{2,}", "N", s))
for v in ("4.0.17", "4.2.6", "4.4.19", "4.6.10"):
    t, lib = fetch_tshark.fetch(v, os.path.abspath("target/tshark-versions"))
    got = dict(zip(files, pool.map(lambda f: run(t, lib, f), files)))
    groups = collections.OrderedDict(); n = total = 0
    for f in files:
        a, b = base[f], got[f]
        if len(a) != len(b): print("REF", v, f, "rows", len(a), len(b))
        for x, y in zip(a, b):
            total += 1
            if x != y:
                n += 1
                cx, cy = x.split("\t"), y.split("\t")
                k = (norm(" ".join(cx[5:6] + cx[7:]))[:110], norm(" ".join(cy[5:6] + cy[7:]))[:110])
                g = groups.setdefault(k, [0, f"{f}", x, y]); g[0] += 1
    print("REF ==", v, "differs from 4.2.2 in", n, "of", total, "rows,", len(groups), "kinds")
    for k, g in sorted(groups.items(), key=lambda kv: -kv[1][0])[:450]:
        print("REF", v, g[0], g[1].split("/")[-1], "|A|", g[2][:330], "|B|", g[3][:330])
