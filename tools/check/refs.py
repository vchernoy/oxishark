"""One-off: dump the summary lines of other tshark releases into the log (not for main)."""
import base64, hashlib, json, lzma, os, pathlib, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, "tools/oracle")
import fetch_tshark
files = sorted([*pathlib.Path("corpus").rglob("*.pcap*"), *pathlib.Path("web/examples").glob("*.pcap"), *pathlib.Path("docs/samples").glob("*.pcap*"), *pathlib.Path("tools/check").glob("*.pcap")])
files = [f for f in files if f.name != "http_big.pcap"]
def run(exe, lib, f):
    env = dict(os.environ, HOME="/tmp/nohome", TZ="UTC")
    if lib: env["LD_LIBRARY_PATH"] = lib
    return subprocess.run([exe, "-nr", "-", "-T", "tabs"], input=f.read_bytes(), env=env, capture_output=True).stdout.decode("utf8", "replace")
pool = ThreadPoolExecutor(4)
out = {"sha": {str(f): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}}
for v in ("4.0.17", "4.4.19", "4.6.10"):
    t, lib = fetch_tshark.fetch(v, os.path.abspath("target/tshark-versions"))
    out[v] = dict(zip(map(str, files), pool.map(lambda f: run(t, lib, f), files)))
data = base64.b64encode(lzma.compress(json.dumps(out).encode(), preset=9)).decode()
print("SIZE", len(data))
for i in range(0, len(data), 3000):
    print("DUMP", data[i:i + 3000])
