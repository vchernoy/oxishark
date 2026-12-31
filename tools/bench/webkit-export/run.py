"""Run from a clean temporary directory containing the before and after worktrees."""

import hashlib
import json
import os
import statistics
import struct
import subprocess
import sys
import time
from pathlib import Path


def verify(path, expected):
    if hashlib.sha256(Path(path).read_bytes()).hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch: {path}")


# Toolchain paths and the C compiler can affect the Wasm embedded in app.js.
# Pin source and output hashes and require identical worker bytes within each run.
common = {}
for side, commit in [
    ("before", "917c826a69e32ba54baed029b7f972a806e5b972"),
    ("after", "7b4da5a39404c9c6a47c17e45ca9f5e29f80dec4"),
]:
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=side, text=True).strip() != commit:
        raise ValueError(side)
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=side, check=True)
    pkg = Path(side) / "web/pkg"
    print(side, commit)
    for name in ("oxishark_wasm_bg.wasm", "worker.txt", "app.js"):
        digest = hashlib.sha256((pkg / name).read_bytes()).hexdigest()
        print(name, digest)
        if name != "app.js" and common.setdefault(name, digest) != digest:
            raise ValueError(f"different {name}")

src = Path("before/web/examples/small.pcap").read_bytes()
p = 24
records = []
while p < len(src):
    n = struct.unpack_from("<I", src, p + 8)[0]
    records.append(src[p + 8 : p + 16 + n])
    p += 16 + n
if p != len(src) or len(records) != 5:
    raise ValueError("small.pcap")
fixture = src[:24] + b"".join(
    struct.pack("<II", 1700000000 + i // 1000, i % 1000 * 1000) + records[i % 5]
    for i in range(20000)
)
path = Path("test.pcap")
if not path.exists():
    path.write_bytes(fixture)
verify(path, "91b93259507e8534f4e6dfb62317b400ef49df0e738a3a8960293c9b675afd9a")
if path.read_bytes() != fixture:
    raise ValueError("fixture generation")
print("fixture", hashlib.sha256(fixture).hexdigest())
if sys.argv[1:] == ["--verify"]:
    print("Sources, bundles and generated fixture match.")
    sys.exit()


def rss(pid):
    # Linux: include the driver's browser subtree but exclude Node and its driver.
    tree = {}
    for line in subprocess.check_output(
        ["ps", "-eo", "pid=,ppid=,rss=,comm="], text=True
    ).splitlines():
        child, parent, size, name = line.split(None, 3)
        tree.setdefault(int(parent), []).append((int(child), int(size), name))

    def walk(parent, active=False):
        total = 0
        for child, size, name in tree.get(parent, []):
            browser = active or name.startswith(("MiniBrowser", "WebKit"))
            total += (size if browser else 0) + walk(child, browser)
        return total

    return walk(pid)


available = sorted(os.sched_getaffinity(0))
if len(available) < 2:
    raise RuntimeError("two CPUs required")
cpus = "2,3" if {2, 3} <= set(available) else ",".join(map(str, available[:2]))
print("CPUs", cpus)
rows = []
with open("webkit.jsonl", "x") as log:
    for k in range(8):
        for side in ["before", "after"] if k % 2 == 0 else ["after", "before"]:
            cmd = [
                "taskset",
                "-c",
                cpus,
                "node",
                str(Path(__file__).resolve().with_name("export.cjs")),
                side,
            ]
            samples = []
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
                while proc.poll() is None:
                    samples.append(rss(proc.pid))
                    time.sleep(0.25)
                if proc.returncode:
                    sys.exit(proc.returncode)
                row = json.load(proc.stdout)
            if row["rev"] != side or len(row["times"]) != 4:
                raise ValueError("incomplete trial")
            row.update(
                pair=k,
                peakMiB=max(samples, default=0) / 1024 or None,
                positive_samples=sum(x > 0 for x in samples),
            )
            rows.append(row)
            print(json.dumps(row), file=log, flush=True)
            print(k, side, row["version"], flush=True)
if len({x["version"] for x in rows}) != 1:
    raise ValueError("engine version changed")


print("64 downloads verified. SHA-256", {t["fmt"]: t["sha"] for t in rows[0]["times"]})
print("Median, min, max. Times in ms. Paired % = 100 * (after/before - 1).")
print("RSS samples sum the WebKit process tree every ~250 ms across the session.")
print("Shared pages can be counted twice and short peaks or detached children missed.")


def stats(title, values):
    a, b = (
        [v for x, v in zip(rows, values, strict=True) if x["rev"] == side]
        for side in ("before", "after")
    )
    if None in a + b:
        print(title, "unavailable")
        return

    def summary(x):
        return statistics.median(x), min(x), max(x)

    ratios = [100 * (y / x - 1) for x, y in zip(a, b, strict=True)]
    print(
        title,
        "before",
        summary(a),
        "after",
        summary(b),
        "paired %",
        summary(ratios),
        "higher",
        sum(v > 0 for v in ratios),
        "/8",
    )


for fmt in ("csv", "json"):
    for metric in ("ms", "wall"):
        stats(
            fmt + " " + metric,
            [
                next(t[metric] for t in row["times"] if t["fmt"] == fmt and t["i"] == 1)
                for row in rows
            ],
        )
stats("peakMiB", [row["peakMiB"] for row in rows])
