"""Run each bash block of docs/agents.md in one shell kind and go on after a failure."""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path
root = Path(sys.argv[1]); bash = sys.argv[2]
sys.path.insert(0, str(root / "tools/agents")); from check import guide_blocks
d = Path(tempfile.mkdtemp()); [shutil.copy(c, d) for c in (root / "web/examples").glob("*.pcap")]
bad = 0
for n, (cmd, want) in enumerate(guide_blocks((root / "docs/agents.md").read_text(encoding="utf-8")), 1):
    p = subprocess.run([bash, "-o", "pipefail", "-c", cmd], cwd=d, capture_output=True); got = p.stdout.decode(errors="replace")
    crlf = "\r" in got; ok = p.returncode == 0 and got.strip() and (want is None or got.replace("\r", "") == want); bad += not ok
    print(n, "ok" if ok else "FAILED", f"rc={p.returncode}", "CRLF" if crlf else "", "compared" if want else "")
    if not ok: print(cmd, "\n--- got\n" + got[:700], "\n--- stderr\n" + p.stderr.decode(errors="replace")[:700], "\n--- expected\n" + str(want))
print("failed blocks:", bad)
