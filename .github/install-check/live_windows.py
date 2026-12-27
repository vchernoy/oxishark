"""Windows: dumpcap reads a named pipe, so oxishark -i runs its whole live path without Npcap.

A thread serves \\\\.\\pipe\\NAME with a pcap header and paced packets; Ctrl+C is sent to a console of
its own that holds oxishark and dumpcap."""
import ctypes, ctypes.wintypes as w, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateNamedPipeW.restype = w.HANDLE
k.CreateNamedPipeW.argtypes = [w.LPCWSTR] + [w.DWORD] * 6 + [w.LPVOID]
k.WriteFile.argtypes = [w.HANDLE, w.LPCVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
k.ConnectNamedPipe.argtypes = [w.HANDLE, w.LPVOID]; k.CloseHandle.argtypes = [w.HANDLE]
root = Path(sys.argv[1]); data = (root / "web/examples/varied.pcap").read_bytes()
head, off, records = data[:24], 24, []
while off < len(data):
    n = struct.unpack("<I", data[off + 8:off + 12])[0]; records.append(data[off:off + 16 + n]); off += 16 + n
print(len(records), "packets in the source")
def serve(name, gap, stay):
    h = k.CreateNamedPipeW(rf"\\.\pipe\{name}", 2, 0, 1, 1 << 20, 1 << 20, 0, None)
    def go():
        k.ConnectNamedPipe(h, None); n = w.DWORD()
        for part in [head, *records]:
            if not k.WriteFile(h, part, len(part), ctypes.byref(n), None): break
            time.sleep(gap)
        time.sleep(stay); k.CloseHandle(h)
    threading.Thread(target=go, daemon=True).start()
def run(title, args, name, gap=0.0, stay=1.0, ctrl_c=None, limit=40):
    serve(name, gap, stay); out = tempfile.TemporaryFile(); err = tempfile.TemporaryFile(); t = time.time()
    print(f"\n> {title}: {' '.join(args)}")
    p = subprocess.Popen(args, stdout=out, stderr=err, creationflags=subprocess.CREATE_NEW_CONSOLE)
    if ctrl_c:
        time.sleep(ctrl_c)
        subprocess.run([sys.executable, "-I", "-c", "import ctypes,sys,time;k=ctypes.windll.kernel32;k.FreeConsole();print(k.AttachConsole(int(sys.argv[1])));k.SetConsoleCtrlHandler(None,1);k.GenerateConsoleCtrlEvent(0,0);time.sleep(1)", str(p.pid)], check=False)
    try: rc = p.wait(limit)
    except subprocess.TimeoutExpired: p.kill(); rc = "HUNG"
    for f, label in ((out, "out"), (err, "err")):
        f.seek(0); s = f.read().decode(errors="replace"); lines = s.splitlines(); print(f"{label}: {len(lines)} lines"); print("\n".join(lines[:4] + (["..."] + lines[-14:] if len(lines) > 18 else lines[4:])))
    print(f"[rc={rc} after {time.time() - t:.1f} s]")
    if rc: failed.append(title)
failed = []; work = Path(tempfile.mkdtemp()); pipe = r"\\.\pipe" + "\\"
F = ["-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "http.request.uri"]
run("fields, -c", ["oxishark", "-i", pipe + "a1", "-c", "50", *F], "a1", 0.005)
run("to the end of the pipe", ["oxishark", "-i", pipe + "a2", *F], "a2")
run("duration", ["oxishark", "-i", pipe + "a3", "-a", "duration:4", "-q", "-z", "conv,tcp"], "a3", 0.02, 30)
run("Ctrl+C, statistics", ["oxishark", "-i", pipe + "a4", "-q", "-z", "conv,tcp"], "a4", 0.01, 60, 8)
run("Ctrl+C, file", ["oxishark", "-i", pipe + "a5", "-w", str(work / "c.pcapng")], "a5", 0.01, 60, 8)
run("the file", ["oxishark", "-r", str(work / "c.pcapng"), "-q", "-z", "io,phs"], "x5")
run("ring", ["oxishark", "-i", pipe + "a6", "-b", "filesize:100", "-b", "files:3", "-w", str(work / "ring.pcapng")], "a6", 0.0)
print(sorted(f.name for f in work.iterdir()))
run("oxiwatch to the end", ["oxiwatch", "-i", pipe + "b1", "-d", str(work / "b1")], "b1")
run("oxiwatch -c", ["oxiwatch", "-i", pipe + "b2", "-c", "300", "-d", str(work / "b2")], "b2", 0.0, 30)
run("oxiwatch Ctrl+C", ["oxiwatch", "-i", pipe + "b3", "-d", str(work / "b3")], "b3", 0.0, 60, 8)
run("oxiwatch -r for comparison", ["oxiwatch", "-r", str(root / "web/examples/varied.pcap"), "-d", str(work / "b0")], "x6")
for d in ("b0", "b1", "b2", "b3"):
    print(d, {f.name: (sum(not l.startswith("#") for l in f.read_text(encoding="utf-8").splitlines()), "#close" in f.read_text(encoding="utf-8")) for f in sorted((work / d).glob("*.log"))} if (work / d).exists() else "none")
rows = lambda d: sorted(l for l in (work / d / "conn.log").read_text(encoding="utf-8").splitlines() if not l.startswith("#"))
print("conn.log live equals file:", rows("b0") == rows("b1"))
print(subprocess.run(["tasklist", "/FI", "IMAGENAME eq dumpcap.exe"], capture_output=True, text=True).stdout)
print("conn.log after Ctrl+C equals file:", rows("b0") == rows("b3"))
assert rows("b0") == rows("b1") == rows("b3")
assert not failed, failed
