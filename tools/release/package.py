"""Package one release build of oxishark, oxiwatch and oxishark-mcp and smoke-test the archive.

Used by .github/workflows/release.yml once per target. Steps:

1. check that each executable really is a self-contained build for the requested target (static
   on Linux musl; on Linux glibc only the glibc libraries and no symbol newer than glibc 2.17; no
   libzstd or non-system libraries on macOS, no MSVC runtime or zstd DLL on Windows);
2. write ``oxishark-<target>.tar.gz`` (``.zip`` on Windows) with all three executables, both
   licence files and the README, plus ``<archive>.sha256`` in ``sha256sum`` format;
3. unpack the archive into an empty directory and run ``--version`` of all three programs
   (version and commit), the README DNS query, ``oxiwatch``'s dns.log and ``oxishark-mcp``'s
   ``list_captures`` on both sample captures, with an environment that holds nothing but the
   unpacked files.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = [ROOT / "docs/samples/dns_basic.pcap", ROOT / "docs/samples/dns_basic.pcapng"]
EXPECTED = b"1\talpha.example\n3\tbeta.example\n"
PROGRAMS = ["oxishark", "oxiwatch", "oxishark-mcp"]
# The glibc builds are linked against this glibc (cargo zigbuild --target <triple>.2.17), so they
# run on every system with this glibc or a newer one. packaging/install.sh has the same number.
MIN_GLIBC = (2, 17)
# The only shared libraries a glibc build may need: all of them are part of glibc itself.
GLIBC_LIBRARIES = {"libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1"}
EXTRA_FILES = ["LICENSE-APACHE", "LICENSE-MIT", "README.md"]
QUERY = ["-Y", "dns", "-T", "fields", "-e", "frame.number", "-e", "dns.qry.name"]
# The query column of the dns.log that oxiwatch writes for the same captures.
EXPECTED_DNS_LOG = ["alpha.example", "beta.example"]


def fail(message: str) -> None:
    raise SystemExit(f"error: {message}")


# ---------------------------------------------------------------------------------------------
# Dependency checks


def check_linux(binary: Path, target: str) -> None:
    description = subprocess.check_output(["file", "-b", str(binary)], text=True).strip()
    print(f"file: {description}")
    if "statically linked" not in description and "static-pie linked" not in description:
        fail(f"{binary.name} is not statically linked")
    arch = {"x86_64": "x86-64", "aarch64": "ARM aarch64"}[target.split("-", maxsplit=1)[0]]
    if arch not in description:
        fail(f"{binary.name} is not a {arch} executable")
    if "interpreter" in description:
        fail(f"{binary.name} needs a dynamic loader")


def check_linux_gnu(binary: Path, target: str) -> None:
    description = subprocess.check_output(["file", "-b", str(binary)], text=True).strip()
    print(f"file: {description}")
    arch = {"x86_64": "x86-64", "aarch64": "ARM aarch64"}[target.split("-", maxsplit=1)[0]]
    if arch not in description:
        fail(f"{binary.name} is not a {arch} executable")
    if "dynamically linked" not in description:
        fail(f"{binary.name} is not a dynamically linked glibc executable")
    dynamic = subprocess.check_output(["readelf", "-d", "-W", str(binary)], text=True)
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", dynamic)
    print(f"needed libraries: {' '.join(needed)}")
    for library in needed:
        if library not in GLIBC_LIBRARIES and not library.startswith("ld-linux"):
            fail(f"{binary.name} needs {library}, which is not part of glibc")
    symbols = subprocess.check_output(["readelf", "--dyn-syms", "-W", str(binary)], text=True)
    versions = {
        tuple(int(part) for part in found.split("."))
        for found in re.findall(r"GLIBC_(\d+(?:\.\d+)+)", symbols)
    }
    newest = max(versions, default=(0,))
    print(f"newest glibc symbol version: {'.'.join(map(str, newest))}")
    if newest > MIN_GLIBC:
        fail(
            f"{binary.name} needs glibc {'.'.join(map(str, newest))}, "
            f"newer than {'.'.join(map(str, MIN_GLIBC))}"
        )
    if "GLIBCXX" in symbols or "CXXABI" in symbols:
        fail(f"{binary.name} needs the C++ runtime")


def check_macos(binary: Path, target: str) -> None:
    archs = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).split()
    print(f"architectures: {' '.join(archs)}")
    want = {"x86_64": "x86_64", "aarch64": "arm64"}[target.split("-", maxsplit=1)[0]]
    if archs != [want]:
        fail(f"{binary.name} is built for {archs}, expected {want}")
    listing = subprocess.check_output(["otool", "-L", str(binary)], text=True)
    print(listing, end="")
    libraries = [line.split()[0] for line in listing.splitlines()[1:] if line.strip()]
    for library in libraries:
        if "zstd" in library.lower():
            fail(f"{binary.name} links {library} dynamically")
        if not library.startswith(("/usr/lib/", "/System/Library/")):
            fail(f"{binary.name} needs a library outside the system: {library}")


def pe_imports(data: bytes) -> tuple[int, list[str]]:
    """Return the machine type and the DLL names in the import table of a PE file."""
    (offset,) = struct.unpack_from("<I", data, 0x3C)
    if data[offset : offset + 4] != b"PE\0\0":
        fail("not a PE executable")
    machine, sections, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, offset + 4)
    optional = offset + 24
    (magic,) = struct.unpack_from("<H", data, optional)
    directories = optional + (112 if magic == 0x20B else 96)
    import_rva, _ = struct.unpack_from("<II", data, directories + 8)
    delay_rva, _ = struct.unpack_from("<II", data, directories + 13 * 8)
    table = optional + optional_size
    spans = []
    for index in range(sections):
        entry = table + 40 * index
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", data, entry + 8
        )
        spans.append((virtual_address, max(virtual_size, raw_size), raw_offset))

    def at(rva: int) -> int:
        for start, size, raw in spans:
            if start <= rva < start + size:
                return raw + rva - start
        fail(f"RVA {rva:#x} is outside every section")
        return 0

    def name(rva: int) -> str:
        start = at(rva)
        return data[start : data.index(b"\0", start)].decode("ascii")

    names = []
    if import_rva:
        cursor = at(import_rva)
        while any(data[cursor : cursor + 20]):
            (name_rva,) = struct.unpack_from("<I", data, cursor + 12)
            names.append(name(name_rva))
            cursor += 20
    if delay_rva:
        cursor = at(delay_rva)
        while any(data[cursor : cursor + 32]):
            (name_rva,) = struct.unpack_from("<I", data, cursor + 4)
            names.append(name(name_rva))
            cursor += 32
    return machine, names


def check_windows(binary: Path, target: str) -> None:
    machine, imports = pe_imports(binary.read_bytes())
    print(f"machine: {machine:#06x}; imports: {', '.join(imports)}")
    want = {"x86_64": 0x8664, "aarch64": 0xAA64}[target.split("-", maxsplit=1)[0]]
    if machine != want:
        fail(f"{binary.name} has machine type {machine:#06x}, expected {want:#06x}")
    for dll in imports:
        lower = dll.lower()
        if lower.startswith(("vcruntime", "msvcp", "ucrtbase")) or "zstd" in lower:
            fail(f"{binary.name} needs {dll}: build it with +crt-static and bundled zstd")


# ---------------------------------------------------------------------------------------------
# Packaging


def executable_names(windows: bool) -> list[str]:
    return [f"{name}.exe" if windows else name for name in PROGRAMS]


def package(binaries: list[Path], target: str, out: Path) -> Path:
    windows = "windows" in target
    executables = [binary.name for binary in binaries]
    out.mkdir(parents=True, exist_ok=True)
    if windows:
        archive = out / f"oxishark-{target}.zip"
        with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
            for binary in binaries:
                bundle.write(binary, binary.name)
            for name in EXTRA_FILES:
                bundle.write(ROOT / name, name)
    else:
        archive = out / f"oxishark-{target}.tar.gz"

        def entry(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if info.name in executables else 0o644
            return info

        with tarfile.open(archive, "w:gz") as bundle:
            for binary in binaries:
                bundle.add(binary, binary.name, filter=entry)
            for name in EXTRA_FILES:
                bundle.add(ROOT / name, name, filter=entry)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    line = f"{digest}  {archive.name}\n"
    Path(f"{archive}.sha256").write_text(line, encoding="ascii", newline="\n")
    print(line, end="")
    return archive


def log_column(log: str, name: str) -> list[str]:
    """One column of a Zeek-style tab-separated log."""
    lines = log.splitlines()
    header = next((line for line in lines if line.startswith("#fields\t")), "")
    fields = header.split("\t")[1:]
    if name not in fields:
        fail(f"oxiwatch wrote no {name} column: {log!r}")
    index = fields.index(name)
    return [line.split("\t")[index] for line in lines if line and not line.startswith("#")]


def smoke(archive: Path, version: str) -> None:
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    commit = head[:12]
    windows = archive.suffix == ".zip"
    executables = executable_names(windows)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        if windows:
            with ZipFile(archive) as bundle:
                names = sorted(bundle.namelist())
                bundle.extractall(work)
        else:
            with tarfile.open(archive) as bundle:
                names = sorted(bundle.getnames())
                bundle.extractall(work, filter="data")
        if names != sorted([*executables, *EXTRA_FILES]):
            fail(f"unexpected archive contents: {names}")
        for sample in SAMPLES:
            shutil.copyfile(sample, work / sample.name)
        cli, watch, mcp = (work / name for name in executables)
        # Nothing from the builder: no toolchain on PATH, no library paths, no Cargo config.
        # Windows cannot start a process without SystemRoot.
        env = {"PATH": str(work), "HOME": str(work)}
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SYSTEMROOT"]

        def run(program: Path, *args: str) -> bytes:
            return subprocess.check_output([str(program), *args], cwd=work, env=env, timeout=60)

        for name, program in zip(PROGRAMS, (cli, watch, mcp), strict=True):
            reported = run(program, "--version").decode().strip()
            if reported != f"{name} {version} ({commit})":
                fail(f"--version printed {reported!r}, expected '{name} {version} ({commit})'")
            print(reported)
        for sample in SAMPLES:
            rows = run(cli, "-r", sample.name, *QUERY)
            if rows != EXPECTED:
                fail(f"unexpected output for {sample.name}: {rows!r}")
            print(sample.name, rows.decode().strip(), sep="\n")
            log = run(watch, "-r", sample.name, "--stdout", "--log", "dns").decode()
            queries = log_column(log, "query")
            if queries != EXPECTED_DNS_LOG:
                fail(f"unexpected dns.log queries for {sample.name}: {queries!r}")
            print(f"oxiwatch dns.log: {', '.join(queries)}")
        listed = run(mcp, "--root", ".", "call", "list_captures").decode()
        for sample in SAMPLES:
            if sample.name not in listed:
                fail(f"oxishark-mcp list_captures missed {sample.name}: {listed!r}")
        print(f"oxishark-mcp list_captures: {', '.join(sample.name for sample in SAMPLES)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True, help="Rust target triple of the build")
    parser.add_argument(
        "--bin-dir", type=Path, required=True, help="the folder with the built executables"
    )
    parser.add_argument("--version", required=True, help="expected version, without the 'v'")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument(
        "--no-smoke", action="store_true", help="skip running the programs (cross builds)"
    )
    args = parser.parse_args()
    target = args.target
    if target.endswith("linux-gnu"):
        check = check_linux_gnu
    elif "linux" in target:
        check = check_linux
    elif "apple" in target:
        check = check_macos
    elif "windows" in target:
        check = check_windows
    else:
        fail(f"unsupported target {target}")
    binaries = [args.bin_dir / name for name in executable_names("windows" in target)]
    for binary in binaries:
        print(f"{binary.name}: {binary.stat().st_size} bytes")
        check(binary, target)
    archive = package(binaries, target, args.out)
    print(f"{archive.name}: {archive.stat().st_size} bytes")
    if args.no_smoke:
        print(f"smoke test skipped on {platform.machine()}", file=sys.stderr)
    else:
        smoke(archive, args.version)


if __name__ == "__main__":
    main()
