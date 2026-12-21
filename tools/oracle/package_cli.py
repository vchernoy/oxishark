"""Package the native CLI and run the README query using only the unpacked files."""

import hashlib
import os
import platform
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from first_dns import EXPECTED, ROOT, SAMPLES, captures

BINARY = "oxishark.exe" if os.name == "nt" else "oxishark"
SYSTEM = {"Darwin": "macos"}.get(platform.system(), platform.system().lower())


def smoke(archive, version):
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    expected = f"{checksum}  {archive.name}\n".encode()
    if (archive.parent / "SHA256SUMS").read_bytes() != expected:
        raise SystemExit("CLI archive checksum mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        with ZipFile(archive) as bundle:
            mode = bundle.getinfo(BINARY).external_attr >> 16
            bundle.extractall(work)
        cli = work / BINARY
        if os.name != "nt":
            cli.chmod(mode & 0o755)
        # Windows needs SystemRoot. Do not inherit the builder's toolchain,
        # library paths, compatibility overrides or Cargo configuration.
        env = {"PATH": str(work), "HOME": str(work)}
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SYSTEMROOT"]
        actual = subprocess.check_output([cli, "--version"], cwd=work, env=env, timeout=30)
        if actual.strip() != version:
            raise SystemExit(f"Packaged version differs: {actual!r}")
        for name, data in captures().items():
            if (work / name).read_bytes() != data:
                raise SystemExit(f"Unexpected packaged sample: {name}")
            args = [
                cli,
                "-r",
                name,
                "-Y",
                "dns",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "dns.qry.name",
            ]
            rows = subprocess.check_output(args, cwd=work, env=env, timeout=30)
            if rows != EXPECTED:
                raise SystemExit(f"Unexpected output from {name}: {rows!r}")
            print(name, rows.decode().strip(), sep="\n")


def main():
    cli = ROOT / "target/release" / BINARY
    version = subprocess.check_output([cli, "--version"], timeout=30).strip()
    arch = platform.machine().lower().replace("amd64", "x86_64")
    dest = ROOT / "target/packages"
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest / f"{version.decode().replace(' ', '-')}-{SYSTEM}-{arch}.zip"
    with ZipFile(archive, "w", ZIP_DEFLATED) as bundle:
        bundle.write(cli, BINARY)
        for name in ("LICENSE-APACHE", "LICENSE-MIT"):
            bundle.write(ROOT / name, name)
        for name in captures():
            bundle.write(SAMPLES / name, name)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = f"{digest}  {archive.name}\n"
    (dest / "SHA256SUMS").write_bytes(manifest.encode())
    print(manifest, end="")
    smoke(archive, version)


if __name__ == "__main__":
    main()
