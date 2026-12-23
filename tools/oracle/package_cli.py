"""Package the native CLI and run the README query using only the unpacked files."""

import argparse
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


def ubuntu_command(work):
    """Run only the extracted package in the official Ubuntu 24.04 image."""
    image = "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
    subprocess.run(["docker", "pull", image], check=True, timeout=180)
    command = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--mount",
        f"type=bind,source={work},target=/sample,readonly",
        "--workdir",
        "/sample",
        image,
    ]
    # Keep the stock image PATH during this check. The native smoke test
    # deliberately restricts PATH and cannot establish toolchain absence.
    subprocess.run(
        [
            *command,
            "sh",
            "-ec",
            "for bin in cargo rustc rustup; do if command -v $bin; then exit 1; fi; done",
        ],
        check=True,
        timeout=30,
    )
    return command


def smoke(archive, version, linux_container=False):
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

        container = ubuntu_command(work) if linux_container else None

        def verify(*args):
            native = subprocess.check_output([cli, *args], cwd=work, env=env, timeout=30)
            if container:
                isolated = subprocess.check_output([*container, "./oxishark", *args], timeout=30)
                if isolated != native:
                    raise SystemExit(f"Ubuntu output differs for {args}: {isolated!r}")
            return native

        actual = verify("--version")
        if actual.strip() != version:
            raise SystemExit(f"Packaged version differs: {actual!r}")
        for name, data in captures().items():
            if (work / name).read_bytes() != data:
                raise SystemExit(f"Unexpected packaged sample: {name}")
            args = [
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
            rows = verify(*args)
            if rows != EXPECTED:
                raise SystemExit(f"Unexpected output from {name}: {rows!r}")
            print(name, rows.decode().strip(), sep="\n")
        if container:
            print(
                "Ubuntu 24.04 passed both queries and version check without cargo, rustc or rustup"
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--linux-container", action="store_true", help="also test in clean Ubuntu using Docker"
    )
    args = parser.parse_args()
    if args.linux_container and SYSTEM != "linux":
        parser.error("--linux-container requires a Linux builder")
    cli = ROOT / "target/release" / BINARY
    version = subprocess.check_output([cli, "--version"], timeout=30).strip()
    arch = platform.machine().lower().replace("amd64", "x86_64")
    dest = ROOT / "target/packages"
    dest.mkdir(parents=True, exist_ok=True)
    # "oxishark 0.0.3 (7004405f839a)": the file name leaves the commit out.
    name = "-".join(version.decode().split()[:2])
    archive = dest / f"{name}-{SYSTEM}-{arch}.zip"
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
    smoke(archive, version, args.linux_container)


if __name__ == "__main__":
    main()
