"""Transfer and verify a single CI browser build; never reuse cross-run executables."""

import hashlib
import io
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath

NATIVE = {f"target/release/{name}" for name in ("oxishark", "oxiwatch", "oxishark-mcp")}
SITE = {
    "web/pkg/oxishark.html",
    "web/pkg/oxishark.html.sha256",
    "web/pkg/SHA256SUMS",
    "web/pkg/oxishark_wasm.js",
    "web/pkg/oxishark_wasm_bg.wasm",
}
MANIFEST = "manifest.json"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def enabled(value):
    require(value in ("true", "false"), f"missing/invalid change selection: {value!r}")
    return value == "true"


def gate(env):
    """A skipped, missing, failed or cancelled expected child is never green."""
    require(env.get("CHANGES") == "success", "change detection did not pass")
    site, browser = enabled(env.get("SITE")), enabled(env.get("BROWSER"))
    require(not browser or site, "browser requires site")
    required = {
        "PREPARE": site,
        **dict.fromkeys(("NODE", "CHROMIUM", "WEBKIT"), browser),
    }
    for job, needed in required.items():
        expected = "success" if needed else "skipped"
        require(
            env.get(job) == expected,
            f"{job}: expected {expected}, got {env.get(job)!r}",
        )


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def identity(root, env, attempt):
    commit = command("git", "-C", str(root), "rev-parse", "HEAD")
    require(commit == env["GITHUB_SHA"], "checkout is not the tested commit")
    run = env["GITHUB_RUN_ID"]
    current = env["GITHUB_RUN_ATTEMPT"]
    require(
        run.isdecimal()
        and attempt.isdecimal()
        and current.isdecimal()
        and 1 <= int(attempt) <= int(current),
        "invalid workflow run/producer attempt",
    )
    # A successful producer may be reused by a failed-only rerun of this same
    # workflow, but only by its exact job output ID and recorded producer attempt.
    return {
        "commit": commit,
        "tree": command("git", "-C", str(root), "rev-parse", "HEAD^{tree}"),
        "run_id": run,
        "attempt": attempt,
        "cargo_lock": digest(root / "Cargo.lock"),
        "platform": [platform.system(), platform.machine(), list(platform.libc_ver())],
        "node": command("node", "--version"),
        "rustflags": env.get("RUSTFLAGS", ""),
    }


def web_files(root):
    for path in sorted((root / "web").rglob("*")):
        require(not path.is_symlink(), f"unexpected web symlink: {path}")
        if not path.is_dir():
            require(path.is_file(), f"unexpected non-regular web file: {path}")
            yield path.relative_to(root).as_posix()


def require_paths(names, browser):
    required = SITE | (NATIVE if browser else set())
    require(required <= names, f"missing build files: {sorted(required - names)}")
    for name in names:
        path = PurePosixPath(name)
        require(
            path.as_posix() == name
            and not path.is_absolute()
            and ".." not in path.parts
            and (name.startswith("web/") or (browser and name in NATIVE)),
            f"invalid build artifact path: {name!r}",
        )


def pack(root, archive, metadata, browser, toolchain):
    names = set(web_files(root)) | (NATIVE if browser else set())
    require_paths(names, browser)
    files = {}
    with tarfile.open(archive, "w:gz", compresslevel=3) as tar:
        for name in sorted(names):
            path = root / name
            require(path.is_file() and not path.is_symlink(), f"missing file: {name}")
            mode = stat.S_IMODE(path.stat().st_mode) & 0o777
            size = path.stat().st_size
            if name in SITE | NATIVE:
                require(size > 0, f"empty build file: {name}")
            if name in NATIVE:
                require(mode & stat.S_IXUSR, f"native file is not executable: {name}")
            files[name] = {"size": size, "sha256": digest(path), "mode": mode}
            info = tar.gettarinfo(str(path), arcname=name)
            info.mode = mode
            info.type = tarfile.REGTYPE
            info.linkname = ""
            info.size = size
            with path.open("rb") as source:
                tar.addfile(info, source)
        manifest = json.dumps(
            {
                "identity": metadata,
                "browser": browser,
                "toolchain": toolchain,
                "files": files,
            },
            sort_keys=True,
        ).encode()
        info = tarfile.TarInfo(MANIFEST)
        info.size = len(manifest)
        tar.addfile(info, io.BytesIO(manifest))
    return digest(archive)


def unpack(root, archive, metadata, browser, checksum):
    require(digest(archive) == checksum, "build archive SHA-256 mismatch")
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        by_name = {item.name: item for item in members}
        require(len(by_name) == len(members), "duplicate archive path")
        require(all(item.isfile() for item in members), "non-regular archive entry")
        names = set(by_name) - {MANIFEST}
        require(MANIFEST in by_name, "missing build manifest")
        require_paths(names, browser)
        with tar.extractfile(by_name[MANIFEST]) as source:
            manifest = json.load(source)
        require(manifest["identity"] == metadata, "build identity mismatch")
        require(manifest["browser"] == browser, "build scope mismatch")
        require(set(manifest["files"]) == names, "build manifest file set mismatch")
        require(
            set(web_files(root)) <= names,
            "checkout contains files omitted by the build",
        )
        # Never use tar.extractall: constrain names and reject links, including
        # existing links in the destination checkout. Check digest before using bytes.
        for name in sorted(names):
            info = by_name[name]
            entry = manifest["files"][name]
            require(
                info.size == entry["size"] and info.mode == entry["mode"],
                f"metadata: {name}",
            )
            if name in NATIVE:
                require(info.mode & stat.S_IXUSR, f"native file is not executable: {name}")
            dest = root / name
            for local in (dest, *dest.parents):
                if local == root:
                    break
                require(not local.is_symlink(), f"destination symlink: {local}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(info) as source, dest.open("wb") as target:
                shutil.copyfileobj(source, target)
            require(digest(dest) == entry["sha256"], f"build file SHA-256 mismatch: {name}")
            dest.chmod(info.mode & 0o777)


def verify_loader(root):
    for name in sorted(NATIVE):
        # Same platform and libc were verified above. Also fail if the runtime
        # loader cannot find a dependency before running the real CLI tests.
        libraries = subprocess.run(
            ["ldd", str(root / name)], capture_output=True, text=True, check=False
        )
        require(
            libraries.returncode == 0 and "not found" not in libraries.stdout,
            f"native loader could not resolve {name}: {libraries.stdout} {libraries.stderr}",
        )


def main():
    mode = sys.argv[1]
    if mode == "gate":
        gate(os.environ)
        return
    root = Path.cwd()
    archive = Path(sys.argv[2])
    browser = enabled(os.environ.get("BROWSER"))
    if mode == "pack":
        attempt = os.environ["GITHUB_RUN_ATTEMPT"]
        sha = pack(
            root,
            archive,
            identity(root, os.environ, attempt),
            browser,
            {
                "rustc": command("rustc", "--version"),
                "wasm_bindgen": command("wasm-bindgen", "--version"),
            },
        )
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"sha256={sha}\nattempt={attempt}", file=output)
    elif mode == "unpack":
        unpack(
            root,
            archive,
            identity(root, os.environ, os.environ["BUILD_ATTEMPT"]),
            browser,
            os.environ["BUILD_SHA"],
        )
        if browser:
            verify_loader(root)
    else:
        raise ValueError(f"unknown browser artifact mode {mode}")


if __name__ == "__main__":
    main()
