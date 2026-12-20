#!/usr/bin/env python3
"""Download several tshark versions into a separate directory (nothing is installed).

Each source is an apt repository; the script reads its `Packages.xz` / `Packages.gz` index (over
HTTPS), takes the SHA-256 of every .deb from it, downloads tshark with its libraries, checks each
SHA-256 and unpacks with `dpkg-deb -x` into <dir>/<version>/root (no root, no dpkg database).

  4.6.10  Wireshark stable PPA (ppa:wireshark-dev/stable), Ubuntu noble. The PPA keeps only the
          newest build: superseded ones are deleted from the archive.
  4.4.19  Debian 13 (trixie).
  4.0.17  Debian 12 (bookworm).
  4.2.6   Debian sid as of its upload, from snapshot.debian.org (SHA-1 content addresses).
  4.2.2   Ubuntu 24.04 apt: the system tshark, used as it is (no download).

Index signatures (InRelease) are not checked, since no keyring is installed: trust rests on HTTPS to
the official hosts plus the index checksums. The downloaded files are untrusted data: they are only
executed with LD_LIBRARY_PATH pointing at the unpacked libraries, and tshark reads captures from
stdin.

  fetch_tshark.py [--dir DIR] [version ...]      prints `version<TAB>path-to-tshark<TAB>libdir`
"""

import argparse
import gzip
import hashlib
import json
import lzma
import os
import re
import subprocess
import sys
import urllib.request

PPA = "https://ppa.launchpadcontent.net/wireshark-dev/stable/ubuntu"
DEBIAN = "https://deb.debian.org/debian"
# version -> (repository base URL, suite, index file)
SOURCES = {
    "4.6.10": (PPA, "noble", "main/binary-amd64/Packages.gz"),
    "4.4.19": (DEBIAN, "trixie", "main/binary-amd64/Packages.xz"),
    "4.0.17": (DEBIAN, "bookworm", "main/binary-amd64/Packages.xz"),
}
SNAPSHOT = "https://snapshot.debian.org"
SNAPSHOT_VERSIONS = {"4.2.6": "4.2.6-1"}  # upstream version -> Debian source version
DEFAULT_VERSIONS = [*SOURCES, *SNAPSHOT_VERSIONS]
WANTED = re.compile(
    r"(tshark|wireshark-common|libwireshark\d+(t64)?|libwiretap\d+(t64)?|libwsutil\d+(t64)?|libwireshark-data"
    r"|libnghttp3-\d+)$"  # libnghttp3: needed by Debian 13 tshark, absent on Ubuntu 24.04
)
LIBDIR = "usr/lib/x86_64-linux-gnu"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "oracle-fetch"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def index(base, suite, path):
    raw = get(f"{base}/dists/{suite}/{path}")
    text = (lzma.decompress(raw) if path.endswith(".xz") else gzip.decompress(raw)).decode()
    pkgs = {}
    for stanza in text.split("\n\n"):
        f = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", stanza, re.M))
        if f.get("Package") and WANTED.match(f["Package"]):
            pkgs[f["Package"]] = f
    return pkgs


def unpack(base, f, root, deb_dir):
    data = get(f"{base}/{f['Filename']}")
    if hashlib.sha256(data).hexdigest() != f["SHA256"]:
        sys.exit(f"{f['Package']}: SHA-256 mismatch, refusing to unpack")
    deb = os.path.join(deb_dir, os.path.basename(f["Filename"]))
    with open(deb, "wb") as out:
        out.write(data)
    subprocess.run(["dpkg-deb", "-x", deb, root], check=True)
    print(f"  {f['Package']} {f['Version']} sha256 ok", file=sys.stderr)


def fetch_snapshot(version, root, deb_dir):
    """snapshot.debian.org: binpackages of the source version, then one amd64 file per binary."""
    src = SNAPSHOT_VERSIONS[version]
    names = json.loads(get(f"{SNAPSHOT}/mr/package/wireshark/{src}/binpackages"))["result"]
    for n in sorted(x["name"] for x in names if WANTED.match(x["name"])):
        files = json.loads(get(f"{SNAPSHOT}/mr/package/wireshark/{src}/binfiles/{n}/{src}"))
        sha1 = next(r["hash"] for r in files["result"] if r["architecture"] in ("amd64", "all"))
        data = get(f"{SNAPSHOT}/file/{sha1}")
        if hashlib.sha1(data).hexdigest() != sha1:  # noqa: S324 (the snapshot's own address)
            sys.exit(f"{n}: SHA-1 mismatch, refusing to unpack")
        deb = os.path.join(deb_dir, f"{n}_{src}.deb")
        with open(deb, "wb") as out:
            out.write(data)
        subprocess.run(["dpkg-deb", "-x", deb, root], check=True)
        print(f"  {n} {src} sha1 ok", file=sys.stderr)
    # The sid build links libnghttp3, which Ubuntu 24.04 lacks: take it from Debian 13.
    base, suite, path = SOURCES["4.4.19"]
    unpack(base, index(base, suite, path)["libnghttp3-9"], root, deb_dir)


def fetch(version, dest):
    root = os.path.join(dest, version, "root")
    tshark = os.path.join(root, "usr/bin/tshark")
    if os.path.exists(tshark):
        return tshark, os.path.join(root, LIBDIR)
    if version not in SOURCES and version not in SNAPSHOT_VERSIONS:
        sys.exit(f"unknown version {version}; known: {', '.join(DEFAULT_VERSIONS)}")
    deb_dir = os.path.join(dest, version, "debs")
    os.makedirs(deb_dir, exist_ok=True)
    os.makedirs(root, exist_ok=True)
    if version in SNAPSHOT_VERSIONS:
        fetch_snapshot(version, root, deb_dir)
        return tshark, os.path.join(root, LIBDIR)
    base, suite, path = SOURCES[version]
    pkgs = index(base, suite, path)
    got = pkgs.get("tshark", {}).get("Version", "")
    if not got.startswith(f"{version}-"):
        sys.exit(f"{base} {suite} has tshark {got}, not {version}")
    for _name, f in sorted(pkgs.items()):
        unpack(base, f, root, deb_dir)
    return tshark, os.path.join(root, LIBDIR)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "--dir", default=os.environ.get("TSHARK_VERSIONS_DIR", "target/tshark-versions")
    )
    ap.add_argument("versions", nargs="*", default=DEFAULT_VERSIONS)
    a = ap.parse_args()
    for v in a.versions:
        print(f"tshark {v}", file=sys.stderr)
        t, lib = fetch(v, os.path.abspath(a.dir))
        print(f"{v}\t{t}\t{lib}")


if __name__ == "__main__":
    main()
