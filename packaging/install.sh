#!/bin/sh
# Install the oxishark, oxiwatch and oxishark-mcp command-line programs from a GitHub release.
#
#   curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | sh
#
# Detects the OS (Linux or macOS) and CPU (x86_64 or arm64), downloads the matching archive and
# SHA256SUMS from the release, checks the SHA-256 and installs the programs it holds into
# ~/.local/bin (older releases lack oxiwatch and/or oxishark-mcp).
# On Linux there are two builds: glibc (faster, needs glibc 2.17 or newer) and fully static musl
# (runs everywhere). The installer takes glibc when `getconf GNU_LIBC_VERSION` (or, failing
# that, `ldd --version`) reports 2.17 or newer, and musl otherwise (Alpine, very old systems).
# Releases before the glibc build (up to 0.3.1) only have musl archives; for those the
# installer takes musl.
# No root access is needed. Settings, all optional:
#
#   OXISHARK_VERSION        release to install, for example 0.1.0 (default: the latest release)
#   OXISHARK_INSTALL_DIR    where to put the programs (default: $HOME/.local/bin)
#   OXISHARK_DOWNLOAD_BASE  URL of the directory that holds the archives (default: the release)
#   OXISHARK_LIBC           Linux only: musl or gnu, to force that build instead of the
#                           detected one (ignored, with a note, on macOS)
#
# Examples: curl -fsSL .../install.sh | OXISHARK_VERSION=0.1.0 sh
#           curl -fsSL .../install.sh | OXISHARK_LIBC=musl sh

set -eu

repo="https://github.com/vchernoy/oxishark"

say() { printf 'oxishark installer: %s\n' "$*"; }
die() { printf 'oxishark installer: error: %s\n' "$*" >&2; exit 1; }

# The oldest glibc the glibc build runs on (it is built against this one, see docs/releasing.md).
min_glibc=2.17

libc=${OXISHARK_LIBC:-}
case "$libc" in
  "" | musl | gnu) ;;
  *) die "OXISHARK_LIBC must be musl or gnu, not '$libc'" ;;
esac

# Print the version of the glibc of this system (for example 2.35), or nothing if it is not glibc.
glibc_version() {
  version=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
  case "$version" in
    "glibc "*) version=${version#glibc } ;;
    *)
      # No getconf (or not the GNU one): glibc's ldd names GNU libc or GLIBC on its first line;
      # musl's ldd prints something else and exits with an error.
      version=$(ldd --version 2>&1 | head -n 1 || true)
      case "$version" in
        *GNU\ libc* | *GLIBC*) version=${version##* } ;;
        *) version= ;;
      esac
      ;;
  esac
  printf '%s\n' "$version" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p'
}

# Succeed if version $1 (major.minor) is at least $2.
version_at_least() {
  have_major=${1%%.*}
  have_minor=${1#*.}
  need_major=${2%%.*}
  need_minor=${2#*.}
  [ "$have_major" -gt "$need_major" ] ||
    { [ "$have_major" -eq "$need_major" ] && [ "$have_minor" -ge "$need_minor" ]; }
}

case "$(uname -s)" in
  Linux)
    glibc=$(glibc_version)
    forced=${OXISHARK_LIBC:-}
    if [ -z "$libc" ]; then
      if [ -n "$glibc" ] && version_at_least "$glibc" "$min_glibc"; then
        libc=gnu
      else
        libc=musl
      fi
      libc_note="detected ${glibc:+glibc }${glibc:-no glibc}"
    else
      libc_note="forced by OXISHARK_LIBC"
      if [ "$libc" = gnu ] && { [ -z "$glibc" ] || ! version_at_least "$glibc" "$min_glibc"; }; then
        say "warning: the glibc build needs glibc $min_glibc or newer, and this system has ${glibc:-none}"
      fi
    fi
    os=unknown-linux-$libc
    ;;
  Darwin)
    os=apple-darwin
    [ -z "$libc" ] || say "OXISHARK_LIBC=$libc is ignored on macOS (there is one build)"
    libc=
    ;;
  *) die "unsupported OS $(uname -s); on Windows use install.ps1, otherwise build from source" ;;
esac

arch=$(uname -m)
# A shell under Rosetta reports x86_64 on Apple Silicon; prefer the native build.
if [ "$os" = apple-darwin ] && [ "$arch" = x86_64 ] &&
  [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
  arch=arm64
fi
case "$arch" in
  x86_64 | amd64) arch=x86_64 ;;
  arm64 | aarch64) arch=aarch64 ;;
  *) die "unsupported CPU $arch" ;;
esac
archive="oxishark-$arch-$os.tar.gz"

if [ -n "${OXISHARK_DOWNLOAD_BASE:-}" ]; then
  base=${OXISHARK_DOWNLOAD_BASE%/}
elif [ -n "${OXISHARK_VERSION:-}" ]; then
  base="$repo/releases/download/v${OXISHARK_VERSION#v}"
else
  base="$repo/releases/latest/download"
fi
dir=${OXISHARK_INSTALL_DIR:-$HOME/.local/bin}

if command -v curl >/dev/null 2>&1; then
  fetch() { curl --proto '=https,http,file' -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "curl or wget is needed"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "sha256sum or shasum is needed to check the download"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download $base/SHA256SUMS"
# Releases up to 0.3.1 have no glibc archive: unless it was asked for, use the musl one.
if [ "$libc" = gnu ] && ! awk -v name="$archive" '$2 == name || $2 == "*" name { found = 1 } END { exit !found }' "$tmp/SHA256SUMS"; then
  [ -z "$forced" ] || die "this release has no glibc build ($archive); use OXISHARK_LIBC=musl"
  say "this release has no glibc build; installing the musl build"
  libc=musl
  libc_note=
  archive="oxishark-$arch-unknown-linux-musl.tar.gz"
fi
[ -z "$libc" ] || [ -z "$libc_note" ] || say "Linux build: $libc ($libc_note)"

say "downloading $archive from $base"
fetch "$base/$archive" "$tmp/$archive" || die "could not download $base/$archive"

expected=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || die "SHA256SUMS has no entry for $archive"
actual=$(sha256 "$tmp/$archive")
[ "$actual" = "$expected" ] || die "checksum mismatch for $archive (expected $expected, got $actual)"

mkdir -p "$tmp/unpacked"
tar -xzf "$tmp/$archive" -C "$tmp/unpacked"
[ -f "$tmp/unpacked/oxishark" ] || die "$archive holds no oxishark executable"
# Older releases omit oxiwatch (<= 0.0.2) and/or oxishark-mcp (<= 0.2.0).
programs=oxishark
has_watch=0
has_mcp=0
if [ -f "$tmp/unpacked/oxiwatch" ]; then
  programs="$programs oxiwatch"
  has_watch=1
fi
if [ -f "$tmp/unpacked/oxishark-mcp" ]; then
  programs="$programs oxishark-mcp"
  has_mcp=1
fi
mkdir -p "$dir"
# Write next to the target, then rename, so a running copy is never half-overwritten.
for program in $programs; do
  cp "$tmp/unpacked/$program" "$dir/.$program.new"
  chmod 755 "$dir/.$program.new"
done
for program in $programs; do
  mv -f "$dir/.$program.new" "$dir/$program"
  version=$("$dir/$program" --version) || die "$dir/$program does not run"
  say "installed $version to $dir/$program"
done
if [ "$has_watch" = 0 ]; then
  say "this release has no oxiwatch (releases after 0.0.2 do)"
  [ ! -e "$dir/oxiwatch" ] || say "the oxiwatch already in $dir was left unchanged"
fi
if [ "$has_mcp" = 0 ]; then
  say "this release has no oxishark-mcp"
  [ ! -e "$dir/oxishark-mcp" ] || say "the oxishark-mcp already in $dir was left unchanged"
fi
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "$dir is not on your PATH; add it, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
