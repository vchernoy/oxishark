#!/bin/sh
# Install the oxishark, oxiwatch and oxishark-mcp command-line programs from a GitHub release.
#
#   curl -fsSL https://github.com/vchernoy/oxishark/releases/latest/download/install.sh | sh
#
# Detects the OS (Linux or macOS) and CPU (x86_64 or arm64), downloads the matching archive and
# SHA256SUMS from the release, checks the SHA-256 and installs the programs it holds into
# ~/.local/bin (older releases lack oxiwatch and/or oxishark-mcp).
# No root access is needed. Settings, all optional:
#
#   OXISHARK_VERSION        release to install, for example 0.1.0 (default: the latest release)
#   OXISHARK_INSTALL_DIR    where to put the programs (default: $HOME/.local/bin)
#   OXISHARK_DOWNLOAD_BASE  URL of the directory that holds the archives (default: the release)
#
# Example: curl -fsSL .../install.sh | OXISHARK_VERSION=0.1.0 sh

set -eu

repo="https://github.com/vchernoy/oxishark"

say() { printf 'oxishark installer: %s\n' "$*"; }
die() { printf 'oxishark installer: error: %s\n' "$*" >&2; exit 1; }

case "$(uname -s)" in
  Linux) os=unknown-linux-musl ;;
  Darwin) os=apple-darwin ;;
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

say "downloading $archive from $base"
fetch "$base/$archive" "$tmp/$archive" || die "could not download $base/$archive"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download $base/SHA256SUMS"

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
