#!/bin/sh
# Test which archive packaging/install.sh downloads, with a faked `uname`, `getconf` and `ldd`
# and a fake release in a local folder (no network, no real binaries). Covers the choice between
# the glibc and the musl build on Linux (the minimum glibc, the fallback from `getconf` to `ldd`,
# musl systems, OXISHARK_LIBC) and that macOS ignores OXISHARK_LIBC with a note.
#
#   sh tools/release/test_install_libc.sh
#
# Used by .github/workflows/release.yml (installer job); runs anywhere with a POSIX shell,
# `tar` and `sha256sum` or `shasum`.

set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
failures=0

mkdir "$work/fakebin" "$work/release"

# --- Fake tools: they answer from FAKE_* variables that each case sets. -------------------------
cat > "$work/fakebin/uname" <<'EOF'
#!/bin/sh
case "$1" in
  -s) echo "$FAKE_OS" ;;
  -m) echo "$FAKE_ARCH" ;;
  *) echo "$FAKE_OS" ;;
esac
EOF
cat > "$work/fakebin/getconf" <<'EOF'
#!/bin/sh
# FAKE_GETCONF empty: behave like a getconf that does not know GNU_LIBC_VERSION (musl, or absent).
[ -n "${FAKE_GETCONF:-}" ] || exit 1
echo "$FAKE_GETCONF"
EOF
cat > "$work/fakebin/ldd" <<'EOF'
#!/bin/sh
# FAKE_LDD empty: no ldd output at all. musl's ldd prints its banner to stderr and fails.
[ -n "${FAKE_LDD:-}" ] || exit 1
printf '%s\n' "$FAKE_LDD" >&2
case "$FAKE_LDD" in musl*) exit 1 ;; esac
printf '%s\n' "$FAKE_LDD"
EOF
# Apple Silicon runners answer "arm64 is available" to the Rosetta check of install.sh; the
# cases that want an Intel Mac must not see that.
cat > "$work/fakebin/sysctl" <<'EOF'
#!/bin/sh
echo 0
EOF
chmod +x "$work/fakebin/"*

# --- A fake release: every archive holds three scripts that print the archive they came from. ---
make_archive() {
  name=$1
  dest=$2
  mkdir -p "$work/pack"
  for program in oxishark oxiwatch oxishark-mcp; do
    printf '#!/bin/sh\necho "%s from %s"\n' "$program" "$name" > "$work/pack/$program"
    chmod +x "$work/pack/$program"
  done
  tar -czf "$dest/$name" -C "$work/pack" oxishark oxiwatch oxishark-mcp
  rm -rf "$work/pack"
}
sums() {
  (cd "$1" && for f in *.tar.gz; do
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$f"; else shasum -a 256 "$f"; fi
  done > SHA256SUMS)
}
for arch in x86_64 aarch64; do
  for os in unknown-linux-musl unknown-linux-gnu; do
    make_archive "oxishark-$arch-$os.tar.gz" "$work/release"
  done
  make_archive "oxishark-$arch-apple-darwin.tar.gz" "$work/release"
done
sums "$work/release"
# An old release: the same files without the glibc archives.
mkdir "$work/old"
cp "$work"/release/*musl* "$work"/release/*darwin* "$work/old/"
sums "$work/old"

# --- One case: FAKE_* and OXISHARK_* variables come from the arguments (NAME=value ...). ---------
# Prints the exit status and the output of the installer in $work/out, and the archive it asked for
# in $archive.
run() {
  rm -rf "$work/install"
  set +e
  env PATH="$work/fakebin:$PATH" HOME="$work/home" FAKE_OS=Linux FAKE_ARCH=x86_64 \
    OXISHARK_DOWNLOAD_BASE="file://$work/release" OXISHARK_INSTALL_DIR="$work/install" \
    "$@" sh "$root/packaging/install.sh" > "$work/out" 2>&1
  status=$?
  set -e
  archive=$(sed -n 's/^oxishark installer: downloading \([^ ]*\) from .*/\1/p' "$work/out")
}

check() {
  # check "description" expected_archive [extra env...]
  description=$1
  expected=$2
  shift 2
  run "$@"
  if [ "$status" = 0 ] && [ "$archive" = "$expected" ]; then
    echo "ok: $description -> $expected"
  else
    echo "FAIL: $description: expected $expected, status $status, got '$archive'"
    sed 's/^/    /' "$work/out"
    failures=$((failures + 1))
  fi
}

check_output() {
  # check_output "description" pattern: the last run's output must contain the pattern.
  if grep -q -- "$2" "$work/out"; then
    echo "ok: $1"
  else
    echo "FAIL: $1: no line matching '$2'"
    sed 's/^/    /' "$work/out"
    failures=$((failures + 1))
  fi
}

check_no_output() {
  if grep -q -- "$2" "$work/out"; then
    echo "FAIL: $1: unexpected line matching '$2'"
    sed 's/^/    /' "$work/out"
    failures=$((failures + 1))
  else
    echo "ok: $1"
  fi
}

gnu=oxishark-x86_64-unknown-linux-gnu.tar.gz
musl=oxishark-x86_64-unknown-linux-musl.tar.gz

# Detection from getconf
check "getconf glibc 2.35" "$gnu" "FAKE_GETCONF=glibc 2.35"
check "getconf glibc 2.39" "$gnu" "FAKE_GETCONF=glibc 2.39"
check "getconf glibc 2.17 (the minimum)" "$gnu" "FAKE_GETCONF=glibc 2.17"
check "getconf glibc 2.100 (compared as numbers)" "$gnu" "FAKE_GETCONF=glibc 2.100"
check "getconf glibc 3.0" "$gnu" "FAKE_GETCONF=glibc 3.0"
check "getconf glibc 2.16 (too old)" "$musl" "FAKE_GETCONF=glibc 2.16"
check "getconf glibc 2.9 (compared as numbers)" "$musl" "FAKE_GETCONF=glibc 2.9"
check "getconf glibc 1.99" "$musl" "FAKE_GETCONF=glibc 1.99"
# getconf wins over ldd
check "getconf too old, ldd new" "$musl" "FAKE_GETCONF=glibc 2.12" "FAKE_LDD=ldd (GNU libc) 2.35"
# Fallback to ldd
check "ldd Ubuntu 2.31" "$gnu" "FAKE_LDD=ldd (Ubuntu GLIBC 2.31-0ubuntu9.16) 2.31"
check "ldd CentOS 2.17" "$gnu" "FAKE_LDD=ldd (GNU libc) 2.17"
check "ldd Debian 2.36" "$gnu" "FAKE_LDD=ldd (Debian GLIBC 2.36-9+deb12u10) 2.36"
check "ldd 2.12 (too old)" "$musl" "FAKE_LDD=ldd (GNU libc) 2.12"
# musl and unknown systems
check "Alpine: getconf fails, musl ldd" "$musl" "FAKE_LDD=musl libc (x86_64)"
check_output "Alpine: the note says no glibc was found" "no glibc"
check "no getconf output and no ldd" "$musl"
check "getconf prints something else" "$musl" "FAKE_GETCONF=musl 1.2.5"
# Other CPU names
aarch64_gnu=oxishark-aarch64-unknown-linux-gnu.tar.gz
aarch64_musl=oxishark-aarch64-unknown-linux-musl.tar.gz
check "aarch64, glibc 2.35" "$aarch64_gnu" FAKE_ARCH=aarch64 "FAKE_GETCONF=glibc 2.35"
check "arm64 (as some systems call it), glibc 2.35" "$aarch64_gnu" FAKE_ARCH=arm64 "FAKE_GETCONF=glibc 2.35"
check "aarch64, Alpine" "$aarch64_musl" FAKE_ARCH=aarch64 "FAKE_LDD=musl libc (aarch64)"
check "amd64 name, glibc 2.35" "$gnu" FAKE_ARCH=amd64 "FAKE_GETCONF=glibc 2.35"

# OXISHARK_LIBC forces each build
check "OXISHARK_LIBC=musl on a glibc system" "$musl" OXISHARK_LIBC=musl "FAKE_GETCONF=glibc 2.35"
check_output "forcing is reported" "forced by OXISHARK_LIBC"
check "OXISHARK_LIBC=gnu on a glibc system" "$gnu" OXISHARK_LIBC=gnu "FAKE_GETCONF=glibc 2.35"
check_no_output "no warning when glibc is new enough" "warning"
check "OXISHARK_LIBC=gnu on Alpine (warns, still installs)" "$gnu" OXISHARK_LIBC=gnu "FAKE_LDD=musl libc (x86_64)"
check_output "the warning names the minimum" "warning: the glibc build needs glibc 2.17 or newer"
check "OXISHARK_LIBC=gnu with glibc 2.16 (warns)" "$gnu" OXISHARK_LIBC=gnu "FAKE_GETCONF=glibc 2.16"
check_output "the warning for an old glibc" "warning: the glibc build needs glibc 2.17 or newer"
check "OXISHARK_LIBC=musl on Alpine" "$musl" OXISHARK_LIBC=musl "FAKE_LDD=musl libc (x86_64)"
check "OXISHARK_LIBC=gnu on aarch64" "$aarch64_gnu" OXISHARK_LIBC=gnu FAKE_ARCH=aarch64
check "OXISHARK_LIBC= (empty) detects" "$gnu" OXISHARK_LIBC= "FAKE_GETCONF=glibc 2.35"

# An invalid value is an error before anything is downloaded.
for bad in glibc GNU Musl static 1 "gnu " ; do
  run OXISHARK_LIBC="$bad" "FAKE_GETCONF=glibc 2.35"
  if [ "$status" != 0 ] && grep -q "OXISHARK_LIBC must be musl or gnu, not '$bad'" "$work/out" &&
    [ -z "$archive" ] && [ ! -e "$work/install" ]; then
    echo "ok: OXISHARK_LIBC='$bad' is rejected"
  else
    echo "FAIL: OXISHARK_LIBC='$bad' was not rejected cleanly (status $status)"
    sed 's/^/    /' "$work/out"
    failures=$((failures + 1))
  fi
done
# The installed programs come from the chosen archive.
run OXISHARK_LIBC=musl "FAKE_GETCONF=glibc 2.35"
if [ "$("$work/install/oxishark" --version)" = "oxishark from $musl" ]; then
  echo "ok: the installed program comes from the forced archive"
else
  echo "FAIL: the installed program is not from $musl"
  failures=$((failures + 1))
fi

# macOS: one build; the variable is ignored with a note; OXISHARK_LIBC must not fail the install.
check "macOS arm64" oxishark-aarch64-apple-darwin.tar.gz FAKE_OS=Darwin FAKE_ARCH=arm64
check_no_output "macOS without the variable: no note" "OXISHARK_LIBC"
check "macOS arm64, OXISHARK_LIBC=gnu" oxishark-aarch64-apple-darwin.tar.gz FAKE_OS=Darwin FAKE_ARCH=arm64 OXISHARK_LIBC=gnu
check_output "macOS note" "OXISHARK_LIBC=gnu is ignored on macOS"
check "macOS x86_64, OXISHARK_LIBC=musl" oxishark-x86_64-apple-darwin.tar.gz FAKE_OS=Darwin FAKE_ARCH=x86_64 OXISHARK_LIBC=musl
check_output "macOS note for musl" "OXISHARK_LIBC=musl is ignored on macOS"
run FAKE_OS=Darwin FAKE_ARCH=arm64 OXISHARK_LIBC=wrong
if [ "$status" != 0 ] && grep -q "OXISHARK_LIBC must be musl or gnu" "$work/out"; then
  echo "ok: an invalid value is rejected on macOS too"
else
  echo "FAIL: an invalid value on macOS was accepted"
  failures=$((failures + 1))
fi

# A release without glibc archives (0.3.1 and older): musl unless gnu was forced.
check "old release, glibc 2.35" "$musl" OXISHARK_DOWNLOAD_BASE="file://$work/old" "FAKE_GETCONF=glibc 2.35"
check_output "old release: the fallback is said" "this release has no glibc build"
run OXISHARK_DOWNLOAD_BASE="file://$work/old" OXISHARK_LIBC=gnu "FAKE_GETCONF=glibc 2.35"
if [ "$status" != 0 ] && grep -q "this release has no glibc build" "$work/out" && [ -z "$archive" ]; then
  echo "ok: OXISHARK_LIBC=gnu on an old release is an error"
else
  echo "FAIL: OXISHARK_LIBC=gnu on an old release"
  sed 's/^/    /' "$work/out"
  failures=$((failures + 1))
fi
check "old release, OXISHARK_LIBC=musl" "$musl" OXISHARK_DOWNLOAD_BASE="file://$work/old" OXISHARK_LIBC=musl "FAKE_GETCONF=glibc 2.35"

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all install.sh libc checks passed"
