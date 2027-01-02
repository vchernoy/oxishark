#!/bin/sh
# Test which archive packaging/install.sh downloads, with a faked `uname`, `getconf` and `ldd`
# and a fake release in a local folder (no network, no real binaries). Covers the choice between
# the glibc and the musl build on Linux (the minimum glibc, the fallback from `getconf` to `ldd`,
# musl systems, OXISHARK_LIBC), macOS, and preflight/fallback with a real missing interpreter.
#
#   sh tools/release/test_install_libc.sh
#   INSTALL_SHELL=bash bash tools/release/test_install_libc.sh
#
# Used by .github/workflows/release.yml (installer job); runs anywhere with a POSIX shell,
# `tar` and `sha256sum` or `shasum`.

set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
installer_shell=${INSTALL_SHELL:-sh}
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
  fault=${3:-}
  members=${4:-oxishark oxiwatch oxishark-mcp}
  mkdir -p "$work/pack"
  for program in $members; do
    if [ "$fault" = "$program" ]; then
      # A real exec failure (the kernel cannot find this interpreter), not a fake status code.
      printf '#!/definitely-missing-oxishark-test-loader\n' > "$work/pack/$program"
    else
      printf '#!/bin/sh\n' > "$work/pack/$program"
      if [ "$fault" = stage ]; then
        cat >> "$work/pack/$program" <<'EOF'
if [ "${CHECK_PREFLIGHT_PATH:-}" = 1 ]; then
  case "$0" in "$OXISHARK_INSTALL_DIR"/.oxishark-install.*/*) ;; *) exit 97 ;; esac
  # Every preflight, including the last helper, must still see all three old programs.
  for old in oxishark oxiwatch oxishark-mcp; do
    [ "$("$OXISHARK_INSTALL_DIR/$old" --version)" = "$old from previous install" ] || exit 98
  done
fi
EOF
      fi
      printf 'echo "%s from %s"\n' "$program" "$name" >> "$work/pack/$program"
    fi
    chmod +x "$work/pack/$program"
  done
  # members is our fixed list of program filenames (not untrusted paths).
  # shellcheck disable=SC2086
  tar -czf "$dest/$name" -C "$work/pack" $members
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
  invoke "$@"
}

# Keep the destination for update/rollback tests. run() is the fresh-install wrapper.
invoke() {
  set +e
  env PATH="$work/fakebin:$PATH" HOME="$work/home" FAKE_OS=Linux FAKE_ARCH=x86_64 \
    FAKE_GETCONF= FAKE_LDD= OXISHARK_LIBC= \
    OXISHARK_DOWNLOAD_BASE="file://$work/release" OXISHARK_INSTALL_DIR="$work/install" \
    "$@" "$installer_shell" "$root/packaging/install.sh" > "$work/out" 2>&1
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

# A release without glibc archives: musl unless gnu was forced.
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

# --- Upgrades: the old files must survive any failed preflight (#1573). ------------------------
seed_old_install() {
  rm -rf "$work/install" "$work/previous"
  mkdir "$work/install" "$work/previous"
  for program in oxishark oxiwatch oxishark-mcp; do
    printf '#!/bin/sh\necho "%s from previous install"\n' "$program" > "$work/install/$program"
    chmod +x "$work/install/$program"
    cp "$work/install/$program" "$work/previous/$program"
  done
  printf 'unrelated file\n' > "$work/install/other.txt"
}

check_program() {
  program=$1
  expected_release=$2
  got=$("$work/install/$program" --version 2>/dev/null) || got="(does not run)"
  if [ "$got" = "$program from $expected_release" ] &&
      { [ "$expected_release" != "previous install" ] || cmp -s "$work/install/$program" "$work/previous/$program"; }; then
    echo "ok: $program remains usable from $expected_release"
  else
    echo "FAIL: expected $program from $expected_release; got '$got'"
    failures=$((failures + 1))
  fi
}

check_cleanup() {
  clean=1
  for leftover in "$work/install"/.oxishark-install.* "$work/install"/.*.new; do
    if [ -e "$leftover" ] || [ -L "$leftover" ]; then
      echo "FAIL: staging left behind: $leftover"
      failures=$((failures + 1))
      clean=0
    fi
  done
  if [ "$(cat "$work/install/other.txt")" != "unrelated file" ]; then
    echo "FAIL: unrelated file changed"
    failures=$((failures + 1))
  else
    echo "ok: unrelated file unchanged"
  fi
  [ "$clean" = 0 ] || echo "ok: destination staging cleaned"
}

check_update() {
  description=$1
  want_status=$2
  want_downloads=$3
  want_release=$4
  if [ "$status" = "$want_status" ] && [ "$archive" = "$want_downloads" ]; then
    echo "ok: $description"
  else
    echo "FAIL: $description: status $status, downloads '$archive'"
    sed 's/^/    /' "$work/out"
    failures=$((failures + 1))
  fi
  for installed in oxishark oxiwatch oxishark-mcp; do
    check_program "$installed" "$want_release"
  done
  check_cleanup
}

mkdir "$work/bad-first" "$work/bad-last" "$work/bad-both" "$work/bad-mac" \
  "$work/stage" "$work/corrupt" "$work/bad-fallback" "$work/missing-download" "$work/legacy"
make_archive "$gnu" "$work/bad-first" oxishark
make_archive "$gnu" "$work/bad-last" oxishark-mcp
make_archive "$gnu" "$work/bad-both" oxishark-mcp
make_archive "$musl" "$work/bad-both" oxiwatch
for fixture in bad-first bad-last; do
  cp "$work/release/$musl" "$work/$fixture/"
  sums "$work/$fixture"
done
sums "$work/bad-both"
darwin=oxishark-x86_64-apple-darwin.tar.gz
make_archive "$darwin" "$work/bad-mac" oxiwatch
sums "$work/bad-mac"
make_archive "$gnu" "$work/stage" stage
sums "$work/stage"
cp "$work/release/$gnu" "$work/release/$musl" "$work/corrupt/"
sums "$work/corrupt"
printf 'corrupt download' >> "$work/corrupt/$gnu"
cp "$work/bad-last/$gnu" "$work/release/$musl" "$work/bad-fallback/"
sums "$work/bad-fallback"
printf 'corrupt fallback download' >> "$work/bad-fallback/$musl"
cp "$work/release/$gnu" "$work/release/$musl" "$work/missing-download/"
sums "$work/missing-download"
rm "$work/missing-download/$gnu"
make_archive "$musl" "$work/legacy" "" oxishark
sums "$work/legacy"
both_downloads=$(printf '%s\n%s' "$gnu" "$musl")

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/stage" "FAKE_GETCONF=glibc 2.39" CHECK_PREFLIGHT_PATH=1
check_update "every program preflights on the destination filesystem before any replacement" 0 "$gnu" "$gnu"

for fixture in bad-first bad-last; do
  seed_old_install
  invoke OXISHARK_DOWNLOAD_BASE="file://$work/$fixture" "FAKE_GETCONF=glibc 2.39"
  check_update "automatic GNU $fixture falls back to musl" 0 "$both_downloads" "$musl"
  check_output "fallback explains failed preflight" "falling back to the musl build"
done

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/bad-last" OXISHARK_LIBC=gnu "FAKE_GETCONF=glibc 2.39"
check_update "forced GNU fails late, leaving every old binary usable" 1 "$gnu" "previous install"
check_output "forced error identifies failing executable" "oxishark-mcp.*does not run"

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/bad-both" "FAKE_GETCONF=glibc 2.39"
check_update "both builds fail preflight, leaving every old binary usable" 1 "$both_downloads" "previous install"

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/bad-both" OXISHARK_LIBC=musl "FAKE_GETCONF=glibc 2.39"
check_update "forced musl fails without switching to GNU" 1 "$musl" "previous install"

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/bad-mac" FAKE_OS=Darwin FAKE_ARCH=x86_64
check_update "macOS preflight failure leaves every old binary usable" 1 "$darwin" "previous install"

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/corrupt" "FAKE_GETCONF=glibc 2.39"
check_update "a bad GNU checksum fails, never falls back" 1 "$gnu" "previous install"
check_output "checksum failure is still fatal" "checksum mismatch"

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/bad-fallback" "FAKE_GETCONF=glibc 2.39"
check_update "corrupt musl fallback also preserves every old binary" 1 "$both_downloads" "previous install"
check_output "fallback checksum is still required" "checksum mismatch"

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/missing-download" "FAKE_GETCONF=glibc 2.39"
check_update "GNU download error is fatal, not an executable fallback" 1 "$gnu" "previous install"
check_output "download error is still fatal" "could not download"

seed_old_install
rm "$work/install/oxishark-mcp"
mkdir "$work/install/oxishark-mcp"
printf 'directory sentinel\n' > "$work/install/oxishark-mcp/sentinel"
invoke "FAKE_GETCONF=glibc 2.39"
if [ "$status" = 1 ] && [ "$archive" = "$gnu" ] && [ -d "$work/install/oxishark-mcp" ] &&
    [ "$(cat "$work/install/oxishark-mcp/sentinel")" = "directory sentinel" ]; then
  echo "ok: directory at a target is rejected without a partial install"
else
  echo "FAIL: installer accepted a directory target or touched its contents"
  failures=$((failures + 1))
fi
check_program oxishark "previous install"
check_program oxiwatch "previous install"
check_cleanup

seed_old_install
invoke OXISHARK_DOWNLOAD_BASE="file://$work/legacy" "FAKE_GETCONF=glibc 2.39"
if [ "$status" = 0 ] && [ "$archive" = "$musl" ]; then
  echo "ok: old release installs only the program it includes"
else
  echo "FAIL: old release did not install"
  failures=$((failures + 1))
fi
check_program oxishark "$musl"
check_program oxiwatch "previous install"
check_program oxishark-mcp "previous install"
check_cleanup

# Paths containing spaces must remain single arguments, including the staging template.
run OXISHARK_INSTALL_DIR="$work/install with space" "FAKE_GETCONF=glibc 2.39"
if [ "$status" = 0 ] && [ "$archive" = "$gnu" ] &&
    [ "$("$work/install with space/oxishark" --version)" = "oxishark from $gnu" ]; then
  echo "ok: destination path with spaces installs successfully"
else
  echo "FAIL: destination path with spaces"
  failures=$((failures + 1))
fi
for leftover in "$work/install with space"/.oxishark-install.*; do
  if [ -e "$leftover" ] || [ -L "$leftover" ]; then
    echo "FAIL: staging left behind: $leftover"
    failures=$((failures + 1))
  fi
done

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all install.sh libc checks passed"
