# Releasing

Starting with 0.3.0, native releases package `oxishark`, `oxiwatch` and `oxishark-mcp`. The workflow is
[`.github/workflows/release.yml`](../.github/workflows/release.yml).

## What a release contains

| File | Contents |
|---|---|
| `oxishark-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64, fully static (musl) |
| `oxishark-aarch64-unknown-linux-musl.tar.gz` | Linux arm64, fully static (musl) |
| `oxishark-x86_64-unknown-linux-gnu.tar.gz` | Linux x86_64, glibc 2.17 or newer; faster than musl |
| `oxishark-aarch64-unknown-linux-gnu.tar.gz` | Linux arm64, glibc 2.17 or newer; faster than musl |
| `oxishark-aarch64-apple-darwin.tar.gz` | macOS, Apple Silicon |
| `oxishark-x86_64-apple-darwin.tar.gz` | macOS, Intel |
| `oxishark-x86_64-pc-windows-msvc.zip` | Windows x64, static C runtime |
| `oxishark-aarch64-pc-windows-msvc.zip` | Windows ARM64, static C runtime |
| `SHA256SUMS` | SHA-256 of every archive, in `sha256sum` format |
| `install.sh`, `install.ps1` | the installers from [`packaging/`](../packaging/) |
| `oxishark.rb` | the Homebrew formula, filled in for this release |
| `oxishark.html`, `oxishark.html.sha256` | standalone offline analyzer and its separate checksum (official releases with this workflow) |

Save the two standalone files together and run `sha256sum -c oxishark.html.sha256`
before opening the HTML locally. The pair comes from the successful push to `main`
at the release commit. CI builds the unmodified **Development build**. The hosted
site adds its own build and revision label, so its checksum can differ. Use the
checksum from the same release as the HTML. Pre-releases and older releases such
as v0.2.0 do not include the pair.

The text of the release page (`tools/release/notes.sh`) has three parts:

1. **What changed**, copied from `docs/release-notes/X.Y.Z.md`. The file is written for users, and
   the pull request that raises the version should add it, so that it is reviewed with it. An
   official release does not start without it; a pre-release shows the file of the version it leads
   to, or only a warning in the run when there is none. The text is shown on the release page, not
   in this directory, so links must be absolute. No check reads the links in it. Keep each paragraph
   and list item on one line, and start headings at `##`.
2. An **Install** block: the same `install.sh`, `install.ps1` and Homebrew commands as the README
   for an official release, and for a pre-release commands pinned to that version.
3. GitHub's list of the merged pull requests.

A change of the file after the release does not change the page.

Each archive holds all three executables, both licence files and the README. The installers
and the Homebrew formula install all three. Releases through 0.2.0 lack `oxishark-mcp`.
Releases up to 0.0.2 hold only `oxishark`. The installers still accept them through
`OXISHARK_VERSION` and then install that one program. libzstd is
compiled from the bundled sources and linked statically on every target, and no build needs a
runtime that is not part of the OS: before packaging, CI checks `file` (static on Linux),
`otool -L` (system libraries only on macOS) and the PE import table (no `vcruntime`, `ucrtbase`
or zstd DLL on Windows). Each unpacked
archive must report the expected version for all three programs, answer the README DNS query,
write the expected `dns.log` queries and list the sample captures via MCP. The macOS
Intel build is compiled on Apple Silicon and smoke-tested there under Rosetta 2.

All three programs accept `--version` and print their version and build commit, for example `oxishark 0.0.3 (7004405f839a)`, and the release notes link that commit.
The commit comes from each crate's `build.rs`: from git in a checkout (with `-modified` when the
sources differ from the commit), from the commit cargo recorded at publishing for
`cargo install`, and `unknown commit` when neither is there.

### The glibc builds

Linux has two builds of each program. The musl one is fully static and runs on any kernel-compatible
system, but it takes 1.10 to 1.59 times as long as a glibc build (10 to 59 % more; table in
[benchmarks](benchmarks.md#musl-or-glibc-on-linux), [#767](https://github.com/vchernoy/oxishark/issues/767)).
The glibc one (`*-unknown-linux-gnu`) is dynamically linked against glibc only (`libc`, `libm`, `libpthread`,
`libdl`) and runs on every system whose glibc is **2.17 or newer** (CentOS/RHEL 7, Debian 8, Ubuntu 14.04 and
everything after them). It is not static: libzstd is still compiled from the bundled sources into the binary, but
the C library is the system's. Which one to download: glibc on an ordinary Linux distribution, musl on Alpine, on
systems with a glibc older than 2.17, or when you want a file that needs nothing from the system.

How it is built: `cargo zigbuild --target <cpu>-unknown-linux-gnu.2.17` with `ziglang` and `cargo-zigbuild` (both
pinned in `release.yml`), on the same native runners as the musl builds. zig links against its own copy of the glibc
2.17 headers and symbol versions, so the runner's glibc (2.39) does not matter, and zig's C compiler builds the bundled
libzstd. The alternative, a build on an older runner, is not possible: GitHub offers Ubuntu 22.04 (glibc 2.35) at
the oldest, which would exclude every distribution older than 2022. `tools/release/package.py` fails the build if a
binary needs a library that is not part of glibc or a symbol version newer than 2.17, and the smoke test runs the
unpacked archive like for every other target. The full test suite also runs on the glibc targets, built the same way.

`packaging/install.sh` takes the glibc build when `getconf GNU_LIBC_VERSION` (or, if that fails, `ldd --version`)
reports 2.17 or newer and the CPU is x86_64 or arm64, and the musl build otherwise (for example Alpine). The minimum
is `min_glibc` in `install.sh` and `MIN_GLIBC` in `package.py`; change both together. `OXISHARK_LIBC=musl` or
`OXISHARK_LIBC=gnu` forces one build (any other value is an error; on macOS the variable is ignored with a note). A release
without glibc archives (0.3.1 and older) installs the musl build. macOS and Windows have one build each, and their
archives did not change. The Homebrew formula uses the glibc archives on Linux: Homebrew on Linux itself needs
glibc 2.13 or newer, so only systems with glibc 2.13 to 2.16 are left out, and they can use `install.sh`.

Each release run tests the installer: `tools/release/test_install_libc.sh` (faked `uname`, `getconf` and `ldd`: every glibc
around the minimum, musl, `OXISHARK_LIBC`, macOS, an old release), a real install with each value of `OXISHARK_LIBC`
on the Linux and macOS runners, and installs in Ubuntu 20.04 (glibc 2.31), CentOS 7 (glibc 2.17, the minimum) and
Alpine containers. These installer tests run in every release run that builds (dry runs, pre-releases and official
releases); the full test suite on the two glibc targets runs in dry runs and official releases only, like the
other targets. The glibc builds add two build jobs and two test jobs to a release run, which run in parallel
with the other targets.

Archive names carry no version, so `https://github.com/vchernoy/oxishark/releases/latest/download/<file>`
always points at the newest full release.

## Check where a file comes from

`SHA256SUMS` shows that a download is not damaged. It is published together with the archives, so it
does not show who made them. From the pre-release 0.3.1-rc.1 on every file of a release (0.3.2 is the first official release with them) also has a
[build provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations):
a signature by GitHub that names this repository, the workflow and the commit. With the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify oxishark-x86_64-unknown-linux-musl.tar.gz --repo vchernoy/oxishark \
  --signer-workflow vchernoy/oxishark/.github/workflows/release.yml
```

The answer names the repository and the workflow. To check the commit as well, add `--source-digest` with its
full hash (`oxishark --version` prints the first 12 characters), or read it with `--format json`. The installers
check only the SHA-256, because `gh` is not on every computer. Release 0.3.0 and earlier ones have no attestation.

## How releases are made

Nobody has to push a tag: the workflow creates the tag itself, in the same run that publishes
(a tag created with `GITHUB_TOKEN` would not start another workflow).

### Pre-releases: automatic

On every push to `main` the workflow reads `version` under `[workspace.package]` in `Cargo.toml`.
If that version has no tag yet (neither `vX.Y.Z` nor any `vX.Y.Z-rc.N`), the run builds and
smoke-tests all eight targets, creates `vX.Y.Z-rc.1` on that commit and publishes it as a GitHub
pre-release. If a tag exists, the run stops after reading the version. So:

- raising the version in `Cargo.toml` (with `docs/release-notes/X.Y.Z.md`, see above) and merging
  produces `vX.Y.Z-rc.1` for the new version;
- later pre-releases of the same version are made by hand: Actions → Release → Run workflow on
  `main` with kind **prerelease**, which publishes the next free number (`rc.2`, `rc.3`, ...).

Pre-releases are not marked "latest", so `releases/latest/download/...` and the installers'
default keep pointing at the last full release, and they never update the Homebrew tap. To try
one, pass its version: `curl -fsSL .../install.sh | OXISHARK_VERSION=0.1.0-rc.1 sh`.

### Official releases: only on the maintainer's request

Run Actions → Release → Run workflow on `main` with kind **official** and version equal to the
version in `Cargo.toml` (for example `0.1.0`; the run stops if they differ, or if `v0.1.0`
already exists). Agents start this run only when the maintainer asks for an official release in
their own words.

An official release first runs extra checks that pre-releases skip, and publishes only if all of
them pass:

- **CI is green on that commit**: the run waits for the `CI` workflow of the push to `main` (fmt,
  clippy, tests, MSRV, the tshark comparison, the wasm build and browser check).
  It takes the `oxishark-standalone` artifact from that exact run and verifies the
  filename and digest before forwarding both files. Missing, expired or invalid
  artifacts block publication. Wait for CI on the current main SHA to be green before
  starting the release. Rapid pushes now share one automatic main CI concurrency group,
  so an earlier commit's CI may have been canceled. If the exact release commit's CI was
  canceled or its artifact expired, rerun all jobs of that commit's original main CI run
  to regenerate the artifact, then wait for green and retry. A deliberate main CI rerun
  has an exact-SHA concurrency group and does not cancel the current automatic main CI.
  If that run is no longer available for rerun (GitHub limits reruns to 30 days), use a
  newer, fully tested main commit for a new release request. Never substitute a PR run
  or a different commit's artifact.
- **The full test suite on every release target**: `cargo test --workspace --release` natively on
  Linux musl and glibc (2.17 link) x86_64 and arm64, macOS Apple Silicon and Intel (Rosetta 2), Windows x64 and ARM64,
  with the same static settings as the shipped binaries. Dry runs, also those of pull requests that
  touch the release files, run it too.
- **The held-out comparison** (`heldout.yml`): fresh captures that are not in the corpus,
  compared with tshark.
Not included yet: the comparison against several tshark versions (`tshark-versions.yml`) fails
before comparing anything on current runners (#601) and joins these checks once
it works; the nightly fuzz run (long, tracked in #560); and the performance comparison (its
numbers vary between runners, so it would block releases on noise).

The release is then marked "latest", the Homebrew step runs (see below), and the crates are
published to crates.io (see below).

### A pushed tag still works

Pushing `vX.Y.Z` or `vX.Y.Z-rc.N` by hand publishes that tag. The part before the suffix must
equal the version in `Cargo.toml`; a tag without a suffix counts as official and runs the extra
checks.

### Checks on every publish

Before publication the workflow builds and smoke-tests all eight archives and checks both installers
and `brew install`. After publication it installs from the release on Linux, macOS and Windows.
Pull requests that change the workflow, `tools/release/` or `packaging/` and manual **dry-run** runs
check the packages and installers without publishing. They also run the full eight-target test suite,
as do official releases. Pre-releases skip that full suite.

## Homebrew

[`packaging/homebrew/oxishark.rb.tmpl`](../packaging/homebrew/oxishark.rb.tmpl) is reviewed like
any other file. On each release `tools/release/fill_formula.py` replaces only `{{VERSION}}` (the tag without its `v`) and the
four `{{SHA256_...}}` placeholders (macOS, and Linux glibc) from `SHA256SUMS`, fails if any placeholder is left, and the
result is attached to the release as `oxishark.rb`. CI audits it with `brew audit --strict` and
installs it from the local archives with `brew install` and `brew test`.

The formula is published by copying `oxishark.rb` from the release, unchanged, to
`Formula/oxishark.rb` in [vchernoy/homebrew-oxishark](https://github.com/vchernoy/homebrew-oxishark).
Users then install with:

```sh
brew install vchernoy/oxishark/oxishark
```

Until the tap token exists, the copy is done by hand (or by an agent) after each official release:

```sh
gh release download v0.1.0 --repo vchernoy/oxishark --pattern oxishark.rb
cp oxishark.rb ../homebrew-oxishark/Formula/oxishark.rb   # a clone of the tap
```

### Optional: let the workflow update the tap

For an official release, the publish job pushes the formula to the tap itself once the repository has the secret
`HOMEBREW_TAP_TOKEN`; without it the step prints a notice and is skipped, and the release is
still published. Pre-releases never update the tap. To enable it:

1. On GitHub, open Settings → Developer settings → Personal access tokens → Fine-grained tokens →
   Generate new token.
2. Repository access: **Only select repositories** → `vchernoy/homebrew-oxishark`.
   Permissions: **Contents: Read and write** (nothing else). Pick an expiry and note it.
3. In `vchernoy/oxishark` → Settings → Secrets and variables → Actions → New repository secret,
   name it `HOMEBREW_TAP_TOKEN` and paste the token.

## crates.io

An official release publishes `oxishark-core`, `oxishark-filter`, `oxishark-input`, `oxiwatch`,
`oxishark` and `oxishark-mcp` at the workspace version, in that order (`oxishark` and
`oxishark-mcp` use `oxiwatch`), and skips any crate whose version is already on crates.io.
Pre-releases do not publish crates: crates.io versions cannot be deleted.

The job uses crates.io Trusted Publishing, so the repository stores no crates.io token. Once per
crate, on crates.io → the crate → Settings → Trusted Publishing, add GitHub with owner
`vchernoy`, repository `oxishark`, workflow `release.yml` and no environment. A crate must exist
before it can be configured, so its first version is published by hand:

```sh
git pull && cargo publish --locked -p oxishark-core -p oxishark-filter -p oxishark-input -p oxishark -p oxiwatch -p oxishark-mcp
```

`oxishark-mcp` joins crates.io with `0.3.0`: publish its first version by hand (once `0.3.0` is
ready) and enable Trusted Publishing on crates.io before running the official `release.yml`
workflow, otherwise the publish job will fail on `oxishark-mcp` after the other five crates.

## Not done yet

macOS code signing and notarization, and Windows code signing, need paid certificates and are
a separate decision. A binary downloaded with a browser on macOS is blocked by Gatekeeper until
it is allowed in System Settings → Privacy & Security; `install.sh`, `curl` and Homebrew are not
affected.
