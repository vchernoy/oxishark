# Contributing

1. `make ci` must pass locally (needs `tshark`, `scapy`, `cargo-deny`, `ruff`).
2. New field or protocol: add the field name to `tools/oracle/fields.py` and to `COLUMNS`
   (`crates/oxishark-core/src/table.rs`). Field names are taken from tshark unchanged.
3. A divergence from tshark on a malformed or truncated frame is recorded as a rule in `dissect.rs` with a comment
   saying "what tshark does" and an entry in `docs/tshark-behaviour.md`. Do not add a rule without evidence (a frame
   where it shows up).
4. The thresholds in `make oracle` only go up. If agreement drops, that is a regression. A rule that depends on the tshark version is written
   through `Compat` (`V42` / `V44` / `V46Early` / `V46`) and checked on both versions (`OXISHARK_COMPAT=4.2|4.4.19|4.6.4|4.6.10`, the oracle sets it itself); add edge
   cases to `tools/corpus/gen_edge.py` and the test for the rule to `crates/oxishark-core/tests/tshark_rules.rs`.
   Anything that looks like a defect in tshark itself (reproducible on the newest 4.6.x) is written up as a draft in `docs/upstream/`: nothing
   is sent to the Wireshark tracker.
4a. A field becomes filterable once it is in the registry `crates/oxishark-filter/src/registry.rs` (name, type, where the value comes from); a test there checks that the name is in `COLUMNS`. Also add expressions using it to `tools/oracle/filters.py`.
4b. A new option of `oxishark` needs a line in `crates/oxishark-cli/src/help.txt` (`oxishark -h`), and a long one also its name in `LONG` in
   `args.rs`; a test compares the help with the parser, but not the values of an option (a new `-z` name, say). Commands under "Examples" are run by a test.
5. Panics are not allowed: access bytes only through `get`, and the robustness test must pass.

## Rust toolchain

Every build uses one exact compiler, rustc 1.101.0, so local, CI and release builds agree and the
release binaries come from a known compiler. It is named in `rust-toolchain.toml` (local builds), in each
`dtolnay/rust-toolchain@1.101.0` step of the workflows (CI, release and packaging builds) and in this text.
The exceptions are the MSRV job (`1.85`, the `rust-version` of `Cargo.toml`) and the fuzz workflow
(nightly, for `-Zsanitizer`).

- Every workflow job that runs `cargo` has such a step (or sets `RUSTUP_TOOLCHAIN`), so no job depends on
  the compiler that the runner image happens to carry.
- Each step also installs the components of `rust-toolchain.toml` (`rustfmt`, `clippy`): rustup adding
  them on first use raced inside `cargo zigbuild`.
- `tools/ci/test_toolchain.py` fails when these places disagree. It reads the workflows only, so a
  script that hard-codes a toolchain (`cargo +...`, `RUSTUP_TOOLCHAIN=...`) is checked for that by the same test.

To bump the compiler, open one pull request that changes all of them together
(`grep -rn 1.101.0 rust-toolchain.toml .github CONTRIBUTING.md`). Before that, run
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check` and `make ci` on the new
compiler: a new stable usually adds lints. Do it once a month, or when a new stable appears, and have a
person review the pull request. Dependabot does not track the toolchain, and nothing in this repository
builds with "the latest stable".

## Test a CLI package

Run `cargo build --locked --release -p oxishark` and
`python3 tools/oracle/package_cli.py` on the target platform. The script
writes a ZIP and `SHA256SUMS` under `target/packages/`. It checks the archive,
unpacks it in a temporary directory and runs the README query against
both included DNS captures. Only that directory is on the CLI's search
path. The build runner itself has Rust installed.

The **CLI packages** workflow runs on changes to the packaging workflow,
script or DNS fixtures. Use **Run workflow** on a candidate branch to
build Linux, macOS and Windows artifacts. Download the artifact for your
platform and unpack the outer Actions archive. Compare the inner ZIP's
digest with the build log and `SHA256SUMS` before extracting it. Use
`sha256sum -c SHA256SUMS` on Linux, `shasum -a 256 -c SHA256SUMS` on macOS
or `Get-FileHash *.zip -Algorithm SHA256` in PowerShell. These are unsigned
test builds. The workflow does not create tags or publish releases.

## Fuzzing

The `fuzz/` directory (cargo-fuzz, libFuzzer) is outside the main workspace and outside `make ci`; it needs nightly:

```
rustup toolchain install nightly --profile minimal && cargo install cargo-fuzz --locked
make fuzz-smoke                    # 45 s per target (FUZZ_TIME=60 make fuzz-smoke)
cd fuzz && cargo +nightly fuzz run read_capture -- -dict=dictionary.dict
```

Targets: `read_capture` (pcap/pcapng; it also checks the streaming `CaptureReader` against `read_capture` for
different read sizes), `dissect_frame` (the first byte selects the linktype, the rest is the frame),
`cli_table` (streaming a file and TSV output), `filter_parse` (any text as a display filter: parse and evaluate without panics), one harness per link/network/transport/application parser (`tcp`, `tcp_stream` and `http` run multi-packet conversations against small flow limits; `dns`, `dhcp`, `dhcpv6`, `ntp`, `ssdp`, `vxlan`, `udp`, `sctp`, `dccp`, `gre`, `esp`, `ah`, `ipip`, `ip6in4`, `ospf`, `igmp`, `vrrp`, `lldp`). The capture, compression, filter and Wasm session targets build their input from choices in the fuzz bytes (`fuzz_targets/capgen.rs`): `pcap_struct`, `pcapng_struct`, `chunk_parser` (push-parser state machine), `compressed` (gzip, LZ4, zstd streams), `filter_struct` (structure-aware display filters with hostile operands and a time limit), `wasm_session` (the browser `Session`: chunked input, filter, rows, statistics, saves) and `writer_roundtrip` (write, read back). Their seeds come from `python3 fuzz/make_seeds.py --captures corpus fuzz/corpus`. `make fuzz-seed` copies the initial corpus from `corpus/` into
`fuzz/corpus/` (not tracked in git). Nightly run: `.github/workflows/fuzz.yml` (30 minutes per target,
corpus in `actions/cache`, on failure the artifact `fuzz-crash-<target>`).

When a crash is found:

1. Minimize it: `cargo +nightly fuzz tmin <target> fuzz/artifacts/<target>/crash-...`
2. Dump it as hex: `xxd -p` of the minimized file; open an issue with that hex.
3. Regression test in `crates/oxishark-core/tests/`: paste the bytes as an array and call
   `read_capture`/`dissect`/`to_tsv` the way the target does; the test fails before the fix.
4. Fix it with a minimal change, in a separate PR.

Next (not done): a differential mode against tshark on the same inputs.

CI runs only the checks that a pull request can affect: `tools/ci/changes.py` maps the changed paths to groups of
checks, and jobs outside those groups pass without doing anything. A path without a rule there (a new directory, a
workflow, a lockfile, the shared crates, the corpus) runs everything, and so does every push to `main`. Markdown
files other than `README.md` and `docs/**/*.md` run no heavy job; those feed the static documentation pages
(`tools/wasm/docs.mjs`, which also checks links), so they run the build of the web bundle. When you add a rule, add
an example to `tools/ci/test_changes.py`; `python3 tools/ci/test_changes.py --table` prints them all.
