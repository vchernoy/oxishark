# Speed history against tshark

One row per benchmark run, newest last, so the trend over time is visible. Speed is tshark wall time
divided by oxishark wall time on the same capture, fields and options, both reading stdin with
`-n`; memory is peak RSS. Methods and full tables are in [benchmarks.md](benchmarks.md); agreement
numbers are in [protocol coverage](protocol-coverage.md) and [blind checks](blind-checks.md).

**Each new benchmark run appends a row** (date, commit, build, tshark version, capture, mode, ratio,
memory, machine). The commit is a SHA, never a branch name, so that a slowdown can be bisected. The
build goes in the notes: `cargo build --release` with the `rustc --version`, or the version and asset
of a downloaded release (the static Linux binaries are slower than a source build,
[#767](https://github.com/vchernoy/oxishark/issues/767)). The rows up to `24bc3ab` did not
record their build. Speed is not measured in CI on a schedule: shared runners are too noisy for a
useful trend. The deterministic regression check is separate (`make perf-check`, see
[benchmarks.md](benchmarks.md#regular-performance-check)).

| Date | oxishark | tshark | Capture | Mode, fields | Speed vs tshark | Peak RSS oxishark / tshark | Machine, notes |
|---|---|---|---|---|---:|---|---|
| 2026-12-21 | `66bac90` | 4.2.2 | generated HTTP/DNS 10, 100, 500 MB and real loopback 26, 302 MB | sessions and reassembly on, 38 fields | 7.0× to 9.5× | 11–26 MiB / 161–930 MiB | Xeon 2.3 GHz, 4 vCPU, shared container; median of 5 (3 over 200 MB); outputs byte-identical |
| 2026-12-21 | `66bac90` | 4.2.2 | same captures | sessions off, 29 fields | 8.5× to 13.8× | 11–22 MiB / 147–237 MiB | same run |
| 2026-12-21 | `66bac90` | 4.2.2 | Tcpreplay `bigFlows.pcap` cut to supported conversations, 160 MB | sessions on / off | 11.5× / 13.3× | 25 / 420 MiB (on) | same run; 99.82% of cells identical with sessions on |
| 2026-12-21 | not recorded: at or before `44b631c6` ([#350](https://github.com/vchernoy/oxishark/pull/350)) | 4.2.2 | `make bench-repro`: gen100, gen500, loop300, bigflows | sessions on, 38 fields | 9.8× to 11.9× | 12.5–14 MiB / 302–928 MiB | Xeon 2.1 GHz, 4 CPUs, shared container; tables in [benchmarks.md](benchmarks.md#reproduce-same-output-tcp-sessions-on-in-both) |
| 2026-12-21 | `e39acce` | 4.2.2 | blind check: random public sample, not named | stage-0 field table | ~12× (0.07 s vs 0.89 s) | 3 / 146 MiB | best of 3; [blind checks](blind-checks.md) |
| 2026-12-22 | `24bc3ab` | 4.2.2 | blind check: Digital Corpora M57-Patents, 98 MB, 142,117 frames | reassembly on, full field list | ~11× (1.0 s vs 11.2 s) | 11 / 310 MB | single run; [blind checks](blind-checks.md) |
| 2026-12-22 | `0b496a3` | 4.2.2 | blind check: random public sample, not named | reassembly on, 515 fields | ~2.5× (0.71 s vs 1.75 s) | 6 / 199 MiB | Xeon 2.1 GHz, 4 vCPU, shared container; median of 9, spread under 7%; on the 174 fields of `24bc3ab`: ~4.4× (0.33 s vs 1.47 s), and `24bc3ab` itself ~7.4× (0.20 s) on the same capture; [blind checks](blind-checks.md) |
| 2026-12-23 | `2f824d81` | 4.2.2 | Linux: gen100, gen500, bigflows | sessions on / off, 38 / 29 fields | 11.6× to 14.0× / 14.6× to 15.5× | 11–17 / 303–929 MiB (on) | GitHub ubuntu-24.04, AMD EPYC 7763, 4 CPUs; `cargo build --release`, rustc 1.100.1, glibc; outputs byte-identical; released 0.0.2 (musl) 6.4× to 6.5× / 8.0× to 8.5×; [run](https://github.com/vchernoy/oxishark/actions/runs/51300347915), tables in [benchmarks.md](benchmarks.md#linux-and-macos-2026-12-23) |
| 2026-12-23 | `2f824d81` | 5.0.0 | macOS: the same captures | sessions on / off, 38 / 29 fields | 10.3× to 12.4× / 13.1× to 13.2× | 7–18 / 299–1077 MiB (on) | GitHub macos-15, Apple M1 (virtual), 3 CPUs; `cargo build --release`, rustc 1.100.1, arm64; outputs differ from 5.0.0 ([#822](https://github.com/vchernoy/oxishark/issues/822)); released 0.0.2 8.1× to 8.6× / 8.6× to 9.3×; same run |
| 2026-12-23 | `2f824d81` | 4.2.2 | first 150,000 frames of `bigFlows.pcap`, 70 MB | sessions on, 516 fields | 10.7× (0.83 s vs 8.91 s) | 13 / 268 MiB | Xeon 2.3 GHz, 4 vCPU, shared container; `cargo build --release`, rustc 1.97.0, glibc; median of 5; `0b496a3` in the same run 2.3× (3.89 s) |
| 2026-12-25 | `58cee7e5` | 4.2.2 | Linux: gen100, gen500, bigflows | sessions on / off, 38 / 29 fields | 10.4× to 12.9× / 12.7× to 12.9× | 11–19 / 303–929 MiB (on) | GitHub ubuntu-24.04, AMD EPYC 9V45, 4 CPUs; `cargo build --release`, rustc 1.101.0, glibc; outputs byte-identical, no evicted conversations; released 0.0.3 (musl) 7.6× to 9.7× / 9.9× to 10.2×; [run](https://github.com/vchernoy/oxishark/actions/runs/51706278150), tables in [benchmarks.md](benchmarks.md#linux-and-macos-2026-12-25) |
| 2026-12-25 | `58cee7e5` | 5.0.0 | macOS: the same captures | sessions on / off, 38 / 29 fields | 11.0× to 12.0× / 10.9× to 15.3× | 7–19 / 299–1082 MiB (on) | GitHub macos-15, Apple M1 (virtual), 3 CPUs; `cargo build --release`, rustc 1.101.0, arm64; outputs differ from 5.0.0 ([#822](https://github.com/vchernoy/oxishark/issues/822)); spread up to 43%; same run |
| 2026-12-31 | `fdb4d59f` | 4.2.2 | Linux: gen100, gen500, bigflows | sessions on / off, 38 / 29 fields | 12.6× to 15.8× / 15.0× to 16.1× | 12–20 / 303–929 MiB (on) | GitHub ubuntu-24.04, AMD EPYC 9V45, 4 CPUs; `cargo build --release`, rustc 1.101.0, glibc; byte-identical |
| 2026-12-31 | 0.3.0 (`1db28f61`) | 4.2.2 | Linux: the same captures | sessions on / off, 38 / 29 fields | 11.6× to 13.6× / 14.1× to 14.9× | 12–19 / 303–929 MiB (on) | same run; released x86_64-unknown-linux-musl archive; byte-identical |
| 2026-12-31 | 0.3.0 (`1db28f61`) | 5.0.0 | macOS: gen100, gen500 | sessions on / off, 38 / 29 fields | 14.3× to 18.6× / 17.7× to 20.3× | 7–21 / 299–826 MiB (on) | GitHub macos-15, Apple M1 (virtual), 3 CPUs; released aarch64-apple-darwin archive; byte-identical; spread up to 51% |
| 2026-12-31 | `479261b2` | 4.2.2 | whole `bigFlows.pcap`, 368 MB | sessions on / off, 38 / 29 fields | 17× / 20×, output not identical | 29 / 742 MiB (on) | Xeon 2.1 GHz, 4 vCPU, shared container; `cargo build --release`, rustc 1.100.1, glibc; one run; 95.58% / 99.86% of populated cells equal ([why](benchmarks.md#the-whole-bigflowspcap)) |
| 2027-01-01 | `a58f04aa` | 4.2.2 | Linux: gen100, gen500, bigflows | sessions on / off, 38 / 29 fields | 15.0× to 17.4× / 18.4× to 19.2× | 12–20 / 303–929 MiB (on) | GitHub ubuntu-24.04, Intel Xeon 6975P-C, 4 CPUs; `cargo build --release`, rustc 1.101.0, glibc; byte-identical; [run](https://github.com/vchernoy/oxishark/actions/runs/53165364773), tables in [benchmarks.md](benchmarks.md#linux-and-macos-2027-01-01) |
| 2027-01-01 | 0.3.1-rc.1 (`36c79c84`) | 4.2.2 | Linux: the same captures | sessions on / off, 38 / 29 fields | 13.2× to 14.9× / 16.2× to 17.2× | 12–19 / 303–929 MiB (on) | same run; released x86_64-unknown-linux-musl archive; byte-identical |
| 2027-01-01 | 0.3.1-rc.1 (`36c79c84`) | 5.0.0 | macOS: gen100, gen500 | sessions on / off, 38 / 29 fields | 15.3× to 18.2× / 20.9× to 22.0× | 7–21 / 299–1082 MiB (on) | GitHub macos-15, Apple M1 (virtual), 3 CPUs; released aarch64-apple-darwin archive; byte-identical; spread up to 42% |
