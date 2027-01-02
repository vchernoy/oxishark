# Benchmarks: speed and memory against tshark

Reproduce the README speed claim: [Reproduce](#reproduce-same-output-tcp-sessions-on-in-both) (`make bench-repro`); newest measurement: [v0.3.2-rc.1, 2027-01-02](#v032-rc1-2027-01-02).
Results of every run over time: [speed history](speed-history.md).
oxiwatch against Zeek (time and memory): [oxiwatch.md](oxiwatch.md#speed-and-memory-against-zeek).
Older benchmarks: `make bench` (speed, generated files), `make bench-mem` (peak memory), `make bench-mawi` (real MAWI
traffic, speed and memory). The large/manual comparisons are not run on every PR (noisy, slow); there is a manual `Benchmark (manual)` workflow, for the
comparison below on Linux and macOS (`what: compare`) and for MAWI (`what: mawi`, with a cache of the downloaded file). The deterministic regression check (`make perf-check`, nightly `Performance
check` workflow) is described in [Regular performance check](#regular-performance-check); profiles are in
[profiling.md](profiling.md).

The **Compressed capture benchmark** workflow also keeps a bounded weekly current-source
baseline on Ubuntu 24.04 ([scale checkpoint](../tools/bench/large_gzip.md)). Its independent
mixed-application job measures fixed raw `gen100` (seed 1; 128,799 frames; decoded SHA-256
`ba825e29e3e6adf5c5cdc6290ed4d841301f77d4cadbb8fbc4476752709d6e0c`) with the same 38/29
field selections and reference profile (4.2.2). Both weekly jobs run on standard Linux
runners; only changes to their harness trigger the scoped PR checks. The mixed job uses one
warm-up and three timed repetitions per tool and mode, separately verifies the fixture
hash and independently known frame count, and keeps the aggregate Markdown report for 90 days
rather than uploading PCAPs/TSV. It is not the 1 GB gzip scale run, a real capture, or a
published-binary benchmark. Compare week-to-week reports only with matching workload,
profile and build/machine facts; shared-runner variation is not a tight latency gate.

**Every recorded result names what was measured**, or it cannot be compared or bisected later: the commit (short
SHA, and whether the tree had local changes), the build (`cargo build --release` and `rustc --version`, or the
release version and asset of a downloaded binary; musl and glibc builds differ in speed, see
[musl or glibc on Linux](#musl-or-glibc-on-linux)), the tshark version, the
capture, the options, the number of runs, the date and the machine. `tools/bench/repro.py` prints all of it. What
an older table did not record is marked "not recorded".

## musl or glibc on Linux

Each release has two Linux builds: a fully static musl one (`oxishark-<cpu>-unknown-linux-musl.tar.gz`, runs on any
Linux) and a glibc one (`oxishark-<cpu>-unknown-linux-gnu.tar.gz`, needs glibc 2.17 or newer, which every
distribution from about 2014 on has). `install.sh` takes the glibc build wherever it runs, and the musl build
otherwise; `OXISHARK_LIBC=musl` or `gnu` forces one. **Pick glibc for speed and musl when glibc is missing or too old
(Alpine, very old systems) or when one file that depends on nothing is worth more than up to 59 % more time (1.10 to 1.59 times, table below).**

The reason is [#767](https://github.com/vchernoy/oxishark/issues/767): the allocator and `memcpy` of musl are slower
than those of glibc. CPU time on 100 MB of `gen_proto.py` on stdin (`-n`, output to `/dev/null`, user plus sys,
best of 7, interleaved), the same commit built for glibc and for musl, in seconds and, in brackets, the ratio to glibc.
Mimalloc and jemalloc are allocators tried for the musl build only; they were measured, not shipped.

| Output | glibc | musl | musl + mimalloc | musl + jemalloc |
|---|---:|---:|---:|---:|
| `-T fields` | 0.297 | 0.352 (1.19) | 0.315 (1.06) | 0.321 (1.08) |
| `-T json` | 0.491 | 0.620 (1.26) | 0.619 (1.26) | 0.602 (1.23) |
| `-T ek` | 0.480 | 0.620 (1.29) | 0.597 (1.24) | 0.588 (1.23) |
| packet list | 0.371 | 0.483 (1.30) | 0.421 (1.13) | 0.414 (1.12) |
| `-z conv,tcp -z io,phs` | 0.372 | 0.474 (1.27) | 0.413 (1.11) | 0.428 (1.15) |
| `-T psml` | 0.420 | 0.613 (1.46) | 0.518 (1.23) | 0.519 (1.24) |
| `-T pdml` (22 fields) | 0.808 | 1.288 (1.59) | 1.047 (1.30) | 1.021 (1.26) |

On a 400k-frame capture with 20k interleaved flows (288 MB), text mode, the musl build takes 1.10 to 1.22 times the
glibc time. Peak memory is the same (13 MiB on the 100 MB outputs); the glibc binary is 7.19 MB and the musl one 7.31 MB.
An allocator alone does not bring musl within 5 % of glibc, which is why the glibc build is offered instead. The glibc
archives are linked against glibc 2.17 (see [releasing](releasing.md#the-glibc-builds)); the table above was measured
with a build on the machine's own glibc, and the 2.17 link was not timed separately.

## Reproduce: same output, TCP sessions on in both

This is the benchmark behind the speed sentence in the README. One script, one command; nothing is
committed (captures go to the git-ignored `bench-data/`).

```
python3 tools/bench/repro.py --captures gen10,gen100,gen500,loop20,loop300,bigflows
```

`tools/bench/repro.py` prints the tables below as markdown. Needs `tshark` on `PATH` (4.2.2 here); the script sets
`OXISHARK_COMPAT` from `tshark -v`. Options: `--repeats N`, `--tshark PATH`,
`--oxishark PATH`, and `--released PATH` to time a downloaded release binary next to this build. It runs on Linux
and macOS; the manual `Benchmark (manual)` workflow runs it on a Linux x86-64 and a macOS arm64 machine.
For automated source checks, `--require-comparable` rejects missing selected registry declarations,
a nonzero or unavailable modern source lost-state count, inconsistent source summary counts,
tool stderr, or any incomplete, unequal or unstable comparison. `--expected-frames N` optionally
requires an independently known positive count for a single capture. It adds declaration counts
from both actual binaries' `-G fields`: by reference protocol, unique names, ambiguous owners
excluded, aliases counted as distinct published names; selected field observations remain separate.
The summary is an independent scan; its bounded display omissions are reported, not confused with
discarded state or missing timed TSV rows. A nonzero gate, failed setup or timeout makes the weekly
job visibly incomplete. Use `--timeout SECONDS` (1–3600, default 1800) to bound each summary,
warm-up and timed analysis query, including a released binary's summary. On timeout the native
query and its measuring helper are terminated together, the failed phase is reported, and no result
tables or ratios are published, even if partial output was identical. This is a per-query limit, not
a total deadline for build, setup, capture generation, hashing or all repetitions.
The manual (non-strict) benchmark still reports unequal output without failing solely on a mismatch.
Without `--oxishark` the script builds the tree first, so the commit it prints is the one measured. Captures:

| name | what | how it is made |
|---|---|---|
| `gen10`, `gen100`, `gen500` | well-formed HTTP (complete conversations with 1448-byte segments), DNS, ICMP echo and ARP, 10, 100 and 500 MB | `tools/bench/gen_proto.py <out> <MB> [seed]`, seeded, byte-for-byte reproducible |
| `loop20`, `loop300` | real Linux loopback traffic: HTTP from 16 clients plus DNS on port 53; 20 and 300 MB target | `tools/bench/gen_loopback.py <out> <MB>`, needs root and tshark; the kernel decides timing and sequence numbers, so the file differs between runs; loopback frames are large (up to 64 KiB), so there are few frames per MB |
| `bigflows` | the public Tcpreplay sample `bigFlows.pcap`, cut to whole HTTP (port 80), DNS (port 53), ICMP and ARP conversations | `tools/bench/bigflows.py`: downloads on demand into its own new directory, checks SHA-256 `2b630291cc848c79949e12a54edebe07d20f644747db28899ac4d568c42dc141` before reading, never executes it; `--captures bigflows=PATH` takes your copy |
| `file:PATH` | any capture of yours | |

The download is untrusted input: the script only parses it as bytes (no interpreter or tool is started
inside its directory), refuses a download directory that already holds other files, and stops on a hash
mismatch. If the host is unreachable, download the file yourself and pass `bigflows=PATH`.

Method:

- Programs: `tshark`, `tshark trimmed` (`--disable-protocol ALL --enable-protocol
  frame,eth,ethertype,ip,ipv6,arp,icmp,tcp,udp,dns,http`, which on 4.2.2 only gives the same output with
  fewer protocols) and `oxishark` (release build). `-n` for all; `LC_ALL=C`.
- Input on stdin (`-r -`). One untimed run per program writes the output to a temporary file
  (this warms the page cache). The script compares each warm-up with full tshark by SHA-256.
  The release also gets a separate comparison with the source build. Two builds can agree with each
  other and both differ from tshark.
- The historical timings below used `/dev/null`. Current timed repeats write to a local temporary
  file, check its complete SHA-256 against that program's warm-up outside the timer, and remove it.
  Allow space for the warm-up outputs plus one full fields output. Wall time includes writing to the
  file, not fsync or hashing; do not compare these timings directly with the historical ones.
- Current reports show `n/a` for speed and memory ratios unless both warm-ups match full tshark
  byte for byte and all participating timed repeats match their warm-up. Raw times and RSS remain
  visible. A complete but different warm-up gets `NO`; a changed timed result makes comparisons
  involving that program `unstable` and the notes list the affected repeats.
  An empty result, a row count different from the source build's `summary` frame count, or a
  malformed row makes the comparison `incomplete`. The check expects one newline-terminated TSV
  row per frame in order from 1, with the requested column count, numeric length and a timestamp.
- For complete pairs, the notes use the [field comparison](testing.md) rules and count cells
  populated on either side, excluding the frame number used to pair rows. Cells blank on both
  sides are counted separately. Normalized values can agree even when the bytes differ.
  The report also lists the exact query arguments, full input and executable SHA-256 identities,
  and checks that input size and SHA-256 remain unchanged after timing. Separate counts of the
  selected fields observed in the reference and candidate include the
  frame number. Per-field populated-row counts distinguish reference-only, candidate-only and
  unobserved fields; 0/0 means no observation, not a pass. These checks cover only the selected
  fields on this input, not the registered-field coverage of either analyzer. The TCP eviction
  count comes from the source build's separate summary run.
- Median of 5 timed runs (3 for captures over 200 MB). Wall time and peak RSS come from `wait4()` of the
  child, started by a tiny fresh helper interpreter (so the script's own memory is not counted; the helper's
  ~10 MiB is the floor of every RSS figure).
- `sessions-on`: `-o tcp.desegment_tcp_streams:TRUE -o tcp.analyze_sequence_numbers:TRUE -o
  tcp.relative_sequence_numbers:TRUE -o ip.defragment:FALSE`, 38 fields: the 29 base fields
  (`frame.number frame.len frame.time_epoch eth.src eth.dst eth.type ip.src ip.dst ip.proto ip.ttl ip.len
  ipv6.src ipv6.dst arp.opcode icmp.type tcp.srcport tcp.dstport tcp.flags tcp.len udp.srcport udp.dstport
  dns.id dns.qry.name dns.a http.request.method http.request.uri http.host http.response.code
  http.content_length`) and 9 flow fields (`tcp.stream tcp.seq tcp.ack tcp.nxtseq tcp.analysis.flags
  tcp.analysis.acks_frame tcp.analysis.bytes_in_flight tcp.reassembled.length tcp.segment.count`).
  `sessions-off`: the same options with `FALSE` and the 29 base fields only.
- The speedup is tshark time divided by oxishark time (the older tables below use the inverse ratio).

Machine: Intel Xeon @ 2.10GHz, 4 logical CPUs, 16 GB RAM, Linux 6.18.44, Python 3.13; tshark 4.2.2 (Ubuntu
package), oxishark 0.0.1 release build with `OXISHARK_COMPAT=4.2.2`. The commit and the rustc version were not recorded: at
or before `44b631c6`, the parent of the first commit of #350, which brought the numbers. A container shared with other jobs, so
there is noise: the min-max in each cell shows it.

Results (run on 2026-12-21):

Wall time, median s (min-max) of the timed runs; speedup = tshark time / oxishark time.

| capture | MB | frames | mode | tshark | tshark trimmed | oxishark | speedup vs tshark | vs trimmed |
|---|---:|---:|---|---|---|---|---:|---:|
| gen10 | 10 | 13021 | sessions-on | 0.55 (0.54-0.56) | 0.54 (0.52-0.56) | 0.04 (0.04-0.05) | 12.6x | 12.4x |
| gen10 | 10 | 13021 | sessions-off | 0.52 (0.51-0.52) | 0.51 (0.49-0.56) | 0.03 (0.03-0.04) | 16.5x | 16.2x |
| gen100 | 100 | 128799 | sessions-on | 4.25 (4.17-4.35) | 4.28 (4.11-4.34) | 0.43 (0.42-0.47) | 9.9x | 9.9x |
| gen100 | 100 | 128799 | sessions-off | 4.30 (4.24-4.54) | 4.31 (4.21-4.36) | 0.33 (0.32-0.34) | 13.2x | 13.2x |
| gen500 | 500 | 647156 | sessions-on | 21.41 (21.38-21.87) | 20.85 (20.65-20.94) | 2.18 (2.17-2.26) | 9.8x | 9.6x |
| gen500 | 500 | 647156 | sessions-off | 21.36 (21.32-21.68) | 20.60 (19.96-20.71) | 1.63 (1.63-1.66) | 13.1x | 12.6x |
| loop20 | 24 | 1171 | sessions-on | 0.20 (0.19-0.25) | 0.21 (0.20-0.22) | 0.01 (0.01-0.01) | 20.3x | 21.2x |
| loop20 | 24 | 1171 | sessions-off | 0.18 (0.17-0.18) | 0.17 (0.17-0.18) | 0.01 (0.01-0.01) | 20.6x | 20.2x |
| loop300 | 311 | 12542 | sessions-on | 0.94 (0.92-0.97) | 0.92 (0.89-0.94) | 0.10 (0.10-0.10) | 9.8x | 9.6x |
| loop300 | 311 | 12542 | sessions-off | 0.68 (0.67-0.69) | 0.67 (0.66-0.68) | 0.08 (0.08-0.08) | 8.4x | 8.2x |
| bigflows | 107 | 152957 | sessions-on | 7.11 (7.01-7.29) | 6.09 (5.96-6.24) | 0.60 (0.58-0.63) | 11.9x | 10.2x |
| bigflows | 107 | 152957 | sessions-off | 5.50 (5.40-5.61) | 5.36 (5.23-5.41) | 0.40 (0.40-0.42) | 13.7x | 13.4x |

Peak RSS, MiB (median; includes ~10 MiB of the measuring helper) and output identity.

| capture | mode | tshark | tshark trimmed | oxishark | memory ratio | sha256 equal (oxishark) | sha256 equal (trimmed) |
|---|---|---:|---:|---:|---:|---|---|
| gen10 | sessions-on | 160 | 160 | 12.5 | 13x | yes | yes |
| gen10 | sessions-off | 146 | 146 | 12.5 | 12x | yes | yes |
| gen100 | sessions-on | 302 | 302 | 12.5 | 24x | yes | yes |
| gen100 | sessions-off | 166 | 166 | 12.5 | 13x | yes | yes |
| gen500 | sessions-on | 928 | 928 | 14.1 | 66x | yes | yes |
| gen500 | sessions-off | 253 | 253 | 12.5 | 20x | yes | yes |
| loop20 | sessions-on | 173 | 173 | 12.5 | 14x | yes | yes |
| loop20 | sessions-off | 144 | 144 | 12.5 | 12x | yes | yes |
| loop300 | sessions-on | 450 | 450 | 12.4 | 36x | yes | yes |
| loop300 | sessions-off | 146 | 146 | 12.5 | 12x | yes | yes |
| bigflows | sessions-on | 328 | 320 | 12.5 | 26x | NO | yes |
| bigflows | sessions-off | 173 | 171 | 12.5 | 14x | yes | yes |



Differences from tshark (output identity is `NO` only here):
- bigflows sessions-on: oxishark differs from tshark in 432 cells: http.request.method 2, http.request.uri 2, http.host 2, http.response.code 225, http.content_length 134, tcp.reassembled.length 30, tcp.segment.count 37; frames only in one output: 0

Reading the results:

- Speedup with TCP sessions on, captures of 100 MB and more: **9.8x to 11.9x** (generated 9.8x to 9.9x,
  loopback 300 MB 9.8x, bigFlows 11.9x). Sessions off: 8.4x to 13.7x. Small captures (10 and 24 MB) show
  12.6x to 20.6x because tshark's fixed start-up of about 0.15 to 0.35 s weighs more.
- Memory: oxishark stays at about 12.5 MiB (14 MiB on gen500 with sessions on; ~10 MiB of that is the
  measuring helper); tshark needs 144 to 928 MiB, the most
  with sessions on (gen500: 928 MiB). Ratio with sessions on for 100 MB and more: 24x to 66x.
- Output: byte-identical (sha256 equal) in every cell except `bigflows` with sessions on, where 432 of about
  2.9 million populated cells differ (HTTP and reassembly fields on real traffic), tracked in
  [#349](https://github.com/vchernoy/oxishark/issues/349). The speedup of that row is for a slightly
  different output. `tshark trimmed` always gave the same output as full tshark.
- Trimming tshark's protocols (`--disable-protocol ALL --enable-protocol ...`) changed its time by at most
  15% (bigFlows with sessions on: 7.1 s to 6.1 s) and its memory not at all, so the comparison with the full
  tshark is not unfair to it.
- Noise: the largest (max-min)/median spread of any cell was 31% (the 24 MB loopback capture, 0.19 to 0.25 s
  for tshark); for captures of 100 MB and more it was at most 8%. The machine is a shared container, so
  expect a few percent of variation between runs.
- Frame counts are those of the capture: the loopback captures have large frames (up to 64 KiB), so
  `loop300` has only 12,542 frames; its speedup reflects bytes more than packets.
- The generated captures are synthetic: every conversation is clean, with no loss or reordering, and
  they repeat the same few request shapes. Real traffic (bigFlows) gives a speedup of the same order.

### v0.3.2-rc.1 (2027-01-02)

Pre-release **v0.3.2-rc.1** (tag commit `062a95299b00`), the x86_64 Linux archives from its
[release page](https://github.com/vchernoy/oxishark/releases/tag/v0.3.2-rc.1), measured against three tshark versions on
one shared virtual machine. This section is the newest measurement; the sections after it are earlier runs, kept as they were
(with the notes they carried then). Part of the gain over tshark is less dissection work, not only speed (see [Caveats on speed](#caveats-on-speed); no trimmed-tshark run was made this time). Nothing here covers aarch64, macOS or Windows, or any commit made on `main` after the tag.
Issues [#1536](https://github.com/vchernoy/oxishark/issues/1536), [#767](https://github.com/vchernoy/oxishark/issues/767)
(musl against glibc), [#822](https://github.com/vchernoy/oxishark/issues/822), [#1552](https://github.com/vchernoy/oxishark/issues/1552),
[#1555](https://github.com/vchernoy/oxishark/issues/1555) and [#1594](https://github.com/vchernoy/oxishark/issues/1594)
(output differences below).

**CPU time is the headline figure of this run, not wall time.** The machine was shared with other jobs and never quiet: the 1-minute load
average was 5 to 30 (medians per cell in the wall-time table below). The headline figures are
CPU time (user plus system seconds of the process, from `wait4`), which was steadier than wall time on this machine (over the 20
cells of the tables the largest of the 7 runs divided by the smallest was 1.03 to 1.48, median 1.06, for CPU time and 1.10 to 3.72,
median 1.30, for wall time), and instruction counts, which do not depend on load. CPU time is not immune to load: on the later quiet
machine it varied more than this (see below). Wall medians are given too, with the load; a later quiet-machine wall-time table follows them. Other processes still
affect CPU time through shared caches and hyper-threads, so treat these as figures from a busy machine, not as a quiet-machine
benchmark.

| item | value |
|---|---|
| archives | `oxishark-x86_64-unknown-linux-gnu.tar.gz` (glibc) SHA-256 `e77f41ea6e1cfd28dc9173366049fa9cefdff2edfb29573732a4e0b9378b02b5`; `oxishark-x86_64-unknown-linux-musl.tar.gz` (static) SHA-256 `8841e7f032f406f9f0cdbfb062e01434119893c10a4b12508900d115ff08b791`; both checked against the release's `SHA256SUMS`; `oxishark --version` prints `0.3.2 (062a95299b00)` |
| machine | Intel Xeon 2.10 GHz, 4 vCPU, 16 GB, Linux 6.18.44, a virtual machine shared with other jobs |
| tshark 4.2.2 | Ubuntu 24.04 package `4.2.2-1.1build3` |
| tshark 4.6.10 | Wireshark stable PPA, Ubuntu noble build |
| tshark 5.0.1 | built from the official source tarball (SHA-256 `5be0b0432a0d9db9a178d71ac3f58b7fc6b53471bfcbdd18be93d4caf79aa251`, checked against wireshark.org), GCC 13.3, Release, tshark only. 5.0.1 is the newest stable on the Wireshark download page (tarball dated 2026-12-16); 4.6.11 (old stable, same date) was not measured: no prebuilt Linux package of it was available (the PPA and Debian carry 4.6.10), and a source build would add a tshark that differs from 4.6.10 only by a patch release. Build: `cmake -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_wireshark=OFF -DBUILD_tshark=ON` with every other program switched off, `-DENABLE_LUA=OFF -DENABLE_SMI=OFF -DENABLE_PLUGINS=ON`, then `ninja tshark`; `tshark -v` reports GCC 13.3.0, `-libsmi -Lua -MaxMind` and 0 plugins loaded |
| compatibility profile | `OXISHARK_COMPAT` set to the version of the tshark compared with; oxishark has no 5.x profile, so 5.0.1 is compared with the 4.6.10 behaviour (`V46`). The timing runs used `4.6.10` for both oxishark builds against every tshark; the output agreement below was measured with the matching profile for each tshark (4.2.2 for 4.2.2, and so on). On `gen100` sessions on, the 4.2.2 profile needed about 2% less CPU time than the 4.6.10 profile (median of 7, glibc: 0.256 s and 0.260 s), so the timed configuration is slightly conservative for 4.2.2 |
| captures | `gen100` (`python3 tools/bench/gen_proto.py OUT 100 1`: 100,497,498 bytes, 128,799 frames, SHA-256 `ba825e29e3e6adf5c5cdc6290ed4d841301f77d4cadbb8fbc4476752709d6e0c`), `bigflows` (the selection of `bigFlows.pcap` made by `tools/bench/bigflows.py`: 107,393,954 bytes, 152,957 of 791,615 frames, SHA-256 `108b1e821e3b4f6f31367f9417a66afda37bf2da1da4622c86bd1dcb3f26c5e7`), `gen10` for instruction counts (`gen_proto.py OUT 10 1`, SHA-256 `2df7c5931b66ccbdceaae3ebefa24bd1e4164058282a4c9fefed7f5ad32e381a`). `gen500` was not timed in this run |
| fields and options | the 38 fields with TCP sessions on and the 29 without, exactly as in [Reproduce](#reproduce-same-output-tcp-sessions-on-in-both) |

Method (scripts: [`cpu_compare.py`](../tools/bench/cpu_compare.py), [`instructions.sh`](../tools/bench/instructions.sh), [`peak_rss.c`](../tools/bench/peak_rss.c); the 140 raw runs with the load of each are in [`v0.3.2-rc.1-runs.jsonl`](../tools/bench/results/v0.3.2-rc.1-runs.jsonl)). Five programs (tshark 4.2.2, 4.6.10, 5.0.1, oxishark glibc, oxishark musl) ran in turn, 7 rounds per capture and mode;
the order was reversed in every second round so that drift on the machine affects all of them alike. Input on standard input,
output to `/dev/null`, `LC_ALL=C`. Every run recorded wall time, user plus system CPU time from
`wait4`, and the load average before and after. The tables give the median of the 7 runs (minimum in brackets). Instruction
counts are `valgrind --tool=callgrind` totals of one run on `gen10` with sessions on, 38 fields.

CPU time, median s (min), 7 rounds:

| capture | mode | tshark 4.2.2 | tshark 4.6.10 | tshark 5.0.1 | oxishark glibc | oxishark musl |
|---|---|---|---|---|---|---|
| gen100 | sessions-on | 3.94 (3.77) | 3.28 (3.21) | 3.03 (2.98) | 0.27 (0.25) | 0.31 (0.29) |
| gen100 | sessions-off | 3.98 (3.72) | 2.68 (2.61) | 2.65 (2.47) | 0.21 (0.21) | 0.24 (0.24) |
| bigflows | sessions-on | 7.20 (6.93) | 5.27 (5.17) | 5.01 (4.99) | 0.41 (0.40) | 0.49 (0.49) |
| bigflows | sessions-off | 5.17 (4.90) | 3.45 (3.38) | 3.31 (3.23) | 0.28 (0.27) | 0.32 (0.30) |

Speedup, tshark CPU time divided by oxishark CPU time, from the medians:

| capture | mode | glibc vs 4.2.2 | glibc vs 4.6.10 | glibc vs 5.0.1 | musl vs 4.2.2 | musl vs 4.6.10 | musl vs 5.0.1 | musl CPU / glibc CPU |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| gen100 | sessions-on | 14.7x | 12.2x | 11.3x | 12.8x | 10.7x | 9.9x | 1.15 |
| gen100 | sessions-off | 18.8x | 12.7x | 12.5x | 16.2x | 10.9x | 10.8x | 1.16 |
| bigflows | sessions-on | 17.6x | 12.9x | 12.2x | 14.7x | 10.7x | 10.2x | 1.20 |
| bigflows | sessions-off | 18.7x | 12.4x | 11.9x | 16.3x | 10.9x | 10.5x | 1.14 |

The speedups on `bigflows` with sessions on against 4.6.10, and on `bigflows` against 5.0.1, are for output that is not
identical (see below). Against 4.2.2 the output is identical in every cell.

Instruction counts, `gen10`, sessions on, 38 fields (two runs of each oxishark build gave the same count to within 0.002%):

| program | instructions | oxishark glibc = 1 |
|---|---:|---:|
| oxishark glibc | 267.93 million | 1.000 |
| oxishark musl | 273.27 million | 1.020 |
| tshark 4.2.2 | 3,920 million | 14.6 |
| tshark 4.6.10 | 3,364 million | 12.6 |
| tshark 5.0.1 | 3,008 million | 11.2 |

The musl build executes 2.0% more instructions than the glibc build but needs 14 to 20% more CPU time in the table, so its cost
is in cycles per instruction (memory allocation and copying), not in extra work; this is the gap of #767 and #1536. tshark got
faster between releases: 4.6.10 needs 17 to 33% less CPU time than 4.2.2 in these cells, 5.0.1 a further 1 to 8% less than
4.6.10 (11% fewer instructions on `gen10`) with 4 to 5% more memory, so the speedup of oxishark shrinks against newer tshark.

Peak resident memory of the process, MiB, median of 3 runs (`ru_maxrss` from `wait4`, measured with [`peak_rss.c`](../tools/bench/peak_rss.c),
a 1 MiB parent; `/bin/true` reads 1.2 MiB). These are not comparable with the memory columns of the older sections, whose oxishark
figures include about 10 MiB of a Python helper. The timing harness above is a Python parent too and reports about 14 MiB too
much for every program (15.5 MiB for each oxishark cell); its `rss_kib` field is an upper bound only.

| capture | mode | tshark 4.2.2 | tshark 4.6.10 | tshark 5.0.1 | oxishark glibc | oxishark musl |
|---|---|---:|---:|---:|---:|---:|
| gen100 | sessions-on | 302 | 345 | 360 | 8.8 | 7.1 |
| gen100 | sessions-off | 166 | 209 | 220 | 8.3 | 6.5 |
| bigflows | sessions-on | 329 | 388 | 408 | 11.4 | 9.9 |
| bigflows | sessions-off | 174 | 237 | 248 | 9.6 | 8.0 |

Wall time on the busy machine (the same runs as the CPU tables above), median of 7 in seconds, with the load at the start of the
runs of the cell (median, maximum). This is the less flattering side: where the load was high, tshark and oxishark were disturbed unequally and the wall ratios differ from the CPU
ratios.

| capture | mode | 4.2.2 | 4.6.10 | 5.0.1 | glibc | musl | glibc vs 4.2.2, 4.6.10, 5.0.1 | musl vs 4.2.2, 4.6.10, 5.0.1 | musl / glibc | load |
|---|---|---|---|---|---|---|---|---|---:|---|
| gen100 | sessions-on | 4.08 | 3.45 | 3.49 | 0.31 | 0.33 | 13.1x, 11.1x, 11.2x | 12.2x, 10.4x, 10.5x | 1.07 | 5.6, 6.3 |
| gen100 | sessions-off | 4.62 | 2.80 | 3.15 | 0.25 | 0.32 | 18.8x, 11.4x, 12.8x | 14.2x, 8.7x, 9.7x | 1.32 | 6.2, 18.1 |
| bigflows | sessions-on | 14.90 | 10.81 | 10.61 | 0.89 | 1.04 | 16.7x, 12.1x, 11.9x | 14.3x, 10.4x, 10.2x | 1.17 | 29.1, 29.7 |
| bigflows | sessions-off | 5.18 | 3.45 | 3.31 | 0.28 | 0.32 | 18.6x, 12.4x, 11.9x | 16.4x, 10.9x, 10.5x | 1.14 | 15.2, 28.5 |

Wall time on a quiet machine, measured later the same day with the same harness (`tools/bench/cpu_compare.py`, `--max-load 2`: a run
with a load average above 2 before or after it would have been discarded and repeated; none was). The virtual machine had just been
restarted, the other jobs were paused, and the load average was 0.13 to 1.08 (median 0.99; the measured process itself accounts for 1).
The same archives (checksums checked again), the same five programs, captures and options; two passes of 7 rounds each, so 14 runs per
cell. The second pass was run because the first was noisy; both passes are pooled and nothing was dropped. The table gives the
median of the 14 runs (minimum in brackets), in seconds; the medians of wall and CPU time differ by at most about 2%. The
raw runs, with a `pass` field, are in [`v0.3.2-rc.1-quiet-runs.jsonl`](../tools/bench/results/v0.3.2-rc.1-quiet-runs.jsonl).

| capture | mode | 4.2.2 | 4.6.10 | 5.0.1 | glibc | musl | glibc vs 4.2.2, 4.6.10, 5.0.1 | musl vs 4.2.2, 4.6.10, 5.0.1 | musl / glibc |
|---|---|---|---|---|---|---|---|---|---:|
| gen100 | sessions-on | 4.18 (3.96) | 4.23 (3.32) | 3.26 (3.01) | 0.29 (0.26) | 0.40 (0.31) | 14.5x, 14.6x, 11.3x | 10.3x, 10.5x, 8.1x | 1.40 |
| gen100 | sessions-off | 3.97 (3.77) | 2.73 (2.57) | 2.76 (2.53) | 0.22 (0.20) | 0.25 (0.24) | 18.2x, 12.5x, 12.6x | 15.9x, 10.9x, 11.0x | 1.14 |
| bigflows | sessions-on | 7.66 (6.72) | 5.79 (4.87) | 5.66 (4.77) | 0.42 (0.40) | 0.51 (0.47) | 18.3x, 13.8x, 13.5x | 15.1x, 11.4x, 11.2x | 1.21 |
| bigflows | sessions-off | 5.68 (5.37) | 3.94 (3.55) | 3.73 (3.39) | 0.34 (0.28) | 0.35 (0.32) | 16.9x, 11.7x, 11.1x | 16.0x, 11.1x, 10.5x | 1.06 |

All ratios in the table are computed from the unrounded medians. These runs are noisier than the busy-machine ones, although the load
was lower: for each program and cell the slowest of the 14 runs was 1.34 to 2.05 times the fastest (median 1.65) in wall time, and
about the same for CPU time (1.33 to 2.05, median 1.65), so the noise is in the CPU time of the process itself, not in scheduling. On the
busy machine, over 7 runs, the same measure was 1.10 to 3.72 (median 1.30) for wall time and 1.03 to 1.48 (median 1.06) for CPU time:
the busy-machine CPU time was steadier than the quiet-machine CPU time, and the cause is not known. The two passes differ as well; the
largest differences of the medians are tshark 4.2.2 on `bigflows` with sessions on (9.40 s and 7.15 s), tshark 5.0.1 on `gen100` with
sessions on (4.04 s and 3.19 s) and oxishark glibc on `gen100` with sessions on (0.37 s and 0.27 s); for tshark 4.6.10 on `gen100`
with sessions on they are 3.93 s and 4.24 s. `/proc/stat` showed 0.04% steal time (read by hand before and after, not recorded), so
the cause is not known; the virtual machine's host is a candidate. The load average that `--max-load` checks is the 1-minute
average: it lags and includes the harness's own previous runs (about 1), so it is a coarse guard, not proof of a quiet machine.
Read the table as the medians and the minima it gives, not as a precise figure: the ratio of the minima, glibc vs 4.2.2, is 15.0x,
18.5x, 16.8x and 19.5x in the row order above, in the same range as the medians and the CPU figures. The musl / glibc ratio of 1.40
on `gen100` with sessions on comes from a noisy cell (musl minimum 0.31 s, median 0.40 s); its ratio of minima is 1.16. Output agreement is that of the next paragraph and does not depend on the run.

Output agreement. `python3 tools/bench/repro.py --captures gen100,gen500,bigflows --repeats 1 --no-trimmed --oxishark <musl>
--released <glibc> --tshark <tshark>`, once per tshark, so the comparison is byte for byte and normalised cell by cell. The two
oxishark builds agree with each other in every cell. Results:

| tshark | gen100, gen500 (both modes) | bigflows sessions-on | bigflows sessions-off |
|---|---|---|---|
| 4.2.2 | identical | identical | identical |
| 4.6.10 | identical | 2 of 2,906,323 populated cells differ: `tcp.reassembled.length` 1, `tcp.segment.count` 1 ([#1594](https://github.com/vchernoy/oxishark/issues/1594)) | identical |
| 5.0.1 | identical | 15,641 of 2,906,447 (0.54%) differ: `tcp.analysis.bytes_in_flight` 15,497, `tcp.analysis.flags` 124, `http.request.uri` 12, `http.request.method` 6, `tcp.reassembled.length` 1, `tcp.segment.count` 1 ([#822](https://github.com/vchernoy/oxishark/issues/822)) | 244 of 2,176,099 differ: `http.request.uri` 200, `http.request.method` 42, `http.host` 1, `http.content_length` 1 ([#822](https://github.com/vchernoy/oxishark/issues/822)) |

Running the oracle scripts of `make oracle` against 5.0.1 (an interrupted dry run on `main` at `23367d54`, not on the release
archives) found two more differences, both in protocol output rather than in these 38 fields: DNS messages with more bytes than
their declared record counts ([#1552](https://github.com/vchernoy/oxishark/issues/1552)) and an `index:` line per packet in
the YAML `follow` output ([#1555](https://github.com/vchernoy/oxishark/issues/1555)). The run did not finish, so the list is
not complete.

These are results for this workload on this machine at this time: synthetic and selected captures, not all traffic. The
single-repeat times that `repro.py` printed in the agreement runs were taken under load and are not used.

**Earlier runs.** The sections below are earlier runs (older releases, other machines and tshark versions). They are not updated; where a sentence in them is superseded, a note says so.

### Rerun on 2026-12-23

`python3 tools/bench/repro.py --captures gen100 --repeats 3` at `0b496a3`, on another machine (Intel Xeon @ 2.30GHz,
4 vCPU cloud container), tshark 4.2.2. Output identical to tshark's in both modes.

| capture | mode | tshark | oxishark | speedup | peak RSS tshark / oxishark |
|---|---|---:|---:|---:|---:|
| gen100 | sessions-on | 3.34 s | 0.47 s | 7.1x | 301 / 10.5 MiB |
| gen100 | sessions-off | 3.46 s | 0.36 s | 9.7x | 165 / 10.4 MiB |

Three oxishark binaries on the same machine and capture, sessions on, median of 9 interleaved runs (min-max):

| binary | time |
|---|---:|
| release 0.0.2, the published static musl build | 0.76 s (0.74-0.77) |
| release 0.0.2, built from source (glibc) | 0.37 s (0.36-0.38) |
| `0b496a3`, built from source (glibc) | 0.46 s (0.45-0.56) |

`main` was slower than 0.0.2 at `0b496a3`; [#790](https://github.com/vchernoy/oxishark/pull/790) fixed that
([#313](https://github.com/vchernoy/oxishark/issues/313)), see the next section. The published Linux binary of 0.0.2 is
about half as fast as a source build ([#767](https://github.com/vchernoy/oxishark/issues/767)).

### Linux and macOS, 2026-12-23

Commit `2f824d81` (#790), the manual `Benchmark (manual)` workflow
([run](https://github.com/vchernoy/oxishark/actions/runs/51300347915)):
`python3 tools/bench/repro.py --captures gen100,gen500,bigflows --no-trimmed --released PATH`. Same captures, fields and
options on both; the median of 5 runs (3 over 200 MB). The machines and the tshark releases differ, so compare the two
tools on one system, not one system with the other.

| | Linux | macOS |
|---|---|---|
| machine | GitHub `ubuntu-24.04`: AMD EPYC 7763, 4 logical CPUs, 16 GB | GitHub `macos-15`: Apple M1 (virtual), 3 logical CPUs, 7 GB, macOS 15.8.3 |
| tshark | 4.2.2 (Ubuntu package) | 5.0.0 (Homebrew) |
| oxishark, source build | `cargo build --release`, rustc 1.100.1, x86_64-unknown-linux-gnu | the same, aarch64-apple-darwin |
| oxishark, released | 0.0.2, x86_64-unknown-linux-musl | 0.0.2, aarch64-apple-darwin |

Wall time, median s (min-max).

| system | capture | MB | mode | tshark | oxishark, source build | speedup | released 0.0.2 | speedup |
|---|---|---:|---|---|---|---:|---|---:|
| Linux | gen100 | 100 | sessions-on | 4.32 (4.28-4.41) | 0.37 (0.37-0.37) | 11.7x | 0.67 (0.67-0.67) | 6.4x |
| Linux | gen100 | 100 | sessions-off | 4.20 (4.15-4.27) | 0.29 (0.28-0.29) | 14.6x | 0.53 (0.52-0.53) | 8.0x |
| Linux | gen500 | 500 | sessions-on | 21.38 (21.38-21.44) | 1.84 (1.84-1.91) | 11.6x | 3.31 (3.30-3.31) | 6.5x |
| Linux | gen500 | 500 | sessions-off | 20.95 (20.93-21.11) | 1.41 (1.41-1.42) | 14.9x | 2.62 (2.61-2.64) | 8.0x |
| Linux | bigflows | 107 | sessions-on | 7.09 (7.06-7.14) | 0.51 (0.51-0.51) | 14.0x | 1.10 (0.95-1.11) | 6.5x |
| Linux | bigflows | 107 | sessions-off | 5.75 (5.70-5.80) | 0.37 (0.37-0.37) | 15.5x | 0.67 (0.67-0.68) | 8.5x |
| macOS | gen100 | 100 | sessions-on | 3.42 (3.09-3.76) | 0.33 (0.27-0.35) | 10.3x | 0.40 (0.37-0.46) | 8.6x |
| macOS | gen100 | 100 | sessions-off | 2.57 (2.44-2.82) | 0.20 (0.19-0.20) | 13.1x | 0.30 (0.29-0.32) | 8.6x |
| macOS | gen500 | 500 | sessions-on | 15.28 (15.22-17.26) | 1.29 (1.27-1.31) | 11.8x | 1.89 (1.85-2.00) | 8.1x |
| macOS | gen500 | 500 | sessions-off | 13.10 (12.53-13.21) | 1.00 (0.99-1.17) | 13.1x | 1.40 (1.33-1.41) | 9.3x |
| macOS | bigflows | 107 | sessions-on | 4.05 (3.91-4.18) | 0.33 (0.32-0.33) | 12.4x | 0.48 (0.47-0.49) | 8.4x |
| macOS | bigflows | 107 | sessions-off | 3.34 (3.26-3.41) | 0.25 (0.25-0.26) | 13.2x | 0.38 (0.36-0.40) | 8.9x |

Peak RSS, MiB, tshark / oxishark (source build). It includes the measuring helper, about 10 MiB on Linux.

| capture | mode | Linux | macOS |
|---|---|---:|---:|
| gen100 | sessions-on | 303 / 10.7 | 299 / 6.6 |
| gen100 | sessions-off | 167 / 10.8 | 152 / 5.6 |
| gen500 | sessions-on | 929 / 16.6 | 1077 / 17.7 |
| gen500 | sessions-off | 254 / 12.8 | 354 / 14.6 |
| bigflows | sessions-on | 330 / 10.8 | 403 / 9.0 |
| bigflows | sessions-off | 175 / 10.8 | 181 / 7.0 |

- **Output:** on Linux byte-identical to tshark 4.2.2 in all six cells, `bigflows` with sessions on included (432 cells
  differed on 2026-12-21). On macOS none is identical: tshark 5.0.0 is newer than the releases oxishark knows, and
  most of the difference is in `http.request.uri` and, with sessions on, `tcp.analysis.bytes_in_flight`
  ([#822](https://github.com/vchernoy/oxishark/issues/822)). The macOS speedups are therefore for a slightly different output.
- **Released binary:** 1.8 to 2.2 times the time of the source build on Linux, 1.2 to 1.5 times on macOS. On Linux the static
  musl build alone cost about 2 times in that run (#767, table above); on 0.3.2-rc.1 it costs 1.14 to 1.20 times the CPU time of the glibc build ([measured 2027-01-02](#v032-rc1-2027-01-02)). On macOS there is no musl, so there the gap probably comes
  from the older code: 0.0.2 does not have #790. The two causes were not measured separately.

### Linux and macOS, 2026-12-25

The sources of `58cee7e5` ([#904](https://github.com/vchernoy/oxishark/pull/904), the last change of Milestone 2 in
[#339](https://github.com/vchernoy/oxishark/issues/339)); the run was made at `bfc76f60`, which adds only the column of evicted
conversations to `tools/bench/repro.py`. Manual `Benchmark (manual)` workflow
([run](https://github.com/vchernoy/oxishark/actions/runs/51706278150)):
`python3 tools/bench/repro.py --captures gen100,gen500,bigflows --no-trimmed --released PATH`, the median of 5 runs (3 over 200 MB).

| | Linux | macOS |
|---|---|---|
| machine | GitHub `ubuntu-24.04`: AMD EPYC 9V45, 4 logical CPUs, 16 GB | GitHub `macos-15`: Apple M1 (virtual), 3 logical CPUs, 7 GB, macOS 15.8.3 |
| tshark | 4.2.2 (Ubuntu package) | 5.0.0 (Homebrew) |
| oxishark, source build | `cargo build --release`, rustc 1.101.0, x86_64-unknown-linux-gnu | the same, aarch64-apple-darwin |
| oxishark, released | 0.0.3, x86_64-unknown-linux-musl | 0.0.3, aarch64-apple-darwin |

Wall time, median s (min-max).

| system | capture | MB | mode | tshark | oxishark, source build | speedup | released 0.0.3 | speedup |
|---|---|---:|---|---|---|---:|---|---:|
| Linux | gen100 | 100 | sessions-on | 2.45 (2.44-2.47) | 0.23 (0.23-0.24) | 10.5x | 0.32 (0.32-0.32) | 7.6x |
| Linux | gen100 | 100 | sessions-off | 2.43 (2.43-2.45) | 0.19 (0.19-0.23) | 12.7x | 0.24 (0.24-0.27) | 10.1x |
| Linux | gen500 | 500 | sessions-on | 12.27 (12.17-12.28) | 1.18 (1.18-1.19) | 10.4x | 1.59 (1.59-1.60) | 7.7x |
| Linux | gen500 | 500 | sessions-off | 12.08 (12.05-12.28) | 0.93 (0.92-0.94) | 12.9x | 1.22 (1.18-1.25) | 9.9x |
| Linux | bigflows | 107 | sessions-on | 4.29 (4.24-4.31) | 0.33 (0.33-0.34) | 12.9x | 0.44 (0.43-0.45) | 9.7x |
| Linux | bigflows | 107 | sessions-off | 3.35 (3.30-3.38) | 0.26 (0.25-0.26) | 12.9x | 0.33 (0.32-0.33) | 10.2x |
| macOS | gen100 | 100 | sessions-on | 3.44 (3.19-4.05) | 0.29 (0.28-0.31) | 12.0x | 0.28 (0.27-0.29) | 12.1x |
| macOS | gen100 | 100 | sessions-off | 2.79 (2.61-3.54) | 0.26 (0.25-0.27) | 10.9x | 0.27 (0.24-0.28) | 10.4x |
| macOS | gen500 | 500 | sessions-on | 19.63 (18.32-20.66) | 1.77 (1.62-1.80) | 11.1x | 1.48 (1.44-1.81) | 13.3x |
| macOS | gen500 | 500 | sessions-off | 16.79 (13.27-18.58) | 1.10 (1.04-1.13) | 15.3x | 1.17 (0.93-1.24) | 14.3x |
| macOS | bigflows | 107 | sessions-on | 4.78 (4.52-5.27) | 0.44 (0.43-0.49) | 11.0x | 0.52 (0.43-0.65) | 9.2x |
| macOS | bigflows | 107 | sessions-off | 3.82 (3.31-4.08) | 0.30 (0.28-0.31) | 12.7x | 0.33 (0.29-0.35) | 11.5x |

Peak RSS, MiB, tshark / oxishark (source build), and conversations that oxishark forgot at its limits (`flow_evictions` of
`oxishark summary`, see [TCP history](tcp-history.md)). RSS includes the measuring helper, about 10 MiB on Linux.

| capture | mode | Linux | macOS | evicted |
|---|---|---:|---:|---:|
| gen100 | sessions-on | 303 / 10.8 | 299 / 6.9 | 0 |
| gen100 | sessions-off | 167 / 10.8 | 152 / 6.4 | - |
| gen500 | sessions-on | 929 / 19.0 | 1082 / 18.8 | 0 |
| gen500 | sessions-off | 254 / 15.4 | 355 / 16.8 | - |
| bigflows | sessions-on | 330 / 10.8 | 418 / 9.5 | 0 |
| bigflows | sessions-off | 174 / 10.8 | 181 / 7.7 | - |

- **Output:** on Linux byte-identical to tshark 4.2.2 in all six cells. On macOS none is identical, because tshark 5.0.0 is newer than
  the releases oxishark knows ([#822](https://github.com/vchernoy/oxishark/issues/822)), so those speedups are for a slightly
  different output. There the output for `bigflows` with sessions on also differs from that of release 0.0.3.
- **Noise:** on macOS the spread of a cell reaches 43%, so differences between the source build and the release there mean
  nothing. On Linux it stays below 7% except for two cells of about 0.2 s (12% and 21%).
- **Memory** on gen500 is 2.4 MiB higher than on 2026-12-23. It grows with the number
  of conversations, not with the bytes, up to the limit of 100,000: files of 1, 2 and 4 GB from the same generator need 33, 60 and
  109 MiB with sessions on, and the last one forgets 10,000 conversations.

Instructions and allocations against release 0.0.3 (`Performance check` workflow, [run](https://github.com/vchernoy/oxishark/actions/runs/51702064662),
the branch of #904 against `v0.0.3`, 20,000 frames, 1,000 conversations):

| workload | instructions | allocated bytes | peak heap |
|---|---:|---:|---:|
| 13 fields, no conversations | -0.7% | +10.7% | +0.7% |
| TCP analysis | +4.1% | +3.8% | -6.4% |
| HTTP reassembly | -36.8% | +1.8% | +0.9% |

The web page needs 26.5 MB after opening the test capture, 35.3 MB in 0.0.3. The 4% on TCP analysis are the sum of the
changes since 0.0.3 that follow tshark in more cases (lost and late segments, chunked bodies, ICMP quotes, TLS in segments).

### Linux and macOS, 2027-01-01

Release candidate 0.3.1-rc.1 (`36c79c84`) and the sources of `a58f04aa`, the same program code. Manual `Benchmark (manual)` workflow
([run](https://github.com/vchernoy/oxishark/actions/runs/53165364773)) with `release: v0.3.1-rc.1`:
`python3 tools/bench/repro.py --captures gen100,gen500,bigflows --no-trimmed --released PATH`, the median of 5 runs (3 over 200 MB).

| | Linux | macOS |
|---|---|---|
| machine | GitHub `ubuntu-24.04`: Intel Xeon 6975P-C, 4 logical CPUs, 16 GB | GitHub `macos-15`: Apple M1 (virtual), 3 logical CPUs, 7 GB, macOS 15.8.3 |
| tshark | 4.2.2 (Ubuntu package) | 5.0.0 |
| oxishark, source build | `cargo build --release`, rustc 1.101.0, x86_64-unknown-linux-gnu | the same, aarch64-apple-darwin |
| oxishark, released | 0.3.1-rc.1 (`36c79c843686`), x86_64-unknown-linux-musl | 0.3.1-rc.1, aarch64-apple-darwin |

Wall time, median s (min-max).

| system | capture | MB | mode | tshark | oxishark, source build | speedup | released 0.3.1-rc.1 | speedup |
|---|---|---:|---|---|---|---:|---|---:|
| Linux | gen100 | 100 | sessions-on | 3.18 (3.15-3.18) | 0.21 (0.21-0.21) | 15.0x | 0.24 (0.24-0.24) | 13.2x |
| Linux | gen100 | 100 | sessions-off | 3.10 (3.07-3.15) | 0.17 (0.17-0.17) | 18.4x | 0.19 (0.19-0.20) | 16.2x |
| Linux | gen500 | 500 | sessions-on | 15.90 (15.81-16.04) | 1.06 (1.05-1.06) | 15.1x | 1.21 (1.20-1.22) | 13.2x |
| Linux | gen500 | 500 | sessions-off | 15.31 (15.26-15.59) | 0.83 (0.83-0.83) | 18.5x | 0.94 (0.94-0.94) | 16.2x |
| Linux | bigflows | 107 | sessions-on | 5.31 (5.29-5.33) | 0.31 (0.30-0.31) | 17.4x | 0.36 (0.35-0.36) | 14.9x |
| Linux | bigflows | 107 | sessions-off | 4.20 (4.16-4.21) | 0.22 (0.22-0.22) | 19.2x | 0.24 (0.24-0.25) | 17.2x |
| macOS | gen100 | 100 | sessions-on | 5.02 (4.15-6.25) | 0.34 (0.29-0.40) | 14.8x | 0.28 (0.26-0.32) | 18.2x |
| macOS | gen100 | 100 | sessions-off | 3.19 (3.03-3.71) | 0.19 (0.18-0.25) | 16.7x | 0.15 (0.15-0.16) | 20.9x |
| macOS | gen500 | 500 | sessions-on | 20.03 (19.12-22.01) | 1.33 (1.26-1.67) | 15.1x | 1.31 (1.22-1.32) | 15.3x |
| macOS | gen500 | 500 | sessions-off | 17.25 (14.01-19.36) | 0.91 (0.84-0.91) | 18.9x | 0.78 (0.76-0.96) | 22.0x |
| macOS | bigflows | 107 | sessions-on | 5.24 (5.10-6.03) | 0.28 (0.27-0.30) | - | 0.29 (0.28-0.31) | - |
| macOS | bigflows | 107 | sessions-off | 5.32 (4.11-5.75) | 0.25 (0.22-0.32) | - | 0.27 (0.24-0.30) | - |

Peak RSS, MiB, tshark / source build / released 0.3.1-rc.1, including the measuring helper (about 10 MiB on Linux). No
conversation was evicted.

| capture | mode | Linux | macOS |
|---|---|---:|---:|
| gen100 | sessions-on | 303 / 11.9 / 11.9 | 299 / 7.7 / 7.5 |
| gen100 | sessions-off | 167 / 11.9 / 11.9 | 152 / 6.7 / 6.4 |
| gen500 | sessions-on | 929 / 19.9 / 18.6 | 1082 / 21.1 / 21.4 |
| gen500 | sessions-off | 254 / 16.6 / 15.7 | 355 / 17.9 / 18.2 |
| bigflows | sessions-on | 330 / 12.1 / 12.0 | 404 / 10.3 / 10.3 |
| bigflows | sessions-off | 175 / 12.0 / 12.0 | 182 / 8.5 / 8.5 |

- **Output:** on Linux both builds are byte-identical to tshark 4.2.2 in all six cells. On macOS gen100 and gen500 are
  identical to tshark 5.0.0; `bigflows` is not (the same 15,641 of 2,906,447 populated cells with sessions on as on
  2026-12-31, [#822](https://github.com/vchernoy/oxishark/issues/822)), so it has no speedup.
- **Noise:** the spread of a cell reaches 42% on macOS and 3% on Linux.
- **Against 2026-12-31** the processor is another one, and tshark is slower on it too. Compare the speedups, not the seconds.
- **The whole bigFlows.pcap** (see [below](#the-whole-bigflowspcap)) has the same number of equal cells as on 2026-12-31: 13,456,513
  of 14,078,796 (95.58%) with sessions on, 10,879,874 of 10,895,017 (99.86%) with sessions off.

### Linux and macOS, 2026-12-31

Release 0.3.0 and the sources of `main` at `fdb4d59f`. Manual `Benchmark (manual)` workflow
([run](https://github.com/vchernoy/oxishark/actions/runs/53038833668)):
`python3 tools/bench/repro.py --captures gen100,gen500,bigflows --no-trimmed --released PATH`, the median of 5 runs (3 over 200 MB).

| | Linux | macOS |
|---|---|---|
| machine | GitHub `ubuntu-24.04`: AMD EPYC 9V45, 4 logical CPUs, 16 GB | GitHub `macos-15`: Apple M1 (virtual), 3 logical CPUs, 7 GB, macOS 15.8.3 |
| tshark | 4.2.2 (Ubuntu package) | 5.0.0 |
| oxishark, source build | `cargo build --release`, rustc 1.101.0, x86_64-unknown-linux-gnu | the same, aarch64-apple-darwin |
| oxishark, released | 0.3.0 (`1db28f6115b6`), x86_64-unknown-linux-musl | 0.3.0, aarch64-apple-darwin |

Wall time, median s (min-max).

| system | capture | MB | mode | tshark | oxishark, source build | speedup | released 0.3.0 | speedup |
|---|---|---:|---|---|---|---:|---|---:|
| Linux | gen100 | 100 | sessions-on | 2.72 (2.70-2.75) | 0.21 (0.21-0.22) | 12.7x | 0.23 (0.23-0.24) | 11.6x |
| Linux | gen100 | 100 | sessions-off | 2.68 (2.68-2.71) | 0.18 (0.17-0.18) | 15.0x | 0.19 (0.19-0.19) | 14.1x |
| Linux | gen500 | 500 | sessions-on | 13.27 (13.16-13.30) | 1.05 (1.03-1.05) | 12.6x | 1.13 (1.13-1.13) | 11.7x |
| Linux | gen500 | 500 | sessions-off | 13.02 (12.96-13.08) | 0.85 (0.83-0.85) | 15.4x | 0.92 (0.92-0.94) | 14.1x |
| Linux | bigflows | 107 | sessions-on | 4.62 (4.53-4.69) | 0.29 (0.29-0.30) | 15.8x | 0.34 (0.34-0.38) | 13.6x |
| Linux | bigflows | 107 | sessions-off | 3.46 (3.43-3.49) | 0.22 (0.21-0.22) | 16.1x | 0.23 (0.23-0.24) | 14.9x |
| macOS | gen100 | 100 | sessions-on | 4.38 (3.47-4.48) | 0.32 (0.25-0.32) | 13.8x | 0.31 (0.24-0.40) | 14.3x |
| macOS | gen100 | 100 | sessions-off | 3.31 (3.25-3.57) | 0.19 (0.16-0.21) | 17.1x | 0.16 (0.15-0.17) | 20.3x |
| macOS | gen500 | 500 | sessions-on | 23.15 (17.59-23.95) | 1.50 (1.41-1.74) | 15.5x | 1.24 (1.12-1.43) | 18.6x |
| macOS | gen500 | 500 | sessions-off | 14.27 (11.68-14.48) | 0.81 (0.76-0.91) | 17.6x | 0.81 (0.80-0.91) | 17.7x |
| macOS | bigflows | 107 | sessions-on | 4.28 (4.09-4.54) | 0.26 (0.26-0.27) | - | 0.27 (0.26-0.28) | - |
| macOS | bigflows | 107 | sessions-off | 3.39 (3.27-3.43) | 0.20 (0.19-0.24) | - | 0.21 (0.20-0.22) | - |

Peak RSS, MiB, tshark / source build / released 0.3.0, including the measuring helper (about 10 MiB on Linux). No
conversation was evicted.

| capture | mode | Linux | macOS |
|---|---|---:|---:|
| gen100 | sessions-on | 303 / 11.9 / 11.9 | 299 / 7.6 / 7.4 |
| gen100 | sessions-off | 167 / 11.8 / 11.9 | 152 / 6.6 / 6.5 |
| gen500 | sessions-on | 929 / 19.7 / 18.5 | 826 / 20.7 / 21.0 |
| gen500 | sessions-off | 254 / 16.4 / 15.6 | 355 / 17.6 / 17.8 |
| bigflows | sessions-on | 330 / 11.8 / 11.9 | 404 / 9.8 / 9.8 |
| bigflows | sessions-off | 175 / 11.8 / 11.9 | 181 / 8.5 / 8.5 |

- **Output:** on Linux both builds are byte-identical to tshark 4.2.2 in all six cells. On macOS gen100 and gen500 are
  identical to tshark 5.0.0; `bigflows` is not (15,641 of 2,906,447 populated cells with sessions on, nearly all
  `tcp.analysis.bytes_in_flight`, [#822](https://github.com/vchernoy/oxishark/issues/822)), so it has no speedup.
- **Noise:** the spread of a cell reaches 51% on macOS and 12% on Linux. Differences between the two builds on macOS mean nothing.
- **Against 2026-12-25** the released Linux binary takes 1.13 s instead of 1.59 s on gen500 with sessions on (0.0.3).

#### The whole bigFlows.pcap

`bigflows` above is a selection: whole HTTP, DNS, ICMP and ARP conversations, 152,957 of 791,615 frames. The complete public
file (368 MB) has protocols that oxishark does not read, and there the output is **not** identical. One timed run after a
warm-up on 2026-12-31, tshark 4.2.2, Intel Xeon 2.1 GHz, 4 virtual CPUs, shared container; source build `479261b2`:

| mode | tshark | source build | released 0.3.0 | peak RSS: tshark / source / released | equal populated cells, source build |
|---|---:|---:|---:|---:|---:|
| sessions-on, 38 fields | 28.59 s | 1.67 s | 2.41 s | 742 / 28.5 / 29.0 MiB | 13,456,513 of 14,078,796 (95.58%) |
| sessions-off, 29 fields | 25.01 s | 1.27 s | 1.57 s | 279 / 20.6 / 20.4 MiB | 10,879,874 of 10,895,017 (99.86%) |

Almost all of it has one cause: 1,113 sFlow datagrams that carry copies of other packets
([#591](https://github.com/vchernoy/oxishark/issues/591)). tshark reads the copies too, so those frames show more values and
the conversations they mention get numbers of their own: every later `tcp.stream` is shifted, 602,725 cells. With
`--disable-protocol sflow` in tshark 2,022 of 14,862,247 cells differ (99.99%, `frame.number` included): the
`tcp.reassembled.length` and `tcp.segment.count` of 1,011 frames, 979 of them DCE/RPC, which oxishark does not read.

```sh
python3 tools/bench/repro.py --captures file:bigFlows.pcap --no-trimmed --repeats 1
```

### 516 fields, before and after #790

The table above asks for 38 fields. This one asks for 516 fields that `0b496a3` and tshark 4.2.2 both know, sessions on, on
the first 150,000 frames of the public `bigFlows.pcap` (70 MB). 2026-12-23, Intel Xeon @ 2.30GHz, 4 vCPU shared container, median
of 5 interleaved runs (min-max), capture on stdin, output to `/dev/null`; oxishark built with `cargo build --release`, rustc 1.97.0,
x86_64-unknown-linux-gnu. Outputs were not compared here. Peak RSS includes the memory of the
Python process that starts the tool, about 12 MiB.

| | time | peak RSS |
|---|---:|---:|
| tshark 4.2.2 | 8.91 s (8.35-11.20) | 268 MiB |
| oxishark `0b496a3` | 3.89 s (3.60-4.33) | 13 MiB |
| oxishark `2f824d81` | 0.83 s (0.79-0.99) | 13 MiB |

## Method

- Both tools get **the same** command line (the conversation table has its own section below):
  `-r - -T fields -e frame.number -e frame.len -e frame.time_epoch -e eth.src -e eth.type -e ip.src
  -e ip.dst -e ip.proto -e ip.ttl -e tcp.srcport -e tcp.dstport -e tcp.flags -e udp.dstport`
  (13 fields). The file is fed through stdin (`-r -`): AppArmor does not let tshark read other paths, and
  reading stdin and a file cost differently, so oxishark gets the same stdin.
- Output: to `/dev/null` and to a file. One warm-up run, then 5 repeats (3 for files over 500 MB). The table
  shows the median, min-max, frames/s, MB/s (pcap size) and the oxishark/tshark time ratio.
- Time and peak RSS come from `wait4()` of the child, so they are the tool alone. The file is in the page
  cache. `LC_ALL=C`. Peak RSS is measured by a tiny fresh helper interpreter: the `ru_maxrss` of a child
  includes the memory of the process that forked it, and `bench.py` holds large outputs (digests), which used
  to inflate the MAWI figure. The helper's own ~10 MiB is the floor of every measured peak (a bare `oxishark`
  on a tiny file shows ~12.6 MiB).
- Before measuring, both outputs are compared by sha256 (on the generated files they are byte-identical).
- Generated files (`tools/bench/gen.py`): 60% TCP, 20% UDP, 5% ICMP, 5% ARP, 10% IPv6, a pool of 4096 packets
  repeated cyclically. This tests throughput, not parsing variety. The files live in `bench-data/` (in
  .gitignore) and are not in the repository.
- Machine: Intel Xeon @ 2.30GHz, 4 logical CPUs, 16 GB RAM, Linux 6.18; tshark 4.2.2 (Ubuntu package),
  oxishark 0.0.1 (release build). Commits and rustc versions were not recorded: the generated-file and MAWI
  tables came in with `acfa8cf` (#28), "after the streaming change" with `911e8e5` (#71), and the conversation
  table with `e4b603e` (#84). Measured in a container shared with other jobs, so there is noise; the spread is
  visible in the min-max column.

## Streaming (issue #30): before and after

Before, memory grew linearly with the file (about 2.4x its size): `read_input` read the whole file into one
`Vec<u8>`, `read_capture` copied every frame with `to_vec()`, and `render_fields` collected the whole output.
Now the CLI reads frame by frame (`CaptureReader`, one reusable buffer of 256 KiB that grows only for a larger
record), frames are borrowed slices of that buffer (`Frame<'a>`), and rows go through a 64 KiB `BufWriter` as they
are produced. Output is byte for byte the same (checked against the previous binary on the corpus, on cut and
damaged files, with stdin and file input, with `-c`, exit codes included).

Oxishark only, before (main at 6c60ee9) vs after, same machine, same session, output to `/dev/null`, median of 3:

| frames | file MB | before: s | before: frames/s | before: peak RSS MiB | after: s | after: frames/s | after: peak RSS MiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 100000 | 42.5 | 0.369 | 270,733 | 98.2 | 0.312 | 320,696 | 12.7 |
| 1000000 | 425.5 | 3.680 | 271,735 | 964.0 | 3.117 | 320,869 | 12.6 |
| 4000000 | 1702.0 | 16.504 | 242,362 | 3852.5 | 12.415 | 322,202 | 12.6 |

Speed did not drop; it rose by about 15-30% (no copy of the whole file and of every frame, and no allocation
per frame). Peak memory no longer depends on the file size: 12.6 MiB (of which ~10 MiB is the measuring
helper) for 42 MB, 425 MB and 1.7 GB alike, against 1732 MiB for tshark on the 4M-frame file. The tshark speed rows below were not re-run (a full `make bench` takes over an hour because of tshark); tshark is
unchanged, and the 4M-frame tshark time (343 s) is the baseline.

Other inputs: a pipe (`cat file | oxishark -r -`) and a file give the same output and the same memory; an empty
(0-byte) input is a capture with no frames (header and BOM only, exit 0 as tshark); a file cut inside a record
prints the frames before the cut, then the warning and exit 14 (2 with `OXISHARK_COMPAT=4.2` or `=4.4`).
If the reader of the output pipe goes away (`| head`), oxishark stops reading and exits 0 instead of
processing the rest of the file.

## Speed: generated files

| frames | MB | sink | tool | median, s | min-max, s | frames/s | MB/s | oxishark/tshark |
|---:|---:|---|---|---:|---|---:|---:|---:|
| 10000 | 4.3 | /dev/null | tshark | 0.378 | 0.377-0.380 | 26,443 | 11.3 | |
| 10000 | 4.3 | /dev/null | oxishark | 0.034 | 0.033-0.034 | 293,976 | 125.2 | 0.09 |
| 10000 | 4.3 | file | tshark | 0.382 | 0.372-0.399 | 26,166 | 11.1 | |
| 10000 | 4.3 | file | oxishark | 0.033 | 0.032-0.033 | 305,346 | 130.1 | 0.09 |
| 100000 | 42.5 | /dev/null | tshark | 2.756 | 2.632-2.810 | 36,283 | 15.4 | |
| 100000 | 42.5 | /dev/null | oxishark | 0.338 | 0.335-0.340 | 296,258 | 126.0 | 0.12 |
| 100000 | 42.5 | file | tshark | 2.693 | 2.669-2.831 | 37,130 | 15.8 | |
| 100000 | 42.5 | file | oxishark | 0.327 | 0.322-0.333 | 305,600 | 130.0 | 0.12 |
| 1000000 | 425.5 | /dev/null | tshark | 39.920 | 37.661-42.156 | 25,050 | 10.7 | |
| 1000000 | 425.5 | /dev/null | oxishark | 3.318 | 3.285-3.361 | 301,423 | 128.3 | 0.08 |
| 1000000 | 425.5 | file | tshark | 41.495 | 39.720-41.913 | 24,099 | 10.3 | |
| 1000000 | 425.5 | file | oxishark | 3.371 | 3.311-3.377 | 296,628 | 126.2 | 0.08 |
| 4000000 | 1702.0 | /dev/null | tshark | 343.266 | 339.136-345.011 | 11,653 | 5.0 | |
| 4000000 | 1702.0 | /dev/null | oxishark | 13.949 | 13.578-14.011 | 286,766 | 122.0 | 0.04 |
| 4000000 | 1702.0 | file | tshark | 360.724 | 337.097-376.540 | 11,089 | 4.7 | |
| 4000000 | 1702.0 | file | oxishark | 13.441 | 13.336-13.460 | 297,592 | 126.6 | 0.04 |

(Measured before the streaming change; the oxishark rows are the baseline. See the table above for after.)

oxishark is 8-12 times faster on files up to 1M frames and about 25 times on 4M frames; about 300k frames/s
regardless of size. tshark slows down with size (26k frames/s at 10k frames, 11k at 4M: state grows in memory).
Where the output goes (`/dev/null` or a file) hardly matters.

## Speed: real traffic (MAWI)

File: MAWI samplepoint-F, 2016-04-01 14:00-14:15 JST (`201604011400.pcap.gz`, 1.4 GB gzip, SHA-256
`f6cec00cb82e2e5061545d0cd1da9072e7af21550c6a70e3ff69546ce4058a5c`, pinned in `tools/bench/mawi.py`; the script
fails on a mismatch). Linktype Ethernet (1), snaplen 96, addresses anonymised with tcpdpriv. The first 100 MB of
the decompressed pcap are used (1,437,037 frames), cut at a record boundary. The whole file (63 million frames)
would take tshark about an hour per run.

After the streaming change (median of 3):

| sink | tool | median, s | min-max, s | frames/s | oxishark/tshark |
|---|---|---:|---|---:|---:|
| /dev/null | tshark | 67.657 | 63.376-80.090 | 21,240 | |
| /dev/null | oxishark | 4.243 | 4.219-4.284 | 338,691 | 0.06 |
| file | tshark | 68.767 | 64.594-78.235 | 20,897 | |
| file | oxishark | 4.247 | 4.233-4.269 | 338,389 | 0.06 |

Before (same machine type, earlier session): oxishark 3.619 s (397,108 frames/s) to `/dev/null` and 4.267 s to a
file, so the MAWI figures are within the noise of this shared machine; they were never CPU-bound on I/O.
Terms of use of MAWI: data only for research, without violating privacy (https://mawi.wide.ad.jp/mawi/).
The script only measures parsing speed and does not publish packet contents.

The timings above predate tunnel decoding. A separate correctness run for #80 used
`python3 tools/bench/mawi.py 20` and the 13 fields in `tools/bench/bench.py` (stdin,
tshark 4.6.10). The pinned record-aligned prefix had 283,760 rows. On 13f75d8
1,148 rows differed. Decoding IP inside IPv4 reduced that to 43. Decoding IP
inside IPv6 as well brought it to zero. This compares only those fields on this
prefix. No packet contents are included in the report.

## Caveats on speed

- tshark builds the full dissection tree of all protocols (including what the output does not need); oxishark
  dissects only the protocols it implements (link layers, ARP, IPv4/IPv6, ICMP, TCP with sessions and
  reassembly, UDP, DNS, HTTP, tunnels and more; see the README). Part of the gain is less work, not only
  efficiency, and the advantage will shrink as protocols are added. Restricting tshark to a similar set with
  `--disable-protocol ALL --enable-protocol ...` changed its time by at most 15% (see Reproduce).
- Both are single-threaded. The generator's packet pool repeats, which helps the branch predictor and the cache;
  MAWI (real variety) gives a result of the same order.

## Peak memory

Measured as the child's `ru_maxrss` (`make bench-mem`), median of two or three runs, output to `/dev/null`.
tshark rows and the old oxishark column come from the run before the change.

| frames | file, MB | tool | peak RSS, MiB | RSS / file |
|---:|---:|---|---:|---:|
| 10000 | 4.3 | tshark | 158.6 | 39.0 |
| 10000 | 4.3 | oxishark | 12.7 (was 19.6) | 3.1 |
| 100000 | 42.5 | tshark | 194.3 | 4.8 |
| 100000 | 42.5 | oxishark | 12.7 (was 98.1) | 0.31 |
| 1000000 | 425.5 | tshark | 549.1 | 1.35 |
| 1000000 | 425.5 | oxishark | 12.6 (was 963.9) | 0.03 |
| 4000000 | 1702.0 | tshark | 1732.2 | 1.07 |
| 4000000 | 1702.0 | oxishark | 12.6 (was 3852.6) | 0.01 |
| MAWI, 1.44M | 100.0 | tshark | 1099.1 | 11.5 |
| MAWI, 1.44M | 100.0 | oxishark | 12.6 (was 409.2) | 0.13 |

Conclusions:

- oxishark's memory is now **constant** (the conversation table adds a bounded amount when it is used, see the section below): the 256 KiB read buffer, a 64 KiB output buffer and the dissection of one
  frame (plus the ~10 MiB of the measuring helper). It is far below tshark on every size, including 4M frames
  (12.6 MiB against 1732 MiB) and MAWI (12.6 MiB against 1099 MiB).
- The bench harness used to report 298 MiB for oxishark on MAWI right after the change: that was the parent
  script's memory inherited through `fork` (see Method), not oxishark's; running `oxishark` on prefixes of 10, 50
  and 100 MB of the MAWI file gives the same 13 MiB.
- Where the old ~2.4x came from, for the record: whole file in a `Vec<u8>` (1x), `data.to_vec()` per frame (about
  1x more, plus an allocation and a `Frame` per frame) and the whole output collected in one `Vec<u8>`.

## Conversation table (issue #31)

TCP stream numbers, relative sequence numbers and tshark's sequence analysis need a table of conversations. Its
cost, and the bound that keeps it from growing with the capture, are measured by `make bench-mem` (the `flows` mode
of `tools/bench/bench.py`, captures from `tools/bench/gen_flows.py`: 600,000 frames over N conversations that are all
open at once, round-robin, each with a handshake and 1000-byte data segments acknowledged every third segment).
Both tools get `-o tcp.analyze_sequence_numbers:TRUE -o tcp.relative_sequence_numbers:TRUE -o
tcp.desegment_tcp_streams:FALSE -T fields -e frame.number -e tcp.stream -e tcp.seq -e tcp.ack -e tcp.analysis.flags`.
"no bound" is oxishark with `OXISHARK_MAX_FLOWS=0 OXISHARK_MAX_SEGMENTS=0` (what tshark does: keep everything),
"default bound" is 100,000 conversations and 2,000,000 unacknowledged segments. Median of two runs, output to
`/dev/null`, same machine as above.

| conversations | file MB | tool | peak RSS MiB | CPU s |
|---:|---:|---|---:|---:|
| 1,000 | 490 | tshark | 443.9 | 171.8 |
| 1,000 | 490 | oxishark, no bound | 12.6 | 1.8 |
| 1,000 | 490 | oxishark, default bound | 12.6 | 1.8 |
| 100,000 | 342 | tshark | 577.6 | 13.9 |
| 100,000 | 342 | oxishark, no bound | 69.8 | 1.9 |
| 100,000 | 342 | oxishark, default bound | 69.9 | 1.9 |
| 200,000 | 42 | tshark | 674.2 | 11.7 |
| 200,000 | 42 | oxishark, no bound | 137.7 | 1.9 |
| 200,000 | 42 | oxishark, default bound | 136.1 | 1.8 |
| 600,000 | 42 | tshark | 1156.7 | 14.0 |
| 600,000 | 42 | oxishark, no bound | 543.9 | 2.0 |
| 600,000 | 42 | oxishark, default bound | 136.1 | 1.8 |

- **Cost per conversation.** `Conv` is 416 bytes (288 when the table above was measured; both directions: sequence
  state, window, the list of segments not yet acknowledged, and the times of the first and the last segment), its hash
  key 42, plus the table's control bytes and spare slots; each unacknowledged segment is
  24 bytes in a list that doubles as it grows. Measured: about 540 bytes per conversation with three unacknowledged
  segments (100,000 conversations: 69.9 - 12.6 MiB), about 620 bytes with none (200,000 conversations, handshake only, no bound). With 416 bytes the
  100,000 conversations take 75.7 - 14.5 MiB, about 640 bytes each. tshark needs
  about 1.9 KiB per conversation here (600,000: 1157 MiB).
- **The bound.** With no bound memory grows with the number of conversations (544 MiB for 600,000, no file-size
  dependence otherwise: the 1,000-conversation file is 490 MB and runs in 12.6 MiB, the floor of this harness). With
  the default bound it stops at about 136 MiB however many conversations there are: past 100,000 the conversations
  seen longest ago are dropped, a tenth at a time. The 136 MiB peak (against 70 MiB for exactly 100,000) is the hash
  table doubling once under the churn of insertions and drops; dropping conversations early costs accuracy (a later
  segment of a dropped conversation starts a new one, so its analysis restarts), nothing else. Below the bound the
  output is the same as without it. To trade memory for completeness: `OXISHARK_MAX_FLOWS`, `OXISHARK_MAX_SEGMENTS`
  (0 = no bound).
- **Speed.** tshark with the analysis on is 6 to 86 times slower than oxishark here (172 s against 2 s on the 490 MB
  file; why tshark takes so long on that file was not investigated). A run that asks for no field
  the table can change (no `tcp.stream`, `tcp.seq`, `tcp.ack`, `tcp.nxtseq`, `tcp.window_size`, `tcp.time_relative`,
  `tcp.time_delta`, `tcp.analysis.*`, `http.*`, `dns.*`, and no
  display filter) skips the table: the 13-field benchmark above on 1M generated frames (every TCP frame there a new
  random 5-tuple, the worst case for a table) takes 3.29 s against 3.16 s before this change (+4%, the segment
  record kept for each TCP frame). With a flow field requested on the same file it takes 4.67 s (+48%): all 600,000 TCP
  frames create a conversation, and 100,000 of them are dropped over and over. On captures where flows last longer
  the per-frame cost is lower (the table above runs 600,000 frames in 2.0 s including output).
- **Web page.** The browser keeps what the frames before it add to each frame (a `Note`) next to the frame, because a
  single frame cannot be dissected again without the history; the conversation table itself is bounded as above. The
  index takes 88 bytes per frame (`Meta` and `Summary`), plus 112 for a TCP segment, 24 for a UDP datagram or an echo
  reply and 48 for a DNS message over UDP matched with an earlier one (`LightNote`, no heap block). It grows in blocks of
  1,024 entries that are never copied, so the spare room is less than one block per list. The Wasm memory itself grows by
  an eighth of what is held at a time (`Store::grow_ahead`): with small blocks alone it grew in hundreds of steps, and
  opening the 200,000 mixed frames took about a tenth more CPU time in Node, whose collector runs on many of them.
  See the table below.

Browser index and memory, 20,000 generated frames (200,000 in the last two rows), `tools/bench/wasm_node.mjs`, before and
after the compact UDP notes and the blocks (issue #804). The baseline of the nightly check from before UDP conversation
fields had 4,521,984 and 31,064,064 for the first row. The mixed captures come from `gen.py`, "TCP"
from `gen_flows.py out.pcap 20000 200`. "UDP" (datagrams of 200 conversations) and "DNS" (pairs of a query and its response)
were made for this comparison and are not in the repository.

| capture | `index_bytes` before | after | memory after open, before | after |
|---|---:|---:|---:|---:|
| mixed 20k | 6,619,136 | 3,572,720 | 35,323,904 | 26,345,472 |
| UDP 20k | 6,553,600 | 2,294,912 | 41,222,144 | 23,396,352 |
| DNS 20k | 6,553,600 | 2,540,672 | 21,954,560 | 12,517,376 |
| TCP 20k | 6,553,600 | 4,097,152 | 47,054,848 | 41,680,896 |
| mixed 200k | 53,477,376 | 35,391,232 | 264,372,224 | 224,788,480 |
| UDP 200k | 52,428,800 | 22,488,064 | 345,374,720 | 211,746,816 |

## TCP reassembly of HTTP (issue #31, step 3)

A message that is not complete yet costs memory: its offsets and frame numbers always, its bytes while the headers or the
chunks are incomplete (a body with a `Content-Length`, or one that runs to the FIN, is not buffered: the segments are
counted and the rest is dropped as it passes). Per pending message: one `Pending` (about 200 bytes) plus 8 bytes per
listed segment (at most 65,536) plus the held bytes (at most 256 KiB). All held bytes over all conversations are limited
by `OXISHARK_MAX_REASM_BYTES` (default 64 MiB, 0 = no bound); past it the conversations seen longest ago are dropped.
The worst case is measured by `make bench-mem` (`bench.py flows --http`, captures from `gen_flows.py ... http`: 600,000
frames over N conversations that are all open at once, each a chunked POST that never ends, so every conversation holds
all the bytes it receives, up to the 256 KiB cap); both tools get the flow fields of the table above plus
`tcp.reassembled.length`, `tcp.segment.count`, `http.request.method` and `-o tcp.desegment_tcp_streams:TRUE`. "no bound"
is `OXISHARK_MAX_FLOWS=0 OXISHARK_MAX_SEGMENTS=0 OXISHARK_MAX_REASM_BYTES=0`.

| conversations | file MB | tool | peak RSS MiB | CPU s |
|---:|---:|---|---:|---:|
| 1,000 | 490 | tshark | 924.5 | 56.8 |
| 1,000 | 490 | oxishark, no bound | 381.3 | 17.8 |
| 1,000 | 490 | oxishark, default bound | 76.7 | 14.4 |
| 100,000 | 342 | tshark | 1067.3 | 20.3 |
| 100,000 | 342 | oxishark, no bound | 564.5 | 5.1 |
| 100,000 | 342 | oxishark, default bound | 131.8 | 4.7 |

The payload of these captures is now `x` bytes, not zero bytes (issue #32): like tshark, an unterminated first line
that starts with a byte that is not printable is no longer waited for, so a zero payload stopped being the worst case
(100,000 conversations went to 153 MiB with it, 131 MiB with the baseline's payload). The CPU column was measured on a
busier machine than the numbers of the earlier revision (the same tshark run took 41.5 s then, 56.8 s now); the
baseline binary gives the same memory on the new captures (130.8 MiB for 100,000 conversations).

With the bound the held bytes stay at 64 MiB and the whole process under 131 MiB; without it they grow with the capture
(381 MiB for 1,000 never-ending messages: 450 data segments of 1000 bytes each, kept up to the 256 KiB cap), as in
tshark (which holds the same bytes and more). Speed is the same as without reassembly when no message is pending
(`flows` table above, 1.8 s for 600,000 frames); the HTTP worst case above costs 9 to 13 s because the
held bytes are scanned again when a segment arrives (a chunked body is re-scanned from the last complete chunk).

## Display filter evaluators (issue #35): reference, `enum`, closures

`cargo run --release -p oxishark-filter --example filter_bench -- <capture>` times the three evaluators of
`oxishark-filter` on frames that are dissected once (the first 4096, so the working set stays in cache, as in the CLI
where a frame was dissected an instant before; best of 200 passes; dissection is not included):

- **reference** (`Filter::matches_reference`): the tree walk that defines the language; builds a `Vec<Value>` per field
  read and copies text.
- **enum** (`Filter::matches_enum`): the expression is lowered once (constants folded, `and` / `or` chains flattened and
  ordered cheapest-first, integer sets sorted) into an `enum` tree, evaluated by `match`.
- **closures** (`Filter::matches`, `Filter::compile_closure`): the same lowered tree built into nested `Box<dyn Fn>`,
  the kind of leaf and the common `==` chosen at build time.

Both optimized forms read values borrowed from the frame's field text, stop at the first value that decides, and never
allocate for a field and literal comparison. Their answers equal the reference's on every filter and frame
(`crates/oxishark-filter/tests/differential.rs`, the `filter_parse` fuzz target, the wasm summary test).

Generated capture (`tools/bench/gen.py`, 200,000 frames, first 4096 used), ns per frame, same machine as above
(shared container: single figures move by about 10%):

| filter | frames passing | reference | enum | closures | enum speedup | closures speedup |
|---|---:|---:|---:|---:|---:|---:|
| `tcp` | 2868 | 73 | 73 | 101 | 1.0x | 0.7x |
| `ip.src == 10.1.2.3` | 0 | 166 | 105 | 103 | 1.6x | 1.6x |
| `tcp.port == 80` | 548 | 192 | 113 | 102 | 1.7x | 1.9x |
| `tcp.dstport in {80, 443, 8080}` | 0 | 86 | 69 | 66 | 1.3x | 1.3x |
| `ip.ttl > 60 and tcp.flags.syn == 1` | 734 | 137 | 90 | 83 | 1.5x | 1.7x |
| `ip.addr == 192.168.0.0/16 and udp.dstport == 53` | 257 | 291 | 183 | 179 | 1.6x | 1.6x |
| `frame.len > 1000 or arp` | 951 | 150 | 120 | 107 | 1.3x | 1.4x |
| `tcp.flags & 0x02 and not ip.dst == 10.0.0.0/8` | 845 | 106 | 81 | 71 | 1.3x | 1.5x |
| `dns.qry.name contains "example"` | 0 | 53 | 52 | 50 | 1.0x | 1.1x |
| `dns.qry.name matches "^[a-c].*\\.com$"` | 0 | 55 | 56 | 55 | 1.0x | 1.0x |
| `http.host contains "x" or tcp.port == 22 or udp.port == 5353` | 815 | 302 | 195 | 173 | 1.5x | 1.7x |
| `eth.src == 00:11:22:33:44:55` | 0 | 123 | 90 | 98 | 1.4x | 1.2x |
| `ip.proto == 6 and ip.ttl >= 64 and tcp.srcport > 1024 and tcp.dstport < 1024 and frame.len < 200` | 0 | 228 | 171 | 112 | 1.3x | 2.0x |
| sum of the 13 | | 1963 | 1398 | 1298 | 1.4x | 1.5x |

Sum of the 13 filters on the other captures: MAWI (first 20 MB of the pinned trace, first 4096 frames) 1715 / 1243 /
1164 ns (1.4x / 1.5x); `corpus/loopback/http_keepalive.pcap` (24 frames) 1735 / 1088 / 957 ns (1.6x / 1.8x).

Result: closures are 6-12% faster than the `enum` on every capture (and faster on 10 of the 13 filters on the generated one), both
about 1.4-1.5x faster than the reference; so `Filter::matches` runs the closures and `-Y` and the Wasm page use it.
The gain is in the evaluator only: a filter costs 50-300 ns per frame, against about 3 us per frame for dissection and
output (300k frames/s above), so with full dissection `oxishark -Y` on the generated capture was within the noise of
`--reference` (1.1-1.6 s for 200,000 frames either way). The saving is in dissecting less; see the next section.

## Lazy dissection of `-Y` (issue #35)

Before, every frame was dissected in full (every field formatted into a `String`) and then the filter ran on it. Now
(`crates/oxishark-cli/src/filter.rs`, `Lazy`):

1. `Filter::needs()` lists the fields the filter reads (dependencies of each registry field, e.g. `dns.flags` and the
   UDP ports for a DNS flag), the protocols it tests by bare name (kept as `proto.*` prefix), and whether it can depend
   on the conversation table (`tcp.stream`, `tcp.analysis.*`, `http.*`, `dns.*`, a bare `http` / `dns`...).
2. A frame is dissected with a `FieldPlan` that keeps only those (the header walk still runs, the `String`s of every
   other field are not built). The conversation table runs only if the filter or the output depends on it.
3. The frames that pass are dissected again with what the output needs (the plan of `-T fields -e ...`, or in full for
   `-T json`, `-T jsonraw`, layer selectors and flow fields). `-x` and `-w` need no fields. Frames that do not pass cost
   only the first step.
4. `--reference` / `--no-optimize` and `-z` statistics (taps watch the full dissection of every frame) keep the old
   path. The Wasm scan uses the same plan when a frame has to be dissected because its summary cannot decide
   (`Session::set_summary(false)` forces that for every frame).

Equality with the reference: `crates/oxishark-cli/tests/lazy.rs` runs the optimized and the `--reference` command line
over every corpus capture, 47 filters (every protocol name, flow, DNS, HTTP and reassembly fields, sets, masks, `xor`)
and `-T fields` (one column, several, flow and DNS columns), `-T json`, `-T jsonraw` and `-x`: stdout and exit code are
equal in all of the 5,760 runs. The wasm test `summaries_agree_with_the_reference_evaluator` also compares the
lazy fallback scan with the reference. `make oracle` is unchanged: `filters.py` 283/283 (synthetic) and 281/281
(loopback) against tshark 4.2.2, the flags and the other comparisons at 100%. The sha256 of every output below is the
same before and after.

### CLI, end to end

`oxishark -r file -Y <filter> -T fields -e ...`, best of 3, seconds, output to a pipe, the machine above (shared
container, a run varies by about 10-15%). Generated: 200,000 frames, 85 MB. MAWI: first 100 MB of the pinned trace
(snaplen 96). `1 col` = `-e frame.number`; `13 cols` = the 13 fields of [Method](#method). Reading and printing alone
are 0.11 s (generated, one column, no filter).

| filter | generated, 1 col | 13 cols | MAWI, 1 col | 13 cols |
|---|---:|---:|---:|---:|
| `ip.src == 10.1.2.3` (no frame passes) | 0.365 -> 0.122 (3.0x) | 0.372 -> 0.117 (3.2x) | 2.115 -> 0.515 (4.1x) | 2.143 -> 0.498 (4.3x) |
| `udp.dstport == 53` | 0.363 -> 0.109 (3.3x) | 0.368 -> 0.124 (3.0x) | 1.977 -> 0.503 (3.9x) | 2.039 -> 0.464 (4.4x) |
| `tcp.port == 80` | 0.371 -> 0.144 (2.6x) | 0.393 -> 0.158 (2.5x) | 2.126 -> 0.648 (3.3x) | 2.393 -> 1.028 (2.3x) |
| `tcp.flags.syn == 1 and ip.ttl > 60` | 0.370 -> 0.143 (2.6x) | 0.388 -> 0.183 (2.1x) | 2.060 -> 0.629 (3.3x) | 2.076 -> 0.637 (3.3x) |
| `ip.addr == 192.168.0.0/16 and udp.dstport == 53` | 0.388 -> 0.143 (2.7x) | 0.396 -> 0.153 (2.6x) | 2.068 -> 0.595 (3.5x) | 2.147 -> 0.631 (3.4x) |
| `frame.len > 1000 or arp` | 0.369 -> 0.194 (1.9x) | 0.409 -> 0.230 (1.8x) | 2.208 -> 1.066 (2.1x) | 2.409 -> 1.508 (1.6x) |
| `http.host contains "x" or tcp.port == 22` | 0.385 -> 0.231 (1.7x) | 0.398 -> 0.253 (1.6x) | 2.194 -> 1.089 (2.0x) | 2.284 -> 1.117 (2.0x) |
| `tcp` | 0.370 -> 0.294 (1.3x) | 0.463 -> 0.399 (1.2x) | 2.115 -> 1.515 (1.4x) | 2.647 -> 2.141 (1.2x) |
| `dns` | 0.354 -> 0.294 (1.2x) | 0.369 -> 0.291 (1.3x) | 2.055 -> 1.519 (1.4x) | 2.009 -> 1.506 (1.3x) |

Reading: a filter on header fields now costs about as much as reading the file (0.5-0.65 s per 1.4 M MAWI frames);
what is left is where the filter needs more. A bare `tcp` keeps every `tcp.*` field (it is true when any exists), and
`dns` / `http` need the conversation table (a retransmitted segment is not handed to them), which is the cost of
`tcp.stream` and reassembly on every TCP frame; filters that most frames pass pay the second dissection (the 13-column
rows of `tcp.port == 80` on MAWI, where about a third pass).

### Wasm scan

`tools/bench/wasm_node.mjs`, 200,000 generated frames, Node 22, ms. The usual scans are answered from the summaries of
the index (#94) and are unchanged (`tcp.port == 443` 107 -> 92, `dns` 11 -> 10, `udp and ip.addr == 10.1.2.0/24` 169
-> 158: noise). The frames a summary cannot decide, and the scan with the summaries off, dissect: now only what the
filter reads.

| scan with `set_summary(false)` | before | after | |
|---|---:|---:|---:|
| `tcp.port == 443` | 594 | 262 | 2.3x |
| `dns` | 577 | 370 | 1.6x |
| `udp and ip.addr == 10.1.2.0/24` | 606 | 385 | 1.6x |
| `ip.ttl > 60 and tcp.flags.syn == 1` | 632 | 274 | 2.3x |

### Adaptive reordering: not done, on purpose

Static cost ordering is already there. A reordering by the observed selectivity can only save part of the evaluator,
which is 50-300 ns of the 500-900 ns a frame now costs end to end for filters with several clauses and less for
single ones (the table of the evaluators above): at most a few percent, below the noise of this machine, so it is not
worth the state it adds. The same goes for choosing the number of dissections by the observed share of passing frames
(one dissection that keeps what the filter and the output need, against two): tried on MAWI, it won 12-15% on one-column
output and lost 6-20% on 13 columns, because the failing frames then pay for formatting the columns; it was dropped.

## What is still open

- Speed (about 300k frames/s, about 125 MB/s) is limited mostly by dissection and building strings per field
  (`field_values` returns a `Vec<String>` per cell); no profiling under perf was done.

## Regular performance check

Issue #42. Wall time on a shared CI runner moves by 10-30% from one run to the next (see the min-max columns above),
so a threshold on it either misses real regressions or cries wolf. `tools/bench/regress.py` therefore gates on
counts that do not depend on the load of the machine:

| metric | source | threshold | what it catches |
|---|---|---:|---|
| `ir` | instructions executed, valgrind callgrind | 2% | CPU cost: extra work per frame |
| `alloc_blocks`, `alloc_bytes` | valgrind dhat, totals | 2% | extra clones, `to_vec`, `format!` on the hot path |
| `heap_peak_bytes` | dhat, at the maximum | 5% | memory held longer or growing with the input |
| `wasm_mem_after_open`, `wasm_index_bytes` | wasm linear memory after `new Session(bytes)` in Node | 5% | wasm memory |

The same binary on the same input gives the same numbers (two runs differ by one instruction in 10^9), so no repeats
are needed and 2-5% is a real change, not noise. A change smaller than a fixed absolute amount (1 M instructions, 500
blocks, 50 KB) is ignored. Wall time, CPU time, peak RSS and the CPU-time ratio against tshark (`info_*` in the JSON)
are recorded for the log and never fail the check: the ratio to tshark is stable enough to read (0.14 on the
standard file) but depends on the tshark version the runner has, so it cannot be a gate. Instruction counts do not
see cache misses and I/O; the manual MAWI benchmark above stays the measure of absolute speed.

Workloads use the three captures of [profiling.md](profiling.md) (20,000 frames each, generated and deterministic)
plus the wasm open. The `fields7` and `fields7_tcp_stream` workloads exercise the exact seven-field projection from
#776 on the same existing 1,000-flow capture as `flows_tcp_analysis`. They differ only by the added `tcp.stream`
column, without extra TCP preference overrides. The matched pair isolates the cost of requesting TCP state; compare
each workload against the same workload from a fresh baseline rather than treating the difference between the two
as a regression. Older baselines without these workloads omit their comparisons until a baseline includes both.

Run with `make perf-check` (needs valgrind; `make perf-check BASE=old.json` also compares). The 20,000-frame pair is
a deterministic regression gate, not a replacement for a controlled before/after measurement using the original
100 MB mixed HTTP/DNS capture (`python3 tools/bench/gen_proto.py bench-data/gp100.pcap 100 123`) and checking
the exact output bytes for each projection.

The `Performance check` workflow (`.github/workflows/perf.yml`):

- **nightly (03:17 UTC) on `main`**: measures, compares with `latest.json` on the `perf-data` branch, writes the
  result to `history/<date>-<sha>.json` there (the stored history; a long-term chart can read it) and uploads it as an
  artifact (90 days). On a regression it files an issue labelled `performance` with the table and the run link, unless
  one is open already. `latest.json` moves only when there is no regression, so a slow drift cannot be absorbed night
  after night.
- **dispatch with `base_ref`**: builds that ref and the selected one in the same job and compares them. Use it on a
  branch before merging, or to find which commit caused a nightly regression (bisect by hand with the base).
- **dispatch with `reset_baseline`**: accepts the current numbers (an intended change).
- If the environment (valgrind, rustc, libc) or the workload size differs from the baseline's, the numbers are not
  compared and the run only records a new baseline.

Checked with an artificial regression (an extra `format!` per value in `field_values`): `fields13` instructions
+9.5%, allocations +7.7%, `flows_tcp_analysis` instructions +3.1% — all reported as `REGRESSION`, exit code 1.
