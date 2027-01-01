# Profiling: baseline and method

Status: baseline of `main` at 34d2f3f (issue #41). Profiling only finds problems; each finding below is its own
issue and nothing was optimized in this change.
The numbers below are that historical baseline. Findings #138 through #144 have since been addressed. Run `make profile` or `make perf-check` for current counts.

## Tools and why these

The container has no `perf` (and no permission for hardware counters on most CI runners), so the profiles use
**valgrind**: `callgrind` (instruction counts per function, call graph) and `dhat` (every heap allocation with its
call stack). Both are deterministic: the same binary on the same input gives the same numbers, which is also what
makes the regression check in [benchmarks.md](benchmarks.md#regular-performance-check) possible. For the wasm build,
`node --cpu-prof` on the `wasm-bindgen --target nodejs` package (the wasm names section is kept in a build with
debug info). Slowdown under valgrind is 20-50x, so the workloads are 20,000 frames.

## Reproduce

```
make profile        # builds target-prof/ with debug info, writes bench-data/profile/*
# by hand, one workload:
CARGO_PROFILE_RELEASE_DEBUG=true cargo build --release --target-dir target-prof
python3 tools/bench/gen.py bench-data/gen_20000.pcap 20000
valgrind --tool=callgrind --callgrind-out-file=cg.out target-prof/release/oxishark -r bench-data/gen_20000.pcap \
  -T fields -e frame.number -e frame.len -e frame.time_epoch -e eth.src -e eth.type -e ip.src -e ip.dst \
  -e ip.proto -e ip.ttl -e tcp.srcport -e tcp.dstport -e tcp.flags -e udp.dstport > /dev/null
callgrind_annotate cg.out                    # self cost
callgrind_annotate --inclusive=yes cg.out    # inclusive cost
valgrind --tool=dhat --dhat-out-file=dhat.json ...   # then open dhat.json in dh_view.html
# wasm:
cargo build --locked -p oxishark-wasm --target wasm32-unknown-unknown --release --target-dir target-prof
wasm-bindgen --target nodejs --no-typescript --out-dir bench-data/wasmpkg \
  target-prof/wasm32-unknown-unknown/release/oxishark_wasm.wasm
node --cpu-prof tools/bench/wasm_node.mjs bench-data/wasmpkg bench-data/gen_20000.pcap
```

Workloads (`tools/bench/regress.py`, all generated, deterministic, 20,000 frames):

| workload | capture | command line |
|---|---|---|
| `fields13` | `gen.py`, mixed TCP/UDP/ICMP/ARP/IPv6 | the 13-field `-T fields` line of the speed benchmark |
| `json13` | the same | the same fields with `-T json` |
| `packet_list` | the same | the packet list, `-n -r` |
| `flows_tcp_analysis` | `gen_flows.py`, 1000 open conversations | `-o tcp.analyze_sequence_numbers:TRUE -o tcp.relative_sequence_numbers:TRUE`, fields `tcp.stream tcp.seq tcp.ack tcp.analysis.flags` |
| `http_reassembly` | `gen_flows.py ... http`, 1000 endless chunked messages | `-e http.request.method` |
| wasm open | `gen.py`, via `tools/bench/wasm_node.mjs` | `new Session(bytes)`, three filter scans, 5000 rows |

## Baseline numbers (main at 34d2f3f)

| workload | instructions | per frame | heap blocks | per frame | bytes allocated | peak heap |
|---|---:|---:|---:|---:|---:|---:|
| `fields13` | 1,005.9 M | 50,297 | 2,527,364 | 126 | 99.2 MB | 75 KB |
| `flows_tcp_analysis` | 949.4 M | 47,472 | 2,119,066 | 106 | 145.1 MB | 1.2 MB |
| `http_reassembly` | 1,114.1 M | 55,705 | 1,940,040 | 97 | 172.7 MB | 17.4 MB |

CPU time against tshark on the same `fields13` file (one run, informational): oxishark uses about 0.14 of tshark's
CPU time here. Wasm in Node: opening 20,000 frames (8.1 MiB) takes about 280 ms (about 71k frames/s, native is about
300k frames/s) and leaves the wasm memory at 40 MiB; index 4.3 MiB.

## Where the CPU goes (`fields13`)

- About 35% of all instructions are in `malloc`/`free`/`realloc` (`_int_free` 14.2%, `malloc` 10.1%, `free` 6.6%,
  `_int_malloc` 2.5%, `realloc` 1.2%, ...). 126 allocations per frame to print 13 numbers.
- `dissect_as` is 47.5% inclusive; `alloc::fmt::format` (building `String`s) is 21.7% inclusive, of which 11%
  comes from `dissect::mac` alone.
- The CLI output code (`output.rs`) is 23% inclusive and makes 32 allocations per frame; `table::field_values`
  clones another 21 per frame.
- Argument handling that does not change between frames (`field_spec`, `COLUMNS.contains`) shows up at about 7%
  self cost.
- Memory is flat, as designed: the peak heap is 75 KB for `fields13`. Peak RSS stays 12.6 MiB from 10k to 4M frames
  (see [benchmarks.md](benchmarks.md#peak-memory)). The conversation table and reassembly are bounded and linear in
  the number of conversations, not frames (`http_reassembly` peak heap 17.4 MB for 1000 endless messages). Cost per
  frame does not grow with the number of conversations (10 / 1000 / 10000 conversations: 893 M / 877 M / 733 M
  instructions at 20,000 frames).
- On the 1000-byte-payload workloads the top self-cost function is the HTTP payload scan (`http::tcp_owner` 9.5%,
  `http::message` 20%).

## Findings (one issue each)

| issue | finding (status) |
|---|---|
| #138 | every field of every frame is formatted into a `String` during dissection, requested or not (72 allocations per frame) (fixed) |
| #139 | `mac()` / `ipv4_addr()` allocate a `String` per byte plus a `Vec` and a join (11% of instructions) (fixed) |
| #140 | `-T fields` output copies each cell three or four times (32 + 21 allocations per frame) (fixed) |
| #141 | `field_spec` / `is_supported_field` re-validate every `-e` field for every frame (fixed) |
| #142 | HTTP heuristic and `line()` now find CR or LF with `memchr2` |
| #143 | the `Fields` vector and the tap vectors grow from empty for every frame (46.7 MB, 47% of bytes allocated) (fixed) |
| #144 | wasm: `Summary::build` parses the address strings back; wasm memory is about 5x the capture (fixed) |

Not found: a leak or growth of memory with the file size, a quadratic cost in the number of conversations, or a
redundant copy of the whole capture in the CLI. The `to_vec()` spots named in #41 for `capture.rs` and `table.rs`
are no longer on the hot path (streaming, #30): the remaining copies are the ones above.

## Limits

- Counts are for one machine type and toolchain (stored in the result files); a different glibc or rustc moves
  them by a few percent, which is why baselines are always compared with a run in the same environment.
- Real traffic (MAWI) was not profiled under valgrind: 100 MB would take hours. The generated captures repeat a
  pool of 4096 packets, so the branch predictor and cache effects of real traffic are not represented; instruction
  counts do not see them either.
- Instruction counts say nothing about cache misses or I/O; the wall-clock benchmarks in
  [benchmarks.md](benchmarks.md) remain the measure of absolute speed.


## HTTP line search (#142)

On x86-64, compare two release builds of ca882a1, before and after replacing
both scalar searches. Run `python3 tools/bench/regress.py measure --no-tshark`
for each build with the default 20,000 frames. Callgrind counts instructions,
so these percentages do not predict elapsed time.

| Workload | Before | After | Change |
| --- | ---: | ---: | ---: |
| fields13 | 274,531,026 | 268,855,698 | −2.07% |
| flows_tcp_analysis | 527,924,680 | 429,685,890 | −18.61% |
| http_reassembly | 704,304,743 | 608,647,242 | −13.58% |

Output, allocation counts, allocated bytes and peak heap were identical.
The heuristic still accepts long request lines ending in an HTTP version,
so the search continues to the first CR or LF or the end of the input.
