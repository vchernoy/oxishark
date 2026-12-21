# Benchmarks: speed and memory against tshark

Reproduce: `make bench` (speed, generated files), `make bench-mem` (peak memory), `make bench-mawi` (real MAWI
traffic, speed and memory). Not run in CI (noisy, slow); there is a manual `Benchmark (manual)` workflow for MAWI
with a cache of the downloaded file. The deterministic regression check (`make perf-check`, nightly `Performance
check` workflow) is described in [Regular performance check](#regular-performance-check); profiles are in
[profiling.md](profiling.md).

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
  oxishark 0.0.1 (release). Measured in a container shared with other jobs, so there is noise; the spread is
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

## Speed: re-measured on current main (2026-12-21)

The tables above come from the first full runs. The same `make bench` command (`tools/bench/bench.py speed --sizes
10000,100000 --repeats 3`, the 13 fields above, stdin, tshark 4.2.2 with `OXISHARK_COMPAT=4.2.2`, output to
`/dev/null` and to a file) was repeated on `main` at 5e28ee3, on Intel Xeon @ 2.10GHz with 4 logical CPUs, in a shared
container. Only the two smaller sizes were repeated, because a tshark run over 1M and 4M frames takes many minutes.

| frames | MB | sink | tshark median, s | oxishark median, s | oxishark/tshark |
|---:|---:|---|---:|---:|---:|
| 10000 | 4.3 | /dev/null | 0.544 | 0.016 | 0.03 |
| 10000 | 4.3 | file | 0.608 | 0.015 | 0.02 |
| 100000 | 42.5 | /dev/null | 3.877 | 0.124 | 0.03 |
| 100000 | 42.5 | file | 3.852 | 0.128 | 0.03 |

That is about 30 times faster, with 800,000 frames/s for oxishark on 100,000 frames (the first run measured 300,000;
the CLI has been optimised since, see [profiling.md](profiling.md)). Peak memory at 100,000 frames (`make bench-mem`):
tshark 194.0 MiB, oxishark 12.5 MiB. The benchmark with TCP sessions switched on in both tools (`bench.py flows`,
below) was not repeated here.

## Caveats on speed

- tshark builds the full dissection tree of all protocols (including what the output does not need); oxishark
  dissects a subset of protocols (see the README). Part of the gain is less work, not only efficiency. The
  advantage can shrink as protocols are added.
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

- **Cost per conversation.** `Conv` is 288 bytes (both directions: sequence state, window, the list of segments not
  yet acknowledged), its hash key 40, plus the table's control bytes and spare slots; each unacknowledged segment is
  24 bytes in a list that doubles as it grows. Measured: about 540 bytes per conversation with three unacknowledged
  segments (100,000 conversations: 69.9 - 12.6 MiB), about 620 bytes with none (200,000 conversations, handshake only, no bound). tshark needs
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
  the table can change (no `tcp.stream`, `tcp.seq`, `tcp.ack`, `tcp.nxtseq`, `tcp.analysis.*`, `http.*`, `dns.*`, and no
  display filter) skips the table: the 13-field benchmark above on 1M generated frames (every TCP frame there a new
  random 5-tuple, the worst case for a table) takes 3.29 s against 3.16 s before this change (+4%, the segment
  record kept for each TCP frame). With a flow field requested on the same file it takes 4.67 s (+48%): all 600,000 TCP
  frames create a conversation, and 100,000 of them are dropped over and over. On captures where flows last longer
  the per-frame cost is lower (the table above runs 600,000 frames in 2.0 s including output).
- **Web page.** The browser keeps each frame's conversation fields (an `Annotation`, 96 bytes per TCP frame) next to
  the frame, because a single frame cannot be dissected again without the history; the conversation table itself is
  bounded as above.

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

- Speed was profiled under valgrind and the findings were fixed (see [profiling.md](profiling.md)); #142 (the HTTP
  heuristic scans the whole TCP payload) is open. Real traffic (MAWI) and the 1M and 4M generated files were not
  re-measured after those changes.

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

Workloads are the three captures of [profiling.md](profiling.md) (20,000 frames each, generated and deterministic)
plus the wasm open. Run it with `make perf-check` (needs valgrind; `make perf-check BASE=old.json` also compares).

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
