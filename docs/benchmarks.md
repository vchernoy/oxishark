# Benchmarks: speed and memory against tshark

<<<<<<< HEAD
Reproduce: `make bench` (speed, generated files), `make bench-mem` (peak memory), `make bench-mawi` (real MAWI
traffic, speed and memory). Not run in CI (noisy, slow); there is a manual `Benchmark (manual)` workflow for MAWI
with a cache of the downloaded file.

## Method
=======
To reproduce: `make bench` (speed, generated files), `make bench-mem` (peak memory),
`make bench-mawi` (real MAWI traffic, speed and memory). They are not run in CI (noisy, slow);
for MAWI there is a manual workflow `Benchmark (manual)` that caches the downloaded file.

## Methodology
>>>>>>> origin/main

- Both tools get **the same** command line:
  `-r - -T fields -e frame.number -e frame.len -e frame.time_epoch -e eth.src -e eth.type -e ip.src
  -e ip.dst -e ip.proto -e ip.ttl -e tcp.srcport -e tcp.dstport -e tcp.flags -e udp.dstport`
<<<<<<< HEAD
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
=======
  (13 fields). The file is fed through stdin (`-r -`): AppArmor does not let tshark read other paths, and reading
  stdin and reading a file cost different amounts, so oxishark gets the same stdin.
- Output: to `/dev/null` and to a file. One warm-up run, then 5 repetitions (3 for files larger than 500 MB).
  The table shows: median, min-max, frames/s, MB/s (pcap size), and the ratio of oxishark's time to tshark's.
- Time and peak RSS are taken from `wait4()` of the child process, so they cover only the tool itself.
  The file is in the page cache. `LC_ALL=C`.
- Before measuring, both outputs are compared by sha256 (on the generated files they match byte for byte).
- Generated files (`tools/bench/gen.py`): 60% TCP, 20% UDP, 5% ICMP, 5% ARP, 10% IPv6, a pool of 4096
  packets repeated cyclically. This tests throughput, not parsing variety.
  The files live in `bench-data/` (in .gitignore) and do not go into the repository.
- Machine: Intel Xeon @ 2.30GHz, 4 logical CPUs, 16 GB RAM, Linux 6.18; tshark 4.2.2 (Ubuntu package),
  oxishark 0.0.1 (release). Measurements were taken in a container, so noisy neighbors are possible; the spread is visible in the min-max column.

## Speed: generated files

| frames | MB | output | tool | median, s | min-max, s | frames/s | MB/s | oxishark/tshark |
>>>>>>> origin/main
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

<<<<<<< HEAD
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

**The outputs on MAWI are not byte-identical**: 1148 of 283,759 lines (0.4%) in a check on the first 20 MB.
Almost all differences: IP protocol 41 (IPv6 in IPv4), where tshark dissects the inner TCP and oxishark does
not yet. So tshark does more work here; on real traffic the comparison favours oxishark until tunnels and
similar are implemented.

## Caveats on speed

- tshark builds the full dissection tree of all protocols (including what the output does not need); oxishark
  dissects only Ethernet/ARP/IPv4/IPv6/TCP/UDP/ICMP. Part of the gain is less work, not only efficiency. The
  advantage will shrink as protocols are added.
- Both are single-threaded. The generator's packet pool repeats, which helps the branch predictor and the cache;
  MAWI (real variety) gives a result of the same order.

## Peak memory

Measured as the child's `ru_maxrss` (`make bench-mem`), median of two or three runs, output to `/dev/null`.
tshark rows and the old oxishark column come from the run before the change.
=======
oxishark is 8-12 times faster on files up to 1M frames and ~25 times faster on 4M frames; that is a flat ~300 thousand frames/s,
regardless of size. tshark's speed drops as the file grows (26 thousand frames/s at 10k, 11 thousand
at 4M: the in-memory state grows). Where the output goes (`/dev/null` or a file) hardly matters.

## Speed: real MAWI traffic

File: MAWI samplepoint-F, 2016-04-01 14:00-14:15 JST (`201604011400.pcap.gz`, 1.4 GB gzip,
SHA-256 `f6cec00cb82e2e5061545d0cd1da9072e7af21550c6a70e3ff69546ce4058a5c`, pinned in
`tools/bench/mawi.py`; the script fails on a mismatch). Linktype Ethernet (1), snaplen 96, addresses
anonymized by tcpdpriv. The first 100 MB of the decompressed pcap are used (1,437,037 frames), cut at a record
boundary. The whole file (63 million frames) would take tshark about an hour per run.

| output | tool | median, s | min-max, s | frames/s | oxishark/tshark |
|---|---|---:|---|---:|---:|
| /dev/null | tshark | 70.172 | 66.621-70.800 | 20,479 | |
| /dev/null | oxishark | 3.619 | 3.461-4.520 | 397,108 | 0.05 |
| file | tshark | 80.182 | 74.980-83.682 | 17,922 | |
| file | oxishark | 4.267 | 3.471-4.310 | 336,742 | 0.05 |

Here oxishark is ~19 times faster (more frames/s than on the generated files: the frames are shorter, 70 bytes on average).
MAWI terms of use: the data is for research purposes only and must not violate privacy
(https://mawi.wide.ad.jp/mawi/). The script only measures parsing speed and does not publish packet contents.

**The outputs on MAWI do not match byte for byte**: 1148 of 283,759 rows (0.4%) in a check on the first 20 MB.
Almost all of the differences are IP protocol 41 (IPv6 in IPv4), where tshark dissects the inner TCP and oxishark does not yet.
That is, tshark does more work here; on real traffic the comparison is not entirely fair in oxishark's
favor until tunnels and the like are implemented.

## Caveats on speed

- tshark builds a full dissection tree for all protocols (including what the output does not need), while oxishark
  dissects only Ethernet/ARP/IPv4/IPv6/TCP/UDP/ICMP. Part of the gain is less work, not just
  efficiency. The advantage will shrink as protocols are added.
- Both are single-threaded. The generator's packet pool repeats, which the branch predictor and cache help with;
  the result on MAWI (real variety) is of the same order.

## Peak memory

Measured as the child's `ru_maxrss` (`make bench-mem`), median of two runs, output to `/dev/null`.
>>>>>>> origin/main

| frames | file, MB | tool | peak RSS, MiB | RSS / file |
|---:|---:|---|---:|---:|
| 10000 | 4.3 | tshark | 158.6 | 39.0 |
<<<<<<< HEAD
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

- oxishark's memory is now **constant**: the 256 KiB read buffer, a 64 KiB output buffer and the dissection of one
  frame (plus the ~10 MiB of the measuring helper). It is far below tshark on every size, including 4M frames
  (12.6 MiB against 1732 MiB) and MAWI (12.6 MiB against 1099 MiB).
- The bench harness used to report 298 MiB for oxishark on MAWI right after the change: that was the parent
  script's memory inherited through `fork` (see Method), not oxishark's; running `oxishark` on prefixes of 10, 50
  and 100 MB of the MAWI file gives the same 13 MiB.
- Where the old ~2.4x came from, for the record: whole file in a `Vec<u8>` (1x), `data.to_vec()` per frame (about
  1x more, plus an allocation and a `Frame` per frame) and the whole output collected in one `Vec<u8>`.

## What is still open

- Speed (about 300k frames/s, about 125 MB/s) is limited mostly by dissection and building strings per field
  (`field_values` returns a `Vec<String>` per cell); no profiling under perf was done.
=======
| 10000 | 4.3 | oxishark | 19.6 | 4.8 |
| 100000 | 42.5 | tshark | 194.2 | 4.8 |
| 100000 | 42.5 | oxishark | 98.1 | 2.4 |
| 1000000 | 425.5 | tshark | 549.3 | 1.35 |
| 1000000 | 425.5 | oxishark | 963.9 | 2.38 |
| 4000000 | 1702.0 | tshark | 1732.1 | 1.07 |
| 4000000 | 1702.0 | oxishark | 3852.6 | 2.37 |
| MAWI, 1.44 million | 100.0 | tshark | 1099.1 | 11.5 |
| MAWI, 1.44 million | 100.0 | oxishark | 409.2 | 4.3 |

Conclusions:

- oxishark's memory is **linear in file size**, about 2.4 times the file size, and on large files with big
  frames it is **~2.2 times higher than tshark's** (3.85 GB against 1.73 GB on a 1.7 GB pcap). Without
  reassembly, tshark does not keep packet bodies and grows more slowly than the file size.
- On real data with small frames (MAWI, snaplen 96) it is the other way around: tshark spends ~0.76 KB per frame
  and ends up 2.7 times heavier than oxishark. tshark's peak depends on the number of frames, oxishark's on the number of bytes.
- Where oxishark's ~2.4x comes from (`crates/oxishark-cli/src/main.rs`, `crates/oxishark-core/src/capture.rs`):
  `read_input` reads the whole file into a `Vec<u8>` (1x), `read_capture` copies each frame into its own
  `Vec<u8>` via `data.to_vec()` (another ~1x plus an allocation and a `Frame` struct per frame), and
  `render_fields` accumulates the entire output in a single `Vec<u8>` before writing.

## Recommendations (not implemented, they do not touch dissect.rs)

1. Streaming read: read records one at a time from a `BufRead`, dissect them and write the output straight to a `BufWriter`.
   This gives O(1) memory in the file size (removes all three sources above). It needs care for `-c` and
   for handling a truncated tail (exit code 2 after frames have already been printed).
2. Minimal and cheap: `Frame.data` as a slice (`&[u8]`) or a range in a shared buffer instead of a per-frame `to_vec()`:
   removes the copy and an allocation per frame, memory ~1.2x.
3. Write the output frame by frame to a `BufWriter<Stdout>` instead of accumulating it in a `Vec`.
4. Speed (~300 thousand frames/s, ~125 MB/s) is mostly bound by parsing and building strings for
   each field (`field_values` returns a `Vec<String>` per cell); no profiling under perf has been done.
>>>>>>> origin/main
