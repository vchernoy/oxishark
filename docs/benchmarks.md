# Benchmarks: speed and memory against tshark

To reproduce: `make bench` (speed, generated files), `make bench-mem` (peak memory),
`make bench-mawi` (real MAWI traffic, speed and memory). They are not run in CI (noisy, slow);
for MAWI there is a manual workflow `Benchmark (manual)` that caches the downloaded file.

## Methodology

- Both tools get **the same** command line:
  `-r - -T fields -e frame.number -e frame.len -e frame.time_epoch -e eth.src -e eth.type -e ip.src
  -e ip.dst -e ip.proto -e ip.ttl -e tcp.srcport -e tcp.dstport -e tcp.flags -e udp.dstport`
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

| frames | file, MB | tool | peak RSS, MiB | RSS / file |
|---:|---:|---|---:|---:|
| 10000 | 4.3 | tshark | 158.6 | 39.0 |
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
