# Compressed-capture scale checkpoint (#976, #975)

The **Compressed capture benchmark** workflow uses the same standard public
Linux runner for both tools, sequentially. The weekly Sunday run builds
current `main` in release mode and checks a 1 GB regular-sequence fixture.
The manual workflow measures **published OxiShark 0.1.0**, with an option
for the regular-sequence control, the repeated-segment 1 GB and 5 GB stress
fixtures, both stress sizes, or smoke. No automatic large test per PR:
only changes to the harness trigger tiny controls. The existing nightly
instruction/allocation check and weekly protocol coverage are complementary,
not replacements for measured elapsed time, RSS and correctness.

The hosted reference is Ubuntu 24.04's TShark 4.2.2 (different from the
initial local 4.4.19 measurement); the command fails
visibly if the observed version drifts and reports the package version.
Weekly measurements identify the current source SHA and glibc release
build; manual 0.1.0 release runs identify the published musl binary.
Do not compare these as if they were the same build.

## Local reproduction

On Linux x86-64, retrieve the release archive and its published SHA256SUMS
from the [0.1.0 release](https://github.com/vchernoy/oxishark/releases/tag/v0.1.0)
and check the archive before extraction. Obtain the TShark binary using your
distribution's official packages; do not obtain its source. Requires Python
3.10+, GNU time and util-linux prlimit. From the repository root:

```sh
python3 tools/bench/large_gzip.py --oxishark /path/to/oxishark \
  --tshark tshark --sizes 1 5 --out /path/to/scratch/large-gzip
```

The 64-frame repeated, 652-frame repeated (exercise clipped event display),
and 652-frame regular controls compare raw PCAP and gzip output for both
tools, with and without the selected TCP stream field. The regular fixtures use consecutive sequence values instead of
repeating the same sequences: they remain one-direction synthetic data,
not real conversations or diverse application traffic. The stress files
reproduce the deterministic low-entropy fixture from the issue's first
measurement: seed 97601, 128 repeated Ethernet/IPv4 packet templates, 64
UDP tuples and 64 TCP tuples, deliberately repeated TCP sequence values.
For the approximate 1 and 5 **decimal GB decoded** cases, every decoded
byte is hashed and checked against the known fixture's SHA256 before
measuring. Gzip uses compression level 1 and a fixed timestamp. Archive
sizes may depend on the zlib version; decoded bytes and their hash must not.
Expected frame counts: 653,594 and 3,267,972. These files are highly
compressible and repeated-segment stress cases, **not typical real
traffic**. Do not generalize their speed or memory to other input mixes.

For a regular 1 GB local run, select `--sizes weekly`. Its decoded hash is
`7cfb8c3175518f12eeb92914fa6e44bb95249b3fb20de5b6cbb1a63137f8def5`.
It has the same 653,594-frame count as the repeated 1 GB fixture.

Every comparison requests the same field projection and default preferences:
`frame.number`, `frame.len`, `ip.proto`, then separately adds `tcp.stream`.
TShark defaults may perform additional internal analysis; no identical
internal workload is asserted. Set the OxiShark compatibility profile
from the actual observed TShark version as the oracle does. Compare **every
row with the independent expected values** including the legitimate positive
count of blank UDP stream cells, and require byte-identical output between
tools. An exit failure, timeout, stderr, missing/malformed or unexpected
row/cell, or missing RSS metric fails visibly (do not read an incomplete
comparison as a pass). Separately run OxiShark summary on each gzip input;
check exact capture frame/byte totals, both TCP/UDP omissions and flow
state loss, not as part of the paired timings. For modern builds all four
lost-state counters (TCP conversations, pending pings, pending DNS and UDP
conversations) are required; any additional emitted counters are also
retained and checked. The weekly job explicitly requires the modern object.
Only the exact v0.1.0 release banner permits the legacy TCP-only summary:
independent ping/DNS/UDP loss counters are marked unavailable, not zero.
The summary `truncated` flag can reflect clipping of the bounded event
list: its count of total/displayed/clipped events is checked and reported.
Display-only clipping is accepted when input totals match and reported
omissions/loss are zero; missing input, omitted TCP or UDP data, nonzero
reported state loss or inconsistent flags/counts fail. The reader exit and
stderr and independent row comparison remain separately required.
All output remains local except the small incremental JSON metric report;
the runner uploads only that report (90-day retention), never raw captures,
TSV, or packet bytes.

Report distinction: unique registered field names are counted from the two
actual binaries' `-G fields`, grouped by the *reference* protocol owner;
intersection is **declared support**, not observed correctness. Names with
ambiguous protocol ownership are excluded and reported separately. The
per-protocol registry counts include registered, declared supported,
unsupported, selected and supported-but-not-selected. Per-measurement
counts are separate: selected/populated fields, expected/actual rows,
matched/compared populated cells, truly blank cells, mismatches and hashes.
A zero-difference projection is not global compatibility. See also
[protocol coverage](../../docs/protocol-coverage.md).

One sequential run per query; no tight regression threshold is imposed on
shared-runner wall time. Shared-runner load/cache, default internal
analysis, and repeated segments limit interpretation. Record measured exact
versions, resolved executable paths and SHA-256 hashes, decoded and archive
size/hash, generation and verification time separately, wall time and GNU
time peak RSS. The tool paths are selected once before any version or field
query; the file identity (including the selected symlink and its target)
is checked around hashing and again after the last measurement. A changed
or unavailable executable leaves the report incomplete, even if every
output row is byte-identical. The incremental report retains raw timings
and per-query output checks for diagnostics, but only a complete report
with verified executable and capture input identities publishes decoded
throughput. Each actual input file is checked against its generated hash
and size before its first paired query: raw PCAP against the known decoded
identity and gzip against its encoded identity. After the final summary
consumer, the raw and gzip identities for that fixture are checked again,
including the selected file entry and target metadata. This prevents
publishing a run against a changed capture even when its selected rows
are unchanged. Identity checks are outside the timed queries and their elapsed time is
recorded separately; a complete report requires every fixture's `input_identity_status` to be `verified`.
These checks detect ordinary file drift, not hostile swap-and-restore
races or changes to dynamically loaded dependencies. Each process is bounded to
6 GiB virtual address space, 512 MiB per output file and 30 minutes by
default (5 minutes in the weekly run, 90 seconds for each smoke operation);
a killed process may lack an RSS value, explicitly null and never treated
as success. Override the safe bounds locally using `--help`.
The separately validated summary JSON has a 32 MiB reading budget.

The next tranche is independent, **licensed** mixed/real captures and
additional traffic patterns, sizes, repetitions and platforms. That is
not covered by this synthetic checkpoint. Do not put PCAPs or unredacted
private outputs in GitHub artifacts, caches, or issues.
