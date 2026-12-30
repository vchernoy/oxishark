# How we test

oxishark is a behaviour-compatible alternative to tshark, so the test is simple to state: run both
programs on the same capture, ask for the same fields, and count how many values differ. This page
explains exactly how that is done, how to reproduce every result on your own machine, and how to run
the same check on a capture of your own that we have never seen.

Everything here follows the clean-room rule: the only reference is the output of the `tshark` binary
and public documentation, never Wireshark source code.

Contents: [Check your own capture](#check-your-own-capture) |
[The open corpus](#the-open-corpus-checked-against-tshark-in-ci) |
[Reproduce the CI comparison](#reproduce-the-ci-comparison-locally) |
[tshark versions](#tshark-versions-and-compatibility-profiles) |
[oxiwatch and Zeek](#oxiwatch-against-zeek) |
[Held-out comparison](#public-held-out-comparison-generated-captures) |
[Blind checks](#blind-checks-on-random-public-captures) |
[Private holdout (planned)](#private-holdout-planned-not-live) |
[Speed and memory](#speed-and-memory)

## Check your own capture

```
cargo build --release
tools/compare.sh your.pcap
```

![The capture goes to tshark and to oxishark with the same field list; the two outputs are joined on frame.number and compared cell by cell; equal cells give the match percentage, the first 10 different ones are printed](images/oracle-check.svg)

`tools/compare.sh` is a shell wrapper over `tools/compare_capture.py` (Python 3 standard library only).
It needs `tshark` on `PATH` and a built oxishark (`target/release/oxishark` by default, or
`--oxishark PATH`, or the `OXISHARK` environment variable). It runs both programs on your file, with the
same `-T fields` list, twice:

- `sessions-on`: 38 fields, with `-o tcp.desegment_tcp_streams:TRUE -o tcp.analyze_sequence_numbers:TRUE
  -o tcp.relative_sequence_numbers:TRUE -o ip.defragment:FALSE` (TCP sessions, sequence analysis and
  reassembly);
- `sessions-off`: the 29 base fields, with the same options set to `FALSE`.

For each mode it prints the match percentage per field, the overall percentage, and the first N
differing cells (field name, frame number, both values; `--rows N`, default 10).

**It uploads nothing.** The script makes no network calls. It reads the capture from your disk, pipes it
to the two programs on your machine, writes their output to a temporary file that is deleted at the end,
and prints to your terminal. You can check this: `tools/compare_capture.py` imports no network module.

**Reporting a problem: use `--summary-only`.**

```
tools/compare.sh your.pcap --summary-only
```

This prints only aggregate numbers: the tool versions, per-field cell counts and percentages, the overall
percentage, the number of frames and of exactly equal rows. It prints no file name, no frame number and
no field value, so it can be pasted into a bug report without revealing anything about your data. (This is
checked by `tools/test_compare_capture.py`, which runs as part of `make oracle`.) The default output shows real values from your
capture; do not paste it anywhere you would not paste the capture itself.

If the summary shows a field below 100%, open an issue with the summary. A maintainer will ask for more
only if needed (for example a reduced or synthetic capture that shows the same class of difference);
you never have to share the capture.

Exit code: 0 every populated cell matches, 1 some differ, 2 a program failed or was not found.

### How the match percentage is computed

- Rows are joined on `frame.number`. A frame present in only one output counts every populated cell as a
  mismatch and is reported as "missing".
- A **cell** is one field of one frame. A cell counts if it is populated (non-empty) on at least one
  side; cells empty on both sides are ignored, so the figure is not diluted by fields that do not apply.
- A cell matches if the two strings are equal. Text is compared as is (case, spaces, escapes). The two
  exceptions, identical to the oracle's comparator: hexadecimal numbers such as `0x0010` and `0x10` are
  compared as numbers, and `frame.time_epoch` may differ by less than 1e-6.
- Match percentages are rounded down, so anything below 100% never shows as `100.00%`.
- "Exact rows" is a stricter second figure: the share of frames whose whole output line is byte-identical.
- Multiple occurrences of a field are joined with `|` on both sides (`-E occurrence=a -E aggregator=|`).

## The open corpus, checked against tshark in CI

`corpus/` holds the open test captures (see [corpus/README.md](../corpus/README.md)): synthetic captures
from `tools/corpus/gen_synthetic.py` and other generators (all deterministic), a few captures of real
Linux loopback traffic (HTTP, DNS) from `tools/corpus/capture_loopback.py`, and seeded random captures
that are regenerated rather than committed (`make corpus`). There are no third-party captures in the
repository.

Every CI run (check `tshark comparison`, `make oracle` in three parts) installs tshark and compares oxishark with it
on every capture in the corpus, field by field. The comparison tool is `tools/oracle/`:

- `tools/oracle/fields.py` lists the compared fields, grouped by protocol (frame, Ethernet, SLL, null,
  PPP, radiotap, 802.11, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP including `tcp.analysis.*` and reassembly
  fields, UDP, DNS, HTTP, AH, ESP, NTP). Only fields that oxishark declares as supported are listed.
- `tools/oracle/tshark_table.py` runs `tshark -r - -T fields -e ... ` for the whole list (the capture goes
  in through stdin because of the Ubuntu AppArmor profile of tshark), and `oxishark table` produces the
  same table.
- `tools/oracle/compare.py` counts, per protocol and per field, the cells where at least one side is
  non-empty and the share that is equal (the rule described above). `tools/oracle/run_all.py compare`
  does this over the corpus and fails if the total is below `--min`; the CI thresholds are 100.
  Thresholds only ratchet up.
- Preference modes (`--mode`): `stage0` (no reassembly, no sequence analysis), `flows` (sequence
  analysis and stream numbers on), `reasm` (analysis and TCP reassembly on, tshark's defaults).
- Other oracle scripts compare byte for byte: command-line flags (`run_all.py flags`), `-z` statistics,
  `-T json`/`ek`/`jsonraw`, `-x` hex dumps, `-w` saved files, preferences, and so on (see the `oracle`
  target of the Makefile).
- Known differences are not hidden: they are listed in `docs/tshark-behaviour.md` and tracked in issues;
  the corresponding corpus runs are "reported" instead of gated.
- `python3 tools/oracle/run_all.py selftest` checks the comparator itself: swapped cells must be caught.

## Reproduce the CI comparison locally

Requirements: a Rust toolchain, `tshark`, Python 3 with `pip install -r tools/requirements.txt`
(scapy for the generators, ruff for the linter).

```
make corpus                       # the regenerable captures (seeded, deterministic)
python3 tools/corpus/gen_random.py corpus/generated 1   # what CI generates before the comparison
python3 tools/corpus/gen_random.py corpus/generated 2
make oracle                       # build, then every comparison of the CI job
python3 tools/ci/oracle.py        # the same comparisons four at a time, as in CI
make ci                           # what CI runs: format, lint, unit tests, docs, deny, oracle
```

With the local tshark 4.2.2 (Ubuntu 24.04 package) the oracle sets `OXISHARK_COMPAT` itself from
`tshark -v`; if you run oxishark by hand against a tshark that is not the newest one, set it yourself:

```
OXISHARK_COMPAT=4.2.2 make oracle
OXISHARK_COMPAT=4.2.2 python3 tools/oracle/run_all.py compare synthetic --mode flows --min 100
```

Single pieces:

```
python3 tools/oracle/run_all.py compare loopback --min 100            # one corpus directory, stage 0
python3 tools/oracle/run_all.py compare synthetic --mode reasm --min 100
python3 tools/oracle/run_all.py flags synthetic --min 100             # same flags, stdout byte for byte
python3 tools/oracle/run_all.py coverage                              # fields that never occur in the corpus (blind spots)
make oracle-metrics                                                   # independent denominators (#76)
```

## tshark versions and compatibility profiles

oxishark imitates a chosen tshark release because tshark's own output changes between releases
(for example 4.6 doubles backslashes in `-T fields` and copies request URIs onto HTTP responses). The
profile is selected by `OXISHARK_COMPAT` (`4.2`, `4.4.19`, `4.6.4`, `4.6.10`, or a full version such as
`4.2.2`); the oracle sets it from the full version string of the tshark it compares with, so the same
threshold applies to every release.

- CI installs tshark from the runner image's apt repository (Ubuntu 24.04 ships 4.2.2); the job prints
  the version in its log (`tshark --version | head -1`).
- Local development in this repository uses tshark 4.2.2.
- Other versions: `python3 -I tools/oracle/fetch_tshark.py [version ...]` downloads tshark 4.0.17, 4.2.6,
  4.4.19 and 4.6.10 into `target/tshark-versions` without installing anything (every package is checked
  against the SHA-256 of the repository index; the binaries are only run with `LD_LIBRARY_PATH`).
  `make oracle-versions` then compares oxishark with every version and writes
  [tshark-versions.md](tshark-versions.md), which also separates "all versions agree and we differ" from
  "the versions disagree among themselves". The `tshark versions (manual)` workflow does the same in CI.
- `make oracle-matrix` writes the [compatibility matrix](compatibility.md): parsing, filters, all fields, JSON and
  reassembly on the same versions, with default preferences too. Unlike `make oracle` it leaves nothing out as a
  known difference. It is a snapshot for a release (same workflow), not a gate.
  It runs `make matrix-corpus` first, which also works alone from a clean checkout with the Python
  dependencies installed. The existing first-party generators use seeds 1 and 2, with explicit
  loss-free and edge reassembly profiles, plus the hand-shaped TCP cases. The recipe selects 40
  generated captures and the tracked loopback, synthetic and TLS reassembly captures; stale extra
  capture files in generated matrix directories are rejected. Expected outputs are regenerated. CI compares
  the names of the captures it generates with the recipe (`prepare_matrix.py --check`).
  `target/oracle/matrix-corpus.json` records the selected paths, counts, settings, Python/Scapy
  versions and actual SHA-256 hashes; it is included in the manual workflow artifact.
  The matrix checks the selected paths and hashes against this manifest before and after measuring,
  rejects additional filter inputs outside that set, and writes no new report if the inputs drift.
  The JSON and page identify both the canonical path/hash map (SHA-256 of compact, key-sorted JSON)
  and the exact manifest bytes. Use
  `--corpus-manifest target/oracle/matrix-corpus.json` for direct matrix runs with prepared inputs;
  legacy JSON remains renderable, but combining runs requires matching input identities.
  Compare the hashes rather than assuming byte identity across environments or with the historical snapshot.
- To check your own capture against another version, point the script at the binary:
  `LD_LIBRARY_PATH=<libdir> tools/compare.sh your.pcap --tshark <path-to-tshark>`
  (`fetch_tshark.py` prints the path and libdir).

## oxiwatch against Zeek

`oxiwatch` (Zeek-style logs) is checked the same way against Zeek 9.0.2: the `Zeek comparison`
workflow (`.github/workflows/zeek.yml`) runs the official Zeek image on every capture in the
repository and fails when agreement on a capture drops below its threshold; the thresholds only go
up (`tools/zeek/thresholds.json`). Details and the local command: [oxiwatch.md](oxiwatch.md#comparison-in-ci).

## Public held-out comparison (generated captures)

The corpus is public, so agents tune against it. To see whether a change generalises, the `Held-out
comparison` workflow (`.github/workflows/heldout.yml`, weekly and on manual dispatch) generates fresh
captures from a new random seed each run: UDP with gaps and reordering, IPv6, nested IP, GRE, snapshot
cuts, and a new DNS exchange recorded on an isolated loopback interface. It compares oxishark with
tshark on them and files an issue for each new disagreement, with the capture attached as an artifact
(kept 90 days) and a one-command replay. Details: [tools/oracle/README.md](../tools/oracle/README.md).
Local run: `python3 tools/oracle/heldout.py` (needs scapy and tshark; `--seed 0` for a repeatable run).

## Blind checks on random public captures

Besides the generators, we occasionally run the same field comparison on public captures nobody tuned
for, for example the MAWI backbone trace pinned by SHA-256 in `tools/bench/mawi.py` (the #80 tunnel
decoding check: 283,760 rows compared on a 20 MB prefix, see [benchmarks.md](benchmarks.md)) and the public tcpreplay
sample captures. These are manual runs with `tools/compare.sh` or the oracle, not part of CI (the captures are
large and third-party, so they are never committed). Any disagreement is reduced to a synthetic
reproduction, added to the corpus, and filed as an issue.

## Private holdout (planned, not live)

**Status: planned. It is not running until the repository owner sets it up** (the steps are in
[private-holdout.md](private-holdout.md)). Until the secret and variable exist, the workflow
`private-holdout.yml` ends with a neutral message and no number is published.

The idea: a private set of real captures that the agents who write the code can never see. A weekly
workflow compares oxishark with tshark on it and publishes **only aggregate percentages**: the share of
frames that match exactly, the share of populated fields that match, and one line per protocol seen in
enough captures. It never prints file names, paths, frame numbers, field values, per-capture numbers or
program error output, and it uploads no artifacts or logs (`tools/oracle/test_private_holdout.py` fails
if a name, value or number could leak). A drop there with a flat public score means overfitting to the
public corpus.

## Speed and memory

[benchmarks.md](benchmarks.md) describes the benchmark and how to reproduce it.
