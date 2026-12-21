# Roadmap

The principle for everything below: **every feature is verified the same way**. Take the same file and
the same flags, run `tshark` and `oxishark`, compare the output. A divergence is a bug (or a deliberate difference
recorded in `docs/tshark-behaviour.md`). The agreement threshold in `make oracle` only goes up.

## Done

- **Stage 0.** pcap/pcapng, Ethernet (+802.1Q/QinQ), ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP.
  Field comparison: 100% on the hand-made and loopback-captured files, 99.83% on 3000 random frames.
- **Embedded packets in ICMP/ICMPv6 errors** and fields with several values (`4|12`).
  99.99% on 5400 frames of `corpus/generated` (with 2400 errors carrying an embedded packet).
- **DNS** (UDP/TCP on 53, mDNS, LLMNR): `dns.id/flags/count.*/qry.name/qry.type/a`. 99.98% on 8400 frames of `corpus/generated`.
- **HTTP/1.x** within a single segment (`http.request.method/uri/version`, `http.response.code`, `http.host`,
  `http.content_length`): several messages in a segment, chunked, guessing on any port. 100% on 3000 HTTP segments of
  `corpus/generated` (on 4.2.2 and 4.6.10).

- **TCP conversations** ([#31](../../issues/31)): `tcp.stream` numbering, relative `tcp.seq`/`tcp.ack`/`tcp.nxtseq`
  and the `tcp.analysis.*` fields (retransmission, fast and spurious retransmission, out-of-order, lost segment,
  duplicate ACK, zero window, window update/full, keep-alive, reused ports, RTT, bytes in flight, partial and
  ambiguous ACK on 4.6). 100% on the generated conversation corpus (`flows_seed*.pcap`, an option scan) against tshark
  4.2.2 and 4.6.10 (`compare --mode flows`); `-o tcp.analyze_sequence_numbers` and `-o tcp.relative_sequence_numbers`
  accept TRUE and FALSE; display filters on the new fields. The table is bounded (100,000 conversations, 2,000,000
  unacknowledged segments), see `docs/benchmarks.md`.
- **TCP reassembly of HTTP** ([#31](../../issues/31)): `tcp.reassembled.length`, `tcp.segment.count`, `tcp.segment`,
  `tcp.segments` and `http.*` on the frame that completes a message (Content-Length, chunked, to the FIN, HEAD,
  heuristic binding), `-o tcp.desegment_tcp_streams` TRUE/FALSE. 100% on the generated conversations of `corpus/reasm`
  (tshark 4.2.2 and 4.6.10), 99.97% on `corpus/reasm_edge` (pipelining, loss, reordering: [#86](../../issues/86),
  [#87](../../issues/87), [#88](../../issues/88)); held bytes bounded (64 MiB), see `docs/benchmarks.md`. Not done:
  `tcp.reassembled_in` ([#89](../../issues/89)), port 443 ([#90](../../issues/90)).

- **Flag steps 1-3 and part of step 4.** `oxishark -r file|- -T fields -e field... -E header|separator|occurrence|aggregator|quote|bom -c N -n -q`
  produce the same stdout as `tshark 4.2.2`, byte for byte: 100% on `synthetic` and `loopback`, 99.95% of rows on
  `generated` (the remainder is individual misparsed cells, not flags). Exit codes on garbage
  arguments and corrupt files match tshark (`make oracle`, the `flags` command). Additionally accepted is
  `-o pref:FALSE` for `ip.defragment` and `-o pref:TRUE|FALSE` for the TCP sequence and desegmentation prefs (step 5 so far covers only this part).

## Next: parsing coverage

1. **Stage 1: HTTP/1.1**, reassembly of TCP streams and IP fragments (a comparison mode with tshark's
   reassembly enabled). The conversation table and TCP reassembly of HTTP exist now (#31); the stream table (`-z conv,tcp`) is #27.
2. TLS handshake without decryption (version, SNI, ciphers, certificate fields).

## tshark-compatible flags and output formats

For now the only command is `oxishark table <file>` (an internal TSV for the oracle). The goal: a CLI that
accepts the same flags as `tshark` and produces the same output. We add them one at a time, from simple
to complex. For every step the check is a comparison with `tshark` on the whole corpus with the same flags.

| Step | Flags | How we compare | What is known about tshark |
|---|---|---|---|
| 1 (done) | `-r file` | reading pcap/pcapng, exit codes and error messages on corrupt files | tshark prints a warning about root to stderr |
| 2 (done) | `-T fields -e field ...` | byte-for-byte comparison of stdout | the simplest format: values as strings, an empty cell for absent fields |
| 3 (done) | `-E header=y`, `separator=`, `occurrence=f\|l\|a`, `aggregator=`, `quote=` | same, across the option matrix | we already use `header=y`, `occurrence=a`, `aggregator=\|`; check the rest |
| 4 (done) | `-c N`, `-n`, `-q` | same | `-n` disables name resolution, and we have none |
| 5 | `-o key:value` (first `tcp.desegment_tcp_streams`, `ip.defragment`, `tcp.relative_sequence_numbers`) | same, with each value | the oracle currently calls tshark with a set of such options; we must do the same |
| 6 (reference and optimized evaluator done) | `-Y expr` (display filter), `--reference` | the set of frame numbers that pass (`tools/oracle/filters.py`) | own engine, crate `oxishark-filter` ([#35](../../issues/35)): the reference evaluator first, then the optimized one (closures, benchmarked against an `enum`, `docs/benchmarks.md`); lazy dissection done (`docs/benchmarks.md`), adaptive ordering measured and not needed |
| 7 | `-T json` | comparison after normalization (see below) | values as strings; **duplicate keys** (`ip.addr`, `tcp.port`); keys with free text (`"Queries"`, `"GET / HTTP/1.1\r\n"`) |
| 8 | `-T ek` (and `-T jsonraw`) | same | fields renamed (`dns_dns_qry_name`), real boolean values, an extra `text` field |
| 9 | default output (a summary line per frame) | text comparison | the Info column is built per protocol, which is separate work for every protocol |
| 10 | `-V` (verbose tree), `-x` (hex dump) | text comparison | the heaviest step: a tree with human-readable labels |
| 11 (in progress) | `-z` (statistics): `conv,eth\|ip\|ipv6\|tcp\|udp` and `endpoints,*` and `io,stat` (frames and bytes) done ([#27](../../issues/27)); `io,phs` done except the mismatches filed under [#199](../../issues/199); `follow,tcp` next | text comparison (`tools/oracle/stats.py`) | after the stream table |

**Normalization for JSON/EK.** Read with a hook that preserves duplicate keys (the standard parser
silently drops all but the last); bring numeric strings to one form; skip keys with free
text and compare nested fields named like `protocol.field`.

**Verification rules.**
- We compare only what is declared supported: the field list in `tools/oracle/fields.py`
  grows along with the implementation. A format with no implemented fields counts as "uncovered", not "wrong".
- Each step adds a line to `make oracle` with a threshold and a test on garbage arguments (the CLI must
  not panic).
- The tshark version is pinned (currently 4.2.2, as in Ubuntu 24.04). When the version changes, revisit
  `docs/tshark-behaviour.md`.

## Later

- `cargo-fuzz` for the dissectors and file readers.
- An MCP server for agents (open a file, summary, list of streams, search by filter, show a packet).
- A WASM build: parsing in the browser, the file never leaves the computer.
- Live capture (a separate crate; needs the `CAP_NET_RAW` capability).

## Work plan (GitHub issues)

The order and completion criteria are in the issues; #6 and #7 run in parallel, each in its own branch and PR.

| # | Track | Order |
|---|---|---|
| [#6](../../issues/6) | tshark-compatible output flags | parallel with #7 |
| [#7](../../issues/7) | ICMP embedded packets → DNS → HTTP → TCP reassembly | parallel with #6 |
| [#31](../../issues/31) | TCP conversations: stream numbers, relative numbers, sequence analysis, then reassembly | before #27 |
| [#8](../../issues/8) | Speed benchmark against tshark | after #6 |
| [#9](../../issues/9) | Memory profiling against tshark | after #8 |
| [#10](../../issues/10) | Fuzzing (cargo-fuzz) | independent |
| [#11](../../issues/11) | Release on crates.io, English README | after #6, #7 |
| [#12](../../issues/12) | Research: parallel parsing by connection | separate, when nobody is changing the code: after #6, #7, #8 |
| [#13](../../issues/13) | Research: plugin system | after the main tracks |
| [#18](../../issues/18) | Research: what beats tshark in the AI era, see [`docs/research/ai-era.md`](docs/research/ai-era.md) | owner's decision |
