# Roadmap

Start with [#961](../../issues/961) for current priorities, linked tasks and acceptance checks.
[Milestones 1–3](../../issues/339) are complete. The release baseline is the
[latest official release](https://github.com/vchernoy/oxishark/releases/latest).
The repository describes `main`. Check the release and hosted build separately before
relying on a feature. The order below reflects dependencies, with no release dates implied.

## Current priorities

A useful first investigation starts with a question, identifies the packets behind the answer
and gives another analyst a way to reproduce it without receiving the original capture.

1. **Make results trustworthy (P1).** Keep malformed and truncated input visible
   across clients ([#726](../../issues/726)). Done: stale logs are distinguishable from
   new output ([#963](../../issues/963)), an alert shows the frames and rules behind it
   ([#964](../../issues/964), [#932](../../issues/932)), and live HTTP transactions are
   written with the reply ([#941](../../issues/941)).
2. **Reproduce one investigation (P2).** Copy the packet view as a command that
   selects the same packets in the terminal ([#969](../../issues/969)). Done: the DNS
   errors exercise with its NXDOMAIN replies 4, 8 and 16 ([#970](../../issues/970)), the
   [OxiWatch](docs/oxiwatch.md) rule profile next to its alerts ([#1028](../../issues/1028)),
   and tested DNS, TLS and JSON guides ([#1045](../../issues/1045)) in the
   [task index](../../issues/974).
3. **Verify privacy and sharing (P2).** Check the [standalone analyzer](docs/wasm.md#verify-local-processing)
   against a published checksum for the same build and test it offline ([#62](../../issues/62)).
   For a report, agree on [metadata redaction](../../issues/989) before shipping browser
   and CLI exports ([#882](../../issues/882), [#983](../../issues/983)). Done: a review of
   sensitive data in the selected packets before saving them ([#1044](../../issues/1044)).
4. **Measure the same workflow (P2).** Compare shipped binaries with matching source
   ([#975](../../issues/975)), exercise large captures ([#976](../../issues/976))
   and repeat the investigation on independent inputs ([#1029](../../issues/1029)).
   The [read-only MCP server](docs/mcp.md) is in the release archives since 0.3.0. Verify its frame citations
   against the CLI ([#984](../../issues/984)) and track distribution in [#782](../../issues/782).

For protocol work, see [parsing coverage](#next-parsing-coverage) and the
[compatibility matrix](docs/compatibility.md). Compare supported TShark behavior on
the same input with the same flags. Record deliberate differences in
[the behavior notes](docs/tshark-behaviour.md). The agreement threshold in
`make oracle` only goes up. Test browser workflows against known frames, including
offline use and incomplete input.

## Done

- **Stage 0.** pcap/pcapng, Ethernet (+802.1Q/QinQ), ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP.
  Field comparison: 100% on the hand-made, loopback-captured and random files (tshark 4.2.2).
- **Embedded packets in ICMP/ICMPv6 errors** and fields with several values (`4|12`).
  100% on `corpus/generated` (which includes the errors carrying an embedded packet).
- **DNS** (UDP/TCP on 53, mDNS, LLMNR): `dns.id/flags/count.*/qry.name/qry.type/a`. 100% on `corpus/generated`. DNS over TCP, including a message split over several segments.
  Since release 0.0.3: record contents including DNSSEC and SVCB/HTTPS ([#674](../../issues/674)), EDNS
  options ([#675](../../issues/675)) and request/response matching ([#677](../../issues/677)).
- **HTTP/1.x** within a single segment (`http.request`, `http.response`, `http.request.method/uri/version`, `http.response.code`, `http.host`,
  `http.content_length`, and `http.user_agent/content_type/server/referer/cookie/set_cookie/location`): several messages in a segment, chunked, guessing on any port. 100% on the HTTP segments of
  `corpus/generated` (on 4.2.2 and 4.6.10).
- **Protocol detection** ([#32](../../issues/32)): which application protocol takes a TCP or UDP payload (port ownership,
  heuristics, bound conversations), including HART-IP on 5094, AllJoyn on 9955 and the payload-dependent ports 500 and 199.

- **TCP conversations** ([#31](../../issues/31)): `tcp.stream` numbering, relative `tcp.seq`/`tcp.ack`/`tcp.nxtseq`,
  the scaled `tcp.window_size`, `tcp.time_relative`/`tcp.time_delta` and the `tcp.analysis.*` fields (retransmission, fast and spurious retransmission, out-of-order, lost segment,
  duplicate ACK, zero window, window update/full, keep-alive, reused ports, RTT, bytes in flight, partial and
  ambiguous ACK on 4.6). 100% on the generated conversation corpus (`flows_seed*.pcap`, an option scan) against tshark
  4.2.2 and 4.6.10 (`compare --mode flows`); `-o tcp.analyze_sequence_numbers` and `-o tcp.relative_sequence_numbers`
  accept TRUE and FALSE; display filters on the new fields. The table is bounded (100,000 conversations, 2,000,000
  unacknowledged segments), see `docs/benchmarks.md`.
- **TCP reassembly of HTTP** ([#31](../../issues/31)): `tcp.reassembled.length`, `tcp.segment.count`, `tcp.segment`,
  `tcp.segments` and `http.*` on the frame that completes a message (Content-Length, chunked, to the FIN, HEAD,
  heuristic binding), `-o tcp.desegment_tcp_streams` TRUE/FALSE. 100% on the generated conversations of `corpus/reasm`
  (tshark 4.2.2 and 4.6.10) and on `corpus/reasm_edge` (4.2.2 and 4.6.4; pipelining, loss, reordering: [#86](../../issues/86),
  [#87](../../issues/87), [#88](../../issues/88)); held bytes bounded (64 MiB), see `docs/benchmarks.md`. Not done:
  `tcp.reassembled_in` other than with `-2` and without `-R` ([#89](../../issues/89)), port 443 ([#90](../../issues/90)).

- **Flag steps 1-4 and part of steps 5-11.** `oxishark -r file|- -T fields -e field... -E header|separator|occurrence|aggregator|quote|bom -c N -n -q`
  produce the same stdout as `tshark 4.2.2`, byte for byte: 100% on `synthetic`, `loopback` and `generated`. Exit codes on garbage
  arguments and corrupt files match tshark (`make oracle`, the `flags` command). Additionally accepted is
  `-o pref:FALSE` for `ip.defragment` and `-o pref:TRUE|FALSE` for the TCP sequence and desegmentation prefs (step 5 so far covers only this part).
  Also done, each with its own oracle comparison: `-Y` display filters and the browser page that uses the same engine, `-T json` and
  `-T ek` for selected `-e` fields, `-T jsonraw -j frame` (a subset), `-x` hex dumps with `-t`, `-u` and `-S`, `-w` with `-F pcapng|pcap|nsecpcap|snoop`,
  `-G` reports, `-d` Decode As for DNS and NTP, offline `-N n -H`, `-l`/`-Q`, `-z conv,*`, `endpoints,*`, `io,stat`, `plen,tree`, `ptype,tree` and `ip_hosts,tree`.

- **IPv4 defragmentation** ([#624](../../issues/624)): `ip.fragment*`, `ip.reassembled.length` and the upper layers on the completing frame.
- **TLS handshake without decryption** ([#566](../../issues/566), [#567](../../issues/567)): records, every handshake message with its extensions,
  X.509 certificates, stapled OCSP responses, alerts, JA3 and JA4, with reassembly of split records.
- **DHCPv4 options, ICMP and ICMPv6 messages** ([#554](../../issues/554), [#626](../../issues/626), [#627](../../issues/627)). How many of tshark's
  fields each protocol has: [`docs/protocol-coverage.md`](docs/protocol-coverage.md).
- **Releases** ([#562](../../issues/562)): binaries for Linux, macOS and Windows (x64 and ARM64), install scripts, Homebrew, crates.io.

## Next: parsing coverage

1. **Stage 1: HTTP/1.1**, the rest of reassembly (`tcp.reassembled_in` without `-2`, #89, and port 443, #90). The conversation table, TCP reassembly of HTTP and `-z conv,tcp` exist now (#31, #27).
2. DTLS ([#902](../../issues/902)), cleartext HTTP/2 ([#985](../../issues/985)) and observable QUIC headers ([#986](../../issues/986)) can progress independently. Track the separate key log work in [#49](../../issues/49).

## tshark-compatible flags and output formats

`oxishark table <file>` is an internal TSV for the oracle. The goal: a CLI that
accepts the same flags as `tshark` and produces the same output; it already does for the flags marked done or in progress below. We add them one at a time, from simple
to complex. For every step the check is a comparison with `tshark` on the whole corpus with the same flags.

| Step | Flags | How we compare | What is known about tshark |
|---|---|---|---|
| 1 (done) | `-r file` | reading pcap/pcapng, exit codes and error messages on corrupt files | tshark prints a warning about root to stderr |
| 2 (done) | `-T fields -e field ...` | byte-for-byte comparison of stdout | the simplest format: values as strings, an empty cell for absent fields |
| 3 (done) | `-E header=y`, `separator=`, `occurrence=f\|l\|a`, `aggregator=`, `quote=` | same, across the option matrix | we already use `header=y`, `occurrence=a`, `aggregator=\|`; check the rest |
| 4 (done) | `-c N`, `-n`, `-q` | same | `-n` disables name resolution |
| 5 (partly done) | `-o key:value` (first `tcp.desegment_tcp_streams`, `ip.defragment`, `tcp.relative_sequence_numbers`) | same, with each value | the oracle currently calls tshark with a set of such options; we must do the same |
| 6 (reference and optimized evaluator done) | `-Y expr` (display filter), `--reference` | the set of frame numbers that pass (`tools/oracle/filters.py`) | own engine, crate `oxishark-filter` ([#35](../../issues/35)): the reference evaluator first, then the optimized one (closures, benchmarked against an `enum`, `docs/benchmarks.md`); lazy dissection done (`docs/benchmarks.md`), adaptive ordering measured and not needed |
| 7 (selected fields done; full trees open, [#77](../../issues/77)) | `-T json` | comparison after normalization (see below) | values as strings; **duplicate keys** (`ip.addr`, `tcp.port`); keys with free text (`"Queries"`, `"GET / HTTP/1.1\r\n"`) |
| 8 (selected fields and a `jsonraw` subset done, [#77](../../issues/77)) | `-T ek` (and `-T jsonraw`) | same | fields renamed (`dns_dns_qry_name`), real boolean values, an extra `text` field |
| 9 (done, with marked lines) | default output (a summary line per frame), also `-T text`, `tabs` and `psml` | text comparison (`tools/oracle/packet_list.py`) | the Info column is built per protocol; a line that tshark may word differently has the mark `[oxishark]` ([#1140](../../issues/1140), [#61](../../issues/61)) |
| 10 (`-x` done, `-V` only with selected PDML fields, [#61](../../issues/61)) | `-V` (verbose tree), `-x` (hex dump) | text comparison | the heaviest step: a tree with human-readable labels |
| 11 (in progress) | `-z` (statistics): `conv,eth\|ip\|ipv6\|tcp\|udp`, `endpoints,*`, `io,stat` (frames, bytes, `COUNT` and numeric aggregates), `plen,tree`, `ptype,tree`, the address trees, `hosts` and `icmp,srt` done ([#27](../../issues/27)); `io,phs` done except the mismatches filed under [#199](../../issues/199); `follow,udp` and `follow,tcp` done; `expert` next | text comparison (`tools/oracle/stats.py`) | after the stream table |

**Normalization for JSON/EK.** Read with a hook that preserves duplicate keys (the standard parser
silently drops all but the last); bring numeric strings to one form; skip keys with free
text and compare nested fields named like `protocol.field`.

**Verification rules.**
- We compare only what is declared supported: the field list in `tools/oracle/fields.py`
  grows along with the implementation. A format with no implemented fields counts as "uncovered", not "wrong".
- Each step adds a line to `make oracle` with a threshold and a test on garbage arguments (the CLI must
  not panic).
- Record the reference version with each comparison. See the [version profiles](docs/tshark-versions.md).

## Later

- A differential fuzzing mode against tshark (the `cargo-fuzz` targets for the dissectors and file readers exist, see `CONTRIBUTING.md`).
- WebAssembly plugins shared by the CLI and the browser ([#613](../../issues/613), design stage).

## Out of scope

A capture engine of its own, editing packets and Lua plugins; the reasons are in the
[README](README.md#out-of-scope).

## Work plan (GitHub issues)

This table records the original implementation sequence. For current work, use [#961](../../issues/961).

| # | Track | Order |
|---|---|---|
| [#6](../../issues/6) | tshark-compatible output flags | parallel with #7 (closed) |
| [#7](../../issues/7) | ICMP embedded packets → DNS → HTTP → TCP reassembly | parallel with #6 |
| [#31](../../issues/31) | TCP conversations: stream numbers, relative numbers, sequence analysis, then reassembly | before #27 |
| [#8](../../issues/8) | Speed benchmark against tshark | after #6 (closed) |
| [#9](../../issues/9) | Memory profiling against tshark | after #8 (closed) |
| [#10](../../issues/10) | Fuzzing (cargo-fuzz) | independent (closed) |
| [#11](../../issues/11) | Release on crates.io, English README | after #6, #7 (closed) |
| [#12](../../issues/12) | Research: parallel parsing by connection | separate, when nobody is changing the code: after #6, #7, #8 (closed) |
| [#13](../../issues/13) | Research: plugin system | after the main tracks (closed) |
| [#18](../../issues/18) | Research: what beats tshark in the AI era, see [`docs/internal/ai-era.md`](docs/internal/ai-era.md) | owner's decision (closed) |
