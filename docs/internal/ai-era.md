# Research: what is fundamentally better than tshark/Wireshark in the AI era

Status: research (issue [#18](https://github.com/vchernoy/oxishark/issues/18)), not implemented. Related to [#6](https://github.com/vchernoy/oxishark/issues/6) (output formats),
[#8](https://github.com/vchernoy/oxishark/issues/8) (benchmarks), [#13](https://github.com/vchernoy/oxishark/issues/13) (plugins), [#23](https://github.com/vchernoy/oxishark/issues/23) (browser, Wasm).
Date: 2026-12-20. Data about external projects comes from web search; the code of other people's repositories was not downloaded or run,
so the state and quality of those projects was not verified.

Update of 2026-12-23, where this page is out of date: a server with its own dissectors in Rust,
[Fireshark](https://lobehub.com/mcp/hendrikreh-fireshark), exists now according to the survey in
[#782](https://github.com/vchernoy/oxishark/issues/782) (its code was not checked), and the core is no longer free of dependencies (`memchr`, and optional
decompression crates).

## 1. Summary

tshark answers the question "show me the packets". An agent, like a human analyst, asks something different: "what happened in this
session and why". A packet dump is bad for a model: it is too large, redundant, and the format is not stable. What is fundamentally
new lies in three layers above dissection:

1. **The meaning layer**: summaries (connections, timeline, anomalies) instead of a stream of packets. A size reduction of 1-3 orders of magnitude.
2. **The contract layer**: a stable JSON schema and MCP tools with bounded responses, instead of invoking `tshark` with a string.
3. **The trust layer**: the correctness of the dissectors is determined by the oracle (this already exists), and the safety of untrusted files comes from
   safe Rust plus, where needed, the Wasm sandbox. This is what Wireshark does not have by construction (C, ~3000 dissectors
   with a history of memory errors and infinite loops).

Simply "faster and leaner on memory" (#8, #9) remains a good but not a distinguishing goal: for Wireshark and Zeek
speed is sufficient, and a 2-5x gain does not change the way of working.

## 2. What is on the market (checked by search, code not run)

| Project | What it is | Note |
|---|---|---|
| bx33661/Wireshark-MCP (PyPI `wireshark-mcp`) | an MCP server, a wrapper over tshark and the Wireshark utilities, MIT | the most visible; depends on an installed tshark |
| Kx96xx/tshark-mcp (PyPI `tshark-mcp-server`) | a read-only MCP, 63 tools by its description, 34 by default | same: it invokes tshark |
| kylecui/NetForensicMCP, inovacc/sharkline (Go), khuynh22/mcp-wireshark, 0xkoda/WireMCP | more wrappers over tshark, WireMCP is about live capture | all require tshark; maturity unknown |
| zeek-mcp (npm) | an MCP over Zeek logs, according to the README | works with ready-made logs, not with pcap |
| Zeek | turns pcap into logs (`conn.log` and others), JSON is enabled with `LogAscii::use_json=T` | this is already a "summary"; no oracle, no contract for agents |
| Arkime | indexes sessions from full capture, web interface | a service, not a library |
| Suricata (EVE JSON) | an IDS, writes events and protocol metadata as JSON | signatures, not "per-field" dissection |
| Malcolm (CISA/INL) | a bundle of Zeek + Suricata + Arkime + OpenSearch, Community ID to link the datasets | no AI layer visible in the sources found |
| Wireshark 4.6.x | releases in 2026; no MCP/LLM features found in the release notes | a wave of AI-assisted vulnerability reports is mentioned |

Conclusions on the landscape.
- The "MCP over pcap" niche is already taken, but **only by wrappers over tshark**. They inherit its drawbacks: `-T json`
  output is huge (see below), the schema depends on the tshark version, every question launches a process and rereads the file, and untrusted files are
  dissected by C code.
- Zeek and Suricata already have the notion of a "connection summary" (conn.log, flow), but they are not responsible for the correctness of
  fields and do not do "meaning first, details later" for a model.
- The free niche: **a single binary with no dependencies, a stable schema, summaries by default, oracle-verified fields,
  and safe dissection**. This is where oxishark has an advantage.
- Pressure on Wireshark: the 2025-2026 advisories are mostly crashes and infinite loops in individual dissectors on
  malformed input (MEGACO, MONGO, Kafka, SSH, TLS, SDP, HTTP3 and others), some of them reachable by opening a
  capture file. Now that AI bug hunting has become cheaper, the flow of such reports will grow.

Sources: the PyPI/GitHub pages of the projects (`wireshark-mcp`, `tshark-mcp`, NetForensicMCP, sharkline, WireMCP), the Zeek documentation
on JSON logs and conn.log, the Malcolm README, [Wireshark security advisories](https://www.wireshark.org/security/index),
the Wireshark 4.6 release notes.

## 3. What is wrong with tshark for an agent today (measured)

The file `corpus/loopback/http_keepalive.pcap`: 24 frames, 2580 bytes, two keep-alive HTTP sessions.

| Representation | Size | Approx. tokens* |
|---|---|---|
| the original pcap | 2,580 bytes | not usable (binary) |
| `tshark -T json` | 144,880 bytes, 8,452 words | on the order of 35-40 thousand |
| `oxishark -T fields` (11 fields, TSV) | 1,661 words | on the order of 4-5 thousand |
| a connection summary (mock-up below) | 10-15 lines | on the order of 300-500 |

\* an estimate at 3-4 characters per token, not a measurement.

A 2.5 KB file produces 145 KB in `-T json` (growth of ~56 times). A real 100 MB capture in this form would not fit in the context
under any circumstances. So what is needed is not a "smaller dump" but a different type of response.

## 4. Directions

General effort estimates: S = days, M = 1-3 weeks, L = a month or more. These are guidelines for a single developer.

### 4.1. An MCP server / API for agents with a stable JSON schema

**What the agent gets.** A small set of tools with typed arguments and bounded responses:

- `open(path) -> capture_id` (metadata: format, link type, number of frames, time interval, warnings about corruption);
- `summary(capture_id, level)`: see 4.2;
- `flows(capture_id, filter, sort, limit)`: a table of connections;
- `packets(capture_id, flow|filter, fields, offset, limit)`: pages of packets with an explicit list of fields;
- `packet(capture_id, n)`: one frame, the field tree;
- `find(capture_id, filter)`: frame numbers by display filter (in the spirit of `-Y`);
- `explain_field(name)`: a field description, type, RFC source (helps the model not to make things up).

Every response contains `truncated: true/false`, `next_cursor` and `schema_version`.

**How it beats tshark.**
- Contract: the schema is versioned and checked by tests (in tshark the JSON format depends on the version and contains duplicate keys
  like `ip.addr`, see ROADMAP, step 7: a standard parser loses them).
- Bounded response size and cursors: the model decides for itself whether to go deeper.
- The file is opened once, and repeated questions do not reread it (tshark wrappers launch a process per question).
- Errors are structured (code, frame, offset), not a string from stderr.
- Safety of agent use: read-only, no shell invocation or arbitrary arguments (with wrappers over
  tshark the arguments have to be filtered, otherwise flag injection is possible).

**Who else.** Wrappers over tshark (see section 2). No native MCP on its own dissector was found on 2026-12-20; there is one now (see the update at the top).

**Effort and risks.** M for a minimal server (stdio, JSON-RPC, 5-7 tools). The main risk: the policy of
zero dependencies. The MCP protocol is JSON-RPC over stdio, and it can be implemented by hand in ~500 lines without crates,
but it needs its own JSON writer/reader (the project already has output; a parser is needed only for requests). The second risk:
MCP protocol drift (the specification is young), so the core must be a library with a clean API and MCP a thin layer.
The third: a schema once published becomes an obligation; an explicit `schema_version` and an "only
add fields" policy are needed.

**Example (real output of the current build).** What an agent could receive as a "page of packets" already today
(`corpus/loopback/http_keepalive.pcap`, the first 6 frames, fields chosen explicitly):

```
$ oxishark -r corpus/loopback/http_keepalive.pcap -T fields -e frame.number -e frame.time_epoch \
    -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.len -e http.request.method -e http.request.uri \
    -e http.response.code -E header=y
frame.number  frame.time_epoch      tcp.srcport tcp.dstport tcp.flags tcp.len method uri         code
1             1797734081.754334000  49664       8765        0x0002    0
2             1797734081.754353000  8765        49664       0x0012    0
3             1797734081.754369000  49664       8765        0x0010    0
4             1797734081.754458000  49664       8765        0x0018    86      GET    /small.txt
5             1797734081.754464000  8765        49664       0x0010    0
6             1797734081.755189000  8765        49664       0x0018    186
```

(The output is real, the columns are aligned by hand for readability.)

**Mock-up (this output does not exist yet).** A response of the `packets` tool:

```json
{"schema_version":"1","capture_id":"c1","total":24,"offset":0,"limit":3,"truncated":true,"next_cursor":"3",
 "fields":["frame.number","frame.time_epoch","tcp.flags","tcp.len"],
 "rows":[[1,1797734081.754334,"0x0002",0],[2,1797734081.754353,"0x0012",0],[3,1797734081.754369,"0x0010",0]]}
```

### 4.2. Summaries instead of a dump: connections, timeline, anomalies

In our view this is the main direction: it changes the type of the response.

**What the agent gets.** Three levels, each fitting in the context:

1. `overview`: the file, the interval, the number of frames and bytes, protocols (percent), top-N hosts and pairs, the number of connections.
2. `flows`: a row per connection (the 5-tuple, start time and duration, bytes and packets in each direction, the TCP
   state: established/reset/unfinished, SNI and host name if visible, HTTP requests and codes, DNS names).
3. `anomalies`: a list of findings with evidence: frame numbers, offsets, confidence.
   Candidates: retransmissions and duplicate ACKs, losses and reordering (by `seq`), zero window, RST instead of FIN,
   SYN without SYN/ACK, a long gap between request and response, DNS with no answer or NXDOMAIN, ICMP errors with an embedded
   packet (already dissected), truncated and corrupted frames (in `corpus/synthetic/malformed.pcap`), IP fragments with no
   end, a TLS ClientHello with no ServerHello or with an alert (once the ROADMAP's TLS exists).

The key idea: **every finding references frames**, and the agent can ask `packets(frames=[41,42,43])` to verify.
The model must not take a summary on faith.

**How it beats tshark.** tshark has `-z conv,tcp`, `-z io,stat`, Expert Info, but that is text for a human, with no
stable schema, and Expert Info lives only in the GUI/`-V`. Here the summary is the main format, not a side statistic.
The response size is set by a budget (`max_tokens`/`max_rows`), with an explicit indication of what was dropped.

**Who else.** Zeek (`conn.log` with the `history` field, `weird.log`, `notice.log`) and Suricata (flow events) give summaries, but
with no tie to frames, no size budget and no verification of fields. Wireshark Expert Info (for a human). No ready-made
AI-oriented option over pcap was found.

**Effort and risks.** M for a connection summary (a stream table is needed: it is in the ROADMAP under "Stage 1" and is needed for
TCP reassembly anyway). L for good anomaly detectors. Risks: (a) false positives (a retransmission
is a heuristic, and Wireshark has complex `tcp.analysis.*` logic; it can be checked against tshark with the oracle, which is a plus); (b) honesty:
a summary hides details, so references to frames are mandatory; (c) TCP states when the capture has losses (the capture may have lost a
packet, which is not a loss on the network).

**Example (real output).** The data for a summary can already be extracted from the current build. From `http_keepalive.pcap`
it is visible that there are two connections (`49664` and `49674` to `8765`), each with `GET /small.txt`, a `200` response, then
FIN from both sides. The times of the first and last frame of connection 1: `1797734081.754334` and `1797734081.755378`, that is,
about 1.04 ms. The request occupies 86 bytes of TCP payload. The response spans 186 and 6 bytes.
The CLI reports the status on the final segment (frames 8 and 20).

**Mock-up, the result of the `flows` tool on the same file**, assembled by hand from the real fields above:

```json
{"schema_version":"1","flows":[
 {"id":1,"proto":"tcp","a":"127.0.0.1:49664","b":"127.0.0.1:8765","start":1797734081.754334,"dur_ms":1.04,
  "pkts":[6,6],"state":"closed_fin","http":[{"frame":4,"method":"GET","uri":"/small.txt","status":200,"resp_frame":8}]},
 {"id":2,"proto":"tcp","a":"127.0.0.1:49674","b":"127.0.0.1:8765","start":1797734081.755499,"dur_ms":0.78,
  "pkts":[6,6],"state":"closed_fin","http":[{"frame":16,"method":"GET","uri":"/small.txt","status":200,"resp_frame":20}]}],
 "anomalies":[],"notes":["24 frames, 0 malformed, no retransmissions detected"]}
```

Each connection has six frames in each direction, grouped by port pair and sender. The proposed `state`,
`dur_ms` and the list of anomalies require code that does not exist yet. On `corpus/synthetic/malformed.pcap` the real output already
shows what the signs of corruption look like (frame 1 is 13 bytes and has no `eth.type`; frames 2-6 have an
IP header, but not all of them have TCP ports), and `anomalies` would be built from these:

```
frame.number  frame.len  eth.type  ip.version  ip.proto  tcp.srcport
1             13
2             20         0x0800    4
3             34         0x0800    4           6
4             40         0x0800    4           6         1
```

### 4.3. AI-written dissectors, verified by the oracle

**What the project gets.** A way to scale: an agent is given the task "bring the divergences for protocol X down to
zero" with a numeric criterion from `make oracle`. The agent writes a dissector, and the oracle gives feedback: a list of diverging
fields per frame. This already works: DNS and HTTP in the project were built exactly this way, with an agreement threshold on 3000+ random frames.

**How it beats tshark.** Wireshark has no automatic check of dissector correctness against a reference; new
dissectors are accepted through human review and contain bugs (see the advisories). Here there is a reference, and it is machine-executable.
This is the only way in which trust in model-written code does not depend on trust in the model.

**Who else.** Differential testing is known in the community (comparing dissectors against each other, fuzzing),
but a ready-made "agent writes a dissector, tshark verifies" pipeline as a project was not found. Separate
LLM generators of dissectors from RFCs were not found in the search either; that is a direction to check later.

**Effort and risks.** S-M to formalize the process (a task template, a list of "next protocols" with
estimates, limits, review rules); after that each protocol is M. Risks:
- **Gaming the oracle.** An agent can tune the output to the corpus (the README already says: the rules for malformed frames
  were tuned against divergences on `generated`). Solutions: a hidden test set, fresh random corpora on every
  run, a ban on reading the oracle code, a metric on frames "in the wild".
- **The oracle is incomplete:** only declared fields are compared; semantics outside the field list (for example, reassembly, stream
  state) are checked less well.
- **tshark version:** the reference is 4.2.2 (Ubuntu 24.04), and the output of the current 4.6.x differs in places; a version matrix is needed.
- **Complex protocols** (TLS, QUIC, HTTP/2) require state and decryption; this is not "field by field".
- **License:** dissectors are written from RFCs and tshark's behavior, not by copying Wireshark code (GPL); this must
  be recorded in CONTRIBUTING so that agents do not carry code over.

**Example (real output).** The oracle already provides a numeric criterion. For an agent the task sounds like "bring `dns.*` on
`generated` to 100%". Right now, per the README: 99.98% on 8400 DNS frames, 100% on 3000 HTTP segments. The file itself,
`corpus/loopback/dns_loopback.pcap`, from real traffic:

```
$ oxishark -r corpus/loopback/dns_loopback.pcap -T fields -e frame.number -e dns.id -e dns.flags -e dns.qry.name -e dns.a
1  0xbeef  0x0100  local.test
2  0xbeef  0x8180  local.test  192.0.2.7
```

**Mock-up, an oracle report for the agent** (this format does not exist now; `make oracle` prints percentages):

```json
{"protocol":"tls","fields_declared":14,"agree":0.987,"worst":[{"field":"tls.handshake.extensions_server_name",
 "frames":[212,540],"ours":"example.org","tshark":"www.example.org"}],"target":1.0}
```

### 4.4. Safe dissection of untrusted files: Rust and the Wasm sandbox

**What the user gets.** The ability to open a received pcap (from a client, from email, from a honeypot, from an agent)
without the risk that malformed bytes execute code or hang the process.

**How it beats tshark.** Rust without `unsafe` (in the project `unsafe_code = "forbid"`, byte access through `get(..)`) removes the
class of memory errors. What remains:
- infinite loops and memory blowup (in Wireshark this is a significant part of the advisories: "infinite loop", "hang", "memory leak");
  addressed by limits on depth, number of elements and a per-file budget, plus fuzzing (#10);
- panics: in the project they are forbidden by lints and checked by tests with mutations;
- vulnerabilities in dependencies: the core has a few (`memchr`; the decompression crates, of which `zstd` wraps a C library); `cargo deny` checks
  them against the advisory database in CI.

The Wasm sandbox adds a second line: even if there is a bug, the process gets no access to the file system and
network, and time and memory are limited by the host. This matters in two scenarios: (1) parsing in the browser without sending the file
to a server (#23, privacy), (2) plugins with third-party dissectors (#13).

**Who else.** Wireshark has only the usual OS means (a separate user, a container); Lua plugins are not a
sandbox. Rust projects such as `pcap-parser`/`etherparse`/`pnet` provide safe libraries, but not comparison with tshark and
not an agent interface. A ready-made Wasm sandbox for dissectors was not found among network analyzers.

**Effort and risks.** The Rust part is already done; to add: fuzzing (#10, S-M), resource limits and a "strict
budget" mode (S-M). Building the core to Wasm: check `wasm32-unknown-unknown` (S, a core with no dependencies should build) and the
`wasm-bindgen` shell (M, but it is an external dependency and violates the zero-dependency policy in the core itself;
it goes into a separate crate). A Wasm sandbox for third-party plugins (`wasmtime`) is a dependency and M-L, the subject of #13.
Risk: safety in Rust does not mean no DoS; this must be stated honestly.

**Example (real output).** A deliberately corrupted file does not crash the process and does not produce "garbage" values:

```
$ oxishark -r corpus/synthetic/malformed.pcap -T fields -e frame.number -e frame.len -e eth.type -e ip.version -e ip.proto -e tcp.srcport
1  13
2  20  0x0800  4
3  34  0x0800  4  6
4  40  0x0800  4  6  1
5  54  0x0800  4
6  54  0x0800  4  6  1
```

**Mock-up:** a mode with a budget and a corruption report.

```
$ oxishark open suspicious.pcap --budget 256MiB,5s
{"ok":true,"frames":120311,"malformed":17,"limits_hit":[],"time_ms":412}
```

### 4.5. Additional directions (our suggestions)

**A. Explaining a field and a protocol with evidence.** An `explain(frame, field)` tool: the value, the offset in the
frame, a link to the RFC and the rule from `docs/tshark-behaviour.md`. Reduces the model's invention. Size S-M. Risk: maintaining
the catalog of descriptions.

**B. Identifiers for linking with the outside world.** Community ID (used in Zeek, Suricata, Malcolm/Arkime),
JA3/JA4 for TLS, a flow hash. This gives integration with existing systems and correlation without shipping the pcap. Size S for
Community ID (SHA-1 is needed, a small piece of code with no dependencies), M for JA4 after TLS.

**C. Export to existing formats instead of inventing our own.** Emit `conn.log`-like JSON Lines and EVE-like
events: existing tools and models "know" these schemas better than any new one. Size M, overlaps with #6. Risk:
compatibility "in spirit", not byte for byte, and tshark cannot serve as the oracle for it; then a second oracle (Zeek) is needed.

**D. A differential mode: comparing two captures.** "What changed between the capture before and after the update":
new connections, vanished ones, changed latencies. For an agent this is a natural question, and tshark does not address it.
Size M (after summaries).

**E. Reproducible "investigation recipes".** A set of vetted queries (suspicious DNS, large outbound transfers,
port scanning) on top of `flows`, which the agent calls as a single tool. Size M. Risk:
turning into an IDS, which we should not do; it is better to remain a data tool.

**F. Redaction and anonymization.** Before sending a capture to an external model, cut out the payload and
replace addresses and names with stable pseudonyms (preserving the structure). This is a practical barrier when using
cloud models: captures contain passwords and personal data. Size M. Risk: leaks through the
remaining fields, so "nothing from the list remains" tests are needed. For privacy this is stronger than just Wasm in the browser.

**G. Stream reassembly as "text for the model".** A `stream(flow, as=text|hex, max_bytes)` tool (analogous to
Follow TCP Stream, `-z follow`), with truncation and marking of non-text parts. Depends on TCP reassembly (Stage 1).
Size M.

**H. Not recommended for now:** our own language model or a built-in call to cloud LLMs inside oxishark
(dependencies, keys, instability, privacy); generating filters from natural language inside the CLI (that is
the work of an agent outside, which needs only a reliable `-Y`). Live capture (ROADMAP) is important but unrelated to the AI layer.

## 5. Summary table

| Direction | Gain over tshark | Competitors | Effort | Risk | Depends on |
|---|---|---|---|---|---|
| 4.2 Summaries and anomalies | a different type of response, 1-3 orders of magnitude in size | Zeek, Suricata partly | M-L | false positives | stream table (Stage 1) |
| 4.1 MCP + schema | a contract, one parse, no processes | wrappers over tshark | M | schema, MCP drift, zero dependencies | 4.2 for usefulness |
| 4.3 AI dissectors + oracle | coverage grows without losing trust | not found | S-M for the process, M per protocol | gaming the oracle, tshark versions | already exists |
| 4.4 Safety, Rust + Wasm | no class of memory errors, limits | none | S-M (Rust), M-L (Wasm) | DoS remains, Wasm dependencies | #10, #23, #13 |
| B Community ID, JA4 | integration with Zeek/Suricata/Arkime | they have it | S-M | small | TLS for JA4 |
| F Anonymization | can be sent to a cloud model | not found | M | leaks | stream table |
| D Capture comparison | a new question | none | M | small | 4.2 |

## 6. Ranked recommendation

1. **Summaries and the stream table (4.2)** as the first step. This is the distinguishing gain, it fits into the already planned
   Stage 1 (the stream table and TCP reassembly) and provides the data for everything else. Start with `overview` and `flows` without
   anomaly detectors; then add detectors one at a time, **verifying each against tshark** (`tcp.analysis.retransmission`
   and others), which preserves the project's principle. Start with the existing `frame.time_epoch`, `tcp.seq` and `tcp.seq_raw` fields.
2. **A thin MCP server (4.1)** on top of the finished summaries: 5-7 tools, stdio, a schema with `schema_version`, hand-written JSON
   with no dependencies. Release it after item 1, otherwise the server will be yet another "dump into the context" wrapper.
3. **The AI-dissector process (4.3)**: formalize it in CONTRIBUTING and in `tools/oracle` (a hidden set, an oracle report in
   JSON, a ban on copying Wireshark code). Cheap, speeds up everything else, can run in parallel with item 1.
4. **Community ID and export to familiar schemas (B, C)**: small effort, strong effect for integration with the ecosystem.
5. **Safety (4.4):** fuzzing #10 and resource limits first, the Wasm core in the browser (#23) as a demonstration of
   privacy, Wasm plugins (#13) later.
6. **Anonymization (F)**: after items 1-2, as an answer to the real question "how to hand a capture to a cloud model".

Do not do first: re-optimizing speed for its own sake (#8, #9) and built-in LLMs.

## 7. Questions for the owner

1. Who is the target user of the first stage: an agent (MCP) or a human in a terminal? The format of summaries depends on this
   (JSON versus text).
2. Is our own minimal JSON parsing and a hand-written MCP acceptable (the zero-dependency policy), or is
   one crate for the server allowed, moved into a separate package?
3. Is compatibility with Zeek/Suricata/Community ID (directions B, C) needed, or does the project remain a "mirror of tshark"?
4. Is it acceptable that a summary has no tshark reference? For the stream table there is `-z conv,tcp`, for anomalies some
   can be checked through `tcp.analysis.*`, and the rest will have to be checked by tests and a second oracle.
5. The reference tshark version: stay on 4.2.2 or move to 4.6.x (`docs/tshark-behaviour.md` already has a note on
   4.6.10)? A version matrix will complicate the oracle.
6. The oracle policy for AI dissectors: is a closed set that agents do not see needed?
7. What level of safety guarantees are we prepared to state publicly ("no `unsafe` and no panics", but "DoS is possible")?
8. Privacy priority: are anonymization before sending to external models (F) and Wasm in the browser (#23) more important than speed?
9. Who decides on the schema: after `schema_version=1` is published we commit not to break fields.
