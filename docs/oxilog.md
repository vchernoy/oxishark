# oxilog: Zeek-style logs on the oxishark core

`oxilog` is a second, thin binary in this workspace (crate `crates/oxishark-logs`). It reads the
same captures as `oxishark` and writes connection logs in the format of
[Zeek](https://zeek.org)'s `conn.log`: one row per connection instead of one row per packet.
This is the first thing Zeek gives that oxishark does not: a per-connection summary with a
connection state and a compact history of what each side did.

```
oxilog -r capture.pcap              # writes ./conn.log
oxilog -r capture.pcapng.gz -d out  # writes out/conn.log
cat capture.pcap | oxilog -r - --stdout
```

## Why a separate binary

`oxishark` imitates tshark flag for flag; Zeek's command line and output have nothing in common
with it, and mixing the two would make flags collide. Both binaries share the libraries instead:

- `oxishark-core`: capture reading and dissection (every packet is dissected with
  `dissect_as`, exactly as for `oxishark`).
- `oxishark-input`: opening files and standard input, gzip/LZ4/zstd, stopping a FIFO read on
  SIGINT/SIGTERM/SIGHUP, reporting a cut-short capture (moved out of the CLI for this, #558).

`oxilog` itself is only the connection table (`src/conn.rs`), the reduction of a dissected frame
to what the table needs (`src/packet.rs`) and Zeek's log format (`src/log.rs`).

## Adding a log

Every frame is dissected once; the connection table counts it and returns its connection (`Seen`:
uid, endpoints, direction). Then each protocol analyzer sees the packet (`analyzer::Ctx`: the
frame, oxishark's dissected fields, the connection, the transport payload bytes). At the end each
analyzer gives its rows; `writer::text` writes them in Zeek's format and an analyzer can name the
connection's `service` for conn.log.

A new log is one file under `crates/oxishark-logs/src/analyzers/` that implements
`analyzer::Analyzer`, plus one line in `analyzers::all()`, so work on different logs does not touch
the same code. `oxilog` writes every log that has rows (`<name>.log`); `--stdout --log <name>`
prints one. Compare with Zeek: `tools/zeek/compare.py <dir> --log <name>` (add the log's key
columns to `KEYS` there), and keep a test with Zeek's reference log in `tests/data/` using
`tests/common`.

## Clean-room rule for Zeek

Zeek is BSD-licensed, so the rule is lighter than for Wireshark/tshark, but it is still a
behaviour-compatible reimplementation, not a port:

- Work from Zeek's public documentation (the `conn.log` reference: columns, `conn_state` values,
  `history` letters) and from Zeek's output on our captures.
- Values Zeek prints on request count as observed behaviour, for example
  `zeek -e 'print Site::private_address_space;'` (the list of local networks in `src/log.rs`)
  and the inactivity timeouts.
- Reading Zeek's source is allowed only where the documentation is silent, never to copy code
  line by line, and a PR that does it says what was read and where. The first version used none.
  The TCP details of `conn.log` (#565) were taken from Zeek 9.0.2's sources where the
  documentation says nothing: what counts as a retransmission, a content gap or a zero window,
  the TCP endpoint states and payload sizes, the role flips (likely server ports, a SYN-ACK
  seen first, a DNS response seen first), the connection timers, fragment reassembly and which
  malformed IP headers are dropped. The files read are listed in `src/tcp.rs`, `src/frag.rs`
  and `src/conn.rs`; every rule was checked against Zeek's output on generated captures
  (`tools/corpus/gen_conn_gaps.py`).
- The Wireshark/tshark rule in `CLAUDE.md` is unchanged: never read its source.

## What the first version does

Columns: all 22 columns of Zeek 9's default `conn.log`, in Zeek's order, with Zeek's header
lines (`#open`/`#close` are the current UTC time, as Zeek writes the local time).

| column | how it is filled |
|---|---|
| `ts`, `duration` | first packet; time of the latest packet minus the first, as doubles. TCP packets after both sides have closed (FIN or RST) do not extend it. Times are cut to microseconds (Zeek reads captures with microsecond precision). A zero duration (one packet) leaves `duration` and the byte counts unset (`-`). |
| `uid` | `C` + 17 base-62 characters, derived from the connection, so the same capture always gives the same ids. Zeek's are random; they are never compared. |
| `id.*`, `proto` | the outermost IP and transport headers, read as Zeek reads them: the protocol the IP header names, at the place its header length says (IPv4 addresses from the header, not the last hop of a source route). ICMP uses the type and the reply type as ports (8/0, 13/14, 15/16, 17/18; ICMPv6 128/129, 133/134, 135/136), otherwise type and code. Other IP protocols, and an IPv6 extension header cut short, are `unknown_transport` with ports 0. |
| originator | the sender of the first packet, unless: it comes from one of Zeek's `likely_server_ports` and goes to one that is not (TCP: not a plain SYN; both likely: towards the lower port), which flips it at once (`^` first in `history`); a TCP connection that starts with a SYN-ACK is flipped when an ACK or data follows (`^h`); an ICMP reply seen first; a UDP connection on a DNS port whose first message, from the originator, is a DNS response (`^` after the first letter; the counters stay). |
| `service` | `http` or `dns` when oxishark dissects that protocol in the connection; for TCP only when the handshake was seen. |
| `orig_bytes`, `resp_bytes` | TCP: the sequence space each side used, from its first sequence number to the highest one sent or acknowledged (SYN and FIN not counted); UDP: the sum of the UDP length fields minus 8; ICMP: bytes after the 8-byte header. |
| `conn_state` | TCP: Zeek's endpoint states (inactive, SYN sent, SYN-ACK sent, partial, established, closed, reset) moved by every segment, then mapped to `S0`, `S1`, `SF`, `REJ`, `S2`, `S3`, `RSTO`, `RSTR`, `RSTOS0`, `RSTRH`, `SH`, `SHR`, `OTH` as Zeek's `conn_state` script function does. UDP: `SF` when both sides sent, `S0` (originator only), `SHR` (responder only), `OTH` (neither: a UDP length below 8 does not count). ICMP and others: `OTH`. |
| `history` | every letter of the documentation: `S`, `H`, `A`, `D`, `F`, `R`, `I` (FIN+RST), `Q` (SYN with FIN or RST), `T` (retransmission: a data segment that does not pass the highest sequence number), `W` (zero window, not with or after a RST or once the peer closed), `G` (content gap, reported when the peer acknowledges data that was never seen, while both sides are established), `C` (bad checksum, with `--checksums`), `X` (a reassembly limit, or a DNS message with more than 25 questions), `^` (flip). Upper case for the originator. `A`, `D`, `I`, `Q` once per side; `S`, `H`, `F`, `R` again when the sequence number differs; `T`, `W`, `G`, `C` at the 1st, 10th, 100th... time. |
| `local_orig`, `local_resp` | membership in Zeek's default `Site::private_address_space`. |
| `missed_bytes` | bytes of the content gaps. `tunnel_parents` is always `-`. |
| `ip_proto` | the IP protocol number. |

Connections on the same endpoints are split as Zeek removes them:

- after the inactivity timeouts (TCP 5 min, UDP/ICMP/other 1 min);
- by Zeek's TCP timers, which run at the time of the packet that moves the clock past them: a
  completed close removes the connection 5 s after its last packet; an unanswered SYN after 5 s;
  a periodic check (5 s after the start, then every 6 s) removes a connection quiet for 5 s that
  is closed on one side while the other closed, reset or never spoke, or where neither spoke;
- by the DNS analyzer's check on UDP DNS ports (every 10 s: quiet for 9 s or more);
- when a SYN starts a new connection: any SYN once a side has closed, otherwise a SYN with
  another initial sequence number.

IP fragments are reassembled (keyed on the addresses and the identification, the first data
received winning where fragments overlap, given up after 5 min); the datagram counts once, at the
time of the fragment that completes it, with its whole size. A fragment cut by the snap length is
dropped, unless it is the first one, which is read as it is. Packets Zeek drops are dropped too:
an IP header that is cut short, shorter than 20 bytes, longer than the packet, or announcing more
bytes than the frame had on the wire; a TCP header cut before 20 bytes, UDP or ICMP before 8. A TCP
header whose length field is too small or too large keeps the connection but is not counted; an
ICMP message cut by the snap length counts its bytes but not the packet.

`oxilog --checksums` checks IPv4 header, TCP, UDP and ICMP checksums as Zeek does without `-C`:
a bad IPv4 header is dropped, a bad TCP or UDP segment is recorded as `C`/`c` and otherwise
ignored (so its data later shows as a gap). By default checksums are ignored, like `zeek -C`,
because captures taken on the sending host often carry checksums the network card fills in later.

Rows are written sorted by start time. Zeek writes a row when the connection is removed, so its
order differs; the comparison sorts both.

## Agreement with Zeek

Reference: Zeek 9.0.2, `zeek -C -r <capture>`, official `zeek/zeek` container image.
`tools/zeek/compare.py` matches rows on (proto, endpoints, ts) and compares every other
column except `uid`:

```
python3 tools/zeek/compare.py <dir> --zeek "docker run --rm -v {dir}:/w -w /w zeek/zeek:latest zeek -C -r in.pcap"
```

On 2026-12-22, on the 39 captures in this repository:

- the 11 ordinary captures (loopback HTTP and DNS, `web/examples/varied.pcap`, the DNS samples,
  `tcp_http`, VLAN, SLL): all 62 connections found, 1301 of 1302 cells equal; the one difference
  is TLS (`service` is `ssl` in Zeek);
- all captures, including the synthetic edge and malformed ones: 235 of Zeek's 241 rows found
  (before #565: 200), 99.0% of the cells of matched rows equal (before: 98.4%), 11 extra rows of
  ours (before: 107). Of the 48 cells that differ, 38 are `service` and the other 10 are in
  captures whose link layer Zeek decodes differently (see below);
- the five captures of `tools/corpus/gen_conn_gaps.py` (retransmissions, zero windows, gaps,
  odd flags, flips, fragments, timers, checksums): all 69 rows found, every cell equal except 6
  `service` cells.

`tests/zeek.rs` keeps Zeek's logs for 15 captures (`tests/data/*.zeek-conn.log`, the generated
captures next to them) and fails on any new difference.

## Known differences (not done yet)

- TLS is not detected (`service` `ssl`), nor any service besides HTTP and DNS; which UDP
  traffic counts as DNS, NTP or HTTP also differs from Zeek's analyzers (`service` is set when
  oxishark dissects the protocol, Zeek sets it when its analyzer confirms it).
- Tunnels (VXLAN, GRE, IP-in-IP) are logged as the outer connection only; Zeek also logs the
  inner one with `tunnel_parents`.
- `X` is produced for TCP reassembly limits and DNS question counts only (not for other
  analyzer limits).
- The link layer is decoded by oxishark's dissection, which follows tshark: Zeek does not decode
  some link types (DLT 14 raw IP, some BSD loopback and PPP variants, radiotap details), reads
  IPv4 in a DLT 229 (IPv6) capture, and reads an IPv4 packet behind an Ethernet type that says
  IPv6; those rows differ (`corpus/synthetic/{loop,null,ppp,radiotap,rawip_229,rawip_dlt14}`,
  `web/examples/bad.pcap`).

## Next

1. Comparison in CI (a job with the `zeek/zeek` image, like the tshark comparison).
2. Close the gaps above, most used first: TLS detection (ssl.log), tunnels.
3. More logs on the same table: `dns.log`, `http.log`.
4. ~~A connections view in the web page~~: done, the **Connections** tab (`docs/wasm.md`).

## Connections in the web page

The **Connections** tab next to the packet list shows the `conn.log` view of the same file, computed
in the browser by the same code (`oxishark-logs` without its `cli` feature, so without file and signal
handling):

- one row per connection: start, endpoints, protocol, service, duration, bytes each way, packets,
  state and history;
- the state as a short label with colour (for example green `SF` "completed normally", amber
  `S0` "no answer", red `REJ`/`RSTO`/`RSTR` "rejected or reset"), the full meaning on hover;
- `history` drawn as a row of small letter chips, upper case on one side and lower case on the
  other, so a handshake, data and close read at a glance;
- sorting by any column; the page's display filter restricts the frames counted (filters on
  connection columns such as `conn_state == "REJ"` would come later);
- clicking a connection sets a display filter for its packets (both addresses and both ports;
  connections split by timeouts on the same ports are not told apart yet);
- a "Download conn.log" button that saves the exact text `oxilog` writes, for Zeek tooling.

## http.log

`crates/oxishark-logs/src/analyzers/http/`: one row per HTTP/1.x request and its reply, in Zeek 9's
default columns and order (`ts` … `resp_mime_types`, 30 columns).

How it works:

- Each direction of a TCP connection is put back in sequence order (retransmitted and overlapping
  bytes once, out-of-order segments held until the hole is filled; holes still open at the end of
  the capture are skipped). Every segment's data is handed on as one delivery, as Zeek does, because
  some of Zeek's line handling depends on where segments end.
- A connection is followed only from the originator's SYN (Zeek ignores partial connections). It is
  HTTP on Zeek's HTTP ports (80, 81, 631, 1080, 3128, 8000, 8080, 8888) or, on any other port, when
  the client's first line is a request line with an upper-case method and an `HTTP/` version.
- Requests and status lines, headers (continuation lines joined), bodies by `Content-Length`,
  chunked coding or to the end of the connection, keep-alive and pipelining: replies are matched to
  the oldest request still waiting; a reply without a request gets a row of its own. 1xx replies
  fill `info_code`/`info_msg`; `101` and a `200` to `CONNECT` end the parsing (a tunnel follows).
  HEAD, 204 and 304 replies have no body.
- `ts` is the time of the packet that completed the request line (or the status line of a reply
  without a request). `version` is the reply's (a request without a reply has `-`).
- Body lengths are counted after transfer and content decoding (gzip, deflate), and gaps inside a
  body of known length count toward it. MIME types come from the first bytes of each body (and of
  each part of a `multipart/*` body); file names from `Content-Disposition`.
- Strings are escaped as Zeek's ASCII writer does: valid UTF-8 as is, otherwise bytes above 0x7f as
  `\xNN`; control characters as `\xNN`; a backslash doubled; `,` inside sets and vectors as `\x2c`;
  an empty string as `(empty)`; a value that would read as `-` or `(empty)` with its first character
  escaped.

Behaviour taken from Zeek (found in its output first, then confirmed where needed in the sources
listed below):

- A line ends with CR LF, a bare LF or a bare CR; a line still open at the end of a direction is
  ended by a line break.
- Zeek's "delivery size": after headers with `Content-Length: N` (also when no body follows, as for
  HEAD/204/304), the lengths of later segments are subtracted while it is above zero; when it
  reaches exactly zero at the end of a segment, a line still open there ends. So after
  `Content-Length: 0`, a request or status line cut by the end of the segment is taken as it is.
- A reply body that runs to the end of the connection is taken line by line, each line counted with
  two bytes for its line break (a bare LF counts as two bytes, a last line without a break gets two
  more at a FIN and is dropped at a RST), unless the server sent `Connection: close` or the body is
  compressed: then the bytes are counted as they are.
- After a request without a version (HTTP/0.9) the replies have no status line: the rest of the
  connection is the body of the oldest waiting request, with status `0`, `<empty>` and version
  `0.9`. When the client then closes after that reply ended, Zeek logs one more row with only its
  time.
- A missing reason phrase is `<empty>`; the status code is the three characters after the version
  (`0` when they are not digits); a version that is not `D.D` is `0.0`.
- `username` comes from `Authorization: Basic` (the part before `:`, or
  `<problem-decoding> (<value>)`); the password is never logged. `proxied` lists Zeek's default
  proxy headers as `NAME -> value`.
- A line that is neither a request nor a status line where one is expected is a protocol violation:
  within the first 10 KiB of the connection (`DPD::ignore_violations_after`) the analysis stops
  (rows already started are logged, and `service` is not reported); later only that direction
  stops.
- `service`: `http` for a connection with at least one row (used by `conn.log` only when the
  dissection found no service, so `conn.log` keeps its results; a connection with the SYN but no
  SYN-ACK now gets `http`, as in Zeek).

Zeek source read (BSD, behaviour only, nothing copied): where the documentation and the output did
not settle a case, `src/analyzer/protocol/tcp/ContentLine.cc` (delivery size, CR handling, end of
stream), `src/analyzer/protocol/http/HTTP.cc` (request and status line parsing, when a body is
expected, plain or line-by-line bodies, gaps), the script `base/frameworks/analyzer/dpd.zeek`
(violations) and the file signatures in `base/frameworks/files/magic/*.sig` for the MIME types
below.

### Agreement with Zeek

Reference Zeek 9.0.2 (`zeek -C -r`), `tools/zeek/compare.py <dir> --log http` (rows matched on
`ts`, endpoints and `trans_depth`; file ids not compared; sets compared as sets), on 2026-12-22:

- the 7 captures in the repository with HTTP (39 rows): all rows found, all cells equal;
- `crates/oxishark-logs/tests/data/http_cases.pcap` (85 rows, written by
  `tools/corpus/gen_http_zeek.py`: bodies of each kind, gzip/deflate, multipart, pipelining, split,
  reordered and retransmitted segments, 1xx, HEAD/204/304, HTTP/0.9, CONNECT, upgrade, escapes, odd
  lines and lengths): all rows found, all cells equal;
- seeded random conversations (`gen_http_zeek.py --random SEED`, seeds 1–9, 7952 rows): 3 rows
  missing, 214618 of 214623 cells of matched rows equal; one capture of 20000 random conversations
  (48311 rows): 38 rows missing, 4 extra, 99.99% of cells equal.

`tests/zeek_http.rs` keeps Zeek's logs for all of these captures but the random ones and fails on
any difference; it also runs every capture in the repository through the analyzer.

### Known differences (http.log)

- `orig_fuids`/`resp_fuids` are always `-`: oxilog writes no `files.log` yet, and Zeek's file ids
  are random anyway. `orig_filenames`, `*_mime_types` are filled.
- MIME types: only the signatures for `text/html`, `text/plain`, `text/json`, `text/ini`,
  `application/xml`, PNG, GIF, JPEG, WebP, PDF, ZIP, gzip and `MZ` executables are implemented;
  Zeek knows hundreds more and may name a more specific type.
- After a protocol violation, Zeek's DPD can attach a new HTTP analyzer later in the connection
  (when a reply matches its signature) and replay the start of the stream: it then logs some
  requests a second time. oxilog does not (the missing rows in the random runs).
- Holes that are never filled are only skipped at the end of the capture (Zeek resolves them
  earlier, from acknowledgements), so a row after a hole can get a later `ts`.
- Partial-content (206) bodies, `multipart/byteranges` and the `tags` added by optional scripts are
  not handled; `tags` is always `(empty)`.
- Policy scripts (`password` logging, `HTTP::default_capture_password`) are not modelled.
