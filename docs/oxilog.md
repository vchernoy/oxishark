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
  line by line, and a PR that does it says what was read and where. Nothing in this first version
  came from Zeek's source.
- The Wireshark/tshark rule in `CLAUDE.md` is unchanged: never read its source.

## What the first version does

Columns: all 22 columns of Zeek 9's default `conn.log`, in Zeek's order, with Zeek's header
lines (`#open`/`#close` are the current UTC time, as Zeek writes the local time).

| column | how it is filled |
|---|---|
| `ts`, `duration` | first packet; time of the latest packet minus the first, as doubles. Packets after a TCP close or reset do not extend it. Times are cut to microseconds (Zeek reads captures with microsecond precision). One-packet connections leave `duration` and the byte counts unset (`-`). |
| `uid` | `C` + 17 base-62 characters, derived from the connection, so the same capture always gives the same ids. Zeek's are random; they are never compared. |
| `id.*`, `proto` | the outermost IP and transport headers. ICMP uses the type and the reply type as ports (8/0, 13/14, 15/16, 17/18; ICMPv6 128/129, 133/134, 135/136), otherwise type and code. Other IP protocols are `unknown_transport` with ports 0. |
| originator | the sender of the first packet; a SYN-ACK or an ICMP reply seen first flips it (`^` in `history` for TCP). |
| `service` | `http` or `dns` when oxishark dissects that protocol in the connection; for TCP only when the handshake was seen. |
| `orig_bytes`, `resp_bytes` | TCP: payload span covered by sequence numbers; UDP: UDP payload; ICMP: bytes after the 8-byte header. |
| `conn_state` | TCP: the definitions of `S0`, `S1`, `SF`, `REJ`, `S2`, `S3`, `RSTO`, `RSTR`, `RSTOS0`, `RSTRH`, `SH`, `SHR`, `OTH` from the documentation. UDP: `SF` when both sides sent, `S0` otherwise, `OTH` when the first packet's UDP length is shorter than the header. ICMP and others: `OTH`. |
| `history` | `S`, `H`, `A`, `D`, `F`, `R` (upper case for the originator), each recorded once per side, in order; `^` for a flipped connection. |
| `local_orig`, `local_resp` | membership in Zeek's default `Site::private_address_space`. |
| `missed_bytes` | always 0; `tunnel_parents` always `-`. |
| `ip_proto` | the IP protocol number. |

Connections on the same endpoints are split after Zeek's default inactivity timeouts (TCP 5 min,
UDP/ICMP/other 1 min) and when a fresh SYN follows a closed or reset TCP connection.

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
- all captures, including the synthetic edge and malformed ones: 98.4% of the cells of matched
  rows equal, with 41 Zeek rows not matched and 107 extra rows of ours.

`tests/zeek.rs` keeps five of Zeek's logs (`tests/data/*.zeek-conn.log`) and fails on any new
difference.

## Known differences (not done yet)

- TLS is not detected (`service` `ssl`), nor any service besides HTTP and DNS.
- IP fragments are not reassembled: later fragments are skipped and the connection gets the
  first fragment's time and size (Zeek reports the reassembled datagram at the last fragment).
- History letters `T`/`t` (retransmission), `I` (inconsistent flags), `Q`, `C` (bad checksum),
  `G` (gap), `W` (zero window) and `X` are not produced; `missed_bytes` is always 0.
- Tunnels (VXLAN, GRE, IP-in-IP) are logged as the outer connection only; Zeek also logs the
  inner one with `tunnel_parents`.
- Zeek flips a UDP connection that starts with a DNS response (`^`); oxilog does not.
- Link types or headers Zeek does not decode (some PPP and raw-IP variants in `corpus/synthetic`)
  give rows that Zeek does not have, and malformed headers are counted differently.

## Next

1. Comparison in CI (a job with the `zeek/zeek` image, like the tshark comparison).
2. Close the gaps above, most used first: TLS detection, retransmission letters, fragments.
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

## dns.log

`src/analyzers/dns.rs` writes Zeek's `dns.log`: one row per DNS query and its reply, with Zeek 9's
26 default columns in Zeek's order (`ts`, `uid`, `id.*`, `proto`, `trans_id`, `rtt`, `query`,
`qclass`/`qclass_name`, `qtype`/`qtype_name`, `rcode`/`rcode_name`, `AA`, `TC`, `RD`, `RA`, `Z`,
`answers`, `TTLs`, `rejected`, `opcode`/`opcode_name`).

```
oxilog -r capture.pcap                       # writes conn.log and dns.log
oxilog -r capture.pcap --stdout --log dns
```

How it works:

- The DNS messages are parsed from the transport payload by the analyzer itself, not taken from
  oxishark's DNS dissection, because Zeek decodes them its own way. Zeek's DNS analyzer is attached by
  port: UDP 53, 137, 5353, 5355 and TCP 53 on the responder side (`DNS::ports`). DNS over TCP is
  reassembled per direction and split on the 2-byte message lengths.
- Queries and replies are paired the way Zeek's DNS script does it (`base/protocols/dns/main.zeek`):
  per connection, by transaction id, first in first out, with Zeek's limits of 50 waiting ids and
  50 waiting messages per id; a reply seen first waits for its query; rows still waiting when the
  capture ends are written as they are. Messages to a multicast address are each a row of their own.
- Which fields a message fills follows that script: `RD`, `TC`, `Z`, `qclass` and `qtype` come from
  the query; `rcode` from the reply; `AA`, `RA`, `rtt` and `query` (when the query was not seen)
  only from an answer record; `rejected` for a reply without any record, or with an error code and
  no question. A zero round trip leaves `rtt` unset.
- A UDP connection is turned around as Zeek does for `dns.log`: when its first packet comes from a
  port of Zeek's `likely_server_ports` to one that is not, and when its first DNS message is a reply
  sent by the originator (not towards a multicast address).
- `answers` holds the text Zeek gives each record type (addresses, names, `TXT <len> <text>`,
  `HINFO`, `CAA`, `NAPTR`, `RRSIG <type> <signer>`, `DNSKEY`, `DS`, `NSEC`, `NSEC3`, `SSHFP`, `LOC`,
  `SVCB`/`HTTPS`, `<unknown type=N>`, and `pre:`/`add:`/`del:` for dynamic updates); names are in
  lower case. Text is escaped like Zeek's ASCII writer: valid UTF-8 without control characters is
  written as it is, any other text byte by byte as `\xNN`.
- Damaged messages give what Zeek gives: the fields decoded before the damage. Zeek reads each
  record type field by field, so a record whose stated length is wrong moves the next record; this
  and the other details (records cut short, empty records, more than 25 questions, NetBIOS opcodes,
  update zones that are not SOA) were observed on `tools/corpus/gen_zeek_dns.py`'s captures.
- `conn.log` gets `service` `dns` exactly where the analyzer decoded a message through its answers
  (Zeek's protocol confirmation); a protocol violation (more than 25 questions, a NAPTR record too
  short) removes it and stops the analyzer for the connection, unless the connection has carried
  more than 10 KiB (`DPD::ignore_violations_after`). An analyzer can claim a service this way
  (`Analyzer::decides_service`); oxishark's own dissection no longer decides `dns` in `oxilog`.
- The UDP payload given to analyzers is the rest of the IP packet after the UDP header, whatever
  the UDP length field says, as Zeek does.

### Agreement with Zeek

Reference: Zeek 9.0.2 (`zeek -C -r in.pcap`, official container image); `tools/zeek/compare.py
<dir> --log dns` matches rows on `ts`, `id.*` and `trans_id`. On 2026-12-22:

| captures | Zeek rows | rows matched | cells equal |
|---|---|---|---|
| the 13 captures of the repository with DNS in Zeek's output | 138 | 137 (+10 extra) | 3425 of 3425 |
| `gen_zeek_dns.py`: `zeek_dns_udp`, `zeek_dns_records`, `zeek_dns_tcp` | 339 | 339 | 8450 of 8450 |
| `gen_zeek_dns.py --random 1`, `2`, `3` (1,800 connections of random messages) | 4064 | 4064 | 101003 of 101025 (99.98%) |

`tests/zeek_dns.rs` keeps Zeek's `dns.log` for eight captures (five from the repository and the
three generated ones, in `tests/data/`) and fails on any difference, and checks `conn.log`'s
`service` against Zeek's for the generated ones.

### Known differences

- Frames that are cut short without a snap length (captured length equal to the original length,
  but shorter than the IP length) are dropped by Zeek and still read by oxilog (8 extra rows in
  `corpus/synthetic/edge_seed100.pcap` and `web/examples/bad.pcap`); link types 229 and 14 differ as
  for `conn.log` (3 rows). Both are connection-table questions (#565).
- In random, heavily damaged messages a few records are still decoded differently (22 cells in
  4064 rows): records whose length is wrong for their type and are followed by more damage.
- `conn.log` rows are not yet turned around for DNS the way the DNS rows are (#565); the `uid` is
  the same.
- NetBIOS name service replies (types NB and NBSTAT) are decoded for their length only, as Zeek
  reports nothing for them; `decode_netbios_name` is emulated for query names of 32 letters.

### Zeek source read

Zeek's documentation does not describe how its DNS parser handles damaged messages. Besides its
documentation and output, these parts of Zeek were read, and the behaviour reimplemented, not
copied: the DNS script `base/protocols/dns/main.zeek` (pairing, which field comes from which event),
`base/frameworks/analyzer/dpd.zeek` (protocol violations and `service`), the defaults in
`init-bare.zeek` (`dns_max_queries`, `dns_skip_all_auth`/`addl`), and in `src/analyzer/protocol/dns/DNS.cc`
`ParseMessage` (confirmation and violations), `ParseAnswer` (dynamic update records, empty records),
`ParseRR_AAAA`, `ParseRR_NSEC3`, `ParseRR_NAPTR` and the `Extract*` helpers (how a field past the
end of the message is read).
