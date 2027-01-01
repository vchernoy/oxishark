# oxiwatch: Zeek-style logs on the oxishark core

`oxiwatch` is a second, thin binary in this workspace (crate `crates/oxiwatch`). It reads the
same captures as `oxishark` and writes connection logs in the format of
[Zeek](https://zeek.org)'s `conn.log`: one row per connection instead of one row per packet.
This is the first thing Zeek gives that oxishark does not: a per-connection summary with a
connection state and a compact history of what each side did.

`oxiwatch` is an independent project. It is not part of the Zeek Project, nor affiliated with it or
endorsed by it.

```
oxiwatch -r capture.pcap              # writes ./conn.log
oxiwatch -r capture.pcapng.gz -d out  # writes out/conn.log
cat capture.pcap | oxiwatch -r - --stdout
oxiwatch -i eth0 -d logs              # live, see "Live capture" below
```

### Reusing an output directory

Prefer a fresh directory per run. With `oxiwatch -d out` (or the current directory by default),
logs with rows replace their namesakes. If a log has no rows and its path already exists,
OxiWatch leaves it untouched and warns on stderr. Use `--ox-log-strict` to exit with code 2
in that case. Other logs with rows are still written. An actual write failure reports a write
error. This applies to TSV and JSON. With `--stdout` no files are checked or written.

Capture input checks connection and protocol logs, plus `notice.log` when rules are supplied.
With `--logs` only the output `notice.log` is checked. For `-l` and `-i` the check is reported at
successful completion. Do not treat old files as current while the capture is running.
The packet CLI has the same flag for requested logs (see [CLI reference](cli-reference.md)).

## Why a separate binary

`oxishark` imitates tshark flag for flag; Zeek's command line and output have nothing in common
with it, and mixing the two would make flags collide. Both binaries share the libraries instead:

- `oxishark-core`: capture reading and dissection (every packet is dissected with
  `dissect_as`, exactly as for `oxishark`).
- `oxishark-input`: opening files and standard input, gzip/LZ4/zstd, stopping a FIFO read on
  SIGINT/SIGTERM/SIGHUP, reporting a cut-short capture (moved out of the CLI for this, #558).

`oxiwatch` itself is only the connection table (`src/conn.rs`), the reduction of a dissected frame
to what the table needs (`src/packet.rs`) and Zeek's log format (`src/log.rs`).

For one run that gives both, `oxishark --ox-log <names|all>` writes these logs next to its packet
output (`crates/oxishark-cli/src/ox_log.rs`, #612; the options are in the README). A log added here
appears there by itself. `--rules` is called `--ox-rules` there and `--fingerprints`
`--ox-fingerprints`;
`--checksums` exists only in `oxiwatch`.

## Adding a log

Every frame is dissected once, and only the fields listed in `packet::FIELDS` are made (making all
of them took half of the run). A log that reads another field adds it there. The connection table
counts it and returns its connection (`Seen`: uid, number, endpoints, direction). Then each
protocol analyzer sees the packet (`analyzer::Ctx`: the frame, oxishark's dissected fields, the
connection, the transport payload bytes). An analyzer keeps state by connection number, only for
connections that may still carry its protocol, and is told when a connection ends (`ended`): it
then makes its rows (`writer::Row`, one text per row), drops the state and names the connection's
`service` for conn.log. At the end of the capture every connection ends and each analyzer gives its
rows in order; `writer::write_text` writes them in Zeek's format. An analyzer that fills two logs
from the same state gives the second one through `other_specs` and `finish_others` (`x509.log`
beside `ssl.log`). The rows of `files.log` come from every analyzer that sees files
(`finish_files`).

For live input `Stream` (`src/stream.rs`) takes the rows after each packet and each end of a connection instead
(`Analyzer::finished`), and the connection table uses the place of an ended connection again. Every row of every log passes
`Stream::finished` once, in the order in which the rows were finished.

A new log is one file under `crates/oxiwatch/src/analyzers/` that implements
`analyzer::Analyzer`, plus one line in `analyzers::all()`, so work on different logs does not touch
the same code. `oxiwatch` writes every log that has rows (`<name>.log`); `--stdout --log <name>`
prints one. Compare with Zeek: `tools/zeek/compare.py <dir> --log <name>` (add the log's key
columns to `KEYS` there, and the log to `tools/zeek/thresholds.json` so CI compares it, see
[Comparison in CI](#comparison-in-ci)), and keep a test with Zeek's reference log in `tests/data/` using
`tests/common`.

## How Zeek's documentation, output and source are used

`oxiwatch` is a behaviour-compatible reimplementation, not a port. Unlike oxishark's work on tshark it is
not a clean-room one: Zeek is BSD-licensed, and parts of its source were read. The rules:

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
  (`tools/corpus/gen_conn_gaps.py`). The sections on the other logs below name what was read for them.
- The Wireshark/tshark rule in `CLAUDE.md` is unchanged: never read its source.
- See [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md) for Zeek's BSD-3-Clause license notice.
- Most code and documentation in this repository is written by AI agents under the maintainer's direction and checked against automated differential tests and CI; commits carry co-author attribution.

## What the first version does

Columns: all 22 columns of Zeek 9's default `conn.log`, in Zeek's order, with Zeek's header
lines (`#open`/`#close` are the current UTC time, as Zeek writes the local time).

| column | how it is filled |
|---|---|
| `ts`, `duration` | first packet; time of the latest packet minus the first, as doubles. TCP packets after both sides have closed (FIN or RST) do not extend it. Times are cut to microseconds (Zeek reads captures with microsecond precision). A zero duration (one packet) leaves `duration` and the byte counts unset (`-`). |
| `uid` | `C` + 17 base-62 characters, derived from the connection, so the same capture always gives the same ids. Zeek's are random; they are never compared. |
| `id.*`, `proto` | the outermost IP and transport headers, read as Zeek reads them: the protocol the IP header names, at the place its header length says (IPv4 addresses from the header, not the last hop of a source route). ICMP uses the type and the reply type as ports (8/0, 13/14, 15/16, 17/18; ICMPv6 128/129, 133/134, 135/136), otherwise type and code. Other IP protocols, and an IPv6 extension header cut short, are `unknown_transport` with ports 0. |
| originator | the sender of the first packet, unless: it comes from one of Zeek's `likely_server_ports` and goes to one that is not (TCP: not a plain SYN; both likely: towards the lower port), which flips it at once (`^` first in `history`); a TCP connection that starts with a SYN-ACK is flipped when an ACK or data follows (`^h`); an ICMP reply seen first; a UDP connection on a DNS port whose first message, from the originator, is a DNS response (`^` after the first letter; the counters stay). A connection to `255.255.255.255` is not flipped for its ports: the sender stays the originator (`IPBasedAnalyzer::NewConn` in Zeek's `src/packet_analysis/protocol/ip/IPBasedAnalyzer.cc`). |
| `service` | what the analyzer of a protocol log recognised in the connection: `dns`, `http`, `ssl`, `ssh`, `ftp`, `ftp-data`, `dhcp` or `ntp` (see the sections on these logs). |
| `orig_bytes`, `resp_bytes` | TCP: the sequence space each side used, from its first sequence number to the highest one sent or acknowledged (SYN and FIN not counted); UDP: the sum of the UDP length fields minus 8; ICMP: bytes after the 8-byte header. |
| `conn_state` | TCP: Zeek's endpoint states (inactive, SYN sent, SYN-ACK sent, partial, established, closed, reset) moved by every segment, then mapped to `S0`, `S1`, `SF`, `REJ`, `S2`, `S3`, `RSTO`, `RSTR`, `RSTOS0`, `RSTRH`, `SH`, `SHR`, `OTH` as Zeek's `conn_state` script function does. UDP: `SF` when both sides sent, `S0` (originator only), `SHR` (responder only), `OTH` (neither: a UDP length below 8 does not count). ICMP and others: `OTH`. |
| `history` | every letter of the documentation: `S`, `H`, `A`, `D`, `F`, `R`, `I` (FIN+RST), `Q` (SYN with FIN or RST), `T` (retransmission: a data segment that does not pass the highest sequence number), `W` (zero window, not with or after a RST or once the peer closed), `G` (content gap, reported when the peer acknowledges data that was never seen, while both sides are established), `C` (bad checksum, with `--checksums`), `X` (a reassembly limit, or a DNS message with more than 25 questions), `^` (flip). Upper case for the originator. `A`, `D`, `I`, `Q` once per side; `S`, `H`, `F`, `R` again when the sequence number differs; `T`, `W`, `G`, `C` at the 1st, 10th, 100th... time. |
| `local_orig`, `local_resp` | membership in Zeek's default `Site::private_address_space`. |
| `missed_bytes` | bytes of the content gaps. `tunnel_parents` is always `-`. |
| `ip_proto` | the IP protocol number. |

The first connection of `corpus/synthetic/tcp_teardown.pcap`, and the letter each frame adds to `history`:

![Ten frames between 10.0.0.5 and 10.0.0.9: SYN, SYN+ACK, ACK, request, ACK, response, then FIN and ACK from each side. History grows from S to ShADadFf, conn_state is SF](images/tcp-history.svg)

Connections on the same endpoints are split as Zeek removes them:

- after the inactivity timeouts (TCP 5 min, UDP/ICMP/other 1 min; FTP, SSH and TCP ports 21, 22,
  23 and 513 one hour);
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

`oxiwatch --checksums` checks IPv4 header, TCP, UDP and ICMP checksums as Zeek does without `-C`: a
bad IPv4 header is dropped, a bad TCP or UDP segment is recorded as `C`/`c` and otherwise ignored
(its data later shows as a gap, and the protocol analyzers do not get it). By default checksums are
ignored, like `zeek -C`, because captures taken on the sending host often carry checksums the
network card fills in later.

Rows are written sorted by start time, except [live](#live-capture--i). Zeek writes a row when the connection is removed, so its
order differs; the comparison sorts both.

## Agreement with Zeek

Reference: Zeek 9.0.2, `zeek -C -r <capture>`, official `zeek/zeek` container image.
`tools/zeek/compare.py` matches rows on (proto, endpoints, ts) and compares every other
column except `uid`:

```
python3 tools/zeek/compare.py <dir> --zeek "docker run --rm -v {dir}:/w -w /w zeek/zeek:latest zeek -C -r in.pcap"
```

In CI on `main` at `8f1bab0f` (2026-12-23, [run](https://github.com/vchernoy/oxishark/actions/runs/51450250682)), on the 137 captures in
this repository, most of them synthetic edge cases (Zeek reads 135; it refuses the two of link type 14):

| log | Zeek's rows | missing | extra | equal cells in the rows found |
|---|---:|---:|---:|---:|
| `conn.log` | 2591 | 80 | 79 | 52712 of 52731 (99.96%) |
| `dns.log` | 2289 | 26 | 28 | 56457 of 56525 (99.88%) |
| `http.log` | 1056 | 1 | 0 | all 28485 |
| `ssl.log` | 568 | 0 | 0 | 9651 of 9656 (99.95%) |
| `x509.log` | 184 | 0 | 0 | all 4048 |
| `files.log` | 741 | 0 | 0 | all 18375 |
| `ftp.log` | 170 | 0 | 0 | all 2890 |
| `ssh.log` | 165 | 0 | 0 | all 2805 |
| `dhcp.log` | 84 | 0 | 0 | all 1176 |
| `ntp.log`, `ntp_control.log`, `ntp_private.log` | 93 | 0 | 0 | all 1467 |

Most of the missing `conn.log` rows have an extra row beside them: the connection is there with originator and
responder exchanged. That is so for 25 DNS connections over TCP that start with the answer (#642, and 25 of the
missing `dns.log` rows), 29 DHCP broadcasts (#643), 2 NTP connections (#644) and most of the 18 ICMP and ICMPv6
rows. The rest are link layers that Zeek decodes differently (see below). The 29 DHCP rows have been fixed since
that run.

`tests/zeek.rs` keeps Zeek's logs for 15 captures (`tests/data/*.zeek-conn.log`, the generated
captures next to them) and fails on any new difference.

## Known differences (not done yet)

- `service` names only the protocols that have a log here (DNS, HTTP, TLS, SSH, FTP, DHCP and NTP);
  Zeek has analyzers for many more.
- Tunnels (VXLAN, GRE, IP-in-IP) are logged as the outer connection only; Zeek also logs the
  inner one with `tunnel_parents`.
- `X` is produced for TCP reassembly limits and DNS question counts only (not for other
  analyzer limits).
- The link layer is decoded by oxishark's dissection, which follows tshark: Zeek does not decode
  some link types (DLT 14 raw IP, some BSD loopback and PPP variants, radiotap details), reads
  IPv4 in a DLT 229 (IPv6) capture, and reads an IPv4 packet behind an Ethernet type that says
  IPv6; those rows differ (`corpus/synthetic/{loop,null,ppp,radiotap,rawip_229,rawip_dlt14}`,
  `web/examples/bad.pcap`).

## Live capture (`-i`)

```
oxiwatch -D                                       # the interfaces
oxiwatch -i eth0 -d logs                          # until Ctrl+C
oxiwatch -i eth0 -f 'tcp port 80' --stdout --log http --json
oxiwatch -i eth0 --rules my.rules --stdout --log notice    # alerts as they are raised
tcpdump -U -w - -i eth0 | oxiwatch -l -r - -d logs
```

`-i` starts an installed `dumpcap` or `tcpdump`, as [`oxishark -i`](live-input.md#live-capture-from-an-interface)
does, with the same `-f`, `-s`, `-p`, `-c`, `-a duration:<s>` (needs `dumpcap`), `-a packets:<n>` and `-D`. One interface is
possible. Without either program the message says what to install. A capture needs the right for it: on Linux
`sudo "$(command -v oxiwatch)" -i eth0 -d logs`, or [another way](cli-reference.md#live-capture).

**When a row is written.** Once nothing can change it any more, while the capture goes on:

| rows | written |
|---|---|
| `conn.log`, `ssl.log`, `files.log`, `ssh.log` without a successful login | when the connection is removed: 5 s after its close, 5 s after a SYN without an answer, about 10 to 20 s after the last packet on a UDP DNS port, otherwise once it has been quiet for the inactivity timeout and a minute more (UDP and ICMP 2 min, TCP 6 min, SSH and FTP an hour) |
| `http.log` | on an intact HTTP/1.x keep-alive connection, when the final reply including its body and trailers is complete and the request is finished. Pipelined rows keep request order. Pending transactions and responses delimited by connection close wait for connection removal. |
| `dns.log` | with the reply; a query without one when its connection is removed |
| `x509.log`, `ftp.log`, the NTP logs, `ssh.log` with a successful login | with the packet that completes the row |
| `dhcp.log` | with the first packet after the transaction has expired |
| `notice.log` (`--rules`) | with the row that makes the alert true, see [Rules on a live capture](#rules-on-a-live-capture) |
| everything else | when the capture ends |

Then up to 1 s passes until the time goes on (see below) and up to 200 ms until the row is in the file,
together with others. A new `conn.log` is there from the start. An existing `conn.log` and all other logs are written
from their first row. `#close` comes at the end. `--json` works as
for a file. `-l` does the same for `-r`, where the times are those of the packets alone. When a pipe pauses in the
middle of a packet (a writer that fills blocks, like `tcpdump` without `-U`), the rows of the last 200 ms wait for the rest of it.

**Order.** Rows are in the order in which they were finished, as in Zeek, not sorted by start time as `-r`
writes them. Apart from that they are the rows, cell by cell, that `-r` gives for the same packets
(`tests/stream.rs` compares them on every capture of the repository).

**Time without packets.** The time is that of the latest packet, as for a file. When nothing arrives, it goes on by the
clock of the computer every second, one second behind, for a packet may still be on its way. Only what the next packet would end in any
case, whenever it comes, ends then; a timer that would decide by the time of that packet waits for it. So silence never changes how packets are
divided into connections. One cell can differ: `timed_out` in `files.log`, when a transfer
stalls and only the silence after it tells that it was given up. With `-r` and `-l` a pause in a pipe means nothing. On Windows the time goes on with
packets only.

**Times that jump.** A clock may be set, or a packet have a wrong time. Silence is counted from the time and the arrival of the latest packet, not from
the latest time so far, and it stops when the clock of the computer is set back. In the search for quiet connections a time far ahead counts only
once all packets for 10 s, by their own times, have been that late. So one wrong time neither ends a busy connection nor keeps the rows of
quiet ones back. Recurrent zero timestamps no longer reset the streaming packet sweep clock; their original
values are still used for packet accounting and log rows, not replaced by estimated times. A capture with no
advancing timestamps cannot use an elapsed-time sweep. Other clock jumps are handled as before.
Two differences from a file run remain, both for UDP and ICMP when the times go back by more than a minute: a connection that had ended by
silence, or that ended while the times were ahead for longer than those 10 s, is one row in a file if its packets go on after the step, and two live.
A connection whose own time is ahead stays open until the others have come to it, or until the end.

**Memory** follows the open connections, as rows are not kept after they were written: 300,000 one-packet connections, 200 a second,
take 24 MB with `-l`, and three times as many take the same. The requests of an open HTTP connection are kept until it ends.
Rules keep what they need of the rows that match, for a limited time and up to 64 MiB each, see
[below](#rules-on-a-live-capture).

**The end.** Ctrl+C, SIGTERM, SIGHUP, `-c`, `-a` or a closed `--stdout` stop the capture program. The packets that it still has are read, all
rows are written and the exit code is 0. A program that fails gives its message and exit code; the logs have what arrived
before. If it fails before it begins, the logs of an earlier run stay as they are. Packets that the system dropped are reported.

## Next

1. Close the gaps above, most used first: tunnels.
2. More logs: `analyzer.log` (#696).

## Connections in the web page

The **Connections** tab next to the packet list shows the `conn.log` view of the same file, computed
in the browser by the same code (`oxiwatch` without its `cli` feature, so without file and signal
handling):

- one row per connection: start, endpoints, protocol, service, duration, bytes each way, packets,
  state and history;
- the state as a short label with colour (for example green `SF` "completed normally", amber
  `S0` "no answer", red `REJ`/`RSTO`/`RSTR` "rejected or reset"), the full meaning on hover;
- `history` drawn as a row of small letter chips, upper case on one side and lower case on the
  other, so a handshake, data and close read at a glance;
- sorting by any column; the page's display filter restricts the frames counted (filters on
  connection columns such as `conn_state == "REJ"` would come later);
- clicking a connection sets a display filter for its packets: both addresses, both ports and the
  range of its frame numbers, `frame.number in {first..last}` (see [below](#the-packets-of-a-row));
- a "Download conn.log" button that saves the exact text `oxiwatch` writes, for Zeek tooling;
- a **Log** picker for the protocol logs of the same pass (`dns.log`, `http.log`, `ssl.log`,
  `x509.log`, `files.log`, `ftp.log`, `ssh.log`, `dhcp.log`, the NTP logs): Zeek's columns, sorting, a download of the same text as
  `oxiwatch --stdout --log <name>`, and a click on a row filters the packets of its connection
  (by `uid`, or every connection of a `dhcp.log` row's `uids`; an `x509.log` row names none and leads to the
  first connection whose chain in `ssl.log` lists its fingerprint). The rows come from
  `Logs::finish_with_conns`, so they are the ones `oxiwatch` writes at the end of the capture.

### The packets of a row

Several connections may use the same addresses and ports, one after the other. `oxiwatch` keeps the
numbers of the first and the last frame of each (`Conn::frames`, 12 bytes; no column of a log shows
them), and `log::selector` adds them to the filter.

Between connections on the same endpoints this is exact: every packet goes to the one connection
that is open on them, so their frames never overlap, also when a late packet of the old connection
comes after the SYN of the new one. Such a packet counts for the new row, as in Zeek, and is among
the packets that the row shows. `tcp.stream` would not do: it goes on where Zeek's timers have
split a connection. A fragmented datagram counts from its first fragment on, which may come before the
last frame of the connection before.

On the captures in this repository 2699 of 2731 rows select exactly the frames that they count
(2477 with addresses and ports alone). The others still show packets of the same time from

- a connection between the same hosts with the two ports exchanged (`A:1 > B:2` and `B:1 > A:2`), or
  of another ICMP type;
- frames with these addresses and ports that no row counts, as Zeek drops them (a wrong length in the
  header, for example).

An alert or a `dhcp.log` row of several connections selects the packets of all of them. The ranges of
connections on the same endpoints are in one list, for example `frame.number in {21..25, 26}`.
For more than 1,000 distinct connections the browser uses a single set of frame numbers to stay
within the display filter's operator limit. It combines consecutive frames into ranges and leaves
gaps for unrelated packets and packets excluded from the statistics pass. Each reassembled datagram
contributes the frame that completed it. This selection is specific to the current capture.

## dns.log

`src/analyzers/dns.rs` writes Zeek's `dns.log`: one row per DNS query and its reply, with Zeek 9's
26 default columns in Zeek's order (`ts`, `uid`, `id.*`, `proto`, `trans_id`, `rtt`, `query`,
`qclass`/`qclass_name`, `qtype`/`qtype_name`, `rcode`/`rcode_name`, `AA`, `TC`, `RD`, `RA`, `Z`,
`answers`, `TTLs`, `rejected`, `opcode`/`opcode_name`).

```
oxiwatch -r capture.pcap                       # writes conn.log and dns.log
oxiwatch -r capture.pcap --stdout --log dns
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
- A row has what was known when the script writes it. The end of a message with another opcode on port 137 (a NetBIOS refresh, say) can complete a
  query that still waits; its reply then gives a second row, with the answer, as the script writes the record again. Up to
  0.0.4 both rows had the answer.
- Which fields a message fills follows that script: `RD`, `TC`, `Z`, `qclass` and `qtype` come from
  the query; `rcode` from the reply; `AA`, `RA`, `rtt` and `query` (when the query was not seen)
  only from an answer record; `rejected` for a reply without any record, or with an error code and
  no question. A zero round trip leaves `rtt` unset.
- The roles of a connection are those of the connection table, which turns connections around as
  Zeek does (by likely server ports, and for DNS when the first message is a reply sent by the
  originator); the analyzer is attached by the responder's port before that DNS flip.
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
  (`Analyzer::decides_service`); oxishark's own dissection no longer decides `dns` in `oxiwatch`.
- The browser's **Connections** tab uses the same analyzers (`Logs::conns`), so its `service`
  column and its "Download conn.log" stay equal to `oxiwatch`'s `conn.log`.

### Agreement with Zeek

Reference: Zeek 9.0.2 (`zeek -C -r in.pcap`, official container image); `tools/zeek/compare.py
<dir> --log dns` matches rows on `ts`, `id.*` and `trans_id`. On 2026-12-22:

| captures | Zeek rows | rows matched | cells equal |
|---|---|---|---|
| the 13 captures of the repository with DNS in Zeek's output | 138 | 137 (+2 extra) | 3425 of 3425 |
| `gen_zeek_dns.py`: `zeek_dns_udp`, `zeek_dns_records`, `zeek_dns_tcp` | 339 | 339 | 8450 of 8450 |
| `gen_zeek_dns.py --random 1`, `2`, `3` (1,800 connections of random messages) | 4064 | 4064 | 101003 of 101025 (99.98%) |

`tests/zeek_dns.rs` keeps Zeek's `dns.log` for eight captures (five from the repository and the
three generated ones, in `tests/data/`) and fails on any difference, and checks `conn.log`'s
`service` against Zeek's for the generated ones.

### Known differences

- The 3 unmatched rows of the repository captures come from link types 229 and 14
  (`corpus/synthetic/rawip_*`), which oxiwatch and Zeek decode differently, as in `conn.log`.
- In random, heavily damaged messages a few records are still decoded differently (22 cells in
  4064 rows): records whose length is wrong for their type and are followed by more damage.
- NetBIOS name service replies (types NB and NBSTAT) are decoded for their length only, as Zeek
  reports nothing for them; `decode_netbios_name` is emulated for query names of 32 letters.

### Zeek source read

Zeek's documentation does not describe how its DNS parser handles damaged messages. Besides its
documentation and output, these parts of Zeek were read, and the behaviour reimplemented, not
copied: the DNS script `base/protocols/dns/main.zeek` (pairing, which field comes from which event),
`base/frameworks/analyzer/dpd.zeek` (protocol violations and `service`), the defaults in
`init-bare.zeek` (`dns_max_queries`, `dns_skip_all_auth`/`addl`), and in `src/analyzer/protocol/dns/DNS.cc`
`ParseMessage` (confirmation and violations), `ParseAnswer` (dynamic update records, empty records),
`ParseRR_AAAA`, `ParseRR_NSEC3`, `ParseRR_NAPTR`, `ParseRR_TXT`, `ParseRR_HINFO` and the `Extract*`
and `extract_char_string` helpers (how a field past the end of the record or message is read).

## ssl.log

`ssl.log` has one row per TCP connection that carries a TLS (or SSL 3.0) handshake, with Zeek 9's
18 default columns. Nothing is decrypted: everything comes from the records and handshake messages
sent in clear (`src/analyzers/ssl.rs`). A connection with a TLS hello also gets `service` `ssl`
in `conn.log`.

How it works: each direction of the TCP connection is put back in sequence order (out-of-order
and repeated segments are handled), cut into TLS records, and handshake messages are reassembled
across records. A connection is looked at when the start of either direction matches Zeek's
`dpd_tls_client` or `dpd_tls_server` signature, or when the responder port is one of Zeek's
`SSL::ssl_ports` (443, 465, 563, 585, 614, 636, 989, 990, 992, 993, 995, 5223). As in Zeek, reading
stops once both sides encrypt (the session is established); the row then holds what the handshake
showed.

| column | how it is filled |
|---|---|
| `ts` | the packet that completed the first TLS record |
| `version` | the server's `supported_versions` extension, else the `ServerHello` version |
| `cipher` | the `ServerHello` cipher suite |
| `curve` | the server's `key_share` group (TLS 1.3) or the named curve of an ECDHE `ServerKeyExchange` |
| `server_name` | the first host name of the client's SNI extension |
| `resumed` | TLS 1.2 and older: the server echoes the session id the client offered, or a client that sent a session ticket with an empty session id sends `ChangeCipherSpec` without a `ClientKeyExchange`; TLS 1.3: the server accepts the client's `pre_shared_key` |
| `last_alert` | the last alert sent in clear by either side |
| `next_protocol` | the server's ALPN choice (TLS 1.2 and older; TLS 1.3 encrypts it) |
| `established` | both sides started encrypting: after their `ChangeCipherSpec` (TLS 1.2 and older), or their first application-data record (TLS 1.3) |
| `ssl_history` | one letter per handshake message, `ChangeCipherSpec` (`i`), alert (`l`) and heartbeat (`b`), upper case for the client; a `ServerHello` that is a `HelloRetryRequest` is `j`; at most 100 letters |
| `cert_chain_fps`, `client_cert_chain_fps` | SHA-256 of each certificate of the server's and the client's `Certificate` message, once any was seen (`(empty)` for a side that sent none) |
| `sni_matches_cert` | whether the SNI name is one of the server certificate's DNS names (its common names when it has none), with a `*` left-most label for one label; case-sensitive, as Zeek |

The names of versions, cipher suites, groups and alerts are Zeek's own, read from its output:
`tools/corpus/gen_tls_sweep.py` writes one handshake per value (all 65536 cipher suites, 256
alerts, ranges of groups and versions), and `tools/zeek/ssl_names.py` turns Zeek's `ssl.log` into
`src/analyzers/ssl/names.rs`. Values Zeek does not name are `unknown-N`, as in Zeek.

Observed with Zeek 9.0.2 and reproduced: without the responder's SYN-ACK only the client's data up
to its `ClientHello` is analyzed, and without any handshake packet the connection is not analyzed
(`tls_partial.pcap`).

Zeek's scripts `base/protocols/ssl/main.zeek`, `files.zeek` and `dpd.sig` (BSD) were read where the
documentation is silent: how events fill `resumed`, `ssl_history`, `established`,
`cert_chain_fps` and `sni_matches_cert`, and the detection signatures. Zeek's C++/binpac TLS parser
was not read; record and message formats come from the RFCs (5246, 8446, 6066, 7301, 5280).

### Fingerprints (`--fingerprints`)

Lists of known malware name a TLS or SSH client by a hash of what its first message offers.
`oxiwatch --fingerprints` adds these columns after Zeek's own:

| Log | Column | Value |
|---|---|---|
| `ssl.log` | `ja3` | [JA3](https://github.com/salesforce/ja3) of the `ClientHello`: the MD5 of its version, cipher suites, extensions, groups and point formats |
| `ssl.log` | `ja3s` | JA3S of the `ServerHello`: the MD5 of its version, cipher suite and extensions |
| `ssl.log` | `ja4` | [JA4](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) of the `ClientHello` |
| `ssh.log` | `hassh` | [HASSH](https://github.com/salesforce/hassh) of the client: the MD5 of the key exchange, encryption, MAC and compression algorithms (client to server) of its KEXINIT, with `;` between the four lists |
| `ssh.log` | `hasshServer` | the same of the server, with its lists for the direction to the client |

Without the option the logs are byte for byte the ones described above, as Zeek writes them without
its packages. The option also has other names: `oxishark --ox-fingerprints` with `--ox-log` or `--ox-rules`,
and the box above `ssl.log` and `ssh.log` in the page's Connections tab.

**A rule that names one of the columns switches them on**, in `oxiwatch`, in `oxishark --ox-rules` and
in the page (which reads the capture again), so the logs that are written have the cells that
the rule saw. With `--logs` a rule reads the columns that are there; when a log does not have one,
a note says so, as the rule cannot fire then.

```
# Known clients of malware, one MD5 per line.
set bad_ja3 text from "ja3.txt"

rule TLS::Known_Bad_Client {
    log    ssl
    where  ja3 in $bad_ja3
    group  id.orig_h, ja3
    above  0
}
```

- The TLS values are computed by the code of the packet fields `tls.handshake.ja3`, `.ja3s` and `.ja4`
  (`oxishark_core::fingerprint`) on the message that the analyzer has put together, so a hello that
  was split, reordered or repeated gives the same value as the field. Where a part of the hello is
  missing from the capture there is no value, as there is no field.
- With several hellos (a `HelloRetryRequest`) the client's are those of its first `ClientHello`, which
  does not depend on the server, and `ja3s` is that of the `ServerHello` that follows the retry.
  A server whose SYN-ACK is missing has no `ja3s`, as it has no other column, and neither has one whose
  client's hello has a segment missing from the capture.
- An unset column is `-`. A side that sent no KEXINIT, or one that the parser did not reach (see
  [ssh.log](#sshlog)), has no HASSH.
- The names are those of the Zeek packages, by their documentation (`zkg install ja3`, `foxio/ja4` and
  `hassh`). The HASSH package also writes `hasshVersion`, `hasshAlgorithms`, `hasshServerAlgorithms`,
  `cshka` and `sshka`; these are not here. Neither are the other methods of the JA4+ family
  (JA4S, JA4H, JA4X, ...): they have a licence of their own, while JA4 for TLS clients is BSD like JA3.
- Checked on 2026-12-25: `ssl.log` against the packet fields for 708 connections in the captures of the
  repository (equal, but for `ja3s` of 8 servers without a SYN-ACK), and `ssh.log` against tshark
  4.2.2's `ssh.kex.hassh` and `ssh.kex.hasshserver` for the 50 recorded sessions of
  `zeek_ssh_live.pcap.gz` on port 22 (equal), and the client that the HASSH description gives with its
  hash. The output of the Zeek packages themselves was not compared.
  `tools/corpus/gen_fingerprints.py` writes `tests/data/fingerprints.pcap`, whose values it computes
  on its own.

### Agreement

On 2026-12-22: `web/examples/varied.pcap` and 11 captures of real handshakes recorded on loopback
with OpenSSL 3.0 by `tools/corpus/gen_tls.py` (TLS 1.0 to 1.3, SNI, ALPN, session id, ticket
and PSK resumption, HelloRetryRequest, client certificates, version and cipher mismatches, a
rejected certificate, a server closing without an answer, handshakes split into 60-byte segments,
reordered and repeated segments, TLS 1.3 without middlebox compatibility, plain HTTP on port 443,
missed SYN or SYN-ACK): all 33 rows found, all 561 cells equal, and every `conn.log` `service`
equal. The four sweeps (71424 synthetic handshakes) agree in every cell of `ssl.log` and
`conn.log`. `tests/zeek_ssl.rs` keeps these captures (and the alert sweep) with Zeek's logs.

### Known differences

- STARTTLS (SMTP, IMAP, POP3, XMPP, ...) is not followed: TLS is only found at the start of a TCP
  connection. DTLS (UDP) is not analyzed.
- SSL 2.0 `ClientHello` records are not read.
- The client is always the originator. Zeek has a `^` letter for a `ClientHello` sent by the
  responder (seen with DTLS); this was not reproduced over TCP.
- `sni_matches_cert` does not consider IP addresses or partial
  wildcards (`w*.example.com`).
- Not verified against Zeek: TLS 1.3 early data, record types other than 20 to 24 (oxiwatch stops
  reading the connection), and a `HelloRetryRequest` that ends the connection (oxiwatch reports its
  group as `curve`).

## x509.log

`x509.log` has one row per certificate seen in a TLS handshake, with Zeek 9's 22 default columns.
The `ssl.log` analyzer hands every certificate of a `Certificate` message to
`src/analyzers/ssl/x509.rs`; there is no second pass over the packets. In TLS 1.3 certificates are
encrypted, so they appear in neither tool's log.

| column | how it is filled |
|---|---|
| `ts` | the packet that completed the `Certificate` message |
| `fingerprint` | SHA-256 of the certificate, the value in `ssl.log`'s `cert_chain_fps` |
| `certificate.version`, `.serial` | the version number (3 for X.509v3); the serial number in hexadecimal, negative ones with `-`, a `\` and a line break after every 35 bytes, as OpenSSL prints it |
| `certificate.subject`, `.issuer` | the name as OpenSSL writes it for RFC 2253: last part first, `,` between and `+` inside parts, special characters escaped with `\`, control and non-ASCII bytes as `\XX`; an unknown attribute by its dotted identifier and `#` with the value's bytes; at most 2047 characters |
| `certificate.not_valid_before`, `.not_valid_after` | the validity dates |
| `certificate.key_alg`, `.sig_alg` | OpenSSL's long names; an unknown key algorithm by its dotted identifier, an unknown signature algorithm as `(empty)` |
| `certificate.key_type`, `.key_length` | `rsa`, `dsa`, `ecdsa`, or OpenSSL's name (`ED25519`, `RSA-PSS`, `ML-DSA-65`, ...), and the size in bits (for a curve, of its order); `-` for a key that does not decode |
| `certificate.exponent`, `.curve` | the RSA exponent in decimal; the name of the elliptic curve |
| `san.dns`, `.uri`, `.email`, `.ip` | the names of the `subjectAltName` extension, at most 500 of a kind and 1500 in all |
| `basic_constraints.ca`, `.path_len` | the `basicConstraints` extension |
| `host_cert`, `client_cert` | whether it is the first certificate of its message; whether the client sent it |

A certificate is logged the first time it is seen, and again only a day later or in another role
(`host_cert`, `client_cert`), as Zeek does (`X509::relog_known_certificates_after`). For that
`oxiwatch` keeps one key per certificate, at most 1,000,000 (Zeek's
`X509::known_log_certs_maximum_size`).

A curve that a key spells out instead of naming is named only when its generator is the standard
one, so a certificate made for CVE-2020-0601 shows `ecdsa` with an unset `certificate.curve`.

What counts as a certificate is OpenSSL's decision in Zeek, and `oxiwatch` follows what it was
seen to accept: exact structure and types, whole numbers in the shortest form, name strings that
decode. The dates are not checked beyond their length, and odd ones come out as in Zeek: digits
are not validated, a year up to 1900 counts from 1900, a UTCTime with a time zone is `0`, and a
GeneralizedTime with a zone `+HHMM` moves by HHMM taken as minutes and seconds (the first digit
counting ten).

The names come from Zeek's output: `tools/corpus/gen_x509.py --oids` writes a certificate per
object identifier that OpenSSL lists, and `tools/zeek/x509_names.py` turns Zeek's log into
`src/analyzers/ssl/oids.rs`; the curves are in `src/analyzers/ssl/curves.rs`.

Zeek source read: the scripts `base/files/x509/main.zeek`, `certificate-event-cache.zeek` and
`log-ocsp.zeek` (columns, the roles, when a certificate is logged again, the limits). Zeek's C++
code was not read.

### Agreement (x509.log)

On 2026-12-22, Zeek 9.0.2: all 179 rows in the repository's captures found and all their cells
equal, 158 of them from `tools/corpus/gen_x509.py` (`tests/data/tls/x509_cases.pcap.gz`: names with
every string type and escape, serial numbers, dates, 17 kinds of keys, extensions, damaged
certificates, chains, client certificates, repeats). `gen_x509.py --random` with seeds 1 to 4
(12,000 connections, one certificate in seven with a flipped bit): all 7399 rows found, 99.78% of
the cells equal; all but two of the others are the first point below.

### Known differences (x509.log)

- A public key that is not a point on its curve is not noticed: Zeek leaves `key_type`,
  `key_length` and `curve` unset.
- Certificates in other places than TLS handshakes (HTTP bodies of type `application/pkix-cert`)
  are not logged.
- Object identifiers that are neither name attributes nor algorithms are not in the name tables;
  curves spelled out in a key are recognised only for P-224, P-256, P-384, P-521 and secp256k1.
- An RSA exponent of more than 2048 bytes is left unset (Zeek writes its first 4096 digits).
- Zeek also limits all the text of a row to about 256,000 bytes; `oxiwatch` does not.
- Zeek hashes a certificate after writing it again: one whose signature algorithm is not in the
  shortest encoding gets another `fingerprint`.
- Certificates with indefinite lengths or a constructed signature are not read. A single empty `subjectAltName` entry is an
  empty list with `--json`.
- Zeek's `validate-certs`, `log-hostcerts-only` and other policy scripts are not modelled: there
  is no `validation_status`.

## http.log

`crates/oxiwatch/src/analyzers/http/`: one row per HTTP/1.x request and its reply, in Zeek 9's
default columns and order (`ts` … `resp_mime_types`, 30 columns).

How it works:

- Each direction of a TCP connection is put back in sequence order (retransmitted and overlapping
  bytes once, out-of-order segments held until the hole is filled or the other side acknowledges
  the missing bytes, see [Packets missing from the capture](#packets-missing-from-the-capture)). Every segment's data is handed on as one delivery, as Zeek does, because
  some of Zeek's line handling depends on where segments end.
- A connection is followed only from the originator's SYN (Zeek ignores partial connections). It is
  HTTP on Zeek's HTTP ports (80, 81, 631, 1080, 3128, 8000, 8080, 8888) or, on any other port, when
  the client's first line is a request line with an upper-case method and an `HTTP/` version, or
  the server's first line is a status line.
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
(violations), `base/protocols/http/main.zeek` (requests waiting for a reply) and the file signatures in `base/frameworks/files/magic/*.sig` for the MIME types
below.

### Agreement with Zeek

Reference Zeek 9.0.2 (`zeek -C -r`), `tools/zeek/compare.py <dir> --log http` (rows matched on
`ts`, endpoints and `trans_depth`; file ids not compared; sets compared as sets), on 2026-12-22:

- the 7 captures in the repository with HTTP (39 rows): all rows found, all cells equal;
- `crates/oxiwatch/tests/data/http_cases.pcap` (87 rows, written by
  `tools/corpus/gen_http_zeek.py`: bodies of each kind, gzip/deflate, multipart, pipelining, split,
  reordered and retransmitted segments, 1xx, HEAD/204/304, HTTP/0.9, CONNECT, upgrade, escapes, odd
  lines and lengths): all rows found, all cells equal;
- seeded random conversations (`gen_http_zeek.py --random SEED`, seeds 1–9, 7952 rows): 3 rows
  missing, 214618 of 214623 cells of matched rows equal; one capture of 20000 random conversations
  (48311 rows): 38 rows missing, 4 extra, 99.99% of cells equal.

`tests/zeek_http.rs` keeps Zeek's logs for all of these captures but the random ones and fails on
any difference; it also runs every capture in the repository through the analyzer.

### Known differences (http.log)

- The file ids in `orig_fuids`/`resp_fuids` differ, as Zeek's are random; they name the same rows of
  [files.log](#fileslog).
- MIME types: only the signatures for `text/html`, `text/plain`, `text/json`, `text/ini`,
  `application/xml`, PNG, GIF, JPEG, WebP, PDF, ZIP, gzip and `MZ` executables are implemented;
  Zeek knows hundreds more and may name a more specific type.
- After a protocol violation, Zeek's DPD can attach a new HTTP analyzer later in the connection
  (when a reply matches its signature) and replay the start of the stream: it then logs some
  requests a second time. oxiwatch does not (the missing rows in the random runs).
- Holes: see [Packets missing from the capture](#packets-missing-from-the-capture).
- Partial-content (206) bodies (#829) and the `tags` added by optional scripts are
  not handled; `tags` is always `(empty)`.
- Policy scripts (`password` logging, `HTTP::default_capture_password`) are not modelled.

## files.log

`files.log` has one row per file that went over a connection, with Zeek 9's 27 default columns: the
bodies of HTTP requests and replies, each part of a `multipart/*` body, and what each side sends on
an FTP data connection. The rows are sorted by `ts`. `src/analyzers/files.rs` follows a file and
writes its row; the HTTP and FTP analyzers feed it.

How it works:

- `fuid` (`F` and 17 characters) is made from the connection's `uid`, the direction, the number of
  the transaction and the part of the body, so it is the same on every run. `http.log`
  (`orig_fuids`, `resp_fuids`, at most 15 each) and `ftp.log` (`fuid`) name the row by it.
- `ts` and `duration` span the first and the last bytes that came, after content decoding. Zeek's
  clock does not go back: a packet older than the one before it counts at the time of that one.
- `seen_bytes` counts the bytes after content decoding, `missing_bytes` the holes (see
  [Packets missing from the capture](#packets-missing-from-the-capture)). `total_bytes` is the
  `Content-Length` of a body that is neither compressed nor multipart, or of the part.
- `mime_type` is judged by the first 4096 bytes, or by what came before a hole or the end, with the
  signatures of `http.log`. `filename` comes from the last `Content-Disposition` or `Content-Type`
  header that has one.
- A `multipart/*` body is read by its lines as they come, also when it is chunked, and ends with the
  closing delimiter or with the line that reaches its `Content-Length`. A part with a
  `Content-Length` of its own has that many bytes.
- `gzip`, `x-gzip` and `deflate` bodies are decoded, whichever of the three the header says. The 4096
  bytes in which damage shows are not counted, and nothing after them. A compressed `multipart/*`
  body has no files.
- A file without data for two minutes is given up (`timedout`), and what comes later is a new row
  with the same `fuid`. Zeek looks every two minutes, at the first packet of the capture after that
  time, and so does `oxiwatch`.
- When packets that would have followed a body are missing, Zeek takes them for a file too: a row with
  `seen_bytes` 0.
- Per file, up to 4096 first bytes are kept, until its type is judged, and 1024 bytes of its name.

### Agreement with Zeek (files.log)

Reference: Zeek 9.0.2 (`zeek -C -r in.pcap`). On 2026-12-23:

| captures | Zeek rows | rows matched | cells equal |
|---|---|---|---|
| the captures in the repository (all with files) | 741 | 741 | all |
| `web/examples/varied.pcap` repeated to about 11,000 connections, 2% of the packets removed | 11331 | 11331 | all |
| the same, 10% removed | 8800 | 8800 | all |

The file ids in `http.log` and `ftp.log` name the same rows in all of them.
`tools/corpus/gen_zeek_files.py` writes the capture with pauses, names and multipart bodies;
`tests/zeek_files.rs` keeps Zeek's logs of it and of the HTTP, FTP and lossy captures.

### Known differences (files.log)

- `mime_type`: see [http.log](#httplog), only the common signatures are implemented.
- Replies to requests with a `Range` header are files of their own here. Zeek puts all ranges of one
  URL that a client asks for into one file, also over several connections (#829).
- After a hole in a compressed body `seen_bytes` can be a few percent off. When the hole is within the
  first 32 KiB of a body that compresses badly (images, base64), Zeek decodes on for a while and
  `oxiwatch` stops at the hole.
- A chunked multipart body ends for Zeek at its closing delimiter, and the end of the chunks behind it
  is no HTTP (nor are other bytes behind the closing delimiter): both stop reading the connection there. Zeek may then read a short connection (up to
  1024 bytes) again from its start and write its rows twice.
- Inside a multipart body only `Content-Length`, `Content-Disposition` and `Content-Type` of a part
  count. Zeek also decodes parts in base64, quoted-printable or gzip (and such whole bodies), reads
  nested multipart bodies as more files, and takes `message/*` for a message of its own.
- A compressed multipart body ends for Zeek only with the connection (the next message of that side
  is lost); here with its own length. Zeek rarely finds a file in one.
- The first part of an upload whose reply came early (while the part's headers or first line were
  still coming) can have a file name or an entry in `http.log` more or less than in Zeek.
- Damaged compressed data can go unnoticed when it refers to bytes before its own start.
- When a file has been inactive for almost exactly two minutes at the check, `timedout` depends on
  the time of the next packet of the capture; `oxiwatch` knows it only for the latest packet. In a
  capture with long silences this window is as wide as they are.
- Hashes (`md5`, `sha1`, `sha256`), extraction and `analyzers` are never set: Zeek does not compute
  them by default either. Zeek's `files.log` also has files of other protocols (SMTP, SMB, Kerberos
  and more), which `oxiwatch` does not read.

Zeek source read: the scripts `base/frameworks/files/main.zeek`, `base/protocols/http/{main,files,
entities}.zeek` and `base/protocols/ftp/files.zeek`; where they are silent (inactive files, gaps, bytes
after a body), `src/file_analysis/{Manager,File,FileTimer}.cc`, `src/analyzer/protocol/file/File.cc`,
`src/analyzer/protocol/{http/HTTP,mime/MIME,zip/ZIP,tcp/ContentLine}.cc`, for the behaviour only.

## Packets missing from the capture

A capture often misses packets that the connection had. The analyzers wait for the missing bytes
only until the other side acknowledges them: from then on they are a hole, as in Zeek. Bytes behind
a hole that is never acknowledged are not read. What is held behind a hole is bounded per direction
(4 MiB for HTTP, 1 MiB for TLS, 256 KiB for SSH and FTP control connections; each segment counts 128
bytes more than its data). Done as Zeek 9.0.2 does:

- HTTP: a hole inside a body of known length (`Content-Length` or a chunk) counts toward the body's
  length and the direction is read on; a compressed body is decoded until its decoder finds it
  damaged. A hole anywhere else (a request or status line, headers, before the first byte of a body, a body that ends with
  the connection) ends the reading of that direction. Among the requests it also ends the reply that
  is being read then; replies are otherwise read on. Request headers read before the hole count.
- A line that is no request or reply makes Zeek give up a connection, but not one with holes.
- TLS and SSH: a hole in either direction ends the reading of both; the row has what was seen.
- FTP: the session goes on at the next line, see [ftp.log](#ftplog).
- On a port where the protocol has to be recognised first, recognition starts over after the hole.
- Without the responder's SYN-ACK nothing of the responder is read, and of the originator only what
  it sends before the responder's first packet.
- `service` is `http` only when a request was read, and `ssl` only when a `ClientHello` was.
- The data of a TCP segment that was cut by the snap length (`tcpdump -s`) is not read at all; it
  becomes a hole once it is acknowledged.

`tools/corpus/gen_zeek_holes.py` writes 279 connections, most of them with one packet missing (HTTP
exchanges in all framings, recorded TLS and SSH sessions) and some cut to 300 bytes per packet:
`conn.log`, `http.log`, `ssl.log`, `x509.log` and `ssh.log` (743 rows) equal Zeek's
(`tests/zeek_holes.rs`). With `web/examples/varied.pcap` repeated to about 11,000 connections and 2% or
10% of the packets removed at random, all 9516 and all 8533 `http.log` rows are equal.

Known differences:

- On a port that is not an HTTP port, a connection that lacks its first packets can be recognised a
  packet or two later by Zeek, or by only one of the two (about 6% of random exchanges with one to
  three packets lost).
- After a hole in a compressed body of which more than 32 KiB had come out, the length can be a few
  percent off: Zeek and oxiwatch do not notice the damage at the same byte.
- After a hole in a `multipart/*` body the length counts what came before the hole; Zeek counts less.
  Only inside a part with a `Content-Length` of its own do both read on.
- The reply to a lost `HEAD` request is read as if it had a body, by both, but garbage in it is not
  always measured alike.
- An acknowledgement almost 2^31 bytes ahead skips the stream; Zeek ignores it.

## Name and publishing

The tool was first called `oxilog`; it was renamed to `oxiwatch` (it watches connections, parses
protocols and raises alerts, and "log" read like a generic logger). The crate `oxiwatch` is
publishable on crates.io together with what it needs, in this order (cargo orders them itself
when given all three):

```
cargo publish -p oxishark-core -p oxishark-input -p oxiwatch
```

All crates share the workspace version. Releases after 0.0.2 ship `oxiwatch` in the same archive
as `oxishark`, and the install scripts and the Homebrew formula install both
([releasing.md](releasing.md)).

## Rules and notice.log

Most small Zeek scripts count something per host and raise a notice past a threshold: scan
detection, floods, error storms, brute force. `oxiwatch --rules <file>` does that without a
scripting language: a rule is a **filter**, a **grouping**, an **aggregate with a threshold** and a
**time window**, evaluated on the rows of a log, and every rule that fires writes a row of Zeek's
`notice.log`.

```
oxiwatch -r capture.pcap --rules crates/oxiwatch/rules/examples.rules   # conn.log, ..., notice.log
oxiwatch -r capture.pcap --rules my.rules --stdout --log notice
```

`--rules` may be given more than once (the files are read in order; a rule name may be used only
once in all of them, so `builtin.rules` and `examples.rules`, which share two names, do not go
together). A mistake in a file stops
oxiwatch before it reads the capture, with the file, line and what is wrong
(`my.rules: line 4: unknown column 'state' in conn.log`), exit status 1.

`oxiwatch --logs <dir> --rules <file>` evaluates the rules on logs that are there already, from Zeek
or from `oxiwatch`, instead of a capture, and writes only the new notices:

```
oxiwatch --logs /opt/zeek/logs/current --rules my.rules --stdout
```

- It reads the `<name>.log` files that the rules need, in Zeek's tab-separated format with its default
  separators and times (no JSON, no compressed files). For a day that ZeekControl has put away in
  parts, join them first: `zcat 2026-12-23/conn.*.log.gz > day/conn.log`. Columns are found by their names; others are left out, and
  a column that the file does not have is unset (with a note when it is a
  [fingerprint](#fingerprints---fingerprints)).
- Alerts in a `notice.log` there count for [rules over alerts](#rules-over-alerts), each at its own
  `ts` only: the file does not show what was suppressed. Alerts of the rules that run now are left
  out, as they are raised again.
- A `notice.log` in the directory is not replaced: use `-d` or `--stdout`.

### Rule file format

```
# A host that gets failed TCP connections on more than 50 ports within a minute.
rule Scan::Port_Scan {
    log      conn                                  # which log's rows (default: conn)
    where    proto == tcp and conn_state in {REJ, S0, RSTOS0}
    group    id.orig_h                             # one counter per value (or tuple)
    count    distinct id.resp_p                    # or: count / sum <column>
    above    50                                    # fires when the value is more than 50
    window   60s                                   # sliding; "60s fixed" for epochs
    suppress 1h                                    # default 1h, as Zeek's notices
    msg      "{id.orig_h} scanned at least {n} ports in {window}"
    sub      "last target {id.resp_h}:{id.resp_p}"
}
```

- A file is a list of `rule <Name> { ... }` blocks. The name becomes the notice's `note`
  (`Module::Name`, letters, digits, `_`). Inside, one `key value` statement per line (or several
  separated by `;`: `rule A { group id.orig_h; above 5 }`). `#` starts a comment outside quotes.
- `log`: `conn`, `dns`, `http`, `ssl`, `x509`, ... (any log oxiwatch writes), or `notice`, see
  [Rules over alerts](#rules-over-alerts). Columns are named as in that
  log's `#fields` line, and every name is checked when the file is read.
- `where` (optional, may be repeated: all must hold): a condition over the row's columns, in the
  style of oxishark's display filters: `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `startswith`,
  `endswith`, `in {a, b, ...}` (or `in` and one address, network or `"string"`), `and`/`&&`, `or`/`||`, `not`/`!`, parentheses, and a bare column
  name for "is set" (neither `-` nor `(empty)`). Values are bare words or `"strings"`. Cells are
  compared as numbers when both sides read as numbers (`id.resp_p < 1024`, `duration >= 0.5`; an
  unset `-` is never a number), as address ranges when the value is a CIDR block
  (`id.orig_h in 10.0.0.0/8`, `id.resp_h == 192.168.0.0/16`), as addresses when both are
  addresses, and otherwise as text (`conn_state == REJ`, `local_orig == T`). `<` and the others need
  a number on the right; for a duration also `5m` and the like.
- A condition can also compare two columns and calculate, see
  [Columns and calculations](#columns-and-calculations).
- `matches "<pattern>"` in a condition: the cell has a match of the regular expression anywhere in
  it, in the syntax of oxishark's display filters (any case unless the pattern has `(?-i)`; time
  grows linearly with the text for every pattern). Backslashes in the pattern stand as they are.
- `any(<column>)` in a condition tests each element of a list column (`any(answers) in
  10.0.0.0/8`), and `in $list` needs it for such a column; `len(<column>)` is the number of characters of a text or of elements of a list, 0
  when unset (`len(query) > 60`); a byte that the log writes as `\x80` counts as four. `matches`, `any()` and `in $list` do not hold for an unset cell,
  so `any(answers) != x` means "there is an answer other than x".
- `in $<name>` in a condition tests a named list, see [Lists](#lists).
- `group` (optional): columns separated by commas or spaces; without it the whole log is one
  group.
- `count` (the default) counts matching rows; `count distinct <column>` counts the distinct set
  values of a column in the window (unset cells are skipped); `sum <column>` adds a numeric
  column (unset cells count as 0).
- `above <number>` (required): the notice is raised when the value goes **above** the number
  ("more than 20 failed logins": `above 20`).
- `window <duration> [sliding|fixed]` (optional): durations are a number with `us`, `ms`, `s`,
  `m`, `h` or `d` (plain seconds without a unit). Without a window, rows count for the whole
  capture.
- `suppress <duration>` (default `1h`, Zeek's `Notice::default_suppression_interval`; `0`
  turns suppression off).
- `msg`, `sub` (optional): text with placeholders: `{n}` (the value), `{threshold}`, `{window}`
  (as written; `the capture` without a window), `{group}` (`col=value ...`), `{rule}`, and any column of the log, taken from the
  row that crossed the threshold (`{{`/`}}` for literal braces). The default `msg` says
  what was counted, the value, the threshold, the group and the window. `sub` is `-` when not
  given.

### Columns and calculations

Both sides of a comparison may be columns, and may calculate with numbers, times and durations:

```
where certificate.not_valid_after < ts                  # expired when it was seen
where certificate.not_valid_after < ts + 30d            # expires within 30 days (or has expired)
where certificate.not_valid_before > ts                 # not valid yet
where certificate.subject == certificate.issuer         # subject and issuer are the same
where orig_bytes * 8 / duration > 50000000              # faster than 50 Mbit/s
where (orig_bytes + resp_bytes) * 8 / duration > 50000000
where any(san.dns) == certificate.issuer
```

- **A bare word that is a column of the log is the column; a word in quotes is a text.** This holds on
  both sides of `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `startswith` and `endswith`. In a set
  (`in {a, b}`) every word is a text.
- `+`, `-`, `*`, `/` and parentheses, with `*` and `/` first. `+`, `-` and `/` need **spaces around
  them**, because a bare word may contain them (`x-y`, `text/html`, `10.0.0.0/8`): `ts+30d` is one
  word, and an error.
- Numbers are the `count`, `port` and `double` columns and `len(..)`; times and durations are the
  `time` and `interval` columns, and durations such as `30d`, `5m` or `200ms`. With a time or a
  duration, a plain number is seconds (`duration > 0.5`, `ts + 60`).
- A time minus a time is a duration, a time plus or minus a duration is a time. Durations are added,
  subtracted, and multiplied and divided by numbers; a duration divided by a duration is a number, and
  a number divided by a duration is a number per second. Anything else, such as `ts * 2`, is an error.
- Times are compared to the microsecond, also after adding and subtracting. Other calculations are
  those of 64-bit floating-point numbers, so `duration / 3 * 3 == duration` may not hold.
- **No value, no match.** The condition does not hold, whatever the operator, when a column that it
  compares or calculates with is unset or `(empty)`, or when the result is no finite number (a division
  by zero). So `a != b` for two columns needs both to be set, and `not a == b` does not. For
  one column and a value nothing has changed: `duration != 5` holds for an unset cell.
- Texts and `T`/`F` can only be equal or not (and texts searched). An address equals an address in any
  spelling, and also a text column that holds one (`host == id.resp_h`: a request to a bare address).
- A list column stands on the left, as `any(<column>)`.
- Mistakes stop with file and line: an unknown column, a text or an address in a calculation, a number
  or time compared with a text (`id.resp_p == ssh`), a time compared with a duration, a division by a
  zero that is written there.
- A word that may be meant in the other way is noted on the standard error (in the web page, under the
  rules), and the rule runs: a column such as `password` compared with a text column, or any
  column after `contains`, `startswith` and `endswith` (up to 0.0.4 these words were the text), a
  column's name in a set, a word that begins like a column (`id.source`), and an address or `T`/`F`
  column compared with something it can never equal. Quotes make all but the last a text, without a
  note.
- Limits: 100 levels of parentheses and `not`, 100 numbers and columns in a calculation. A chain of
  `and` or `or` may have any length.

### Lists

A list has a name, a kind and its entries, in the rules file or in a file of its own. It stands
outside the rules, above or below them:

```
set local_zones zone {corp.example, example.net}
set bad_hosts   addr from "intel/hosts.txt"
set bad_names   domain from "intel/zeek-feed.dat"

rule Intel::DNS_Name {
    log      dns
    where    query in $bad_names or any(answers) in $bad_hosts
    group    id.orig_h, query
    above    0
    suppress 1d
    msg      "{id.orig_h} asked for {query}"
}

rule DNS::External_Name {     # a name of others that points at an address of ours
    log      dns
    where    any(answers) in 10.0.0.0/8 and not query in $local_zones
    group    query
    above    0
}
```

| kind | an entry matches |
|---|---|
| `addr` | the address, or every address of the network (IPv4 and IPv6) |
| `domain` | that name, in any case |
| `zone` | that name and every name under it |
| `hash` | the hexadecimal digest, in any case, with or without colons |
| `text` | that text, exactly |

- A list in `{..}` stands on one line; longer ones go into a file.
- A list file has one entry on each line; lines that begin with `#`, empty lines and what follows
  a `#` do not count (a `text` entry may contain a `#`, though not begin with one).
- A file with a `#fields` line is read as Zeek's
  [Intel format](https://docs.zeek.org/en/current/frameworks/intel.html): columns with tabs between,
  of which `indicator` and `indicator_type` are used. `addr` takes `Intel::ADDR` and
  `Intel::SUBNET`, `domain` and `zone` take `Intel::DOMAIN`, `hash` the `.._HASH` types, `text`
  the others. Entries of other types are left out, and their number is written to the standard
  error.
- Paths are relative to the rules file. An entry that does not fit the kind stops `oxiwatch` with
  the file and line, as other mistakes do. Limits: 64 MiB for a file, 1,000,000 entries in all
  lists of a rules file, 8192 bytes for an entry.
- A list belongs to its rules file: another `--rules` file does not see it.
- Cells are compared as they stand in the log: an element of a list column has `\x2c` for a comma,
  the IPv4-mapped `::ffff:10.0.0.9` is not in `10.0.0.0/8`, and `host` in http.log has the port
  when the client sent one, and is then no `domain` or `zone`.
- In the web page, a list file is picked under **List files** in My rules; it is matched by its
  name without the folder (two files of one name are an error) and stays in the page. The page
  forgets the files when it is closed; My rules then wait until they are picked again.
- No list comes with `oxiwatch`: feeds go stale and have licences of their own.

### Rules over alerts

A rule with `log notice` counts the alerts of the other rules:

```
rule Multi::Several_Alerts {     # more than two kinds of alerts about one host
    log      notice
    group    src
    count    distinct note
    above    2
    window   2h
    msg      "{src} raised {n} kinds of alerts in {window}"
}
```

- There are two layers: the rules over other logs run first, and those that read `notice` see only
  the alerts of the first layer, from all `--rules` files.
- An alert during the quiet time (`suppress`) of its rule is not written, but the last alert that
  was written **counts again** whenever its rule goes over the threshold once more (at most once a
  second). So an activity that lasts for hours is still seen at its end, and the number of alerts
  is still the number in `notice.log`. Such a time can raise the combined alert too, and is then
  its `ts`, but only if at least one alert of the group was written since the last combined one.
- An alert without one of the columns in `group` does not count: `src` is set only by rules that
  group by `id.orig_h` or `uid`, `dst` by `id.resp_h` or `uid`.
- The new notice takes `src`, `dst` and `p` from the last alert when the rule groups by them.
- A condition may name rules: `where note in {Scan::Port_Scan, SSH::Password_Guessing}`. It is an
  error when a named rule reads alerts itself or its alerts never have a column in `group` (or
  `by`), and a remark on the standard error when no rule has the name.

### Sequences

A rule with `first` and `then` looks for a row of one log after a row of the same or another log:

```
rule SSH::Login_By_Password_Guesser {
    first    notice where note == SSH::Password_Guessing
    then     ssh where auth_success == T
    by       src = id.orig_h
    within   30m
    msg      "{first.src} logged in to {then.id.resp_h} after guessing passwords"
}
```

- `by` gives the pairs of columns, `<of first> = <of then>`, that have to be equal as text and set;
  one name is enough for a column that both have (`by id.orig_h, uid`).
- The order goes by `ts`, and `then` has to be later than `first`, by not more than `within`. For
  conn.log `ts` is the start: "a scan, then a connection" means a connection that started after the
  alert. Of several `first` rows, the newest counts; an alert counts again as above.
- The notice has the `ts`, `uid`, `id.*`, `src`, `dst` and `p` of the `then` row, and no `n`.
  `suppress` (1h unless given) works for each value of `by`.
- The only other statements are `msg`, `sub` and `suppress`. The texts can have
  `{first.<column>}`, `{then.<column>}`, `{within}`, `{group}` and `{rule}`.
- A sequence of two ordinary logs belongs to the first layer, so rules over alerts see its notices.

`crates/oxiwatch/rules/combined.rules` holds these two examples; they go with `examples.rules`:

```
oxiwatch -r capture.pcap --rules rules/examples.rules --rules rules/combined.rules
```

### Semantics

- Rows: each rule reads the finished rows of its log (the same cells oxiwatch writes, so the
  same rules also work on Zeek's own logs: the tests check that they raise the same notices on
  Zeek's conn.log and dns.log as on oxiwatch's), sorted by `ts`, which for conn.log is the start
  of the connection, not the time Zeek writes the row. Rules run at the end of the capture; with `-i`
  and `-l` they run [while packets arrive](#rules-on-a-live-capture).
- Sliding window `w`: a row at time `t` counts the group's matching rows with `ts` in
  `(t - w, t]`.
- Fixed window `w`: time is cut into epochs of `w` starting at the first row of the log (as
  Zeek's SumStats epochs start when it starts), and a group counts only rows of the current
  epoch.
- Firing: when a matching row makes its group's value go above the threshold, a notice is
  written with that row's `ts`, and the group's counter starts again from zero (so with
  `suppress 0` a steady scan of 1,000 ports with `above 50` fires every 51 ports).
- Suppression is per rule and group, like Zeek's notice identifiers: for `suppress` after a
  notice, the group raises no new notice; rows keep counting meanwhile, so the first row after
  the interval that still has the group above the threshold fires again.
- Several notices at the same time are written in the order of the rules in the file, those of
  rules over alerts last.
- The cells of a log are made once for all rules that read it, so rules that do not match cost
  little, and conditions that calculate cost about as much as others: on 80,000 connections, 50 such rules add 40 to 60% to the run (they were 10 times the run,
  #777).

### Rules on a live capture

With `-i` and `-l` a rule sees each row when it is [written](#live-capture--i), and an alert is written with
the row that makes it true, at most 200 ms later. It is written once: `notice.log` is only added to, never
rewritten, so `tail -f` and log shippers can follow it, and there is no second pass at the end.

How long an alert takes is thus how long its last row takes. A rejected or unanswered connection has its row
about 6 s after it, so a port scan is reported about 6 s after the connection that brings it over the threshold (measured on the
loopback interface with `dumpcap`: 6.4 s from the start of a scan of 8 ports with `builtin.rules`); a DNS answer has it at
once; a UDP connection that nobody closes after 2 to 3 minutes.

**Checked with known attacks.** `python3 tools/replay/check.py` (part of `make oracle`) plays 14 seconds of attacks and normal traffic into the
program through a pipe that stays open, and reads the alerts from its standard output. Twelve alerts have to come, each with the right number and time,
and none for traffic that stays exactly at the threshold of a rule. By the clock of the rig, from the packet that completes the attack to its alert:

| | `-l -r -` (pipe) | `-i` (live) |
|---|---:|---:|
| names that do not exist, long names (`dns.log`, at once) | under 0.01 s | 0.2 s |
| completed HTTP replies (404 and SQL injection rules, timed from the response) | about 0 s | about 0.2 s |
| scans, floods, SSH sessions (the connection's row comes 5 s after it) | 5.0 s | 5.2 s |
| the last connection before silence (the time goes on once a second, one second behind) | after the next packet | 6 to 7.2 s |

The alerts are the same, cell by cell, without pauses, five times faster and with a pause of 5 s in the middle, and
in 5 hours of traffic (1.3 million packets) none of 3600 is missing. The rig fails when an alert comes more than 3 s later than its row can. `tools/replay/play.py` plays any pcap file the same way:

```
python3 tools/replay/play.py capture.pcap | oxiwatch -l -r - --rules my.rules --stdout --log notice
```

**Late rows.** Rows do not come in the order of `ts`: that of a connection has the time of its start and comes after
its end. So a new row is put at its time, and every window that holds it is looked at again, also those that end
later. For a sequence, `first` and `then` may come in any order; only their `ts` count. The quiet time (`suppress`) holds on both
sides of an alert, as the alert of an earlier time may be raised later. Rules over alerts get the alerts as they are raised.

**Against a file run** (`-r` without `-l`). If the rows come in the order of `ts`, the alerts are the same, cell by cell. Otherwise a
threshold that is reached by the rows known so far is reached with all of them too, as counts and sums only grow. So the
same rules over ordinary logs fire for the same groups. These are the differences:

| difference | why |
|---|---|
| `{n}`, `n` and the row that the text names | the alert has the number at that moment, and the cells of the row that completed it; `ts` is the end of the window that went over the threshold |
| `ts` of an alert, and the number of alerts of one group | with rows still to come, the threshold may be reached at a later `ts`, and what was counted for an alert does not count for another one |
| rules over alerts (`log notice`): they may fire for a group for which the file run does not, or stay silent where it fires | they count the alerts above as they were raised, with their numbers, their `ts` and how many there are |
| missed: rows of one window (or sequence) of which one comes more than **10 minutes** after its `ts` and the others need it | rows are kept for the window and 10 minutes more: a TCP connection that nobody closes has its row after 6 to 7 minutes, but one that lasts an hour has it an hour after its `ts`. A single row is never too late: `where duration > 1h` with `above 0` works |
| twice: a row that comes more than 10 minutes after the quiet time of an alert | the alert is forgotten by then |
| `window .. fixed` | the epochs start with the first packet of the capture, not with the first row of the log, which is not known yet |
| a `sum` of negative numbers | the sum may have been over the threshold before they came |

`tests/live_rules.rs` compares both runs on every capture of the repository, with `builtin.rules`, `examples.rules` and `combined.rules` and 21
rules with low thresholds: the rules and groups are the same everywhere, and so is every cell when the rows
are given in the order of `ts` (rules over alerts can tell in which order the alerts of the same microsecond came).

**Memory.** Of a row that matches, a rule keeps its time and what it counts (for a sequence, the cells that its
texts name), until no row that is at most 10 minutes late can need it: for the window (or `within`) and 10 minutes, an alert for `suppress`
and 10 minutes. Rows in a quiet time that cannot count later are not kept at all. A rule without a window keeps one number for
each group, or the distinct values, as long as the capture goes on: give it a window. 2 million connections, 110 a second for 5 hours, take 105 MB with
`examples.rules` and `combined.rules`, the same after an hour as at the end, and 6 MB without rules.

A rule keeps at most about **64 MiB**. When it needs more, as with long windows on a busy network or under a flood from millions of forged addresses, the older half is
forgotten, and a message on the standard error says so, once for each rule: alerts may then be missed or come twice. Fast scans are still
found, as what is forgotten first are the 10 minutes for late rows.

### notice.log columns

The 26 columns of Zeek 9.0.2's default `notice.log`, with its header (checked against Zeek's
own notice.log, `crates/oxiwatch/tests/data/notice_zeek.log`). oxiwatch writes it only when a
rule fired, as Zeek does.

| column | value |
|---|---|
| `ts` | the `ts` of the row that crossed the threshold ([live](#rules-on-a-live-capture): of the last row in that window) |
| `uid`, `id.*` | that row's connection when the rule groups by `uid` (one notice per connection); otherwise `-` |
| `fuid`, `file_mime_type`, `file_desc`, `peer_descr`, `remote_location.*` | `-` |
| `proto` | the row's `proto` when the notice names a connection or a port `p`, as Zeek derives it; otherwise `-` |
| `note` | the rule name |
| `msg`, `sub` | the expanded texts (`sub` `-` when not given) |
| `src`, `dst`, `p` | the row's `id.orig_h`, `id.resp_h`, `id.resp_p` when the rule groups by that column (it is then the same for every row counted) or by `uid`; otherwise `-` |
| `n` | the value that went above the threshold (a sum cut to a whole number) |
| `actions`, `email_dest` | `Notice::ACTION_LOG`, `(empty)` |
| `suppress_for` | the rule's `suppress` in seconds |

### Example rules

`crates/oxiwatch/rules/examples.rules` (each is a starting point; tune the numbers):

| rule | log | what it counts |
|---|---|---|
| `Scan::Port_Scan` | conn | distinct ports with REJ/S0/RSTOS0 per originator, above 50 in 60 s |
| `Scan::Address_Scan` | conn | distinct hosts per originator and port without an answer, above 25 in 5 min |
| `Flood::S0_Storm` | conn | unanswered attempts (S0) per responder, above 100 in 10 s |
| `Conn::Many_Rejected` | conn | REJ per originator, above 20 in 60 s |
| `DNS::NXDOMAIN_Storm` | dns | distinct names answered NXDOMAIN per client, above 20 in 60 s |
| `SSH::Many_Connections` | conn | connections to port 22 per client and server, above 20 in 60 s (an approximation of Zeek's `SSH::Password_Guessing`, see below) |
| `HTTP::Many_Not_Found` | http | 404 answers per client, above 30 in 60 s |
| `Exfil::Large_Upload` | conn | `sum orig_bytes` from a local to a non-local host, above 1 GB in 1 h |
| `HTTP::SQL_Injection_Attacker` | http | requests with SQL behind a quote in a parameter per client, above 50 in 5 min |
| `SSH::Password_Guessing` | ssh | connections that reached the key exchange and did not log in per client, above 30 in 30 min (broader than Zeek's rule of this name, see the comment in the file) |
| `DNS::Many_Long_Names` | dns | distinct names of more than 60 characters per client, above 50 in 5 min |
| `SSL::Certificate_Expired` | x509 | certificates that had expired when they were seen |
| `SSL::Certificate_Expires_Soon` | x509 | certificates that were valid and expire within 30 days |
| `SSL::Certificate_Not_Valid_Yet` | x509 | certificates that were seen before they are valid |

x509.log has no addresses, so the three alerts about certificates name the certificate and have no `src`;
the web page opens the connection that showed it.

`SSH::Many_Connections` counts connections, not failed logins. The login result in `ssh.log` is a guess
from packet sizes, and in the recordings of OpenSSH 9.6 (`tests/data/zeek_ssh_live.pcap.gz`) a wrong password
leaves `auth_success` unset, in Zeek's log too; it is not `F`. So `where auth_success == F` would miss it.

`tools/corpus/gen_rules.py` writes `tests/data/rules_events.pcap`: a fast and a slow port scan, a
SYN flood, an address scan, NXDOMAIN storms with many names and with one name, repeated SSH
sessions and normal traffic. The first six rules fire exactly once each on the scenarios meant
for them and not on the ones kept under the thresholds (`tests/rules.rs`); conn.log and dns.log
of that capture match Zeek 9.0.2's.

### Built-in rules (the web page's Alerts tab)

`crates/oxiwatch/rules/builtin.rules` holds the rules of the web page's **Alerts** tab; the CLI
reads the same file:

```
oxiwatch -r capture.pcap --rules crates/oxiwatch/rules/builtin.rules --stdout --log notice
```

The [MCP server](mcp.md) has them too, for the alerts of its summary; its option `--rules` adds others.

Their thresholds are low on purpose, for the short captures people open in the page (for a busy
network start from `examples.rules`):

| rule | log | what it counts |
|---|---|---|
| `Scan::Port_Scan` | conn | distinct ports with REJ/S0/RSTOS0 per originator, above 5 in 60 s |
| `DNS::NXDOMAIN_Storm` | dns | distinct names answered NXDOMAIN per client, above 2 in 60 s |
| `Conn::Repeated_Failures` | conn | failed TCP connections (REJ/S0/RSTOS0) per originator and responder, above 5 in 60 s |

On `web/examples/portscan.pcap` the first and the third fire once each, on `nxdomain.pcap` the
second. The Alerts tab evaluates the rules in the browser on the logs of a pass over the whole input
(or, when chosen under Frames used, over the frames that match the display filter), with the same code (`Rules::notices_with_triggers`):

- a switch per built-in rule (kept in the browser's local storage); the comment lines above a
  rule in the file are its description in the page;
- "Your rules": rule text in this format, added after the built-in ones; a mistake is shown
  with its line (`your rules: line 2: ...`);
- one row per notice (time, rule, message, detail, source, destination, port, the value `n`,
  and how many log rows it counted); a click shows the packets of the connections of the rows
  that the group had in its window when the rule fired (for a `count distinct`, every counted
  row, repeated values too);
- an alert over other alerts or of a sequence has a **combined** button: it lists the alerts, or
  the rows of each step, behind it, and a click on one shows its packets;
- the examples of `rules/combined.rules` are in the list too, all off; one that is switched on
  while the example it needs is off says so. Its number of alerts is for all rules on (the built-in
  port scan and the example count as two kinds of alerts);
- "Download notice.log": the same text as `oxiwatch --rules` with the same rules (only the
  `#open`/`#close` times differ). `tools/wasm/alerts.mjs` checks this in Chromium and WebKit on
  `portscan.pcap`, `nxdomain.pcap`, `varied.pcap`, `small.pcap` and `tests/data/rules_events.pcap`,
  with a rule turned off and with rules of the user's. A click on an alert is checked against
  frame numbers known from how the capture is made (not from the selector): the NXDOMAIN alert of
  `nxdomain.pcap` shows frames 3, 4, 7, 8, 15 and 16, the scan alerts of `portscan.pcap` the six
  failed connections that raised them, and a generated capture with one four-tuple refused seven
  times only the six refused connections that raised the alert, not the UDP datagram of the same
  ports.

### Why a small language of its own

oxishark's display filter crate (`oxishark-filter`) checks every field against the tshark field
registry and evaluates dissected packets, so log columns (`conn_state`, `id.orig_h`, `query`)
would need a second registry and value model inside it. Rule conditions are a few dozen lines
over text cells instead (`crates/oxiwatch/src/rules/expr.rs`), with the same look (`==`, `in
{...}`, `and`, CIDR blocks) so that a display filter user can read them.

### Zeek behaviour used

From Zeek's documentation (the Notice framework, `Notice::Info`) and Zeek 9.0.2's output of a
tiny script (`crates/oxiwatch/tests/data/notice_zeek.zeek`), no Zeek source: the column list and
types, `Notice::ACTION_LOG` and `(empty)` defaults, a default `suppress_for` of `3600.000000`,
`proto` taken from the port `p` when there is no connection, `src`/`dst`/`p` filled from an
attached connection, and duplicates with the same identifier dropped while suppressed.

### Not done yet

- Sequences of more than two steps, and "`then` did not happen".
- In the web page an example that is switched on is called `Example::<name>`, also in `note == ..`.
- Zeek's other notice actions (e-mail, `ACTION_ALARM` to `notice_alarm.log`, dropping) and
  `remote_location` (GeoIP) are not modelled.

## JSON output (`--json`)

`oxiwatch --json` writes every log (conn, dns, http, ssl, and any log added later, through the
shared writer in `src/writer.rs`) as JSON lines, one object per row, the way Zeek writes them with
`LogAscii::use_json=T`:

```
oxiwatch -r web/examples/varied.pcap --json            # conn.log, dns.log, ... as JSON lines
oxiwatch -r web/examples/varied.pcap --json --stdout --log dns
```

What Zeek 9.0.2 does (observed on our captures and on a probe script that writes the same records
in both formats; `zeek -C -r in.pcap LogAscii::use_json=T`), and oxiwatch does the same:

- no header or `#close` line; the file name stays `conn.log`; fields in the log's column order;
- an unset field is left out; an empty set or vector is `[]`, an empty string `""`;
- `count`, `int` and `port` are numbers (a port is the number alone, without its protocol); `bool` is
  `true`/`false`; `addr`, `subnet` and `enum` are strings; sets and vectors are arrays (Zeek writes a
  set's elements in no fixed order);
- `time` and `interval` are numbers with all the digits of the double, not six decimals:
  `"ts":1797748113.37546`, `"duration":0.08577513694763184`, `"TTLs":[300.0]`,
  `9.5367431640625e-7`. The digits are those of the Grisu2 algorithm, which are usually the shortest
  that read back as the same double but in about 1 value in 100 are one digit longer or end in
  another last digit (`1797844008.1398349` where the shortest is `1797844008.139835`); a number below
  10^-5 or of 10^21 and above has an exponent (`1e-7`, `1e21`), and a whole number keeps `.0`.
  `src/dtoa.rs` does the same and is checked against 1,409 values Zeek printed
  (`tests/data/zeek_doubles.txt`, chosen from 24,000 to hold every case where the digits are not the
  shortest);
- strings: the same text as the tab-separated cell, except for what that format escapes for
  itself: a backslash is one backslash (`\\` in the tab-separated log), tab, newline, carriage return,
  backspace and form feed are written as JSON's `\t`, `\n`, `\r`, `\b`, `\f`, and `,` in a set
  element, a lone `-` and `(empty)` are plain. Other bytes outside printable ASCII stay `\xNN` (as
  the JSON text `\\xNN`); valid UTF-8 without control characters is written as it is. The
  tab-separated writer judges each part of a set element between commas on its own and the JSON
  writer the whole element, so `TXT 10 naïve, ok \xff` is `TXT 10 na\xc3\xafve, ok \xff` in JSON.
  (Where `dns.log` and `http.log` escape a string differently from Zeek's tab-separated writer, the
  JSON string differs the same way: issue
  [#637](https://github.com/vchernoy/oxishark/issues/637).)

So that `time` and `interval` keep all their digits, an analyzer puts the whole double in such a
cell (`log::seconds`, `log::interval`, `log::signed_interval`); the tab-separated writer rounds it
to six decimals (`writer::ascii_cell`), so `conn.log` and the other text logs are unchanged.

### Agreement

`tests/zeek_json.rs` keeps Zeek's JSON logs for 34 captures (55 logs: conn, dns, http, ssl;
`tests/data/*.zeek-json-*.log`) and checks that wherever oxiwatch's tab-separated cell equals
Zeek's, the JSON value is exactly Zeek's (19,463 values), and that no field is written that Zeek
leaves out. `tools/zeek/compare.py --json` compares JSON logs directly (numbers by their text,
strings by their decoded text, a field present on one side only counts as a difference):

```
python3 tools/zeek/compare.py <dir> --log dns --json \
  --zeek "docker run --rm -v {dir}:/w -w /w zeek/zeek:latest zeek -C -r in.pcap LogAscii::use_json=T"
```

On 2026-12-22, over the 36 captures that have Zeek reference logs, JSON agrees exactly as much as
the tab-separated logs: conn 99.94% (the same 10 cells: 8 `service`, 2 packet counts), dns, http and
ssl 100%, every row found (808, 478, 125 and 289 rows).

## Speed and memory against Zeek

`tools/bench/zeek.py` runs oxiwatch and Zeek 9.0.2 (Docker image `zeek/zeek:latest`) on the same
captures. Both are timed the same way: a tiny Python helper starts the program and reads its wall
time and peak RSS from `wait4()`; for Zeek the helper runs inside the container, so container
start-up is not counted (the whole `docker run` time is in the last column). Each program writes its
logs to a fresh directory (Zeek to a tmpfs in the container). Median of 5 runs (3 for the largest
capture) after one warm-up run, min-max in brackets.

```
cargo build --release -p oxiwatch
python3 tools/bench/zeek.py --captures varied,gen100,bigflows,file:bench-data/bigflows-dl/bigFlows.pcap
```

What is compared, honestly:

- `zeek` is plain `zeek -C -r <capture>`: Zeek's default scripts, which do much more than oxiwatch
  (`weird.log`, and on real traffic about 30 more logs: SNMP, syslog, SMB, Kerberos, ...). When this was
  measured, that also went for `files.log` and `x509.log`, which oxiwatch did not write yet.
- `zeek-minimal` is `zeek -b -C -r <capture> base/protocols/{conn,dns,http,ssl}`: bare mode with
  only the script packages of the four logs oxiwatch wrote then (they still pull in Zeek's file
  analysis framework).
- oxiwatch wrote conn, dns, http and ssl only; `oxiwatch-json` is the same with `--json`.
- oxiwatch is single-threaded; Zeek's log writers run in threads of their own.
- The RSS figures include the measuring helper (about 10 MiB for oxiwatch, the floor of its column;
  the same helper runs inside Zeek's container).
- On the generated capture every row and cell of conn, dns and http agree with Zeek; on the full
  bigFlows.pcap conn.log agrees on 99.73% of cells and dns, http and ssl on 99.9% or more, so both
  do comparable work for those logs.

Captures: `varied` is `web/examples/varied.pcap`; `gen100` is `tools/bench/gen_proto.py`'s seeded
100 MB HTTP/DNS/ICMP/ARP capture; `bigflows` is the public `bigFlows.pcap` sample cut to whole
HTTP/DNS/ICMP/ARP conversations (`tools/bench/bigflows.py`); `bigFlows.pcap` is the whole sample
(real traffic of a network with many protocols).

Machine: Intel Xeon @ 2.10GHz, 4 logical CPUs shared with other jobs (there is noise), Linux;
Zeek 9.0.2; oxiwatch release build from this branch, 2026-12-22.

| capture | size | frames | program | time, s | peak RSS, MiB | `docker run`, s |
|---|---|---|---|---|---|---|
| varied | 1.1 MB | 531 | oxiwatch | 0.007 (0.007-0.009) | 10.5 (10.5-10.5) | |
| | | | oxiwatch-json | 0.008 (0.007-0.009) | 10.5 (10.4-10.5) | |
| | | | zeek | 0.600 (0.534-0.611) | 138.9 (138.4-139.4) | 1.00 (0.92-1.01) |
| | | | zeek-minimal | 0.352 (0.322-0.362) | 109.7 (109.6-110.6) | 0.74 (0.66-0.78) |
| gen100 | 100.5 MB | 128,799 | oxiwatch | 0.888 (0.848-0.912) | 35.2 (35.2-35.3) | |
| | | | oxiwatch-json | 0.887 (0.853-0.915) | 35.2 (35.1-35.3) | |
| | | | zeek | 2.808 (2.698-3.142) | 145.7 (144.5-145.9) | 3.28 (3.20-3.73) |
| | | | zeek-minimal | 2.832 (2.083-2.933) | 119.7 (119.2-120.6) | 3.41 (2.45-3.56) |
| bigflows | 107.4 MB | 152,957 | oxiwatch | 1.538 (1.463-1.581) | 55.1 (55.0-55.2) | |
| | | | oxiwatch-json | 1.562 (1.532-1.638) | 55.1 (55.1-55.2) | |
| | | | zeek | 5.199 (4.794-5.464) | 166.3 (165.9-166.6) | 5.61 (5.22-5.89) |
| | | | zeek-minimal | 4.857 (4.562-4.916) | 138.8 (138.6-139.1) | 5.27 (4.96-5.37) |
| bigFlows.pcap | 368.1 MB | 791,615 | oxiwatch | 5.797 (5.480-6.066) | 179.2 (179.1-179.2) | |
| | | | oxiwatch-json | 5.680 (5.395-6.224) | 179.1 (179.1-179.3) | |
| | | | zeek | 12.846 (12.561-13.574) | 207.5 (206.8-207.6) | 13.26 (12.97-14.21) |
| | | | zeek-minimal | 11.924 (11.678-12.846) | 171.1 (171.0-171.8) | 12.39 (12.10-13.26) |

Reading the table:

- Start-up: Zeek needs 0.35 s (bare) to 0.6 s (default scripts) and 110-140 MiB before the first
  packet, plus about 0.4 s of container start-up; oxiwatch finishes the small capture in 8 ms.
- Throughput: oxiwatch is about 3 times faster than Zeek on the generated and the cut real
  capture (3.2x and 3.2x against `zeek-minimal`), and about 2 times on the whole bigFlows.pcap
  (2.1x against `zeek-minimal`, 2.2x against `zeek`). oxiwatch dissects every frame with all
  of oxishark's dissectors, so traffic of many protocols costs it more than it costs Zeek's
  analyzers, which only look at what their scripts load.
- `--json` costs nothing measurable.
- Memory: since [#636](https://github.com/vchernoy/oxishark/issues/636) (2026-12-23, after the table
  above) oxiwatch keeps the state of a connection only while it is open and only in the analyzers
  whose protocol it may carry, and a finished row takes one small text. Rows still wait for the end
  of the capture, because they are written in time order (Zeek writes a row when the connection is
  removed). Peak RSS of oxiwatch before and after: gen100 41 to 13 MB, bigflows 64 to 13 MB, the
  whole bigFlows.pcap 216 to 28 MB, 300,000 UDP connections of one packet 829 to 180 MB.
  Since [#1441](https://github.com/vchernoy/oxishark/issues/1441) (2027-01-01) the analyzers of HTTP,
  TLS and SSH keep nothing of a connection before the packet after its SYN: 1,000,000 SYN packets to
  port 80 with one time, which all stay open, take 953 MiB and not 3,156.
  With many connections open, one that has been quiet for its inactivity timeout and a minute more
  is ended early. That changes a row only when capture times then step back by more than a minute
  (joined captures): the connection is split there, as Zeek splits it.

## ssh.log

`src/analyzers/ssh.rs` writes Zeek 9's `ssh.log`: one row per SSH connection, with its 18 default
columns (`ts`, `uid`, `id.*`, `version`, `auth_success`, `auth_attempts`, `direction`, `client`,
`server`, `cipher_alg`, `mac_alg`, `compression_alg`, `kex_alg`, `host_key_alg`,
`host_key_fingerprint`), and on request [HASSH](#fingerprints---fingerprints). Nothing is decrypted: everything comes from what SSH sends in clear (the
version lines and the key exchange, RFC 4253, 4419, 5656), and the login result is guessed from the
sizes of the server's encrypted segments, as Zeek does. A connection whose key exchange finished
(both `NEWKEYS`, or the SSH 1 session key) gets `service` `ssh` in `conn.log`.

How it works:

- Each direction of the TCP connection is put back in order; every segment's new bytes are one
  delivery. A connection is followed only from the originator's SYN. The analyzer is attached on
  port 22, or by Zeek's two signatures (`^[sS][sS][hH]-[12]\.` at the start of both directions)
  while protocol detection still buffers (1024 bytes, 100 deliveries); the buffered data is then
  replayed to it. A signature match also attaches a new analyzer when a protocol violation stopped
  the first one.
- Lines end with LF, CR or CR LF. The server may send lines before its version line; the client's
  first line must start with `SSH-`, else the analysis stops (a violation). Then binary packets are
  read as Zeek's parser reads them: the KEXINIT of each side (the negotiated algorithms are the
  client's first one that the server also lists, `Algorithm negotiation failed` when there is none,
  `To server: …, to client: …` when the two directions differ), the key exchange chosen by name
  (Diffie-Hellman, group exchange, elliptic curve and its post-quantum variants, GSS, RSA), the host
  key of the server's reply, and `NEWKEYS`. A packet that cannot be sized because one side's version
  is not known yet, or that does not fit its message, is a violation.
- `host_key_fingerprint` is `SHA256:` and the Base64 SHA-256 of the host key, cut to 32 characters
  as Zeek writes it (its buffer holds 32 of the 44 characters).
- The login guess (Zeek's `ProcessEncrypted`), SSH 2 only, once the client has sent encrypted data:
  the server's first encrypted segment is the service accept; a segment 16 bytes shorter is a
  successful login (also right after the service accept: the `none` method); the next other size
  is a failure, and each later segment of that size another failed attempt; one segment more than
  256 bytes larger than the service accept is skipped once (a pre-login banner). Nothing is guessed
  when `zlib` compression was negotiated. A successful login writes the row at once (and stops the
  analysis); other rows are written when the connection ends.
- `version` follows the script's rules on the two version strings (`1.99` agrees with `1` and `2`);
  `direction` is `OUTBOUND` or `INBOUND` only when exactly one side is in Zeek's local networks
  (by default its private address space, documentation ranges included).

### Agreement with Zeek

Reference: Zeek 9.0.2 (`zeek -C -r in.pcap`); `tools/zeek/compare.py <dir> --log ssh` matches rows on
the endpoints and `ts`. On 2026-12-22:

| captures | Zeek rows | rows matched | cells equal |
|---|---|---|---|
| `gen_zeek_ssh.py` (41 scenarios: logins that succeed, fail or use `none`, banners, compression, line endings, split lines, versions 1.5/1.99/2.0, negotiation failures, DH, group exchange and ECDH, unknown key exchanges, other ports, lower-case versions, missed handshakes, local and remote addresses, IPv6, SSH 1) | 41 | 41 | 697 of 697 |
| `gen_zeek_ssh.py --random 1` to `7` (2100 random conversations, some damaged) | 1938 | 1938 | 32946 of 32946 |
| `record_ssh_live.sh` (51 recordings of real OpenSSH 9.6 sessions on loopback: password and key logins that succeed or fail, 12 key exchanges including `sntrup761x25519-sha512`, 7 ciphers, 7 MACs, 5 host key types, compression, negotiation failures, `ssh-keyscan`, a bare version line, HTTP sent to port 22, scp, sftp, an interactive session, a multiplexed one, port 2222) | 52 | 52 | 884 of 884 |

`conn.log`'s `service` agrees on all of these connections; on the live recordings all of `conn.log`
(53 rows, 1113 cells) and the one `http.log` row agree too, also as JSON. `tests/zeek_ssh.rs` keeps
the first generated capture and the live recordings (`tests/data/zeek_ssh_live.pcap.gz`) with Zeek's
logs and fails on any difference.

The live recordings use one client and server, OpenSSH 9.6p1 on Ubuntu 24.04, over IPv4 only (the
sandbox where they were made has no IPv6); other implementations and IPv6 are covered by the
generated captures. `tools/corpus/record_ssh_live.sh` makes them again; it creates local users and
starts its own `sshd`, so it is meant for a throwaway container.

### Known differences

- `conn.log` lacks Zeek's `X` history letter when the SSH parser hits one of its limits (#645).
- Not compared with Zeek: GSS and RSA key exchanges, protocol detection that sees packets before
  reassembly.
- Zeek's base scripts give no fingerprint for SSH 1 host keys; neither does oxiwatch.

### Zeek source read

Zeek's documentation says only that the login result comes from "packet size analysis". These
parts of Zeek 9.0.2 were read and the behaviour reimplemented, not copied: the script
`base/protocols/ssh/main.zeek` and `dpd.sig` (how events fill the row, the signatures),
`src/analyzer/protocol/ssh/SSH.cc` (`ProcessEncrypted`), `ssh-protocol.pac` and `ssh-analyzer.pac`
(how packets are sized and read, the key exchange names, the fingerprint), and
`src/analyzer/protocol/pia/PIA.cc` (the protocol detection buffer and its replay).

## ftp.log

`src/analyzers/ftp/` writes Zeek 9's `ftp.log`: one row per FTP command that Zeek logs by default
(`APPE`, `DELE`, `RETR`, `STOR`, `STOU`, `ACCT`, `PORT`, `PASV`, `EPRT`, `EPSV`), with its 19
default columns (`ts`, `uid`, `id.*`, `user`, `password`, `command`, `arg`, `mime_type`,
`file_size`, `reply_code`, `reply_msg`, `data_channel.*`, `fuid`), and one row for a session with
none of them. The control connection gets `service` `ftp` in `conn.log`, its data connections
`ftp-data`.

How it works:

- Each direction of the TCP connection is put back in order. Bytes that the capture misses are
  skipped once the other side acknowledges them, and the session goes on after the hole, as in
  Zeek. The analyzer is attached on ports 21
  and 2811, or by Zeek's signatures (a `120` or `220` greeting, `USER` from the client, then `230`
  or `331`) while protocol detection still buffers (1024 bytes); the buffered data is then replayed
  to it. Telnet commands inside the lines (RFC 854) are taken out.
- A command waits for its reply; pipelined commands are matched to replies as Zeek's script
  matches them (the reply code each command can get, a file name in the reply's text). A reply over
  several lines counts once, at its last line.
- `arg` is the URL of the file for the commands that name one, built from the working directory that
  `CWD`, `CDUP` and `PWD` replies show. `password` is `<hidden>`, except for `anonymous`, `ftp`,
  `ftpuser` and `guest`.
- `PORT`, `PASV`, `EPRT` and `EPSV` announce a data connection: the next connection to that address
  and port within five minutes is `ftp-data`, and at most 100,000 are remembered.
- `mime_type` comes from the first bytes of the data connection (the signatures http.log uses): a
  first judgement after 1024 bytes or at its end (`<unknown>` when no signature matches), then
  that of each side's file after 4096 bytes or at its end. The row takes the value known when it
  is written, so a reply sent before the data connection closes can miss it, as in Zeek. A file
  with a hole is judged by what came before the hole.
- State is bounded: 20 waiting commands (Zeek's limit), 256 KiB held behind a hole of a control
  connection and 64 KiB of a data connection, and a working directory is followed up to 1024 bytes.
- Zeek lets FTP and SSH connections, and those to ports 21, 22, 23 and 513, be quiet for an hour
  before it takes the next packet for a new connection. So does `oxiwatch` in all its logs.

### Agreement with Zeek (ftp.log)

Reference: Zeek 9.0.2 (`zeek -C -r in.pcap`). On 2026-12-23:

| captures | Zeek rows | rows matched | cells equal |
|---|---|---|---|
| `gen_zeek_ftp.py` (request and reply lines of every shape, pipelining, paths, failed logins, data connections of all four kinds over IPv4 and IPv6, files of several types, other ports, `AUTH`, resets, missed handshakes, lost packets, idle connections) | 170 | 170 | all |
| `gen_zeek_ftp.py --random 1` to `7` (2100 random sessions) | 9589 | all but 0 to 2 per seed | all but 0 to 1 per seed |

`conn.log` agrees on every connection of these captures. `tests/zeek_ftp.rs` keeps the first one.
What differs changes from one run of Zeek to the next: it is the first difference below. With 2 to
10% of the packets left out (`--loss`), the rows still agree in the same way, and up to 5 of 21,000
cells differ, all of them `mime_type`.

### Known differences (ftp.log)

- When a connection ends with several commands still unanswered, Zeek goes through them in the
  order of a hash table, which changes from run to run; it decides which of them the session's only
  row shows, and which row gets a `mime_type`. `oxiwatch` takes them in the order they were sent.
- The file id in `fuid` differs, as Zeek's are random; it names the same row of
  [files.log](#fileslog).
- After a successful `AUTH TLS` or `AUTH SSL` Zeek reads the rest of the control connection as TLS
  (rows in `ssl.log` and `x509.log`, `service` `ftp,ssl`); `oxiwatch` stops there (#813).
- An HTTP request on an FTP port, after the server's greeting, makes a row in Zeek's `http.log` and
  none here (#817).

Zeek source read: the scripts `base/protocols/ftp/*.zeek`, `dpd.sig`, `base/utils/paths.zeek` and
`base/protocols/conn/inactivity.zeek`; everything else was observed. No Zeek C++ was read.

## dhcp.log

`src/analyzers/dhcp.rs` writes Zeek 9's `dhcp.log`: one row per DHCP transaction, the messages with
one transaction id close together in time, from any connection, with its 15 default columns (`ts`,
`uids`, `client_addr`, `server_addr`, `mac`, `host_name`, `client_fqdn`, `domain`,
`requested_addr`, `assigned_addr`, `lease_time`, `client_message`, `server_message`, `msg_types`,
`duration`). Connections with a decoded message get `service` `dhcp`.

How it works:

- The analyzer is attached to UDP connections whose responder port is 67, 68 or 4011, or by Zeek's
  `dhcp_cookie` signature (the magic cookie at offset 236) on any connection while protocol
  detection buffers its first packets (1024 bytes, 100 packets). Matching it attaches a new
  analyzer where a violation stopped the first one, and the buffered packets are replayed to it.
- Messages are read as Zeek's parser reads them: the fixed header is always read whole (the
  hardware address as 16 bytes, written as Zeek's `fmt_mac` does: 6 bytes, or 8 when the 7th or
  8th is not zero, regardless of `hlen`), options until the end option or the end of the data, each
  option with the size of its type whatever its length byte says (an address is always 4 bytes, an
  address list a multiple of 4). An option cut by the end of the data, an empty client identifier,
  a message shorter than the header or with a wrong cookie is a violation and gives nothing; a
  message without a message type is a violation and is still logged
  (`unknown-message-type-0`). Relay agent information sub-options are counted against a running
  sum that is never reset in a direction, so a second relayed message on one connection fails, as
  in Zeek.
- Rows are filled as Zeek's script does (client or server message by ports and direction; the
  client identifier's address as `mac`, else the server's `chaddr`, else the client's `chaddr`;
  `domain` cut after its last non-zero byte, empty when only the first byte is). A transaction is
  written when Zeek's table expiry finds it quiet for more than 5 s or older than 30 s; the table is
  looked at every 10 s, counted from the packet that last moved the clock past that time, a
  transaction for the first time 10 s after it started and then every 5 s. A transaction with 10
  connections or 50 messages is written at once (without the `chaddr` fallback for `mac`).
- `uids` lists oxiwatch's uids of the connections (sorted); Zeek's are random and the comparison
  leaves them out.

### Agreement with Zeek

Reference: Zeek 9.0.2; `tools/zeek/compare.py <dir> --log dhcp` matches rows on `ts` and
`msg_types`. On 2026-12-22:

| captures | Zeek rows | rows matched | cells equal |
|---|---|---|---|
| `gen_zeek_dhcp.py` (74 transactions: the four-message exchange broadcast and unicast, renewal, INFORM, NAK, DECLINE, RELEASE, client identifiers, FQDN, relay agents, two servers, odd hardware addresses, host names and options, BOOTP, unknown types, port 4011, other ports, violations and replays, reused ids, 10 connections, 50 messages, irregular timing) | 74 | 74 | all, `uids` aside |
| `gen_zeek_dhcp.py --random 1` to `8` (3200 random transactions) | 2287 | 2287 | all, `uids` aside |

`conn.log`'s `service` agrees on all of these connections. `tests/zeek_dhcp.rs` keeps the first
capture with Zeek's `dhcp.log` and `conn.log`.

### Known differences

- After a message that fails in the middle of its options Zeek keeps the options read so far for
  the next message of that direction; this is not reproduced, but Zeek stops the analyzer after
  such a message unless the connection carried more than 10 KiB.
- Zeek's network clock also moves on packets that are not IP (ARP), which can move the table
  expiry; oxiwatch's clock moves on IP packets only.

### Zeek source read

Besides the script `base/protocols/dhcp/main.zeek` (the documented record and its aggregation)
and `dpd.sig`, these parts of Zeek 9.0.2 were read where its documentation is silent, and the
behaviour reimplemented, not copied: `src/analyzer/protocol/dhcp/*.pac` (message and option
parsing), `fmt_mac` in `src/net_util.cc`, the table expiry settings (`table_expire_interval`, printed
by Zeek) and `src/analyzer/protocol/pia/PIA.cc` (the detection buffer and its replay).

## ntp.log

`src/analyzers/ntp.rs` writes Zeek 9's `ntp.log` (modes 1 to 5, 19 columns: `ts`, `uid`, `id.*`,
`version`, `mode`, `stratum`, `poll`, `precision`, `root_delay`, `root_disp`, `ref_id`,
`ref_time`, `org_time`, `rec_time`, `xmt_time`, `num_exts`) and, from the same analyzer,
`ntp_control.log` (mode 6) and `ntp_private.log` (mode 7), one row per message. Connections with a
decoded message get `service` `ntp`.

How it works:

- The analyzer is attached to UDP connections to port 123. A datagram is read as Zeek's parser
  reads it: the 48-byte header for modes 1 to 5 (`poll` and `precision` as powers of two, root
  delay and dispersion as signed 16.16 numbers with a signed fraction, timestamps from 1900 with
  the all-zero timestamp as 0), the reference id as text for stratum 0 and 1 and as an IPv4
  address above; mode 6 and 7 headers with their data. A datagram too short for its mode is a
  violation that stops the analyzer.
- Extension fields are looked for when more than 24 bytes follow the header; fields are then read
  while data is left and the last is the one that started with 24 bytes or fewer left; a field
  shorter than 22 bytes or whose value does not fit rejects the datagram. A MAC after the fields is
  read as another field (and rejects the datagram), as in Zeek.
- Zeek keeps the last message of each kind on the connection and writes it again for every later
  message of the connection, whatever its kind (with its first time; with the connection's roles
  at the time it is written again). A server message from the originator or a client message from
  the responder turns the connection around, once per direction.

### Agreement with Zeek

Reference: Zeek 9.0.2; `tools/zeek/compare.py <dir> --log ntp` (keys `ts`, endpoints, `mode`), and
`ntp_control` and `ntp_private`. On 2026-12-22, comparing every row including the repeated ones:

| captures | ntp rows | ntp_control rows | ntp_private rows | equal |
|---|---|---|---|---|
| `gen_zeek_ntp.py` (versions 0 to 7, all modes, strata, odd reference ids, extreme poll, precision and delays, era edges, MACs, extension fields, trailing bytes, short datagrams, repeated rows, role flips, broadcast, IPv6) | 74 | 11 | 5 | all |
| `gen_zeek_ntp.py --random 1` to `3` (1800 random connections) | 2484 | 488 | 517 | all |
| `corpus/synthetic/edge_seed100.pcap` | 0 | 0 | 1 | all |

`conn.log`'s `service` agrees on all of these connections. `tests/zeek_ntp.rs` keeps the generated
capture and the repository capture with Zeek's logs.

### Known differences

- `conn.log` does not follow the analyzer's role flip (#644); `ntp.log` does.

### Zeek source read

Besides the script `base/protocols/ntp/main.zeek` (the documented records and when rows are
written), Zeek 9.0.2's `src/analyzer/protocol/ntp/*.pac` was read where its documentation is silent
(extension fields, value conversion, the role flip), and the behaviour reimplemented, not copied.

## Comparison in CI

The `Zeek comparison` workflow (`.github/workflows/zeek.yml`, #564) runs on every pull request and
push to `main` that touches `crates/oxiwatch`, `crates/oxishark-core`, `crates/oxishark-input`,
`tools/zeek`, the captures or the workflow. It builds `oxiwatch`, runs Zeek 9.0.2 from the official
image (pinned by digest) with `zeek -C -r` on every capture in `corpus/`, `web/examples/`,
`docs/samples/`, `docs/upstream/` and `crates/oxiwatch/tests/data/`, and compares each log listed in `tools/zeek/thresholds.json` (conn, dns,
http, ssl, x509, files, ssh, ftp, dhcp, ntp, ntp_control, ntp_private) with `tools/zeek/compare.py`. Captures Zeek
cannot read (DLT 14) are skipped.

Two numbers per log and capture: `cells`, the share of equal cells in rows found on both sides,
and `rows`, the share of rows found on both sides among all rows (matched, missing, extra).
`tools/zeek/thresholds.json` keeps both, per capture, for every log it lists (one line per
capture). The job fails when a capture's number is below its threshold, or when a pull request
lowers or removes a threshold of the base branch for a capture that is still compared. Keeping
them per capture names the capture that got worse, and a capture added to the repository (by any
pull request) is only reported until its numbers are recorded, so adding a capture never fails the
job. A log that oxiwatch writes but `thresholds.json` does not list gives a warning. The job
summary shows the totals; the `zeek-comparison` artifact holds the counts per capture (JSON) and
every differing row and cell.

When agreement improves, or a capture is new, the job says so; record the numbers in the same pull
request:

```
cargo build --release -p oxiwatch
python3 tools/zeek/compare.py /tmp/zeek \
  --captures corpus web/examples docs/samples docs/upstream crates/oxiwatch/tests/data \
  --zeek-image zeek/zeek:9.0.2 --thresholds tools/zeek/thresholds.json --update
```

Without `--update` this is the CI check; `-v` lists the differences. For the totals see
[Agreement with Zeek](#agreement-with-zeek).
