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

- No service is detected besides HTTP, DNS and TLS (`ssl`, see [ssl.log](#ssllog)).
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
- `x509.log` and `files.log` are not written. A certificate gets a fingerprint when a small DER
  reader accepts it (Zeek uses OpenSSL's parser); `sni_matches_cert` does not consider IP
  addresses or partial wildcards (`w*.example.com`).
- Not verified against Zeek: TLS 1.3 early data, record types other than 20 to 24 (oxilog stops
  reading the connection), and a `HelloRetryRequest` that ends the connection (oxilog reports its
  group as `curve`).
