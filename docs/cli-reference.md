# CLI reference

For an introduction, browser quick start and release installation, see the [README](../README.md). This reference describes the source tree; released binaries can be behind it. Commands containing repository-relative capture paths are intended to be run from the repository root.

- `oxishark -h` explains every option in a line or two, `oxishark summary -h` the capture overview; without arguments `oxishark` shows examples and exits with 2
- [Build and run from a checkout](#run-from-a-checkout)
- [Shell completion](#shell-completion)
- [Known gaps](#known-gaps) and [recorded comparisons](#comparison-results-against-tshark)
- [Capture overview](#capture-overview), [interval statistics](#interval-statistics) and [live capture](#live-capture)
- [Zeek-style logs](#zeek-style-logs-in-the-same-run), [HTTP objects](#export-http-objects) and [saving selected packets](#save-selected-packets)
- [Raw offsets](#inspect-raw-offsets), [reference profile](#inspect-the-reference-profile) and [streaming JSON](#streaming-json-and-elasticsearch-bulk-output)

## Run from a checkout

```bash
git clone https://github.com/vchernoy/oxishark.git
cd oxishark
cargo build --release
target/release/oxishark table corpus/synthetic/tcp_http.pcap   # TSV: one column per field
target/release/oxishark -r corpus/synthetic/tcp_http.pcap -T fields -e frame.number -e ip.src -E header=y   # like tshark
target/release/oxishark -r corpus/synthetic/tcp_http.pcap -Y 'tcp.port == 80 and ip.src == 10.0.0.0/8' -T fields -e frame.number   # display filter
make ci                                                         # marker check, fmt, clippy, tests, rustdoc, deny, oracle
```

The oracle needs `tshark` and `scapy` (`pip install -r tools/requirements.txt`).

[Try a migration from tshark](migration.md) and compare output, elapsed time and peak memory.

On pcapng input, Interface Statistics Blocks do not count as packets.
Decoding stops if the interface ID or timestamp is missing or an option
extends past the end of the block. The reader
keeps earlier frames and does not expose the optional interface counters.
The same stop rule applies to Custom Blocks missing their private
enterprise number. The reader skips well-formed Custom Blocks, so
frame numbers after them can differ from TShark (see [#541](https://github.com/vchernoy/oxishark/issues/541)).

For pcapng input, use `-T fields -e frame.section_number -e frame.interface_id`
to identify the section (from 1) and its interface (from 0). These CLI
output columns are empty for classic pcap and snoop. They are also available
with selected-field JSON output. Use
`frame.section_number == 2 && frame.interface_id == 0` in CLI or web display
filters to select the first interface in the second section.

Use `-e frame.interface_name -e frame.interface_description` for UTF-8
pcapng interface metadata. If the name is missing, the name column and
`-e frame` use the description, then `unknown` if neither option exists.
The description column shows only an explicit description.
The 4.0 and 4.2 profiles use a file-wide index. Newer profiles use the
current section. Only commands selecting these columns or `-e frame`
collect the text. The reader stops with a warning at 16 MiB of entries
and text. These strings are unavailable in filters or the browser table.

For Ethernet in pcapng, the CLI and browser use the FCS length in the
packet flags to bound the payload. The frame lengths and captured bytes
stay unchanged. This does not verify checksums or decode trailer protocols.

For pcapng packet metadata, use `-T fields -e frame.interface_queue`
`-e frame.packet_id -e frame.drop_count`. The CLI shows zero when
recorded and leaves missing values blank. In older Packet Blocks the
drop count comes from the header if no option supplies it.
Use `-e frame.packet_flags -e frame.packet_flags_direction` for the raw
flags and direction. Additional `frame.packet_flags_*` columns cover
reception type, FCS length, reserved bits and eight link errors. Use these
columns in CLI display and statistics filters too. For example,
`-Y 'frame.packet_flags_direction == 1'` selects inbound packets.
`-Y 'frame.packet_flags_crc_error == 1'` tests the error bit. A bare
field name tests presence, including recorded zero values. To count
inbound UDP conversations, use `-q -z 'conv,udp,frame.packet_flags_direction == 1'`.
The browser offers all 16 numeric packet fields in filter suggestions,
packet details and custom columns. To see options in an older saved
session, reopen the original pcapng file. Earlier spools lack these values.

Use `-T fields -e frame.comment` or `-T json -e frame.comment`
to read UTF-8 comments in pcapng Enhanced Packet Blocks and Packet
Blocks. The CLI retains repeated comments and limits the expanded output
to 65,536 comment values per selected frame. With profiles from 4.2,
a multiline comment also produces the first line and each individual
line. Comments are unavailable in display filters and the web table.

On Unix, when reading a pipe from standard input (`-r -`) or a named
FIFO, send SIGINT, SIGTERM or SIGHUP to finish an active capture.
OxiShark flushes the output and prints the requested `-z` statistics
without waiting for the writer to close. Only complete frames count.
Regular files retain normal signal handling.

### Automatic session resets

Use `-M N` to start a new session after every N input packets.
For example, `oxishark -nr docs/samples/dns_basic.pcap -M 2 -T fields
-e frame.number -e frame.time_relative` prints numbers 1, 2, 1 and
times 0, 1, 2 seconds. Each reset clears conversation state and prints
`resetting session.` on stderr. Packet numbers and stream IDs can
repeat. Filters see the session-local numbers and `-c` counts input
packets across all sessions.

Use selected fields with `-T fields`, `-T json` or `-T ek`. Combining
`-M` with two passes, capture writes, captured names or statistics
is unsupported. Relative time retains the file origin. Deltas
referencing packet 1 use that origin, even in later sessions.

### Two-pass read filters

`oxishark -2 -nr dns_basic.pcap -R 'udp.dstport == 53' -Y ipv6 -T fields -e frame.number`
prints `2`. The read filter retains two requests. The display filter shows
the second of them. `-c N` stops the first pass at the first retained packet
whose place in the file is N or later, as TShark 4.2.2, 4.4.7 and 4.6.4 do.
Use an unchanged regular file. OxiShark scans it twice and keeps two bits
per input packet (up to 134,217,728 packets, 32 MiB). IP fragments are
reassembled in both passes, also those that `-R` rejects.

For structured output, replace `-T fields` with `-T json` or `-T ek`
and keep the explicit `-e` selectors. For example, `-2 -R ipv6 -T json
-e frame.number -e udp.port` retains both ports in an array.

Use `frame.time_relative`, `frame.time_delta` and
`frame.time_delta_displayed` as columns or in either filter. Relative
time stays anchored at the capture origin even when `-R` drops the
first packet. A read-filter rejection does not advance the previous
packet used for deltas. Flow-dependent fields (including `dns.*`),
captured names, Decode As, statistics and capture writes are outside
this subset.

A file that is cut short or damaged ends like in a single pass: the packets
before the damage, a message on standard error and exit status 14 (2 when
OxiShark imitates 4.4 or older), also when the filter retains none of them.

### Relative timestamps

Select `-e frame.time_relative` for seconds since the first timestamp,
`-e frame.time_delta` for the gap from the previous captured packet, or
`-e frame.time_delta_displayed` for the gap from the previous packet
that passed `-Y`. These CLI output fields keep nine fractional digits
even with `-t` or `-u`. In a CLI display filter, `-Y 'frame.time_delta < 0'`
finds packets captured out of timestamp order. To display the first packet
and then packets at least one second after the last displayed packet, use
`-Y 'frame.number == 1 || frame.time_delta_displayed >= 1'`.
These three fields require sequential history and are unavailable in
statistics filters and the browser.

`-e frame.time` is the date and time in the zone of the machine (set `TZ` for
another one), as the imitated release writes it: `2023-11-04T17:13:20.000000000-0500`
by default, `Nov  4, 2023 17:13:20.000000000 EST` up to 4.4. Without `TZ` and
`/etc/localtime` it is UTC. `-e frame.time_utc` is the same in UTC (not on 4.0).

On Windows the zone is the one in the settings, with the rules of this year for the packets
of all years, as with tshark. `TZ` takes only an offset with rules there
(`EST5EDT,M3.2.0,M11.1.0`), as there are no files for names such as `America/New_York`: with
such a name the time is UTC.

Filters compare these times with dates: `-Y 'frame.time >= "2023-11-14 22:13:20"'`,
`-Y 'frame.time in {"2023-11-14" .. "2023-11-15 12:00"}'`. A date without a zone is in
the zone of the machine. Add `Z`, `UTC` or an offset for another one:
`"2023-11-14T22:13:20Z"`, `"2023-11-14 22:13:20 +01:00"`. See "Dates in a display
filter" in [tshark behaviour](tshark-behaviour.md) for every form.

### Compressed CLI input

The CLI detects gzip, Zstandard and standard LZ4 frames from their first
bytes, including on stdin. For example, use `oxishark -r trace.pcap.lz4
-T fields -e frame.number`. Consecutive LZ4 frames can split a packet.
The decoder buffers blocks of up to 4 MiB. Legacy LZ4 streams, external
dictionaries and leading skippable LZ4 frames are unsupported. With the default profile the CLI reports truncated LZ4 frames.
In read-only mode the 4.0 and 4.2 profiles can return success for a cut
compressed block or end marker in an independent single-block frame,
even when no packets were recovered. Capture writes retain strict checks.
The browser handles gzip, Zstandard and standard LZ4 frames locally, including in the standalone HTML.

### PSML summary XML

`oxishark -nr docs/samples/dns_basic.pcap -T psml -Y dns` prints the
seven default columns of the [packet list](#the-packet-list) as XML. A filter matching nothing still produces the column structure.
The creator identifies OxiShark. Use PSML without `-e`, `-x`, `--color`
or statistics. Discard partial XML if the command exits with an error.

### The packet list

Without an output option, `oxishark -r file` prints one line per packet, as tshark does. So does a live capture
(`oxishark -i eth0`):

```text
$ oxishark -r web/examples/retransmission.pcap -c 14
    1   0.000000     10.0.0.5 → 93.184.216.34 TCP 54 41300 → 80 [SYN] Seq=0 Win=8192 Len=0
    2   0.020000 93.184.216.34 → 10.0.0.5     TCP 54 80 → 41300 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0
    3   0.040000     10.0.0.5 → 93.184.216.34 TCP 54 41300 → 80 [ACK] Seq=1 Ack=1 Win=8192 Len=0
    4   0.041000     10.0.0.5 → 93.184.216.34 HTTP 108 GET /files/archive.bin HTTP/1.1
    ...
   13   0.079800     10.0.0.5 → 93.184.216.34 TCP 54 [TCP Dup ACK 10#3] 41300 → 80 [ACK] Seq=55 Ack=1001 Win=8192 Len=0
   14   0.080800 93.184.216.34 → 10.0.0.5     TCP 1054 [oxishark] [TCP Fast Retransmission] 80 → 41300 [ACK] Seq=1001 Ack=55 Win=8192 Len=1000
oxishark: 1 of 14 packets has [oxishark] in the list: tshark may describe it differently
```

**The mark `[oxishark]`.** Every packet gets a line, also when oxishark does not know the protocol or has not learned
how tshark describes such a packet. Then `[oxishark] ` stands in front of the last column, and the line shows what
oxishark knows: the last protocol it recognised in the packet and its main values. A line without the mark is the line of
the tshark release that oxishark follows (`OXISHARK_COMPAT`, 4.6 by default), byte for byte, apart from the names of vendors (below). The check
`tools/oracle/packet_list.py` fails when one is not. It covers about 172,000 packets and would not notice a kind of
packet that none of them has, so please [report](https://github.com/vchernoy/oxishark/issues/new?template=mismatch.yml) one that you see.

At the end of the run, standard error says how many packets have the mark; `-Q -T text` prints the list without that message. To drop the marked
lines from the output, use `grep -v '\[oxishark\]'`; to drop the mark, `sed 's/\[oxishark\] //'`.

| Protocol | Lines like tshark's | Marked |
| --- | --- | --- |
| TCP | flags, numbers, options, all `tcp.analysis` notes, segments of a longer message | combinations of notes that no capture has shown; segments that repeat or replace data of a longer message; segments in IP fragments and what follows them; data of a protocol that oxishark does not read, such as SSH |
| HTTP/1.x | requests, responses, the types of text, script, JSON and XML bodies | images, videos and other bodies that tshark takes apart, also when the type says something else; compressed with `br` or `zstd`; damaged headers; headers with a token of NTLM or Kerberos |
| TLS | records and handshake messages with their versions and the server name | damaged records; certificates that cannot be read; data behind a segment that the capture cut (`-s`) |
| DNS, mDNS, LLMNR | questions and answers with the common record types | rarer types; cut or damaged messages |
| ICMP, ICMPv6, ARP | echo with the frame of the answer, errors, neighbor discovery, ARP with duplicate addresses, multicast listener reports | rarer types and codes; damaged reports |
| DHCP, NTP, SSDP | messages of the known types; requests and answers that begin as HTTP does | other types, damaged messages |
| UDP | data on ports that no protocol of tshark has | ports that belong to a protocol oxishark does not read; data that looks like one, such as QUIC, STUN or DTLS; everything after a packet that announces ports, as SIP, RTSP and FTP do (for TCP too) |
| Any | | IPv6 with a routing header that is still in use, or a home address |
| Others | | always: fragments, SCTP, OSPF, 802.11 and the rest |

In the sample captures of this repository (`docs/samples`, `web/examples` without `bad.pcap`, and captures of loopback) 92% of the lines have no mark. In the corpora, made of rare and damaged packets,
it is 55%. With `OXISHARK_COMPAT=4.0` nearly all TCP and HTTP lines have it, since those lines were studied on newer releases.

Names of vendors in MAC addresses come from a public registry and can be spelled in another way than in tshark
([name resolution](name-resolution.md)); `-n` shows numbers. These lines have no mark.

**Its columns as fields.** `-e` takes each column by the name that tshark has for it, with `-T fields`, `json`, `ek` and `pdml`,
alone or among other fields:

```text
$ oxishark -r web/examples/small.pcap -T fields -e ip.src -e _ws.col.protocol -e _ws.col.info
10.0.0.5	TCP	40000 → 80 [SYN] Seq=0 Win=8192 Len=0
93.184.216.34	TCP	80 → 40000 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0
10.0.0.5	TCP	40000 → 80 [ACK] Seq=1 Ack=1 Win=8192 Len=0
10.0.0.5	HTTP	GET /index.html HTTP/1.1
93.184.216.34	HTTP	HTTP/1.1 200 OK  (text/html)
```

| Column | By title, in every profile | Own name, from 4.2 on |
| --- | --- | --- |
| Number | `_ws.col.No.` | `_ws.col.number` |
| Time, as `-t` and `-u` say | `_ws.col.Time` | `_ws.col.cls_time` |
| Source | `_ws.col.Source` | `_ws.col.def_src` |
| Destination | `_ws.col.Destination` | `_ws.col.def_dst` |
| Protocol | `_ws.col.Protocol` | `_ws.col.protocol` |
| Length on the wire | `_ws.col.Length` | `_ws.col.packet_length` |
| Info | `_ws.col.Info` | `_ws.col.info` |

From 4.2 on both names mean one field, and the output (the header row, the keys of JSON) has its own name, as tshark's does. With
`OXISHARK_COMPAT=4.0` the own names are refused; tshark 4.0 takes them and prints nothing.

The mark `[oxishark] ` stands in front of an Info text as in the list, and in front of a protocol where tshark may name another one: it is not read by
oxishark (tshark writes `SSHv2` for `SSH`), or the packet is damaged, cut or not followed. Addresses have no mark. What is certain are the values of a
packet whose Info text has no mark. Next to a marked Info text, an address or a protocol without a mark is still right in all but 7 of 10,000
packets of the corpora (60 with `OXISHARK_COMPAT=4.0`). In some traffic it is wrong much more often: tshark shows the addresses inside tunnels that oxishark does not
read (VXLAN, GTP-U, Geneve, MPLS, PPPoE), those of 802.11 frames, source routes and IPv6 routing headers, from 4.6 on the host of an HTTP
`CONNECT` in place of an address, and it names HTTP/2 without TLS. So ask for `_ws.col.info` too, or look at standard error: it says at the end in how many packets a column may differ, if an
address, the protocol or the Info text was asked for (`-Q` drops that message).

With `-E separator=/s` the releases from 4.4 on write a space in a value as `\ `, and so the mark is `[oxishark]\ `.
With `-z io,phs` tshark 4.2 and 4.4 add rows named `_ws.col` to the hierarchy; oxishark does not.
The columns cannot be used with `-2`, `-M`, `-H`, `-N n` and `-N d`.

From 4.2 on a filter can test the columns too, by their own names: in `-Y` and in the filters of `-z` statistics, as in tshark. They are texts, also the
number, the time and the length. With `OXISHARK_COMPAT=4.0` and the names by title the filter is refused, as by tshark.

```console
$ oxishark -r web/examples/small.pcap -Y '_ws.col.protocol == "TCP" && _ws.col.info contains "ACK"'
    2   0.010000 93.184.216.34 → 10.0.0.5     TCP 54 80 → 40000 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0
    3   0.020000     10.0.0.5 → 93.184.216.34 TCP 54 40000 → 80 [ACK] Seq=1 Ack=1 Win=8192 Len=0
```

The filter sees the text without the mark `[oxishark] `. Where that text may not be tshark's, the filter may also take other packets than tshark does;
then standard error says in how many packets. Filters on fields (`tcp.flags.syn == 1`) do not have this doubt, and they are faster.
The browser page, the MCP server and `oxishark problems` do not know the columns in filters.

**Options.** `-T text` is the same list, `-T tabs` puts tabs between the columns, `-T psml` writes XML. `-Y` selects packets
and keeps their numbers and relative times. With `-N t` all lines of plain UDP have the mark, and so have those of TCP ports with a name in the
4.4 profile, and in the 4.2 profile in every output but the plain list: there the name depends on the packets before. `-t` and `-u` change the time: `-t d` is the time since the preceding
packet, `-t dd` since the preceding one shown, `-t e.3` the epoch time in milliseconds (from 4.2 on), `-u hms` shows hours
and minutes. `-x` replaces the list by the bytes; `-P -x` prints both. With `-w` the list needs `-P`.
With `-z` the list comes before the tables, so add `-q` for the tables alone.

With `-o` for a preference of TCP that is not tshark's default (`tcp.desegment_tcp_streams:FALSE`), lines of segments with data have the mark.

**Memory.** The list needs no more memory than `-T fields` with TCP fields: conversations, requests that wait for an answer and
addresses seen in ARP are kept [within limits](tcp-history.md). When one was forgotten, the lines that could depend on it have the mark.
Of the data of protocols that oxishark does not read, 262,144 TCP streams and as many UDP endpoints are remembered; behind that all such data has the mark.

### Hex dumps

`oxishark -r input.pcap -Y dns -x` prints the captured bytes and ASCII
of each matching frame. Use `--hexdump delimit` for ASCII between pipes,
`--hexdump noascii` for hex only, or `-S "---"` to mark frame boundaries.
The `--color` option takes no argument. Hex dumps, selected fields,
selected JSON and EK, and statistics remain plain. The 4.0 profile
also accepts it with selected PDML and frame JSONRAW. Later profiles
reject those two combinations because they require coloring metadata.
Packet coloring rules and their field selectors are not implemented.

Use `--hexdump help` to list options for the current profile.
With the 4.6 profile, `--hexdump time` adds a timestamp and
`--hexdump notime` turns it off. The last setting wins. For pcapng it
uses each interface’s resolution and leaves the line blank for simple
packet blocks. The reader applies signed `if_tsoffset` values in seconds
to both Enhanced Packet Blocks and obsolete Packet Blocks. If the adjusted
timestamp falls before the Unix epoch or overflows unsigned seconds,
reading stops with a warning and keeps earlier frames.
Use `-t r` (relative, default), `-t e` (epoch), `-t d` (previous input frame)
or `-t dd` (previous displayed frame). UTC modes are `-t u` (clock),
`-t ud` (calendar date and clock) and `-t udoy` (year, ordinal day and clock).
For the corresponding local times, use `-t a`, `-t ad` or `-t adoy`.
These modes also set the times of the tables: `-q -t ad -z io,stat,60` starts
every interval with its date, and `-q -t ad -z conv,tcp` shows when each
conversation began. `io,stat` refuses `-t e`, `-t d` and `-t dd`; `conv` takes
the last two as `-t r`. The other statistics have no such times.
The CLI reads `TZ` or the system zone on Unix. With no `TZ` on other
platforms it uses UTC. A named zone requires installed zoneinfo files.
An empty `TZ` selects UTC. The CLI reports an error for an unreadable zone.
Append a dot and 0–9 to choose fractional digits, for example `-t e.3`
for epoch milliseconds expressed in seconds. Use `-t .3` to change only
precision or `-t .` to restore the capture resolution. Selected time
fields retain their own precision. The 4.0 profile rejects dotted modes.
For nanosecond timestamps, `-t u` follows TShark 4.6.10 and prints only seven
fractional digits. The dated UTC modes retain all nine digits.
Use `-u hms` with `-t d` or `-t dd` to show hours, minutes and seconds.
The default `-u s` prints seconds. Prefer seconds for gaps longer than
2147483647 seconds because the reference HMS output wraps.
Only original frame bytes are available, including unredacted payloads.

### Export selected fields as PDML

```sh
oxishark -nr corpus/synthetic/dns_basic.pcap -T pdml -e frame.number -e udp.port -e dns.qry.name
```

Each packet contains general information and one XML field per selected
value. Use `-E occurrence=f` or `-E occurrence=l` to keep the first or last
value. The time of a packet is in the zone of the machine (`TZ`), as in tshark. The root identifies OxiShark and records
the input path and the generation time in UTC. Explicit fields take precedence over
`-j` and `-J`. Use protocol and field names from `--list-fields`.
With explicit fields, `-V`, `-O dns,ip` and `-P` leave the selected XML
unchanged. Combining PDML with a hex dump is an error. Full protocol
trees and combining PDML with statistics are not supported.

### Inspect raw offsets

`oxishark -r corpus/synthetic/dns_basic.pcap -T jsonraw -j frame` includes
the original bytes and protocol offsets. Use classic
pcap or pcapng (Simple, Enhanced and obsolete Packet Blocks), or Ethernet
in snoop v2. In addition to Ethernet, IPv4 and IPv6 can use bare IP
(link types 101, 228 and 229), NULL or LOOP, PPP with a four-byte header,
and Linux cooked v1 or v2. Enhanced blocks can carry comments,
a queue number, a drop count, a packet ID and flags for direction,
reception type and link errors (bits 0–4 and 24–31). FCS lengths and
other packet options are unsupported. Frames may have one service
tag (0x88a8) and/or stacked VLAN tags (0x8100 or 0x9100), with no padding, IP
options, extension headers or fragments. It handles Ethernet/IPv4 ARP,
DNS and NTP over UDP, empty UDP datagrams, UDP payloads classified as
`data`, ICMP echo, header-only TCP and the SCTP common header alone or
with one four-byte SHUTDOWN ACK, COOKIE ACK or SHUTDOWN COMPLETE chunk
with zero flags. DCCP Data headers can use either sequence number
length, without options or payload. Eight-byte IPv4 IGMPv1 and IGMPv2
membership queries, reports and leave messages support capture cuts.
Raw VRRP supports version 2 advertisements over IPv4 without authentication
and version 3 over IPv4 or IPv6, including capture cuts.
Raw LLDP covers the two ID TLVs,
lifetime and end marker, without padding or with zero padding to
60 bytes on Ethernet with at most one VLAN tag. Extra trailers are
tracked in [#530](https://github.com/vchernoy/oxishark/issues/530). Raw Ethernet MPLS output
covers ordinary stacks, including capture cuts, ending without data or
with opaque data beginning with a high nibble of 0xf. Other MPLS
payloads are unsupported. Raw output also handles eight-byte
ESP headers and terminal AH (12 or 24 bytes, next header 59) over
IPv4 and IPv6, including capture cuts. Use complete frames except for
these headers, ARP,
IPv4 and IPv6 echo, these SCTP and DCCP layouts, UDP headers and
unclaimed UDP data. An ARP
capture can end anywhere after the EtherType if the original ARP
payload was 28 bytes. For echo, SCTP, DCCP and UDP, capture the full IP header.
A cut UDP datagram must have at
least eight bytes on the wire and its length, when visible, must
match the IP payload. On 4.4 and 4.6 profiles, cut UDP payloads
starting with 0x20 through 0x3f are unsupported because of possible DTLS. A truncated header shows `_ws.short_raw` if the missing bytes
were present on the wire. Other layouts may fail with
exit code 2. Discard partial output on error. Full raw trees are pending.
Repeated VLAN tags produce duplicate keys by default. Use `--no-duplicate-keys`
to preserve all tags as arrays in parsers that keep only the last key.
A layer filter does not redact the payload.

For IPv4 or IPv6 Authentication Header metadata (RFC 4302), use
`oxishark -r file.pcap -Y ah -T fields -e ah.next_header -e ah.length -e ah.spi -e ah.sequence`.
The length is the encoded byte value (32-bit words minus two). Parsing stops
at AH. OxiShark does not verify authentication or decode its payload.

For DHCPv4 and BOOTP over UDP ports 67 and 68, use `-Y dhcp -T fields
-e dhcp.type -e dhcp.id -e dhcp.ip.your`. The type is the BOOTP opcode
(request or reply). Other fixed fields include `dhcp.hw.type`,
`dhcp.hw.len`, `dhcp.hops`, `dhcp.hw.mac_addr`, `dhcp.ip.client`,
`dhcp.ip.server` and `dhcp.ip.relay`, `dhcp.secs`, `dhcp.flags`, `dhcp.server` and `dhcp.file`. Options 1
through 76 and 81 (client FQDN) with a plain address, number, flag or text body, 93 and 252 give their
`dhcp.option.*` fields together with `dhcp.option.type`, `.length` and `.end`. Sub-option
layouts (43, 77, 82 and others), byte-valued fields such as `dhcp.option.value`, and the
`-e dhcp` message label are outside this subset.

For DHCPv6 on UDP ports 546 and 547, use `-Y dhcpv6 -T fields
-e dhcpv6.msgtype -e dhcpv6.xid`. The transaction ID is a 24-bit
hexadecimal value. Relay-forward and relay-reply carry a hop count
instead. Only the outer message header is decoded. Options and
messages encapsulated by a relay are unsupported.

For the first byte of NTP on port 123 (UDP or an individual TCP segment), use `-Y ntp -T fields
-e ntp.flags -e ntp.flags.li -e ntp.flags.vn -e ntp.flags.mode`.
Use `-Y 'ntp.stratum == 1' -T fields -e frame.number -e ntp.stratum`
for primary references. Modes 0–5 report stratum from the second byte.
In the same modes, `-Y 'ntp.precision < 0' -T fields -e ntp.ppoll -e ntp.precision`
prints signed base-two exponents in seconds, following TShark 4.2 and newer.
With `OXISHARK_COMPAT=4.0`, both fields are unsigned. Use
`-Y 'ntp.precision >= 128'` to select the same packets on that release. Private mode (7) omits the leap indicator. A match does not validate
the rest of the message.

For Ethernet LLDP (0x88cc or 0x8942), use `-Y lldp -Tfields -e lldp
-e lldp.chassis.subtype -e lldp.port.subtype -e lldp.time_to_live`.
The two subtypes are numeric and the lifetime is in seconds. This
covers the mandatory sequence, including behind a VLAN tag. Identifier
values, optional TLVs and malformed sequences are outside this subset.

For ordinary Ethernet MPLS stacks (EtherTypes 0x8847 and 0x8848), use
`-Y mpls -Tfields -e mpls.label -e mpls.exp -e mpls.bottom -e mpls.ttl`.
Each complete four-byte entry contributes one value in stack order.
The parser stops at the bottom bit or 64 entries. Special label
semantics, the payload after the stack and `-e mpls` are unsupported.

For DCCP over IPv4 or IPv6, use
`-Y 'dccp.port == 4567' -T fields -e dccp.srcport -e dccp.dstport -e dccp.type`.
The other common fields are `dccp.data_offset`, `dccp.ccval`, `dccp.cscov`
and `dccp.checksum`. Use `-Y dccp` once both ports are present. The
conversation-dependent label `-e dccp`, sequence numbers, options and
checksum validation are outside this subset.

For OSPFv2 or OSPFv3, use
`-Y 'ospf.area_id == 0.0.0.0' -T fields -e ospf.version -e ospf.msg -e ospf.packet_length -e ospf.srcrouter`.
Both IDs use dotted decimal even for IPv6. Authentication and message bodies
are outside this subset.

For SCTP over IPv4 or IPv6, use
`-Y 'sctp.port == 4567' -T fields -e sctp.srcport -e sctp.dstport -e sctp.verification_tag`.
These three fields are appended to the TSV table. Use `-e sctp.port`
for both ports in order or `-e sctp` for the protocol label. SCTP
filters require the full 12-byte common header. Chunks, checksum
validation and association tracking are outside this subset.

For VRRP advertisements on IPv4 or IPv6, use
`-Y 'vrrp.type == 1' -T fields -e vrrp.version -e vrrp.virt_rtr_id -e vrrp.prio -e vrrp.addr_count`.
The `vrrp.typever` column gives the combined version and type byte.
A capture of only one to three header bytes matches `vrrp` but leaves
all six fields blank. These fields are appended to the TSV table.
The address list and authentication details are outside this subset.

For IPv4 multicast membership (RFC 1112 and RFC 2236), use
`-Y igmp -T fields -e igmp.type -e igmp.version -e igmp.maddr`.
Filter by group with `-Y 'igmp.maddr == 233.1.2.3'`. A general query
may use 0.0.0.0. The fixed v3 query header and report type are also
recognized. Source lists, report group records and routing extensions
are outside this subset. The three fields are appended to the TSV table.

For the two public ESP fields directly over IPv4 or IPv6, use
`-Y esp -T fields -e esp.spi -e esp.sequence`. A truncated frame can match
`esp` before either field is present. UDP encapsulation and the protected
payload are outside this subset.

### Inspect the reference profile

Use `-G values` for the reference value names of supported output fields,
including protocol numbers and DNS query types. These describe TShark
labels and do not change the numeric output of `-T fields`.

List supported reports with `oxishark -G help` or `oxishark -G '?'`.
Shell completion uses the same profile-specific list. Use a space after
`-G` for portability. Only the 4.6 profile accepts attached names such
as `-Gftypes`. Bare `-G` prints the field glossary through 4.4 and
returns an argument error with help on 4.6.

Use `-G elastic-mapping` to inspect Elasticsearch types for fields in the
local glossary. Limit it with `--elastic-mapping-filter dns,udp` after
the report name. This reference describes nested protocol layers, such
as `layers.udp.udp_udp_srcport`. Selected-field EK output uses flat
keys such as `layers.udp_srcport` and needs its own mapping.
The report reproduces TShark spellings, including `unsigned long` on
4.6. Check supported types before applying it to an Elasticsearch index.

Use `-G column-formats` to look up TShark column format codes. The
4.6 profile also shows the corresponding column filter names when
available. This is a reference table only. OxiShark does not load GUI
preferences; seven columns can be [printed as fields and used in filters](#the-packet-list). `-G plugins` lists loaded
plugins and prints no rows because OxiShark has no plugin loader.

Use `-G fieldcount` to count active field and protocol rows in the
OxiShark glossary for the selected profile. Its storage figure is the
size of the embedded glossary for all profiles in whole KiB. There is
no separately allocated table of registration slots.

Use `-G fields` and `-G protocols` for output field metadata and protocol
names, including protocols that share fields. For example, look up
`mdns` and `llmnr` as protocols and `dns.qry.name` as a field. With the 4.4 and 4.6 profiles, `-G fields,ntp.` lists matching
names and labels, one pair per line. Use `-G fields,` for the compact
list of all supported names. See [registry coverage by release and protocol](tshark-behaviour.md#field-and-protocol-reports-54)
for supported and missing names. Use `-G ftypes` for the TShark type glossary.
`-G defaultprefs` lists the three supported TCP switches and the TShark
defaults for `ip.defragment` and `ipv6.defragment` (both TRUE).
UDP follow accepts both switches. The UDP statistics described below
support IPv4 defragmentation only. Bash, Zsh and Fish complete
preference names and Boolean values after `-o`.
Use `-G currentprefs` to inspect their settings. The 4.6 profile applies
command-line overrides such as `-G currentprefs -o tcp.analyze_sequence_numbers:FALSE`.
Earlier profiles require `-G` first and ignore subsequent overrides. Local
configuration files are not read. For those switches, only case-insensitive `TRUE` enables the option. Leading
spaces and tabs are skipped. Other values, including `TRUE `, disable it.
`-G dissector-tables` and `-G decodes` show eight selected reference tables
and 45 or 46 bindings, depending on the profile. The Decode As column describes
TShark. From the 4.2 profile, `-G services` lists service names and descriptions
for the TCP and UDP bindings in `-G decodes`. The service name can differ from
the dissector. For example, UDP port 8472 has service name `otv` and selects
`vxlan` on 4.4 and 4.6. `-G heuristic-decodes` lists the reference heuristic registrations
for the protocols in `-G protocols`, sorted by row. The flags reflect TShark
defaults. From the 4.2 profile, `-G dissectors` lists reference
registrations for the short names in `-G protocols`. OxiShark
implements only a subset of those decoders.

For `-T fields`, `-T json`, `-T ek` and `-T pdml` with selected fields, OxiShark
accepts DNS, mDNS, LLMNR, DHCPv4, NTP, SSDP, VXLAN and raw data overrides on either UDP endpoint.
For `-T jsonraw -j frame`, use `dns`, `mdns`, `ntp` or `data` on supported
UDP layouts. For example, `-d udp.port==53,data` shows the bytes of a DNS
query as `data_raw`. Raw SSDP and VXLAN layouts are unavailable.
VXLAN adds the inner Ethernet addresses and EtherType. Decoding stops at
that header, so VNI fields and inner IP packets are unavailable.
Use `-d udp.port==53,data` to keep the UDP header and skip application
decoding for traffic on port 53. Use a decimal port, an inclusive range (`60000-61000`) or a
start and count (`60000:1001`). Repeated `-d` rules combine and take
priority over normal port assignments. The last rule for a port wins.
When both endpoints have overrides, the lower port wins.

```sh
oxishark -r input.pcap -d udp.port==60000,vxlan -T fields -e eth.src -e eth.dst -e eth.type
oxishark -r input.pcap -d udp.port==42000,ssdp -Y ssdp -T fields -e frame.number -e http.request.method
oxishark -r input.pcap -d udp.port==60000,ntp -Y ntp -T fields -e frame.number -e ntp.flags
oxishark -r input.pcap -d udp.port==60000,dhcp -Y dhcp -T fields -e frame.number -e dhcp.id
oxishark -r input.pcap -d udp.port==60000,llmnr -Y llmnr -T fields -e frame.number -e dns.qry.name
oxishark -r input.pcap -d udp.port==60000,mdns -Y mdns -T fields -e frame.number -e dns.a
oxishark -r input.pcap -d udp.port==60000,dns -Y dns -T fields -e frame.number -e dns.qry.name
```

Use `--disable-protocol` with `vxlan`, `ntp`, `ssdp`, `mdns`, `llmnr` or `dhcp` to skip that
dissector on its usual ports and in explicit UDP overrides. The other
port and then payload heuristics can still select a dissector. For example, a UDP query
on port 5353 may still match `dns` with mDNS disabled. NTP
controls also apply to individual TCP segments on port 123. This does
not change TCP reassembly. Starting with 4.2, both switches accept
a comma-separated list without spaces, for example
`--disable-protocol mdns,llmnr`. The 4.0 profile ignores lists,
so use one switch per protocol on that release. If you also
use `--enable-protocol` for the same protocol, the 4.0 profile keeps
it disabled and later profiles enable it, regardless of order.

Use `--disable-heuristic dns_udp` to stop identifying DNS by payload
on unclaimed UDP ports. Port 53 and explicit DNS bindings still work.
The heuristic is on by default. If you also specify
`--enable-heuristic dns_udp`, disabling wins in either order on every
profile. Other selectors, protocols and switches remain unsupported.

### Require an input format

Use `oxishark -nr input.pcapng -X 'read_format:Wireshark/... - pcapng' -T fields -e frame.number`
to reject other capture formats. The other accepted reader names are
`Wireshark/tcpdump/... - pcap` and `Snoop, Shomiti/Finisar Surveyor`
(Ethernet snoop v2 only). The first selector wins. The CLI checks the
detected format after decompression, before creating a destination.
Other extensions, including scripts, are unsupported.

### Zeek-style logs in the same run

```sh
oxishark -r input.pcap -T fields -e ip.src -e tcp.port --ox-log conn,dns --ox-log-dir logs
oxishark -r input.pcap -q --ox-log all --ox-log-format json --ox-log-dir logs
oxishark -r input.pcap -q --ox-rules my.rules --ox-log-dir -
```

`--ox-log` writes the logs of [`oxiwatch`](oxiwatch.md) (`conn.log`,
`dns.log`, `http.log`, ...) next to the packet output. tshark has no such
option; without it nothing changes.

- `--ox-log all`, or a list of names. A log without rows writes no file.
  This includes `conn.log` for captures containing only ARP packets.
- `--ox-rules <file>`: `notice.log`, the alerts of the
  [rules](oxiwatch.md#rules-and-noticelog) in the file (port scans, too
  many failed answers, names of a list, ...). It may be repeated, and needs no
  `--ox-log`; rules read their logs also when these are not written.
- `--ox-fingerprints`: the columns `ja3`, `ja3s` and `ja4` in `ssl.log`, `hassh`
  and `hasshServer` in `ssh.log`. A rule that names one switches them on.
- `--ox-log-dir <dir>`: the directory, by default the current one. A missing
  one is made with its parents, as `oxiwatch -d` does (a file of that name is
  an error).
  Log files that are there are replaced. A requested log with no rows writes
  no file and deletes none: a file of that name stays as it was, and oxishark
  warns on stderr that it is from an earlier run (also for `notice.log`;
  nothing is said when no such file is there). A failed write is a different
  message (`cannot write a log`). Unrelated files are never touched. With `-q`
  alone, `--ox-log-dir -` prints the logs, after any `-z` statistics.
- `--ox-log-format tsv|json`: Zeek's text format (default) or JSON lines.
- `--ox-log-strict`: the stale-file case above fails the run with exit code 2
  (the logs with rows are still written and the older file is left as it is).
  Any other non-zero status of the run, a read error, a cut capture or exit 20
  of `--ox-strict`, wins over it, so the two options compose by "the first
  real failure keeps its status". Using a fresh directory per run avoids the
  case.
- The logs cover every frame that is read, up to `-c` and after `-R`. They
  follow Zeek, so `-Y`, `-d`, `-o` and `-n` do not change them: a
  connection's state needs all of its packets.
- When a log cannot be written, that is a warning if there is other
  output, and exit code 2 if there is none. A run that fails before the end
  of the capture writes no logs and says so. A capture that is cut short is
  no such failure.

The logs dissect each frame on their own, so a run with both takes about as
long as `oxishark` and `oxiwatch` one after the other, or up to a quarter
longer.

### Export HTTP objects

```sh
oxishark -r input.pcap -q --export-objects http,objects/
```

writes the body of every HTTP request and response (chunked and
compressed bodies decoded, messages put together from their TCP segments)
to a file in `objects/`, with the names and bytes tshark writes: the last
part of the request URI, or `object<frame>.<type>` without a request,
`(1)`, `(2)` for names that repeat. Names are made safe, so nothing is
written outside the directory and no existing file is replaced. Only the
`http` type is supported so far; the rules are in
[docs/tshark-behaviour.md](tshark-behaviour.md).

### Save selected packets

```sh
oxishark -r input.pcap -Y 'udp' -w selected.pcapng
oxishark -r input.pcap -F pcap -w - > selected.pcap
oxishark -r input.pcap -Y udp -w udp.pcapng -P -T fields -e frame.number
oxishark -r input.pcap -Y dns -w dns.pcapng.gz
oxishark -r input.pcap -F pcap --compress lz4 -w - > packets.pcap.lz4
```

Conversion keeps the captured bytes but drops the optional classic pcap
frame check sequence (FCS) length declaration, as observed in TShark.

Writing accepts classic pcap, Ethernet snoop v2 and the pcapng subset below. Use a new path or stdout
(`-w -`). The default is pcapng. Choose `-F pcap` for microseconds or
`-F nsecpcap` for nanoseconds. For Ethernet, `-F snoop` writes RFC 1761
version 2 with microsecond timestamps and zero cumulative drops.
For example, `oxishark -nr in.pcapng -Y udp -F snoop -w udp.snoop`
keeps selected packets from Ethernet interfaces. It discards section
and packet options, including comments and interface names. The CLI
refuses existing paths and does
not mix capture bytes with text or statistics. Discard partial files on
error. Packet bytes include the original payload, even when filtered.

For Ethernet output, two pcap variants store microsecond timestamps
and zero-filled extensions in each packet header. They drop comments
and interface metadata. OxiShark reads both variants back. Use a regular
file, not a pipe, for `rh6_1pcap`: it has the magic of plain pcap, and on a
pipe both programs read it as plain pcap. TShark does not read `modpcap`
from a pipe at all.

| Output option | Bytes added per packet |
| --- | ---: |
| `-F rh6_1pcap` | 8 |
| `-F modpcap` | 8 |

On profiles 4.4 and 4.6, a lowercase `.gz` or `.lz4` suffix selects
streaming compression. Use `--compress gzip`, `--compress lz4` or
`--compress none` to override the filename or choose a codec for stdout.
Zstandard output is unsupported. **Profiles 4.0 and 4.2 write plain bytes
even with `.gz` or `--compress gzip`**, matching offline TShark. Those
profiles reject explicit LZ4 output.

To include names from an explicit hosts file in pcapng, use
`oxishark -r in.pcap -N n -H hosts.txt -T fields -e ip.host -e ipv6.host -W n -w out.pcapng`.
To use DNS responses from the input instead, replace `-N n -H hosts.txt`
with `-N nd`. This writes the last learned name for each encountered
address, even if the address appeared before the answer. Tracking stops
with an error above `OXISHARK_MAX_FLOWS` distinct tracked addresses.
**The name block may disclose addresses and names from packets hidden by
a display filter.** Omit `-W n` to avoid adding this block. Only names seen
on input are included. When filtering, select an IPv4 field too. The 4.2
profile ignores host files. External lookups are unavailable.

For pcapng to pcapng, use `oxishark -r in.pcapng -Y udp -w out.pcapng`.
Packets must be in Enhanced Packet Blocks, and each further section must have
an Interface Description Block. Like TShark, a copy keeps interface descriptions,
name resolution and decryption secrets wherever they are, and Interface
Statistics Blocks (ISBs) that come before the first packet after their
interface is described, which move to the end. It leaves out later ISBs, such as
those `dumpcap` writes after the last packet, and blocks of unknown types.
**A copy of a file with TLS or other keys still holds the keys**, and
**even an empty selection retains keys, names and the original
interface statistics, including counts for unselected traffic.** Use
`-F pcap` to keep the packets only. Custom Blocks, which TShark counts as
packets, are refused.
The blocks before the first packet must fit in 16 MiB, and so must each
later block and all the interface statistics together. The 4.4 and 4.6 profiles
combine sections of the same byte order into one output section when
later section headers have no options. Filters see the original section
and interface numbers. In the output, interface IDs count from zero
across all sections. The 4.0 and 4.2 profiles require a single section.

The output keeps the byte order, all interfaces and selected packet
blocks with their comments, padding and options. Even an empty selection
can disclose interface names and section metadata. The output section
length is unknown. Repeat `--capture-comment` to append section comments.
The header limit includes the new comments.
An unsupported block before the first packet is refused without creating
a file. A later one, or a damaged input, stops the copy with an error; the
output then holds what was read before it, as with TShark.

For pcapng to classic pcap, choose `-F pcap` or `-F nsecpcap`. The initial
interfaces must share one link type. Ethernet (1), raw IP (101, 228, 229)
and Linux cooked capture (113, 276) are supported.
Conversion flattens interfaces and sections, drops comments
and other options, and uses timestamp zero for untimed Simple Packet Blocks.
A later selected frame with a different link type stops conversion with an error. Discard
any partial output.

For offline capture commands, `--log-level LEVEL` and `--log-level=LEVEL`
accept error, critical, warning, message, info, debug and noisy. Case is
ignored and the last valid setting wins. Info, debug and noisy log a
capture-open message to stderr. This build has no plugin startup logs.
Use `--log-domains Capture` to select this domain or `--log-domains '!Capture'`
to exclude it. Domain names are case insensitive. Separate them with commas
or semicolons without spaces. The last list wins. Errors and capture
diagnostics remain visible at every threshold. Fatal thresholds and logging
switches on reports are unsupported.

For one offline capture, `--log-file run.log` or `--log-file=run.log`
creates a new file after opening the capture. It mirrors the selected
Capture log message and stays empty when logging is suppressed.
Packet output stays on stdout. Errors remain on stderr. Use a single
new path distinct from the capture output. Existing files are refused.

For offline input, `--temp-dir DIR` or `--temp-dir=DIR` checks that the
directory exists. On Unix it must allow reading, writing and traversal.
The option may appear once. Offline processing streams the capture
without creating files in that directory or changing the environment.

With offline input, `-g` is accepted and has no effect. On Unix OxiShark
requests mode 0600 for new captures even with `-g`. TShark can create
more permissive files depending on the process umask.

For a named destination, add `-T fields -e …` to print the matching input
rows to stdout in the same pass. The optional `-P` currently requires this
format. Saving suppresses the field header and BOM even with `-E header=y`
and `-E bom=y`. Closing the text pipe early still lets the capture finish writing.

Use `--capture-comment "lab run"` with pcapng output. Repeat it for
multiple comments. Each nonempty comment can contain up to 65535 UTF-8
bytes and will be visible to anyone who receives the capture.

## Shell completion

With `oxishark` on your PATH, add the matching line to your shell startup file.

| Shell | Startup file | Line |
| --- | --- | --- |
| Bash (3.2+, including macOS `/bin/bash`) | `~/.bashrc` (macOS: `~/.bash_profile`) | `eval "$(oxishark --completions bash)"` |
| Zsh | `~/.zshrc`, after `autoload -Uz compinit && compinit` | `source <(oxishark --completions zsh)` |
| Fish | `~/.config/fish/config.fish` | `oxishark --completions fish | source` |

The IPv4 and TCP header flags also work with `-e`, for example
`-e ip.flags.df -e tcp.flags.syn -e tcp.flags.ack`. Missing flags
produce blank cells. The 4.0 profile prints 0 or 1 and newer profiles
print False or True. DNS also supports `-e dns.flags.response`,
`authoritative`, `truncated`, `recdesired`, `recavail`, `opcode` and `rcode`
under the same `dns.flags.` prefix. Opcode and reply code are decimal.
Reply-only fields stay blank on queries.

For UDP Decode As, press Tab after `-d udp.port==53,` or a range such
as `-d udp.port==60000:3,` for the supported protocol choices.
With the compact glossary, `-G fields,frame.nu` completes to
`fields,frame.number`.

Press Tab after `-r`, `summary` or `table` for files, after `-T` for formats
or after `-z` for statistics such as `io,phs`, `plen,tree` and `io,stat,1`.
Type `-z follow,tcp,` or `-z follow,udp,` and press Tab to choose a format. The suggested stream
number is 0. Replace it with the stream you want to follow. Inside a quoted
`-Y` filter, completion uses `--list-fields --cli [prefix]`, including the three
CLI time fields, the numeric pcapng packet options and the columns of the packet list. Without `--cli`, `--list-fields` lists the browser vocabulary.
For `-e`, it uses output columns (`--list-output-fields [prefix]`).
Protocol selectors `frame`, `null`, `ppp`, `sll`, `eth`, `udp`, `tcp`, `sctp`, `ospf`, `http`, `ip`, `ipv6`,
`icmp`, `icmpv6`, `ah`, `esp`, `arp`, `dns`, `mdns`, `llmnr`, `ntp`, `ssdp`, `radiotap` and
`wlan` print labels. For basic 802.11 over radiotap, use `-e radiotap -e wlan`
for the capture header, frame subtype and flags.
For example, `-e dns` distinguishes queries from responses, `-e ntp`
shows the version and mode, and `-e arp` describes requests and replies.
Use `-n -T fields -e ip -e ipv6` for numeric address labels, including nested
headers. A short header may show only the protocol name or IPv4 source.
Use `-e tcp` for the ports, sequence number, acknowledgment (when flagged)
and payload length as available. `-e http` prints `http` per decoded HTTP layer.
Use `-e udp` for the port pair, including a UDP header quoted by ICMP.
For a fragmented datagram the label appears on the frame that completes it.
For separate columns use `-e udp.srcport -e udp.dstport`.
For example, `-T fields -e frame` includes the reported and captured lengths
and, for pcapng, the interface name and ID. Both lists include
`eth.addr`, `ip.addr`, `ipv6.addr`, `tcp.port`, `sctp.port` and `udp.port`. These select
both endpoints in dissection order. Use `tcp.srcport` or `tcp.dstport` to
select just one side. The fixed `table` schema is unchanged.

As in TShark, MAC names are on by default and network and port names are off.
`eth.src_resolved`, `eth.dst_resolved` and `eth.addr_resolved`, the `eth`
label, ARP summary columns and `-z conv,eth`/`endpoints,eth` show `Broadcast`,
`IPv4mcast_fb`, `IPv6mcast_02` or a vendor label with the last three bytes
(`VMware_ab:cd:ef`). Vendor labels come from the IEEE MA-L, MA-M, MA-S and IAB
listings built into the binary, so some differ from TShark's own data; see
[docs/name-resolution.md](name-resolution.md). `-n` turns them off, and
`-N` enables exactly the letters given (`m` MAC, `t` ports, `n` addresses from
offline sources, `d` captured DNS; `N`, `g` and `v` are accepted and change
nothing). The IP host fields `ip.src_host`, `ip.dst_host`, `ip.host` and their
IPv6 equivalents stay numeric unless `-N n` has an offline source. OxiShark never
queries external DNS or reads system hosts files.

Use `oxishark -r docs/samples/dns_basic.pcap -q -N t -z conv,udp -z endpoints,udp`
for service names in TCP and UDP tables. Names come from the IANA port registry
built into the binary; the 4.0 profile keeps numeric labels. Filters still use
numeric ports. With `-N t -T fields -e udp -e udp.dstport` (or `tcp`, `sctp`),
the protocol label includes the service and port, such as `domain (53)`.
Unknown services appear as the number twice, such as `55555 (55555)`.
The port columns and the Info column remain numeric, as in TShark. A later `-n`
turns resolution off. The tables are regenerated with `tools/names/generate.py`.

To use names embedded in pcapng, run
`oxishark -r file.pcapng -N n -T fields -e ip.host -e ipv6.host`.
Each Name Resolution Block labels subsequent packets, including when a
display filter hides earlier frames. Treat these names as untrusted.
This mode accepts UTF-8 names of 1–255 bytes and up to
`OXISHARK_MAX_FLOWS` distinct addresses. It requires selected fields
without statistics, `-H` or `-w`. Filters still see numeric addresses.
With `-N nd` or `-N dn` and selected fields alone, embedded names and
captured DNS share the same limit. The most recent name from either
source labels subsequent packets. Use `-N n` to ignore DNS replies.

To label subsequent packets from captured DNS responses, use
`oxishark -r file.pcap -N nd -T fields -e frame.number -e ip.host -e ipv6.host`.
A and AAAA records of any DNS message supply their owners, also over TCP
and mDNS, and PTR records their names (not in the 4.0 profile), even when
hidden by a display filter. Treat names as untrusted input. A later record
replaces an earlier one, with no TTL expiry. The table is limited to
`OXISHARK_MAX_FLOWS` distinct addresses. This mode supports selected
fields and `-z hosts` without `-H`, `-d` or other statistics. For capture output,
use selected fields with `-W n` and `-w` as described above. Filters stay numeric.

Use `oxishark -r file.pcap -q -z hosts` to list captured names. Without
`-N` and `-n` this is the same as with `-N d`: addresses in the other
output stay numeric, and other statistics, `-T fields` and `-H` can go
with it. An address of a hosts file keeps the name it has there, except in
the 4.0 profile. Names longer than 63 bytes are cut before 4.6. Select `-z hosts,ipv4`
(or `hosts,ip`) or `-z hosts,ipv6` for one address family. If you repeat
the report, the last family selection applies to each copy. OxiShark
sorts each family by address. TShark can vary the order between runs.
With `-n`, or with `-N` without `d`, the list is empty unless you supply a hosts file via `-H`
(ignored in the 4.2 profile).

For offline IP names, use `oxishark -r file.pcap -N n -H hosts.txt -T fields -e ip.host`.
Only explicitly named UTF-8 files are read. A line like `192.0.2.1 router.test`
maps an address to the first name. Unlisted addresses remain numeric.
The 4.2 profile keeps all addresses numeric. Supported for selected fields
in fields, JSON and EK and for conversation and endpoint tables. For example,
`oxishark -r file.pcap -q -N n -H hosts.txt -z conv,udp -z endpoints,ip`
labels addresses after grouping. Filters still use numeric addresses.

## Comparison results against tshark

These are the recorded README comparison results at the documentation split (`78fa33de`), not a new run or a statement about every registered field. See the linked reports for the measured revisions, denominators, mismatches and untested cases.

[Field coverage, non-empty cells and exact rows by corpus and tshark release](tshark-versions.md#compatibility-counts)
show the counts behind each percentage. The raw CLI comparisons retain generated values
and escaping differences that the normalized table comparison below omits.
[Protocol coverage](protocol-coverage.md) gives, per protocol, the share of tshark's fields
that oxishark emits and the agreement on populated cells, rerun weekly against tshark 4.2.2.
[Blind checks](blind-checks.md) record results on captures from outside the repository, and
[speed history](speed-history.md) the benchmark ratio over time.

oxishark imitates the chosen tshark version (the `Compat` profile, the variable `OXISHARK_COMPAT=4.2|4.4.19|4.6.4|4.6.10`, which the oracle sets
from `tshark -v`), so the agreement is the same on both versions:

| Set | Frames | tshark 4.2.2 | tshark 4.6.4 (CI) | tshark 4.6.10 |
|---|---|---|---|---|
| `corpus/synthetic` (hand-made and the edge cases of `edge_seed100`: IPv4 options, IPv6 fragments, UDP lengths, short and malformed TCP, DNS heuristics, DNS names, truncation at every length; link-layer and raw IP captures) | 1568 | 100% | gated in CI | 100% |
| `corpus/loopback` (real Linux kernel traffic; more frames in the optional `http_big`) | 51 | 100% | 100% | 100% |
| `corpus/generated` (random, including truncated and corrupted ones, ICMP errors with an embedded packet, DNS, HTTP, raw IP, edge cases `edge_seed1..2`; `make corpus`) | 32133 | **100%** | **100%** | **100%** |
| `corpus/detect` (flow fields: HTTP and DNS on ports tshark owns, on free ports by heuristics, in bound conversations, HTTP/2 and `101` upgrades; `python3 tools/corpus/gen_detect.py corpus/detect 1` and `2`, not in CI) | 2482 | 100% | not checked | 100% |
| flags `-r -T fields -e -E -c -n -q` (`make oracle`, `flags`) on the same sets, output compared byte for byte | thousands of runs (2736 on `synthetic`) | 100% | 100% | 100% |
| statistics `-z conv,eth\|ip\|ipv6\|tcp\|udp` and `-z endpoints,*` (`make oracle`, `stats`; each table byte for byte; [`docs/tshark-behaviour.md`](tshark-behaviour.md)) | runs on `synthetic`, `loopback`, `generated`, `reasm`, `reasm_edge` | 100% | not checked | 100% |
| display filters `-Y` (`make oracle`, `filters.py`): the set of passing frames, fixed and seeded random expressions | see `docs/tshark-behaviour.md` | 100% (dissection differences are tracked as issues) | 100% | not checked |

The oracle compares text case-sensitively.

Caveat: the rules for "malformed" frames were tuned against divergences, including on `generated` and `edge`. An honest test of generalization
is fresh seeds (`python3 tools/corpus/gen_random.py corpus/gen3 7`, `python3 tools/corpus/gen_edge.py corpus/gen3 11`)
or other people's traffic samples: with new seeds `gen_edge` shows no divergences, while `gen_random` 7 and 8 still leave a few HTTP cells.
Details and the tshark quirks found: [`docs/tshark-behaviour.md`](tshark-behaviour.md); things that look like tshark
defects (drafts, nothing sent): [`docs/upstream/`](upstream/).

## Interval statistics

The CLI streams the text report rather than buffering all its rows in memory. Each statistic
is limited to 20,000,000 displayed interval-column cells (including empty intervals) and
1,000,000 occupied interval-column cells. If either limit is exceeded, the CLI refuses that
statistic before printing it, with exit status 2. Choose a larger interval, fewer columns, or
interval `0` for the whole capture. Packet output already emitted is not undone. These cell limits
are supplemented by conservative per-statistic byte ceilings of 64 MiB for the header and
2 GiB for the total text report. A report whose estimated size exceeds either ceiling is refused
before writing it. These are not a global output or process-memory limit.

For example, `-q -z "io,stat,0,SUM(ip.len)ip.len > 20,AVG(udp.length)udp.length"`
sums IPv4 lengths on matching frames and averages UDP lengths over
the whole capture. For reliable results, mention the measured field
in the column filter, as in `-z 'io,stat,0,SUM(ip.len)udp && (ip.len > 0)'`.
For `ip.len`, any display or statistics filter can request the field.
On 4.4 and later, `-e ip.len` also requests it. Without a request,
`SUM(ip.len)udp` reports zero. Other measured fields still require
an explicit operand in the same column.
All occurrences in a selected frame contribute, including quoted packets.
`SUM`, `MIN`, `MAX` and integer `AVG` accept `frame.number`, `frame.len`,
`frame.cap_len`, `ip.hdr_len`, `ip.len`, `ip.id`, `ip.flags`, `ip.frag_offset`,
`ip.ttl`, `ip.proto`, `ip.checksum`, `ipv6.version`, `ipv6.plen`, `ipv6.nxt`, `ipv6.hlim`,
`udp.srcport`, `udp.dstport` and `udp.length`.
The same four operations accept `eth.type`, `arp.opcode`, `sll.pkttype`,
`sll.hatype`, `sll.halen`, `sll.ifindex`, `sll.etype`, `sll.ltype`,
`null.family`, `null.type`, `ppp.address`, `ppp.control`, `ppp.protocol`,
`radiotap.version`, `radiotap.length` and `radiotap.flags`.
For example, `-z 'io,stat,0,AVG(radiotap.length)radiotap.length'` gives
the integer mean of the reported header lengths.

Use `oxishark -n -q -r file.pcap -o ip.defragment:FALSE -z ptype,tree`
for IPv4 counts, rates and bursts by transport type. Use
`-z ipv6_ptype,tree` for IPv6. The unfiltered reports recognize TCP,
UDP, SCTP, DCCP and NONE. Use the same fragment setting in TShark.
Other port types and filtered protocol type trees remain unsupported.
Use `-n -q -z icmp,srt` for ICMPv4 or `-n -q -z icmpv6,srt` for ICMPv6
echo response times and packet loss. Each table counts its own family.
For unfragmented echoes, append a display filter to the statistic, for
example `-z 'icmpv6,srt,frame.number <= 100'`. Choose a filter that includes
both directions. Matching uses all packets, but requests and replies are
counted independently. If replies outnumber requests, TShark's unsigned
loss count can wrap to a very large value. With no selected requests
the whole table shows zeros. OxiShark retains up to
`OXISHARK_MAX_FLOWS` outstanding keys and one million matched timings for the
exact median. Exceeding either limit stops the command with status 2.

Use `-n -q -z ip_hosts,tree` for the IPv4 address distribution or
`-n -q -z ipv6_hosts,tree` for IPv6. Each tree counts both endpoints, even on loopback, and keeps
one row with up to twenty burst buckets per distinct address.
Use `-z ip_srcdst,tree` or `-z ipv6_srcdst,tree` to count sources
and destinations separately. Each group keeps its own address rows.
For example, `-z 'ip_srcdst,tree,udp'` counts only matching packets
and prints both groups even when no packets match.

Use `-nr docs/samples/dns_basic.pcap -q -z dns,tree` for DNS query
statistics. An optional filter such as `-z 'dns,tree,ipv6'` limits
the table. Each selected DNS datagram must contain a single standard
UDP A or AAAA question in class IN with a plain uncompressed ASCII
name, only the optional RD bit, and no resource records. A selected
response or other unsupported DNS message stops the table with status 2.

Use `-z dests,tree` or `-z ipv6_dests,tree` to group packets by
destination address, transport type and destination port. For example,
`-z 'dests,tree,udp'` counts IPv4 UDP traffic. These trees use the
same transport classification as the protocol type tables and keep
counters for each distinct path. An absent transport uses NONE and 0.

Use `-z ip_ttl,tree` or `-z ipv6_hop,tree` to group packets by source,
TTL or hop limit, then destination. For example,
`-z 'ipv6_hop,tree,udp'` restricts the IPv6 tree to UDP packets.
Each distinct path retains counters and up to twenty burst buckets
per level. Percentages use the parent row as the denominator.

Use `-z plen,tree` for packet length counts, averages, rates and 100 ms
bursts in the default size ranges. Append a display filter to the length
or address tree, for example `-z 'plen,tree,udp' -z 'ip_hosts,tree,frame.number > 1'`.
Each filter applies only to its own table.

### Known gaps
- HTTP: TCP reassembly covers what was tested, lost, late and repeated segments included (see `docs/tshark-behaviour.md`; `tcp.reassembled_in` on the earlier segments of a message only with `-2`, as in tshark, and without `-R`, [#89](https://github.com/vchernoy/oxishark/issues/89)); tshark "remembers" port guessing
  per stream, we do not; HTTP/2 is not dissected, and TLS is not decrypted ([#49](https://github.com/vchernoy/oxishark/issues/49)), so HTTPS shows its handshake only. On fresh seeds of
  `gen_random` this affects a handful of cells.
- Statistics: `-z conv,*` and `-z endpoints,*` for Ethernet, IP, IPv6, TCP and UDP, `-z io,stat,<interval>[,<filter>...]` (frames and bytes, `COUNT(field)field` for supported output fields, and numeric aggregates as described above), `-z ptype,tree`, `-z ipv6_ptype,tree`, `-z hosts`, `-z icmp,srt`, `-z icmpv6,srt`, `-z ip_hosts,tree`, `-z ipv6_hosts,tree`, `-z ip_srcdst,tree`, `-z ipv6_srcdst,tree`, `-z ip_ttl,tree`, `-z ipv6_hop,tree`, `-z dests,tree`, `-z ipv6_dests,tree` and `-z plen,tree`, `-z follow,tcp` and `-z follow,udp` (see below) and `-z io,phs` (known mismatches are filed under [#199](https://github.com/vchernoy/oxishark/issues/199), see `docs/tshark-behaviour.md`) so far (`expert`, `follow` for TLS, HTTP, HTTP/2 and QUIC and the rest of ROADMAP step 11 are next, [#27](https://github.com/vchernoy/oxishark/issues/27)); for IPv4 fragmentation see the limits below. Conversation and endpoint tables of UDP and IPv6 count a fragmented datagram once, like tshark, when they are the only tables and no display filter is given (IPv6 and IPv4 fragments alike); otherwise IPv6 fragments are counted one by one and `-o ipv6.defragment` is refused with statistics.
- `-q -z follow,tcp,ascii,0` (or `raw`, `hex`, `yaml`) prints the payload of
  TCP stream 0 (`tcp.stream`) in sequence order, as tshark does: bytes
  already printed (retransmissions, overlaps) are left out, segments that
  arrive early wait for the hole before them, and a hole that the other side
  acknowledges is printed as `[N bytes missing in capture file]` before the
  data after it. Data still waiting for a hole at the end of the capture is
  not printed. Node 0 is the sender of the stream's first packet. Endpoint
  pairs (`-q -z follow,tcp,hex,10.0.0.1:40000,10.0.0.2:80`) and chunk ranges
  work as for UDP below. Out-of-order bytes are bounded by
  `OXISHARK_MAX_REASM_BYTES` (64 MiB by default). TCP carried in IPv4
  fragments is not reassembled yet: by default the first piece is left out
  (as tshark does until the datagram completes), with
  `-o ip.defragment:FALSE` it counts as a segment of unknown length.
- `-q -z follow,udp,raw,0`, `-q -z follow,udp,ascii,0`,
  `-q -z follow,udp,hex,0` or `-q -z follow,udp,yaml,0` prints a single
  UDP stream on its own. By default IPv4 fragments produce one chunk
  when the datagram completes. Use `-o ip.defragment:FALSE` to show only
  the payload captured in the first IPv4 fragment. IPv6 follow also
  waits for completion when the Fragment header points directly to UDP.
  Hop-by-Hop and Destination Options can precede the Fragment header.
  The IPv4 preference does not affect IPv6. By default truncated IPv6 fragments do not contribute
  bytes. Use `-o ipv6.defragment:FALSE` for the UDP payload captured
  in each initial IPv6 fragment, including repeats and partial captures.
  The two families share a limit of 256 incomplete UDP datagrams
  (16 MiB of payload storage). Conflicting bytes or incompatible final
  lengths stop the command. Reusing an ID before completion and other
  IPv6 extension header chains are outside this subset.
  To select by numeric endpoints,
  replace the number with two addresses including ports. For example, use
  `-q -z follow,udp,raw,10.0.0.1:60001,10.0.0.2:60002` or
  `-q -z 'follow,udp,ascii,[::1]:60001,[::2]:60002'`.
  Either order selects both directions without tracking earlier streams.
  For selection by number, stream IDs start
  at zero in capture order. The first payload sets the direction. The CLI
  keeps at most `OXISHARK_MAX_FLOWS` earlier endpoint pairs (default 100000)
  and streams payloads directly to stdout. YAML includes the original
  packet number, peer, timestamp and Base64 payload.
  Append a one-based chunk number or inclusive range in any of these modes.
  For example, `-q -z follow,udp,hex,0,2-4` selects the second through fourth
  nonempty datagrams of stream 0. Skipped payloads still count toward hex offsets.
- `-z conv,udp` and `-z endpoints,udp` count a fragmented IPv4 datagram
  on the frame that completes it. IPv4 conversation and endpoint tables
  keep each individual frame. A UDP header filter on either type of table
  sees the same completing frame, even when the request only includes
  IPv4 tables (for example, `-z 'conv,ip,udp.port == 6000'`). Use
  `-o ip.defragment:FALSE` to retain the first-fragment view. Packet output
  (`-T`, `-Y`) also shows the upper layers of a reassembled IPv4 datagram on the
  completing frame ([details](tshark-behaviour.md#ipv4-defragmentation-ipdefragment-624)).
  These tables still use their own fragment tracker ([#692](https://github.com/vchernoy/oxishark/issues/692)): it
  covers filters on frame, IPv4 and UDP headers, keeps no payload and stops with a
  diagnostic at more than 4096 pending datagrams. Overlapping conflicting
  content and reuse of an ID before completion are outside this model.
- DNS over TCP with reassembly off: a segment that ends inside a message shows nothing of the ECH parameter of its records, and has no malformed mark for it ([#1534](https://github.com/vchernoy/oxishark/issues/1534)). The ports claimed by other UDP dissectors come from a scan (`tools/oracle/scan_ports.py`), not from
  their code; port 5000 with 4 bytes of data is not modeled.
- TCP options: MP_JOIN (MPTCP subtype 2) with length 4 or more throws a data-dependent exception, not modeled.
- Not verified on real traffic: IPv6 (the development environment had no IPv6 on `lo`), packet loss and reordering.

## Capture overview

`oxishark summary corpus/loopback/http_keepalive.pcap` emits a single JSON
object with capture totals, UDP conversations, TCP streams and analysis flags linked to frame
numbers. See the [v1 contract and limits](summary.md).

## Analyze

`oxishark analyze FILE [--json | --all] [--ox-strict]` gives a human-readable first pass on the whole
capture (no display filter). The same command accepts standard input (`-`) and
the compressed inputs supported by the ordinary reader. Use `--json` for the
versioned object. It does not change `summary` v1 or TShark-compatible options.

Capture facts count fully read records and captured packet bytes, not file or
wire lengths. Duration is earliest-to-latest valid timestamp, independent of
file order; if no timestamp is valid it is unavailable; if only part of the
capture has valid timing, it is partial. Bytes and nanosecond span are decimal
strings for exact interoperability. Protocol counts count each named dissection
layer once per frame, as `-z io,phs` names them; protocols can overlap. These are
not mutually exclusive packet totals, and a display filter with the same name can
select a few more frames, such as those with a damaged header. Malformed and cut
packets are only among the Problems, not in this list.

Connection counts use OxiWatch's connection rows (same metrics as web Capture
Overview): `oxiwatch -r FILE --stdout --log conn` lists the connections behind them.
They cover the whole capture whatever its size, because a connection is counted when
it ends and not kept. The memory follows the connections that are open at the same
time: for each about 2 KB after one SYN, 4 to 8 KB with a handshake and commands, and
more while segments wait behind a gap, because their bytes are kept several times: with
40 segments 20 KB when they have 1 byte each, and 210 KB when they have 1,400. Above
100,000 connections, as in a flood of SYN packets, the counts become unavailable, not
zero; other streaming facts and Problems continue through the whole capture. (Release
0.3.0 stops counting at 100,000 records, 64 MiB of captured bytes or 20,000
connections.) TCP failed attempts (S0, REJ, RSTOS0) do not prove network loss. Separate
OxiWatch rules/notices are not evaluated (null, not zero).
Problems uses the same named filters and matching-frame catalog as the Web
Problems view, with five representative frame numbers per group independent of
the total. The text lists the groups that found frames and the number of the others; `--all` lists every group. Copy a selector into `oxishark -r FILE -Y 'SELECTOR' -T fields -e frame.number`.

An empty complete capture reports zero counts with unavailable duration.
Partial reads report the observed subset; lost conversation or reassembly
state is disclosed and the analysis is marked incomplete. Connection counts do not
depend on that state: they are unavailable only if the capture was not read to its
end, or for too many open connections. Diagnostics remain on stderr, and exit statuses follow the existing reader/Problems conventions.
`--ox-strict` returns status 20 only when analysis state was lost and the read
otherwise succeeded; too many open connections are reported separately, not as state loss.

## Problems

oxishark problems FILE (or - for standard input) is the terminal equivalent
of the browser's Problems tab. It uses the same catalog of conditions and counts
distinct matching frames **per group**, not the number of repeated field values
or underlying events. Groups overlap; adding their counts would not produce a
total number of distinct problem frames. OxiWatch rule notices are separate.

```sh
oxishark problems web/examples/nxdomain.pcap
oxishark problems web/examples/nxdomain.pcap --group nxdomain --json
oxishark problems web/examples/retransmission.pcap -Y 'frame.number >= 14' --json
oxishark -n -r web/examples/retransmission.pcap -Y '(frame.number >= 14) && (tcp.analysis.retransmission)' -T fields -e frame.number
```

The NXDOMAIN group in the first capture contains frames 4, 8 and 16; the
TCP retransmission selector in the second capture finds frames 14 and 19.
A retransmission or an unseen segment can indicate capture loss rather than
network loss. It is an observation, not proof of the cause.

The text lists the groups that found frames, then one line with the number of
the others. `--all` lists every group, including zero counts, as `--json` always
does. Use `--group ID` to run only one check. The group IDs are:

- `malformed`, `short`, `checksum`, `lost`, `ack-lost`, `out-of-order`
- `zero-window`, `window-full`, `rst`, `servfail`, `http-5xx`
- `retransmission`, `fast-retransmission`, `spurious-retransmission`, `duplicate-ack`, `keep-alive`
- `nxdomain`, `dns-error`, `http-4xx`

The optional `-Y FILTER` uses the Web statistics scope dialect (including
numeric capture record options, but not filters that require displayed-time
history). It narrows counts, not the state tracker: all frames are analyzed
in capture order before filtering. Problems accepts the capture formats and
compression of `-r`, and does not require a second pass or seekable input.
The default compatibility profile is the same as Web; `OXISHARK_COMPAT` and
the normal bounded state [limits](tcp-history.md) may change CLI results.
Only the first 100 matching frame numbers per group are kept in memory;
totals continue counting, regardless of the list cap or whether a match is
late in the capture.

Machine-readable output (`--json`) is one JSON object, schema version `"1"`.
The artifact contains metadata and numbers, no packet bytes or payloads.
Readers should ignore added properties; breaking schema changes require a new version.

- `kind`: `"problems"`; `compat`: the effective compatibility profile;
  `scope`: the trimmed display filter, empty for all frames.
- `capture`: `frames` read, `scoped_frames` accepted by the scope, and
  `read_status` (`"complete"`, `"partial"` on an early end with a capture
  warning, or `"read_error"` on a read failure after opening).
- `analysis_complete`: false if the input is incomplete or bounded state
  reports any drops. `lost_state` reports counts of dropped TCP conversations,
  pending pings, pending DNS queries, UDP conversations and IP datagrams.
  False means zero matches cannot be treated as a conclusive negative result.
  Even a complete report only covers implemented checks and the observed
  capture, not traffic missing from it. When `scoped_frames` is zero, no
  frames were inspected for Problems.
- `groups`: each entry has id, label, severity, summary, filter, selector,
  count, frames and omitted_frames. `filter` is the canonical condition and
  `selector` is that condition combined with the active scope, exactly as
  the Web UI does. `count` is the uncapped number of matching frames and
  the `frames` array contains the first 100 one-based frame IDs;
  `omitted_frames` is their difference. Use the selector with
  `-r FILE -Y SELECTOR -T fields -e frame.number` to reproduce a selection
  after reading the same original file.

Diagnostics go to standard error. A capture read that stops early emits a
partial report and uses the same nonzero exit status as `-T fields`; an
input that cannot be opened or an invalid group/scope emits no report.
Dropped state alone produces a warning and an incomplete report (status 0
if the capture read succeeded). With `--ox-strict`, dropped state after a
successful read exits 20; capture read failures retain their own nonzero
status. An early closed output pipe remains successful. A script must inspect
`analysis_complete` in addition to the process exit code. `summary` v1 is
unchanged.

## Live capture

```sh
oxishark -D                                                      # the interfaces
oxishark -i eth0 -f "tcp port 80" -T fields -e ip.src -e http.host
oxishark -i lo -a duration:10 -q -z conv,tcp                     # statistics after 10 seconds
oxishark -i eth0 -b filesize:10000 -b files:5 -w ring.pcapng     # the last 5 files of 10 MB
```

oxishark does not open the interface itself. It starts an installed `dumpcap` (part of Wireshark) or, if there is
none, `tcpdump`, and reads the packets from a pipe, so only that small program needs the right to capture. It is
looked up on `PATH` and in the usual directories for such programs, never in the current directory, and started
without a shell. If neither is installed, or the right is missing, the message says what to do.

An ordinary user usually has no right to capture:

- **Linux:** run oxishark with `sudo`, and give the whole path. `sudo` does not look in `~/.local/bin`, where the install script
  puts the programs, or in Homebrew's directory:

  ```sh
  sudo "$(command -v oxishark)" -i eth0 -f "tcp port 80" -T fields -e ip.src -e http.host
  ```

  Or give only the capture program the right, once, and do without `sudo` from then on. Every user of the computer can capture then:
  `sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/tcpdump` (the message of oxishark has the path on your system). For `dumpcap` on Debian and Ubuntu, `sudo dpkg-reconfigure
  wireshark-common` offers that to the members of the `wireshark` group (`sudo usermod -a -G wireshark $USER`, then log in again).
- **macOS:** `sudo oxishark -i en0 ...` works, or install ChmodBPF, which comes with the Wireshark package from wireshark.org.
- **Windows:** install Wireshark together with Npcap, which its installer offers. An ordinary user can capture then, unless
  the option that restricts Npcap to administrators was chosen; if it was, start the terminal as administrator.

| Option | Meaning | With `tcpdump` only |
| --- | --- | --- |
| `-i <interface>` | a name, a number from `-D`, or `-` for a capture on standard input; several `-i` are possible | one interface, not `-` |
| `-f <filter>` | capture filter; also as the last arguments, `oxishark -i lo ... tcp port 80` | yes |
| `-s <length>`, `-p`, `-I`, `-B <MiB>`, `-y <type>` | snapshot length, no promiscuous mode, monitor mode, kernel buffer, link type | yes |
| `-c <n>`, `-a packets:<n>` | stop after so many packets | yes |
| `-a duration:<s>`, `-a filesize:<kB>` | stop after a time or, with `-w`, a size | no |
| `-b filesize:`, `duration:`, `interval:`, `packets:`, `files:`, `nametimenum:` | several files with `-w`, `-a files:<n>` to stop | no |
| `-D`, `-L` | list the interfaces, or the link types of `-i` | yes |

- Options, messages and exit codes are those of tshark 4.2.2, 4.4.7 and 4.6.4 ([compared with them](tshark-behaviour.md#live-capture-51)).
  An option before the first `-i` is the default for all interfaces.
- The [packet list](#the-packet-list), rows, statistics, `-Y`, `-w` with `-P` and the other output options work as with `-r`.
- Ctrl+C, SIGTERM, SIGHUP, a closed output pipe and `-c` end the capture program too, and what it had already captured is
  still printed or saved. The number of packets that the system dropped is reported at the end.
- `-w` writes a new file and refuses an existing one. Its packets are written out before oxishark waits for more, so
  the file can be read at any moment. With `--compress` that holds only at the end.
- `-b` leaves the files to `dumpcap`, so it cannot be combined with `-P`, `-T`, `-z`, `--ox-log`, `--ox-rules`, `--log-file`
  or `--stats-*`. Run `oxishark -r` on the finished files for those.
- [`--ox-log` and `--ox-rules`](#zeek-style-logs-in-the-same-run) work with `-i`, but the log files are written only when the capture ends, so
  a run that is killed (`kill -9`) leaves none. A capture that fails or is interrupted before it starts leaves the logs of an earlier
  run as they are. [`oxiwatch -i`](oxiwatch.md#live-capture--i) writes them while the capture runs.
- Next to `-r`, `-a packets:<n>` works as `-c`, and `-a filesize:<n>` ends the reading at the first packet that begins at byte `<n>` or
  later, as in tshark (bytes, not kB). `-s`, `-B` and `-y` go unused there, but a wrong value is
  still an error.
- On Linux and macOS, when the reader of the output has stalled, another Ctrl+C at least half a second later ends the run without the rest of the
  output, with exit code 2: the second one for rows and `-w -`, the third one for what is printed at the end (`-z` tables with `-q`,
  `--ox-log-dir -`), where the first one ends the capture. Log files of `--ox-log` are written all the
  same, with the packets read so far.
- `-F pcap` gives what the installed `dumpcap` writes: microseconds from 4.2, nanoseconds from 4.4 on, and pcapng for several interfaces.
- `-a duration:` and `-b duration:` take plain numbers such as `10`, `0.5` or `1e3`. tshark also accepts `duration: 0.1` (a space), `1:2`,
  `5x`, `0x1`, `inf` and `nan`, which oxishark refuses.
- Not supported: `-i` without a value for the first interface, tshark's extcap interfaces (`sshdump`, `randpkt` and
  so on), `-Y` together with `-w` (tshark refuses it as well), `--time-stamp-type`.
- On Windows, Ctrl+C ends a capture as elsewhere. A second one, at least half a second later, gives up packets that have not been read yet, and
  a third one, again half a second later, ends the whole process, also when nobody reads the output, and then without the log files
  of `--ox-log`. Ctrl+Break and closing
  the console window end oxishark at once, without its closing statistics.
  Live capture on Windows was tested with `dumpcap` reading a named pipe, not yet on a real interface.

## Live input and flush policy

For a capture that never ends (`tcpdump -U -w - | oxishark -r - ...`, a FIFO), the output
is written out in small batches instead of waiting for the input to close:

```sh
tcpdump -U -w - -i eth0 | oxishark -r - -T fields -e frame.number -e ip.src   # flush every 200 ms
tcpdump -U -w - -i eth0 | oxishark -r - -l ...                  # flush after every packet, as tshark
tcpdump -U -w - -i eth0 | oxishark -r - --flush-lines 10 --flush-interval 200ms ...
```

- `-l` flushes stdout after every printed packet, exactly as `tshark -l`.
- `--flush-lines N` flushes when N output lines are buffered; `--flush-interval T` flushes when the
  oldest unflushed output is T old (seconds such as `0.2` or `1`, or milliseconds such as `200ms`).
  Give both to flush on whichever comes first. The time limit also fires when the input goes quiet,
  so a lone packet still appears within T.
- Without any of these options, input that is not a regular file (pipe, FIFO, socket) is flushed
  every 200 ms, as is a [live capture](#live-capture), and a regular file stays block-buffered. tshark without `-l` waits for the end of
  the input; the output content is the same.

### Statistics snapshots of a long run

```sh
kill -USR1 $(pidof oxishark)                       # one line on stderr, the run continues
oxishark -r - --stats-interval 10 ...              # a line on stderr every 10 s
oxishark -r - --stats-interval 10 --stats-file stats.jsonl ...   # JSON lines in a file instead
```

- `SIGUSR1` (and `SIGINFO` on macOS and BSD, Ctrl+T) prints one line on stderr without stopping:
  frames read, bytes, frames shown, elapsed time and the frame rate since the previous snapshot.
  tshark is killed by SIGUSR1, so this is an extension. Windows has no such signals.
- `--stats-interval T` (seconds such as `10` or `0.5`, or `500ms`) prints the same snapshot on a timer.
- `--stats-file PATH` appends the snapshots as JSON lines (`time`, `reason` = `signal`, `interval`
  or `final`, `elapsed`, `frames_read`, `bytes_read`, `frames_shown`, `rate`) instead of printing
  them on stderr, and adds a `final` line when the run ends. Frames and `-z` tables stay on stdout.
- `frames_shown` counts printed frames; it stays 0 for `-z follow` output.

See [docs/live-input.md](live-input.md) for the design and the comparison with other tools.

## Streaming JSON and Elasticsearch bulk output

```sh
oxishark -r capture.pcap -T json -e frame.number -e ip.src -e dns.a
oxishark -r capture.pcap -T ek -e frame.number -e tcp.srcport -e http.host
```

Both formats currently require explicit `-e` fields. Values are arrays of strings,
including repeated values. Absent fields are omitted. EK writes an index record
and a document per frame. The date of the index is the date of the packet in the zone of the
machine (`TZ`, `/etc/localtime` or the settings of Windows), as with tshark, and it follows daylight saving time.
Use `--index-offset +09:00` for a fixed zone instead, for example
`--index-offset -03:30` west of UTC, or `TZ=UTC` for the date in UTC. The fixed offset applies to the index
date only. It does not follow daylight saving changes or alter timestamps.
Set `OXISHARK_COMPAT` for the target release. The 4.2 and 4.4 profiles include
`_type`. Full protocol trees and additional `-T jsonraw` layouts remain open in [#77](https://github.com/vchernoy/oxishark/issues/77).

## Recorded benchmark notes

The following observations were in the README before this split. They describe the dated source builds and release 0.0.3, not subsequent source revisions or the published 0.1.0 binaries. For full measurements and methods, see [Benchmarks](benchmarks.md).

### Benchmark and agreement notes from 2026-12-25

**Built from source, oxishark is 10 to 13 times faster than tshark on three captures of 100 to 500 MB, on Linux and on
macOS.** Measured on 2026-12-25 at commit `58cee7e5`: median time in seconds for 38 fields, with TCP sessions on in both
tools. The two largest captures:

| Capture | Linux: oxishark | tshark 4.2.2 | macOS: oxishark | tshark 5.0.0 |
| --- | ---: | ---: | ---: | ---: |
| Generated HTTP and DNS, 500 MB | 1.18 | 12.27 | 1.77 | 19.63 |
| Public bigFlows sample, 107 MB | 0.33 | 4.29 | 0.44 | 4.78 |
| Peak memory on the 500 MB file | 19 MiB | 929 MiB | 19 MiB | 1082 MiB |

On Linux the output is byte-identical to tshark's on both captures. On macOS some cells differ: Homebrew
installs tshark 5.0.0, oxishark follows 4.0 to 4.6 so far, and the differences are not analysed yet ([#822](https://github.com/vchernoy/oxishark/issues/822)).

With 516 fields in place of 38, a 70 MB part of bigFlows took 0.83 s against 8.91 s for tshark (Linux, 2026-12-23,
[details](benchmarks.md#516-fields-before-and-after-790)).

**Agreement:** on a public capture that was never used for development, at commit `0b496a3`, 99.52% of the non-empty
values of 515 fields equal those of tshark 4.2.2 packet by packet, 99.56% with TCP analysis on and 99.45% with TCP
reassembly on. Nearly all of the differences are in fields added the same day: the 174 older ones match at 100%, 100% and 99.96%.

The published Linux binary of release 0.0.3 takes about a third longer than a source build of `main`: 1.59 s on the 500 MB
capture, still 7.7 times faster than tshark. On macOS the published binary and a source build do not differ measurably.

Methods and earlier runs: [blind checks](blind-checks.md), [speed history](speed-history.md) and
[benchmarks](benchmarks.md#linux-and-macos-2026-12-25). Results on different captures are not comparable with each other.

### Earlier benchmark summary

`make bench-repro` (the claim below), `make bench`, `make bench-mem`, `make bench-mawi` compare speed and memory with tshark on the same
`-T fields` arguments; results and conclusions are in [docs/benchmarks.md](benchmarks.md). In brief: with the same `-T fields` output and TCP sessions on in both, in the
`make bench-repro` run of 2026-12-21 oxishark, built from source, was 9.8 to 11.9 times faster than tshark 4.2.2 on
captures of 100 to 500 MB and used 24 to 66 times less memory (about 13 MiB, 10 of them the measuring
helper, against 300 to 930 MiB), because it reads the capture as a stream. The run of 2026-12-25 gave
10.4 to 12.9 times on Linux and macOS ([tables](benchmarks.md#linux-and-macos-2026-12-25)).
[Method, captures and conditions](benchmarks.md#reproduce-same-output-tcp-sessions-on-in-both).
