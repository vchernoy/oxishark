# Compatibility matrix

How closely oxishark follows tshark, measured on 2026-12-23 at
[0b496a3](https://github.com/vchernoy/oxishark/commit/0b496a332cb78bbf718e66191c6fa314e841dd7a)
with tshark 4.2.2, 4.4.7, 4.6.4.
Both programs get the same capture and the same arguments, and their output is compared. oxishark
imitates each release in turn (`OXISHARK_COMPAT=<version>`).

The 112 captures are made for this project: tidy conversations, and seeded random and
damaged packets. So a share below tells how much of a hard test agrees, not how much of your
traffic. Results on other people's captures are in [blind-checks.md](blind-checks.md).

## At a glance

Each cell is the share that agrees, then how many differ out of how many compared. No known
difference is left out.

|  | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| Parsing: frames of each protocol | 99.84% (256 of 156,492) | 99.84% (256 of 156,513) | 99.79% (325 of 156,592) |
| Parsing: frames marked malformed or cut short | 79.20% (2,313 of 11,118) | 78.52% (2,399 of 11,169) | 77.98% (2,476 of 11,242) |
| Filters: expressions that select the same frames | 99.80% (5 of 2,534) | 99.61% (10 of 2,534) | 99.61% (10 of 2,534) |
| Fields: Each packet on its own | >99.99% (88 of 1,971,636) | 99.99% (214 of 1,973,986) | 99.99% (214 of 1,975,649) |
| Fields: TCP analysis and reassembly | 99.98% (401 of 1,999,210) | 99.97% (533 of 2,001,381) | 99.95% (1,067 of 1,987,380) |
| Fields: Default preferences | 99.94% (1,132 of 1,990,939) | 99.94% (1,267 of 1,993,084) | 99.91% (1,810 of 1,979,083) |
| JSON: equal packets | 98.77% (486 of 39,473) | 98.14% (735 of 39,473) | 97.95% (811 of 39,473) |
| EK (Elasticsearch JSON): equal packets | 98.77% (486 of 39,473) | 98.14% (735 of 39,473) | 97.95% (811 of 39,473) |
| Reassembly: all scenarios without loss | 100% (0 of 19,080) | 98.61% (269 of 19,337) | 98.60% (267 of 19,138) |
| Reassembly: pipelining, loss, reordering | 97.94% (59 of 2,866) | 93.85% (184 of 2,991) | 93.14% (204 of 2,975) |

- **Each packet on its own** is without TCP analysis, TCP reassembly and IP defragmentation.
- **TCP analysis and reassembly** adds these two, still without IP defragmentation.
- **Default preferences** is what a plain command does in both programs.

## Parsing

In how many frames the two programs disagree about a protocol, out of the frames where either
finds it (`-Y <protocol>`, default preferences, 39,473 frames).

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `_ws.short` | 751 / 5,321 | 760 / 5,314 | 827 / 5,390 |
| `_ws.malformed` | 1,562 / 5,797 | 1,639 / 5,855 | 1,649 / 5,852 |
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 |
| `dhcp` | 0 / 11 | 0 / 11 | 0 / 11 |
| `dns` | 0 / 3,592 | 0 / 3,592 | 18 / 3,621 |
| `mdns` | 0 / 571 | 0 / 571 | 0 / 571 |
| `llmnr` | 0 / 264 | 0 / 264 | 0 / 264 |
| `eth` | 0 / 34,468 | 0 / 34,468 | 0 / 34,468 |
| `frame` | 0 / 39,473 | 0 / 39,473 | 0 / 39,473 |
| `http` | 197 / 5,315 | 197 / 5,315 | 245 / 5,363 |
| `ssdp` | 0 / 128 | 0 / 128 | 0 / 128 |
| `icmp` | 0 / 2,079 | 0 / 2,079 | 0 / 2,079 |
| `icmpv6` | 0 / 2,150 | 0 / 2,150 | 0 / 2,150 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 |
| `ieee8021ad` | 0 / 592 | 0 / 592 | 0 / 592 |
| `ip` | 0 / 27,853 | 0 / 27,853 | 0 / 27,853 |
| `ipv6` | 0 / 10,239 | 0 / 10,239 | 0 / 10,239 |
| `ipv6.hopopts` | not a filter | not a filter | not a filter |
| `ipv6.routing` | not a filter | not a filter | not a filter |
| `ipv6.fraghdr` | not a filter | not a filter | not a filter |
| `ipv6.dstopts` | not a filter | not a filter | not a filter |
| `ntp` | 0 / 282 | 0 / 282 | 0 / 282 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 |
| `tcp` | 19 / 18,903 | 19 / 18,903 | 19 / 18,903 |
| `tls` | 29 / 543 | 29 / 564 | 32 / 566 |
| `udp` | 11 / 8,009 | 11 / 8,009 | 11 / 8,009 |
| `vlan` | 0 / 1,177 | 0 / 1,177 | 0 / 1,177 |

## Filters

362 fixed display filters on three sets of captures. Some are invalid on
purpose, and both programs must refuse those. The filters name 174 of the 711
fields; the other 537 are not tried in a filter here.

| Captures | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| synthetic | 361 of 362, 263 with matches | 358 of 362, 260 with matches | 358 of 362, 260 with matches |
| loopback | 360 of 362, 123 with matches | 358 of 362, 121 with matches | 358 of 362, 121 with matches |
| generated | 1,808 of 1,810, 653 with matches | 1,808 of 1,810, 652 with matches | 1,808 of 1,810, 652 with matches |

## Fields

`-T fields` with all 711 fields of oxishark, default preferences, 95 captures,
35,577 frames. Each cell: differing values out of the values printed by either program.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `arp` | 0 / 5,924 | 0 / 5,924 | 0 / 5,924 |
| `dhcp` | 11 / 255 | 11 / 255 | 11 / 255 |
| `dns` | 0 / 100,098 | 0 / 100,363 | 388 / 101,012 |
| `eth` | 4 / 490,115 | 104 / 490,112 | 104 / 490,112 |
| `frame` | 0 / 251,871 | 0 / 251,871 | 0 / 251,681 |
| `http` | 81 / 17,603 | 93 / 17,615 | 207 / 17,729 |
| `icmp` | 74 / 13,170 | 74 / 13,170 | 74 / 13,170 |
| `icmpv6` | 0 / 11,804 | 0 / 11,804 | 0 / 11,813 |
| `ieee8021ad` | 73 / 1,773 | 73 / 1,773 | 73 / 1,773 |
| `ip` | 0 / 528,032 | 0 / 528,040 | 0 / 528,040 |
| `ipv6` | 0 / 127,408 | 0 / 127,408 | 0 / 127,408 |
| `ntp` | 0 / 1,715 | 0 / 1,715 | 0 / 1,715 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ppp` | 0 / 24 | 0 / 24 | 0 / 24 |
| `radiotap` | 0 / 95 | 0 / 95 | 0 / 95 |
| `sll` | 0 / 215 | 0 / 215 | 0 / 215 |
| `tcp.analysis` | 0 / 32,079 | 0 / 31,893 | 0 / 15,739 |
| `tcp.segment, tcp.reassembled` | 125 / 496 | 133 / 504 | 165 / 492 |
| `tcp` | 583 / 327,166 | 583 / 327,166 | 592 / 328,749 |
| `tls` | 0 / 2,557 | 0 / 2,557 | 0 / 2,557 |
| `udp` | 181 / 73,463 | 181 / 75,505 | 181 / 75,505 |
| `vlan` | 0 / 4,884 | 15 / 4,883 | 15 / 4,883 |
| `wlan` | 0 / 154 | 0 / 154 | 0 / 154 |

## JSON

`-T json` with the same fields. Each cell: packets where a value of the protocol differs, out of
the packets that have one. The first table has the totals for `-T ek` too.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 |
| `dhcp` | 11 / 11 | 11 / 11 | 11 / 11 |
| `dns` | 0 / 4,427 | 0 / 4,427 | 18 / 4,456 |
| `eth` | 1 / 34,468 | 61 / 34,468 | 61 / 34,468 |
| `frame` | 0 / 39,473 | 0 / 39,473 | 0 / 39,473 |
| `http` | 36 / 5,276 | 208 / 5,276 | 252 / 5,320 |
| `icmp` | 10 / 2,079 | 10 / 2,079 | 10 / 2,079 |
| `icmpv6` | 0 / 2,135 | 0 / 2,135 | 0 / 2,135 |
| `ieee8021ad` | 73 / 591 | 73 / 591 | 73 / 591 |
| `ip` | 0 / 37,739 | 0 / 37,739 | 0 / 37,739 |
| `ipv6` | 0 / 10,335 | 0 / 10,335 | 0 / 10,335 |
| `ntp` | 0 / 282 | 0 / 282 | 0 / 282 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 |
| `tcp.analysis` | 0 / 15,904 | 0 / 15,999 | 0 / 8,546 |
| `tcp.segment, tcp.reassembled` | 32 / 276 | 34 / 278 | 42 / 275 |
| `tcp` | 212 / 18,903 | 212 / 18,903 | 221 / 18,903 |
| `tls` | 0 / 196 | 0 / 196 | 0 / 196 |
| `udp` | 111 / 8,009 | 111 / 8,009 | 111 / 8,009 |
| `vlan` | 0 / 1,177 | 15 / 1,177 | 15 / 1,177 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 |

Files whose whole JSON output is the same byte for byte: 87 of 99 (4.2.2), 76 of 99 (4.4.7), 72 of 99 (4.6.4).
JSON without `-e`, the full packet tree, is not supported yet.

## Reassembly

HTTP, DNS and TLS messages that span TCP segments, default preferences. Each cell counts the
fields that reassembly fills: `http.*`, `dns.*`, `tls.*`, `tcp.segment*` and `tcp.reassembled.*`.

| Scenario | Frames | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|---:|
| HTTP over several segments, no loss | 3,811 | 100% (0 of 2,047) | 92.75% (160 of 2,207) | 92.75% (160 of 2,207) |
| HTTP with pipelining, loss, reordering, repeats, tiny segments | 12,201 | 97.94% (59 of 2,866) | 93.85% (184 of 2,991) | 93.14% (204 of 2,975) |
| Segments that overlap | 1,454 | 100% (0 of 3,488) | 100% (0 of 3,488) | 100% (0 of 3,488) |
| Header ends, FIN placement, long chunked bodies | 4,403 | 100% (0 of 835) | 92.27% (70 of 905) | 92.23% (70 of 901) |
| HTTP and DNS found by content, ports of other protocols | 4,035 | 100% (0 of 9,749) | 99.64% (35 of 9,772) | 99.66% (33 of 9,577) |
| HTTP next to HART-IP | 2,682 | 100% (0 of 2,611) | 100% (0 of 2,611) | 100% (0 of 2,611) |
| TLS records split over segments | 85 | 100% (0 of 266) | 100% (0 of 266) | 100% (0 of 266) |
| HTTP on a real loopback connection | 51 | 100% (0 of 84) | 95.45% (4 of 88) | 95.45% (4 of 88) |

oxishark keeps a limited amount of TCP history. [tcp-history.md](tcp-history.md) shows how to see
that a capture did not fit, and which fields that affects.

## Known differences

The causes found so far:

- Which damaged or cut-short packets are marked `_ws.malformed` and `_ws.short`. This is the largest difference, so do not rely on a filter with these two names yet ([#726](https://github.com/vchernoy/oxishark/issues/726)).
- A TCP segment that only continues an HTTP body, or holds bytes that are hardly HTTP: tshark finds `http` in it, oxishark does not, or the reverse ([#43](https://github.com/vchernoy/oxishark/issues/43), [#264](https://github.com/vchernoy/oxishark/issues/264), [#88](https://github.com/vchernoy/oxishark/issues/88)).
- HTTP messages with lost, repeated or reordered segments ([#87](https://github.com/vchernoy/oxishark/issues/87), [#720](https://github.com/vchernoy/oxishark/issues/720)).
- tshark 4.4 and 4.6 repeat `http.request.uri` on the response. In captures without loss this is the only reassembly difference ([#64](https://github.com/vchernoy/oxishark/issues/64)).
- tshark 4.6 reads HTTP and DNS in retransmitted segments ([#728](https://github.com/vchernoy/oxishark/issues/728), [#795](https://github.com/vchernoy/oxishark/issues/795)).
- IPv4 fragments: a first fragment quoted in an ICMP error, a ping reply in fragments, TCP inside fragments. An extra quoted packet also shifts later `tcp.stream` and `udp.stream` numbers of the capture ([#693](https://github.com/vchernoy/oxishark/issues/693), [#775](https://github.com/vchernoy/oxishark/issues/775), [#691](https://github.com/vchernoy/oxishark/issues/691)).
- Data on port 443 that is not TLS ([#796](https://github.com/vchernoy/oxishark/issues/796)).
- Two 802.1ad tags in one frame ([#792](https://github.com/vchernoy/oxishark/issues/792)).
- The reserved DHCP flags are printed as `0`, not `0x0000` ([#793](https://github.com/vchernoy/oxishark/issues/793)).
- Ethernet padding and trailers that tshark gives to another protocol, since 4.4 mostly to PRP ([#682](https://github.com/vchernoy/oxishark/issues/682), [#794](https://github.com/vchernoy/oxishark/issues/794)).

The fields behind these counts are [at the end](#differing-values-by-field) of the page.

## Not tested here

- **Fields without an example.** tshark never printed 151 of the fields, so this page says nothing about them: `ah` 4, `dccp` 8, `dhcp` 74, `dhcpv6` 2, `dns` 4, `esp` 2, `frame` 18, `icmp` 4, `icmpv6` 4, `igmp` 3, `ip` 5, `lldp` 3, `mpls` 4, `ospf` 5, `sctp` 4, `vlan` 1, `vrrp` 6. [All names](#fields-without-an-example).
- **Protocols without an example:** `dccp`, `dhcpv6`, `igmp`, `ah`, `esp`, `lldp`, `mpls`, `ospf`, `sctp`, `vrrp`. `make oracle` compares these and the DHCP options on packets built in memory.
- **Listed, but not accepted as a filter:** `ipv6.dstopts`, `ipv6.fraghdr`, `ipv6.hopopts`, `ipv6.routing` ([#797](https://github.com/vchernoy/oxishark/issues/797)).
- **Not decoded.** tshark also found these in the same captures, oxishark does not know them: `ssh`, `llc`, `dtls`, `openvpn`, `mbudp`, `stp`, `mptcp`, `prp`, `hipercontracer`, `modbus`, `sapni`, `sapigs`, `wg`, `x509ce`, `x509sat`, `pkcs-1`, `pkixalgs`, `icq`, `spice`, `rtps`, `echo`, `json`, `sapenqueue`, `bfd`, `busmirroring`, `cdp`, `distcc`, `geneve`, `gtp`, `gtpv2`, `idp`, `jxta`, `lbmsrs`, `loop`, `nsrp`, `osi`, `ple`, `tftp`.
- **Other output.** Text, PDML, hex dumps, `-z` statistics, saved captures, `-2`, name resolution and Decode As are compared by `make oracle`, not here.
- **Other systems.** Everything here ran on Linux. The macOS and Windows programs are only checked on the small DNS samples ([dns-compatibility.md](dns-compatibility.md)).
- **Encrypted content.** Decryption is not supported ([#49](https://github.com/vchernoy/oxishark/issues/49)).
- **Other releases.** tshark 4.0.17, 4.2.6, 4.4.19, 4.6.10 are not in this snapshot. The [tshark versions workflow](../.github/workflows/tshark-versions.yml) measures them and shows the same page in its summary.
- tshark 4.2.2 does not have `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `tcp.analysis.partial_ack`, `tcp.analysis.ambiguous_ack`; left out there.
- tshark 4.4.7 does not have `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `tcp.analysis.ambiguous_ack`; left out there.

## Repeat the measurement

```sh
make corpus           # the seeded captures
make oracle-matrix    # downloads the tshark releases into target/ and rewrites this page
```

The [tshark versions workflow](../.github/workflows/tshark-versions.yml) does the same on GitHub.
The page is written by `tools/oracle/matrix_page.py`, so edit the text there. It is a snapshot,
refreshed for a release and not on every change. What CI checks on every
change is in [testing.md](testing.md); older counts per field are in
[tshark-versions.md](tshark-versions.md). SHA-256 of the captures, in order:
`0cb7408fd6e5576930d54e7949c951ca6a374365fdea6a434aa7e4ce756ac6e4`.

## Differing values by field

| tshark | Check | Differing cells by field |
|---|---|---|
| 4.2.2 | Each packet on its own | `ieee8021ad.id` 73, `dhcp.flags.reserved` 11, `eth.padding` 1, `eth.trailer` 1, `eth.fcs` 1, `eth.fcs.status` 1 |
| 4.2.2 | TCP analysis and reassembly | `ieee8021ad.id` 73, `tcp.segment` 32, `tcp.segment.count` 31, `tcp.segments` 31, `tcp.reassembled.length` 31, `http.response.code` 15, `http.request.method` 14, `http.request.uri` 14 and 24 more fields |
| 4.2.2 | Default preferences | `tcp.stream` 212, `udp.stream` 111, `ieee8021ad.id` 73, `tcp.segment` 32, `tcp.segment.count` 31, `tcp.segments` 31, `tcp.reassembled.length` 31, `tcp.srcport` 19 and 48 more fields |
| 4.2.2 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `tcp.segment.count` 12, `tcp.segment` 12, `tcp.segments` 12, `tcp.reassembled.length` 12, `http.host` 3, `http.request.method` 2, `http.request.uri` 2, `http.request.version` 2 and 2 more fields |
| 4.4.7 | Each packet on its own | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `dhcp.flags.reserved` 11, `http.request.uri` 11, `eth.padding` 1 |
| 4.4.7 | TCP analysis and reassembly | `ieee8021ad.id` 73, `eth.trailer` 61, `tcp.segment` 34, `tcp.segment.count` 33, `tcp.segments` 33, `tcp.reassembled.length` 33, `http.request.uri` 26, `eth.fcs` 21 and 25 more fields |
| 4.4.7 | Default preferences | `tcp.stream` 212, `udp.stream` 111, `ieee8021ad.id` 73, `eth.trailer` 61, `tcp.segment` 34, `tcp.segment.count` 33, `tcp.segments` 33, `tcp.reassembled.length` 33 and 49 more fields |
| 4.4.7 | HTTP over several segments, no loss | `http.request.uri` 160 |
| 4.4.7 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `http.request.uri` 127, `tcp.segment.count` 12, `tcp.segment` 12, `tcp.segments` 12, `tcp.reassembled.length` 12, `http.host` 3, `http.request.method` 2, `http.request.version` 2 and 2 more fields |
| 4.4.7 | Header ends, FIN placement, long chunked bodies | `http.request.uri` 70 |
| 4.4.7 | HTTP and DNS found by content, ports of other protocols | `http.request.uri` 35 |
| 4.4.7 | HTTP on a real loopback connection | `http.request.uri` 4 |
| 4.6.4 | Each packet on its own | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `dhcp.flags.reserved` 11, `http.request.uri` 11, `eth.padding` 1 |
| 4.6.4 | TCP analysis and reassembly | `ieee8021ad.id` 73, `http.request.uri` 64, `eth.trailer` 61, `http.request.method` 58, `http.request.version` 43, `tcp.segment` 42, `tcp.segment.count` 41, `tcp.segments` 41 and 39 more fields |
| 4.6.4 | Default preferences | `tcp.stream` 221, `udp.stream` 111, `ieee8021ad.id` 73, `http.request.uri` 64, `eth.trailer` 61, `http.request.method` 58, `http.request.version` 43, `tcp.segment` 42 and 79 more fields |
| 4.6.4 | HTTP over several segments, no loss | `http.request.uri` 160 |
| 4.6.4 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `http.request.uri` 127, `tcp.segment.count` 17, `tcp.segment` 17, `tcp.segments` 17, `tcp.reassembled.length` 17, `http.host` 3, `http.request.method` 2, `http.request.version` 2 and 2 more fields |
| 4.6.4 | Header ends, FIN placement, long chunked bodies | `http.request.uri` 70 |
| 4.6.4 | HTTP and DNS found by content, ports of other protocols | `http.request.uri` 33 |
| 4.6.4 | HTTP on a real loopback connection | `http.request.uri` 4 |

## Fields without an example

`dccp.srcport`, `dccp.dstport`, `dccp.port`, `dccp.data_offset`, `dccp.ccval`, `dccp.cscov`, `dccp.checksum`, `dccp.type`, `dhcp.server`, `dhcp.file`, `dhcp.fqdn.s`, `dhcp.fqdn.o`, `dhcp.fqdn.e`, `dhcp.fqdn.n`, `dhcp.fqdn.flags`, `dhcp.fqdn.mbz`, `dhcp.fqdn.rcode1`, `dhcp.fqdn.rcode2`, `dhcp.fqdn.name`, `dhcp.option.time_server`, `dhcp.option.name_server`, `dhcp.option.log_server`, `dhcp.option.quotes_server`, `dhcp.option.lpr_server`, `dhcp.option.impress_server`, `dhcp.option.resource_location_server`, `dhcp.option.boot_file_size`, `dhcp.option.merit_dump_file`, `dhcp.option.swap_server`, `dhcp.option.root_path`, `dhcp.option.extension_path`, `dhcp.option.ip_forwarding`, `dhcp.option.policy_filter.ip`, `dhcp.option.policy_filter.subnet_mask`, `dhcp.option.non_local_source_routing`, `dhcp.option.max_datagram_reassembly_size`, `dhcp.option.default_ip_ttl`, `dhcp.option.path_mtu_aging_timeout`, `dhcp.option.path_mtu_plateau_table_item`, `dhcp.option.interface_mtu`, `dhcp.option.all_subnets_are_local`, `dhcp.option.broadcast_address`, `dhcp.option.perform_mask_discovery`, `dhcp.option.mask_supplier`, `dhcp.option.perform_router_discover`, `dhcp.option.router_solicitation_address`, `dhcp.option.static_route.ip`, `dhcp.option.static_route.router`, `dhcp.option.trailer_encapsulation`, `dhcp.option.arp_cache_timeout`, `dhcp.option.ethernet_encapsulation`, `dhcp.option.tcp_default_ttl`, `dhcp.option.tcp_keepalive_interval`, `dhcp.option.tcp_keepalive_garbage`, `dhcp.option.nis_domain`, `dhcp.option.nis_server`, `dhcp.option.ntp_server`, `dhcp.option.netbios_over_tcpip_name_server`, `dhcp.option.netbios_over_tcpip_dd_name_server`, `dhcp.option.netbios_over_tcpip_node_type`, `dhcp.option.netbios_over_tcpip_scope`, `dhcp.option.xwindows_system_font_server`, `dhcp.option.xwindows_system_display_manager`, `dhcp.option.option_overload`, `dhcp.option.message`, `dhcp.option.dhcp_max_message_size`, `dhcp.option.vendor_class_id`, `dhcp.option.nis_plus_domain`, `dhcp.option.nis_plus_server`, `dhcp.option.tftp_server_name`, `dhcp.option.bootfile_name`, `dhcp.option.mobile_ip_home_agent`, `dhcp.option.smtp_server`, `dhcp.option.pop3_server`, `dhcp.option.nntp_server`, `dhcp.option.default_www_server`, `dhcp.option.default_finger_server`, `dhcp.option.default_irc_server`, `dhcp.option.streettalk_server`, `dhcp.option.streettalk_da_server`, `dhcp.option.client_system_architecture`, `dhcp.option.private_proxy_autodiscovery`, `dhcpv6.msgtype`, `dhcpv6.xid`, `dns.mb`, `dns.mg`, `dns.mr`, `dns.dname`, `frame.interface_description`, `frame.interface_queue`, `frame.packet_flags`, `frame.packet_flags_direction`, `frame.packet_flags_reception_type`, `frame.packet_flags_fcs_length`, `frame.packet_flags_reserved`, `frame.packet_flags_crc_error`, `frame.packet_flags_packet_too_error`, `frame.packet_flags_packet_too_short_error`, `frame.packet_flags_wrong_inter_frame_gap_error`, `frame.packet_flags_unaligned_frame_error`, `frame.packet_flags_start_frame_delimiter_error`, `frame.packet_flags_preamble_error`, `frame.packet_flags_symbol_error`, `frame.comment`, `frame.packet_id`, `frame.drop_count`, `icmp.mpls.data`, `icmp.resp_in`, `icmp.no_resp`, `icmp.int_ident.address`, `icmpv6.resp_in`, `icmpv6.no_resp`, `icmpv6.resp_to`, `icmpv6.resptime`, `igmp.type`, `igmp.version`, `igmp.maddr`, `ip.fragment.overlap`, `ip.fragment.overlap.conflict`, `ip.fragment.multipletails`, `ip.fragment.toolongfragment`, `ip.fragment.error`, `ah.next_header`, `ah.length`, `ah.spi`, `ah.sequence`, `esp.spi`, `esp.sequence`, `lldp.chassis.subtype`, `lldp.port.subtype`, `lldp.time_to_live`, `mpls.label`, `mpls.exp`, `mpls.bottom`, `mpls.ttl`, `ospf.version`, `ospf.msg`, `ospf.packet_length`, `ospf.srcrouter`, `ospf.area_id`, `sctp.srcport`, `sctp.dstport`, `sctp.port`, `sctp.verification_tag`, `vlan.len`, `vrrp.typever`, `vrrp.version`, `vrrp.type`, `vrrp.virt_rtr_id`, `vrrp.prio`, `vrrp.addr_count`
