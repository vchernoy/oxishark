# Compatibility matrix

How closely oxishark follows tshark, measured on 2026-12-23 at
[271d4a4](https://github.com/vchernoy/oxishark/commit/271d4a4c76cc2a7d345d7416d2a8ed796c6aac55)
with tshark 4.2.2, 4.4.7, 4.6.4.
Both programs get the same capture and the same arguments, and their output is compared. oxishark
imitates each release in turn (`OXISHARK_COMPAT=<version>`).

The 124 captures are made for this project: tidy conversations, and seeded random and
damaged packets. So a share below tells how much of a hard test agrees, not how much of your
traffic. Results on other people's captures are in [blind-checks.md](blind-checks.md).

## At a glance

Each cell is the share that agrees, then how many differ out of how many compared. No known
difference is left out.

|  | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| Parsing: frames of each protocol | 97.49% (5,584 of 222,180) | 97.49% (5,584 of 222,195) | 97.45% (5,657 of 222,234) |
| Parsing: frames marked malformed or cut short | 77.52% (2,664 of 11,852) | 76.96% (2,749 of 11,933) | 76.34% (2,847 of 12,034) |
| Filters: expressions that select the same frames | 99.80% (5 of 2,534) | 99.61% (10 of 2,534) | 99.61% (10 of 2,534) |
| Fields: Each packet on its own | >99.99% (89 of 2,149,939) | 99.99% (214 of 2,152,894) | 99.99% (214 of 2,154,493) |
| Fields: TCP analysis and reassembly | 99.98% (377 of 2,174,364) | 99.98% (508 of 2,177,142) | 99.95% (1,072 of 2,162,797) |
| Fields: Default preferences | 99.95% (1,100 of 2,166,085) | 99.94% (1,234 of 2,168,837) | 99.92% (1,807 of 2,154,492) |
| JSON: equal packets | 99.32% (486 of 71,054) | 98.64% (965 of 71,054) | 98.53% (1,043 of 71,054) |
| EK (Elasticsearch JSON): equal packets | 99.32% (486 of 71,054) | 98.64% (965 of 71,054) | 98.53% (1,043 of 71,054) |
| Reassembly: all scenarios without loss | 100% (0 of 20,460) | 98.70% (269 of 20,717) | 98.70% (267 of 20,516) |
| Reassembly: pipelining, loss, reordering | 97.94% (59 of 2,866) | 93.85% (184 of 2,991) | 93.14% (204 of 2,975) |

- **Each packet on its own** is without TCP analysis, TCP reassembly and IP defragmentation.
- **TCP analysis and reassembly** adds these two, still without IP defragmentation.
- **Default preferences** is what a plain command does in both programs.

## Parsing

In how many frames the two programs disagree about a protocol, out of the frames where either
finds it (`-Y <protocol>`, default preferences, 71,054 frames).
"Refused" means that oxishark does not accept the name as a filter; all its frames count as
differing.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `_ws.short` | 599 / 5,169 | 608 / 5,162 | 689 / 5,245 |
| `_ws.malformed` | 2,065 / 6,683 | 2,141 / 6,771 | 2,158 / 6,789 |
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 |
| `dhcp` | 0 / 11 | 0 / 11 | 0 / 11 |
| `dns` | 0 / 5,270 | 0 / 5,270 | 18 / 5,295 |
| `mdns` | 0 / 841 | 0 / 841 | 0 / 841 |
| `llmnr` | 0 / 484 | 0 / 484 | 0 / 484 |
| `eth` | 0 / 66,049 | 0 / 66,049 | 0 / 66,049 |
| `frame` | 0 / 71,054 | 0 / 71,054 | 0 / 71,054 |
| `http` | 1,282 / 9,063 | 1,282 / 9,057 | 1,334 / 9,069 |
| `ssdp` | 0 / 129 | 0 / 129 | 0 / 129 |
| `icmp` | 0 / 2,079 | 0 / 2,079 | 0 / 2,079 |
| `icmpv6` | 0 / 2,150 | 0 / 2,150 | 0 / 2,150 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 |
| `ieee8021ad` | 0 / 592 | 0 / 592 | 0 / 592 |
| `ip` | 0 / 57,519 | 0 / 57,519 | 0 / 57,519 |
| `ipv6` | 0 / 12,154 | 0 / 12,154 | 0 / 12,154 |
| `ipv6.hopopts` | 470 / 470 (refused) | 470 / 470 (refused) | 470 / 470 (refused) |
| `ipv6.routing` | 1 / 1 (refused) | 1 / 1 (refused) | 1 / 1 (refused) |
| `ipv6.fraghdr` | 222 / 222 (refused) | 222 / 222 (refused) | 222 / 222 (refused) |
| `ipv6.dstopts` | 317 / 317 (refused) | 317 / 317 (refused) | 317 / 317 (refused) |
| `ntp` | 0 / 389 | 0 / 389 | 0 / 389 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 |
| `tcp` | 19 / 48,209 | 19 / 48,209 | 19 / 48,209 |
| `tls` | 3,262 / 3,927 | 3,262 / 3,948 | 3,265 / 3,950 |
| `udp` | 11 / 10,284 | 11 / 10,284 | 11 / 10,284 |
| `vlan` | 0 / 1,177 | 0 / 1,177 | 0 / 1,177 |

## Filters

362 fixed display filters on three sets of captures. Some are invalid on
purpose, and both programs must refuse those. The filters name 174 of the 795
fields; the other 621 are not tried in a filter here. TCP reassembly and IP defragmentation are
off, and of the generated captures five are used, each with all expressions.

| Captures | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| synthetic | 361 of 362, 264 with matches | 358 of 362, 261 with matches | 358 of 362, 261 with matches |
| loopback | 360 of 362, 123 with matches | 358 of 362, 121 with matches | 358 of 362, 121 with matches |
| generated | 1,808 of 1,810, 653 with matches | 1,808 of 1,810, 652 with matches | 1,808 of 1,810, 652 with matches |

## Fields

`-T fields` with all 795 fields of oxishark, default preferences, 101 captures,
37,605 frames. Each cell: differing values out of the values printed by either program.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `arp` | 0 / 5,924 | 0 / 5,924 | 0 / 5,924 |
| `dhcp` | 11 / 255 | 11 / 255 | 11 / 255 |
| `dns` | 1 / 160,747 | 0 / 161,619 | 418 / 162,246 |
| `eth` | 4 / 522,563 | 104 / 522,560 | 104 / 522,560 |
| `frame` | 0 / 266,067 | 0 / 266,067 | 0 / 265,865 |
| `http` | 48 / 17,577 | 60 / 17,589 | 174 / 17,703 |
| `icmp` | 74 / 13,170 | 74 / 13,170 | 74 / 13,170 |
| `icmpv6` | 0 / 11,804 | 0 / 11,804 | 0 / 11,813 |
| `ieee8021ad` | 73 / 1,773 | 73 / 1,773 | 73 / 1,773 |
| `ip` | 0 / 572,648 | 0 / 572,656 | 0 / 572,656 |
| `ipv6` | 0 / 127,408 | 0 / 127,408 | 0 / 127,408 |
| `ntp` | 0 / 1,715 | 0 / 1,715 | 0 / 1,715 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ppp` | 0 / 24 | 0 / 24 | 0 / 24 |
| `radiotap` | 0 / 95 | 0 / 95 | 0 / 95 |
| `sll` | 0 / 215 | 0 / 215 | 0 / 215 |
| `tcp.analysis` | 0 / 32,965 | 0 / 32,779 | 0 / 16,315 |
| `tcp.segment, tcp.reassembled` | 125 / 500 | 133 / 508 | 165 / 496 |
| `tcp` | 583 / 330,869 | 583 / 330,869 | 592 / 332,452 |
| `tls` | 0 / 2,557 | 0 / 2,557 | 0 / 2,557 |
| `udp` | 181 / 92,133 | 181 / 94,175 | 181 / 94,175 |
| `vlan` | 0 / 4,884 | 15 / 4,883 | 15 / 4,883 |
| `wlan` | 0 / 154 | 0 / 154 | 0 / 154 |

## JSON

`-T json` with the same fields. Each cell: packets where a value of the protocol differs, out of
the packets that have one. The first table has the totals for `-T ek` too.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 |
| `dhcp` | 11 / 11 | 11 / 11 | 11 / 11 |
| `dns` | 0 / 6,595 | 0 / 6,595 | 18 / 6,620 |
| `eth` | 1 / 66,049 | 61 / 66,049 | 61 / 66,049 |
| `frame` | 0 / 71,054 | 0 / 71,054 | 0 / 71,054 |
| `http` | 25 / 7,930 | 427 / 7,924 | 469 / 7,928 |
| `icmp` | 10 / 2,079 | 10 / 2,079 | 10 / 2,079 |
| `icmpv6` | 0 / 2,135 | 0 / 2,135 | 0 / 2,135 |
| `ieee8021ad` | 73 / 591 | 73 / 591 | 73 / 591 |
| `ip` | 0 / 69,320 | 0 / 69,320 | 0 / 69,320 |
| `ipv6` | 0 / 12,250 | 0 / 12,250 | 0 / 12,250 |
| `ntp` | 0 / 389 | 0 / 389 | 0 / 389 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 |
| `tcp.analysis` | 0 / 44,640 | 0 / 44,735 | 0 / 29,938 |
| `tcp.segment, tcp.reassembled` | 44 / 1,541 | 46 / 1,543 | 59 / 1,535 |
| `tcp` | 212 / 48,209 | 212 / 48,209 | 221 / 48,209 |
| `tls` | 0 / 276 | 0 / 276 | 0 / 276 |
| `udp` | 111 / 10,284 | 111 / 10,284 | 111 / 10,284 |
| `vlan` | 0 / 1,177 | 15 / 1,177 | 15 / 1,177 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 |

Files whose whole JSON output is the same byte for byte: 110 of 124 (4.2.2), 92 of 124 (4.4.7), 88 of 124 (4.6.4).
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
| HTTP and DNS found by content, ports of other protocols | 4,035 | 100% (0 of 10,122) | 99.66% (35 of 10,145) | 99.67% (33 of 9,948) |
| HTTP next to HART-IP | 2,682 | 100% (0 of 2,611) | 100% (0 of 2,611) | 100% (0 of 2,611) |
| TLS records split over segments | 4,863 | 100% (0 of 1,268) | 100% (0 of 1,268) | 100% (0 of 1,268) |
| HTTP on a real loopback connection | 51 | 100% (0 of 89) | 95.70% (4 of 93) | 95.70% (4 of 93) |

oxishark keeps a limited amount of TCP history. [tcp-history.md](tcp-history.md) shows how to see
that a capture did not fit, and which fields that affects.

## Known differences

The causes found so far:

- **Filters by protocol name.** Field values agree far better than the names `http`, `tls`, `_ws.malformed` and `_ws.short` do, so filter on a field where you can, for example `tls.record.content_type`. `http`: a segment that only continues a body, or holds bytes that are hardly HTTP ([#43](https://github.com/vchernoy/oxishark/issues/43), [#264](https://github.com/vchernoy/oxishark/issues/264), [#88](https://github.com/vchernoy/oxishark/issues/88)).
- `tls`: a segment that waits for the rest of a record counts in oxishark, not in tshark; data on port 443 that is not TLS differs too ([#809](https://github.com/vchernoy/oxishark/issues/809), [#796](https://github.com/vchernoy/oxishark/issues/796)).
- `_ws.malformed` and `_ws.short`: which damaged or cut-short packets are marked ([#726](https://github.com/vchernoy/oxishark/issues/726)).
- HTTP messages with lost, repeated or reordered segments ([#87](https://github.com/vchernoy/oxishark/issues/87), [#720](https://github.com/vchernoy/oxishark/issues/720)).
- tshark 4.4 and 4.6 repeat `http.request.uri` on the response. In captures without loss this is the only reassembly difference ([#64](https://github.com/vchernoy/oxishark/issues/64)).
- tshark 4.6 reads HTTP and DNS in retransmitted segments ([#728](https://github.com/vchernoy/oxishark/issues/728), [#795](https://github.com/vchernoy/oxishark/issues/795)).
- IPv4 fragments: a first fragment quoted in an ICMP error, a ping reply in fragments, TCP inside fragments. An extra quoted packet also shifts later `tcp.stream` and `udp.stream` numbers of the capture ([#693](https://github.com/vchernoy/oxishark/issues/693), [#775](https://github.com/vchernoy/oxishark/issues/775), [#691](https://github.com/vchernoy/oxishark/issues/691)).
- Two 802.1ad tags in one frame ([#792](https://github.com/vchernoy/oxishark/issues/792)).
- tshark 4.2 prints BEL and a few other control characters as they are ([#686](https://github.com/vchernoy/oxishark/issues/686)).
- The reserved DHCP flags are printed as `0`, not `0x0000` ([#793](https://github.com/vchernoy/oxishark/issues/793)).
- Ethernet padding and trailers that tshark gives to another protocol, since 4.4 mostly to PRP ([#682](https://github.com/vchernoy/oxishark/issues/682), [#794](https://github.com/vchernoy/oxishark/issues/794)).

The fields behind these counts are [at the end](#differing-values-by-field) of the page.

## Not tested here

- **Fields without an example.** tshark never printed 151 of the fields, so this page says nothing about them: `ah` 4, `dccp` 8, `dhcp` 74, `dhcpv6` 2, `dns` 4, `esp` 2, `frame` 18, `icmp` 4, `icmpv6` 4, `igmp` 3, `ip` 5, `lldp` 3, `mpls` 4, `ospf` 5, `sctp` 4, `vlan` 1, `vrrp` 6. [All names](#fields-without-an-example).
- **Protocols without an example:** `dccp`, `dhcpv6`, `igmp`, `ah`, `esp`, `lldp`, `mpls`, `ospf`, `sctp`, `vrrp`. `make oracle` compares these and the DHCP options on packets built in memory.
- **Listed, but not accepted as a filter:** `ipv6.dstopts`, `ipv6.fraghdr`, `ipv6.hopopts`, `ipv6.routing` ([#797](https://github.com/vchernoy/oxishark/issues/797)).
- **Not decoded.** tshark also found these in the same captures, oxishark does not know them: `ssh`, `hart_ip`, `isakmp`, `smux`, `llc`, `mbudp`, `dtls`, `openvpn`, `rpc`, `stp`, `mptcp`, `prp`, `hipercontracer`, `modbus`, `sapni`, `sapigs`, `ardp`, `cldap`, `wg`, `x509ce`, `x509sat`, `pkcs-1`, `pkixalgs`, `http2`, `megaco`, `icq`, `spice`, `cflow`, `rtps`, `echo`, `gre`, `iperf3`, `json`, `lbmsrs`, `msnms`, `sapenqueue`, `tfp`, `bfd`, `busmirroring`, `cdp`, `distcc`, `geneve`, `gtp`, `gtpv2`, `idp`, `jxta`, `ldap`, `loop`, `nsrp`, `osi`, `ple`, `rdp`, `tftp`, `x11`.
- **Other output.** Text, PDML, hex dumps, `-z` statistics, saved captures, `-2`, name resolution and Decode As are compared by `make oracle`, not here.
- **Other systems.** Everything here ran on Linux. The macOS and Windows programs are only checked on the small DNS samples ([dns-compatibility.md](dns-compatibility.md)).
- **Encrypted content.** Decryption is not supported ([#49](https://github.com/vchernoy/oxishark/issues/49)).
- **Other releases.** tshark 4.0.17, 4.2.6, 4.4.19, 4.6.10 are not in this snapshot. The [tshark versions workflow](../.github/workflows/tshark-versions.yml) measures them and shows the page with them in its summary.
- tshark 4.2.2 does not have `dns.opt.agent_domain`, `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `tcp.analysis.partial_ack`, `tcp.analysis.ambiguous_ack`; left out there.
- tshark 4.4.7 does not have `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `tcp.analysis.ambiguous_ack`; left out there.

## Repeat the measurement

```sh
make corpus           # the seeded captures
make oracle-matrix    # the installed tshark and four downloaded ones; rewrites this page
```

`fetch_tshark.py` downloads 4.0.17, 4.2.6, 4.4.19, 4.6.10. Any other
release is measured too when it is unpacked as `target/tshark-versions/<version>/root`. Here 4.2.2, 4.4.7 and 4.6.4 are the Ubuntu packages of 24.04, 25.10 and 26.04.
The page is written by `tools/oracle/matrix_page.py`, so edit the text there. It is a snapshot,
refreshed for a release and not on every change. What CI checks on every
change is in [testing.md](testing.md); older counts per field are in
[tshark-versions.md](tshark-versions.md). SHA-256 of the captures, in order:
`c211ff27dc8d6d42deca3e6efb40838be04c403c61b91e29af99e7d5b07022c4`.

## Differing values by field

| tshark | Check | Differing cells by field |
|---|---|---|
| 4.2.2 | Each packet on its own | `ieee8021ad.id` 73, `dhcp.flags.reserved` 11, `dns.opt.chain.fqdn` 1, `eth.padding` 1, `eth.trailer` 1, `eth.fcs` 1, `eth.fcs.status` 1 |
| 4.2.2 | TCP analysis and reassembly | `ieee8021ad.id` 73, `tcp.segment` 32, `tcp.segment.count` 31, `tcp.segments` 31, `tcp.reassembled.length` 31, `http.content_length` 12, `dhcp.flags.reserved` 11, `http.host` 11 and 26 more fields |
| 4.2.2 | Default preferences | `tcp.stream` 212, `udp.stream` 111, `ieee8021ad.id` 73, `tcp.segment` 32, `tcp.segment.count` 31, `tcp.segments` 31, `tcp.reassembled.length` 31, `tcp.srcport` 19 and 49 more fields |
| 4.2.2 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `tcp.segment.count` 12, `tcp.segment` 12, `tcp.segments` 12, `tcp.reassembled.length` 12, `http.host` 3, `http.request.method` 2, `http.request.uri` 2, `http.request.version` 2 and 2 more fields |
| 4.4.7 | Each packet on its own | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `dhcp.flags.reserved` 11, `http.request.uri` 11, `eth.padding` 1 |
| 4.4.7 | TCP analysis and reassembly | `ieee8021ad.id` 73, `eth.trailer` 61, `tcp.segment` 34, `tcp.segment.count` 33, `tcp.segments` 33, `tcp.reassembled.length` 33, `eth.fcs` 21, `eth.fcs.status` 21 and 26 more fields |
| 4.4.7 | Default preferences | `tcp.stream` 212, `udp.stream` 111, `ieee8021ad.id` 73, `eth.trailer` 61, `tcp.segment` 34, `tcp.segment.count` 33, `tcp.segments` 33, `tcp.reassembled.length` 33 and 49 more fields |
| 4.4.7 | HTTP over several segments, no loss | `http.request.uri` 160 |
| 4.4.7 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `http.request.uri` 127, `tcp.segment.count` 12, `tcp.segment` 12, `tcp.segments` 12, `tcp.reassembled.length` 12, `http.host` 3, `http.request.method` 2, `http.request.version` 2 and 2 more fields |
| 4.4.7 | Header ends, FIN placement, long chunked bodies | `http.request.uri` 70 |
| 4.4.7 | HTTP and DNS found by content, ports of other protocols | `http.request.uri` 35 |
| 4.4.7 | HTTP on a real loopback connection | `http.request.uri` 4 |
| 4.6.4 | Each packet on its own | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `dhcp.flags.reserved` 11, `http.request.uri` 11, `eth.padding` 1 |
| 4.6.4 | TCP analysis and reassembly | `ieee8021ad.id` 73, `eth.trailer` 61, `http.request.uri` 55, `http.request.method` 49, `tcp.segment` 42, `tcp.segment.count` 41, `tcp.segments` 41, `tcp.reassembled.length` 41 and 41 more fields |
| 4.6.4 | Default preferences | `tcp.stream` 221, `udp.stream` 111, `ieee8021ad.id` 73, `eth.trailer` 61, `http.request.uri` 55, `http.request.method` 49, `tcp.segment` 42, `tcp.segment.count` 41 and 81 more fields |
| 4.6.4 | HTTP over several segments, no loss | `http.request.uri` 160 |
| 4.6.4 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `http.request.uri` 127, `tcp.segment.count` 17, `tcp.segment` 17, `tcp.segments` 17, `tcp.reassembled.length` 17, `http.host` 3, `http.request.method` 2, `http.request.version` 2 and 2 more fields |
| 4.6.4 | Header ends, FIN placement, long chunked bodies | `http.request.uri` 70 |
| 4.6.4 | HTTP and DNS found by content, ports of other protocols | `http.request.uri` 33 |
| 4.6.4 | HTTP on a real loopback connection | `http.request.uri` 4 |

## Fields without an example

`dccp.srcport`, `dccp.dstport`, `dccp.port`, `dccp.data_offset`, `dccp.ccval`, `dccp.cscov`, `dccp.checksum`, `dccp.type`, `dhcp.server`, `dhcp.file`, `dhcp.fqdn.s`, `dhcp.fqdn.o`, `dhcp.fqdn.e`, `dhcp.fqdn.n`, `dhcp.fqdn.flags`, `dhcp.fqdn.mbz`, `dhcp.fqdn.rcode1`, `dhcp.fqdn.rcode2`, `dhcp.fqdn.name`, `dhcp.option.time_server`, `dhcp.option.name_server`, `dhcp.option.log_server`, `dhcp.option.quotes_server`, `dhcp.option.lpr_server`, `dhcp.option.impress_server`, `dhcp.option.resource_location_server`, `dhcp.option.boot_file_size`, `dhcp.option.merit_dump_file`, `dhcp.option.swap_server`, `dhcp.option.root_path`, `dhcp.option.extension_path`, `dhcp.option.ip_forwarding`, `dhcp.option.policy_filter.ip`, `dhcp.option.policy_filter.subnet_mask`, `dhcp.option.non_local_source_routing`, `dhcp.option.max_datagram_reassembly_size`, `dhcp.option.default_ip_ttl`, `dhcp.option.path_mtu_aging_timeout`, `dhcp.option.path_mtu_plateau_table_item`, `dhcp.option.interface_mtu`, `dhcp.option.all_subnets_are_local`, `dhcp.option.broadcast_address`, `dhcp.option.perform_mask_discovery`, `dhcp.option.mask_supplier`, `dhcp.option.perform_router_discover`, `dhcp.option.router_solicitation_address`, `dhcp.option.static_route.ip`, `dhcp.option.static_route.router`, `dhcp.option.trailer_encapsulation`, `dhcp.option.arp_cache_timeout`, `dhcp.option.ethernet_encapsulation`, `dhcp.option.tcp_default_ttl`, `dhcp.option.tcp_keepalive_interval`, `dhcp.option.tcp_keepalive_garbage`, `dhcp.option.nis_domain`, `dhcp.option.nis_server`, `dhcp.option.ntp_server`, `dhcp.option.netbios_over_tcpip_name_server`, `dhcp.option.netbios_over_tcpip_dd_name_server`, `dhcp.option.netbios_over_tcpip_node_type`, `dhcp.option.netbios_over_tcpip_scope`, `dhcp.option.xwindows_system_font_server`, `dhcp.option.xwindows_system_display_manager`, `dhcp.option.option_overload`, `dhcp.option.message`, `dhcp.option.dhcp_max_message_size`, `dhcp.option.vendor_class_id`, `dhcp.option.nis_plus_domain`, `dhcp.option.nis_plus_server`, `dhcp.option.tftp_server_name`, `dhcp.option.bootfile_name`, `dhcp.option.mobile_ip_home_agent`, `dhcp.option.smtp_server`, `dhcp.option.pop3_server`, `dhcp.option.nntp_server`, `dhcp.option.default_www_server`, `dhcp.option.default_finger_server`, `dhcp.option.default_irc_server`, `dhcp.option.streettalk_server`, `dhcp.option.streettalk_da_server`, `dhcp.option.client_system_architecture`, `dhcp.option.private_proxy_autodiscovery`, `dhcpv6.msgtype`, `dhcpv6.xid`, `dns.mb`, `dns.mg`, `dns.mr`, `dns.dname`, `frame.interface_description`, `frame.interface_queue`, `frame.packet_flags`, `frame.packet_flags_direction`, `frame.packet_flags_reception_type`, `frame.packet_flags_fcs_length`, `frame.packet_flags_reserved`, `frame.packet_flags_crc_error`, `frame.packet_flags_packet_too_error`, `frame.packet_flags_packet_too_short_error`, `frame.packet_flags_wrong_inter_frame_gap_error`, `frame.packet_flags_unaligned_frame_error`, `frame.packet_flags_start_frame_delimiter_error`, `frame.packet_flags_preamble_error`, `frame.packet_flags_symbol_error`, `frame.comment`, `frame.packet_id`, `frame.drop_count`, `icmp.mpls.data`, `icmp.resp_in`, `icmp.no_resp`, `icmp.int_ident.address`, `icmpv6.resp_in`, `icmpv6.no_resp`, `icmpv6.resp_to`, `icmpv6.resptime`, `igmp.type`, `igmp.version`, `igmp.maddr`, `ip.fragment.overlap`, `ip.fragment.overlap.conflict`, `ip.fragment.multipletails`, `ip.fragment.toolongfragment`, `ip.fragment.error`, `ah.next_header`, `ah.length`, `ah.spi`, `ah.sequence`, `esp.spi`, `esp.sequence`, `lldp.chassis.subtype`, `lldp.port.subtype`, `lldp.time_to_live`, `mpls.label`, `mpls.exp`, `mpls.bottom`, `mpls.ttl`, `ospf.version`, `ospf.msg`, `ospf.packet_length`, `ospf.srcrouter`, `ospf.area_id`, `sctp.srcport`, `sctp.dstport`, `sctp.port`, `sctp.verification_tag`, `vlan.len`, `vrrp.typever`, `vrrp.version`, `vrrp.type`, `vrrp.virt_rtr_id`, `vrrp.prio`, `vrrp.addr_count`
