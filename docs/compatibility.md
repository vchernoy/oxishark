# Compatibility matrix

How closely oxishark follows tshark, measured on 2026-12-25 at
[58cee7e](https://github.com/vchernoy/oxishark/commit/58cee7e5ded52bab50ece3825a70000c70d93d44)
with tshark 4.2.2, 4.4.7, 4.6.4.
Both programs get the same capture and the same arguments, and their output is compared. oxishark
imitates each release in turn (`OXISHARK_COMPAT=<version>`).

The 138 captures are made for this project: tidy conversations, and seeded random and
damaged packets. So a share below tells how much of a hard test agrees, not how much of your
traffic. Results on other people's captures are in [blind-checks.md](blind-checks.md).

## At a glance

Each cell is the share that agrees, then how many differ out of how many compared. No known
difference is left out.

|  | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| Parsing: frames of each protocol | 98.93% (2,687 of 250,826) | 98.93% (2,687 of 250,841) | 98.95% (2,634 of 250,905) |
| Parsing: frames marked malformed or cut short | 81.11% (2,262 of 11,974) | 80.52% (2,347 of 12,050) | 80.44% (2,374 of 12,138) |
| Filters: expressions that select the same frames | 99.72% (8 of 2,870) | 99.55% (13 of 2,870) | 99.55% (13 of 2,870) |
| Fields: Each packet on its own | >99.99% (89 of 2,238,633) | 99.99% (214 of 2,242,059) | 99.99% (214 of 2,245,032) |
| Fields: TCP analysis and reassembly | >99.99% (93 of 2,265,509) | 99.99% (215 of 2,268,761) | 99.99% (224 of 2,255,815) |
| Fields: Default preferences | 99.96% (931 of 2,256,516) | 99.95% (1,053 of 2,259,742) | 99.95% (1,071 of 2,246,764) |
| JSON: equal packets | 99.48% (419 of 81,024) | 98.64% (1,098 of 81,024) | 98.58% (1,148 of 81,024) |
| EK (Elasticsearch JSON): equal packets | 99.48% (419 of 81,024) | 98.64% (1,098 of 81,024) | 98.58% (1,148 of 81,024) |
| Reassembly: all scenarios without loss | 100% (0 of 34,159) | 98.64% (472 of 34,667) | 98.57% (504 of 35,317) |
| Reassembly: pipelining, loss, reordering | 100% (0 of 3,199) | 96.24% (125 of 3,324) | 96.22% (125 of 3,304) |

- **Each packet on its own** is without TCP analysis, TCP reassembly and IP defragmentation.
- **TCP analysis and reassembly** adds these two, still without IP defragmentation.
- **Default preferences** is what a plain command does in both programs.

## Parsing

In how many frames the two programs disagree about a protocol, out of the frames where either
finds it (`-Y <protocol>`, default preferences, 81,024 frames).
"Refused" means that oxishark does not accept the name as a filter; all its frames count as
differing.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `_ws.short` | 319 / 5,273 | 328 / 5,266 | 348 / 5,356 |
| `_ws.malformed` | 1,943 / 6,701 | 2,019 / 6,784 | 2,026 / 6,782 |
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 |
| `dhcp` | 0 / 11 | 0 / 11 | 0 / 11 |
| `dns` | 0 / 5,557 | 0 / 5,557 | 0 / 5,594 |
| `mdns` | 0 / 841 | 0 / 841 | 0 / 841 |
| `llmnr` | 0 / 484 | 0 / 484 | 0 / 484 |
| `eth` | 0 / 76,019 | 0 / 76,019 | 0 / 76,019 |
| `frame` | 0 / 81,024 | 0 / 81,024 | 0 / 81,024 |
| `http` | 1,623 / 10,287 | 1,623 / 10,281 | 1,570 / 10,293 |
| `ssdp` | 0 / 129 | 0 / 129 | 0 / 129 |
| `icmp` | 0 / 2,079 | 0 / 2,079 | 0 / 2,079 |
| `icmpv6` | 0 / 2,164 | 0 / 2,164 | 0 / 2,164 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 |
| `ieee8021ad` | 0 / 592 | 0 / 592 | 0 / 592 |
| `ip` | 0 / 67,475 | 0 / 67,475 | 0 / 67,475 |
| `ipv6` | 0 / 12,168 | 0 / 12,168 | 0 / 12,168 |
| `ipv6.hopopts` | 470 / 470 (refused) | 470 / 470 (refused) | 470 / 470 (refused) |
| `ipv6.routing` | 1 / 1 (refused) | 1 / 1 (refused) | 1 / 1 (refused) |
| `ipv6.fraghdr` | 222 / 222 (refused) | 222 / 222 (refused) | 222 / 222 (refused) |
| `ipv6.dstopts` | 317 / 317 (refused) | 317 / 317 (refused) | 317 / 317 (refused) |
| `ntp` | 0 / 389 | 0 / 389 | 0 / 389 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ocsp` | 15 / 15 (refused) | 15 / 15 (refused) | 15 / 15 (refused) |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 |
| `tcp` | 19 / 58,165 | 19 / 58,165 | 19 / 58,165 |
| `tls` | 9 / 1,137 | 9 / 1,158 | 9 / 1,173 |
| `udp` | 11 / 10,284 | 11 / 10,284 | 11 / 10,284 |
| `vlan` | 0 / 1,177 | 0 / 1,177 | 0 / 1,177 |

## Filters

410 fixed display filters on three sets of captures. Some are invalid on
purpose, and both programs must refuse those. The filters name 220 of the 1213
fields; the other 993 are not tried in a filter here. TCP reassembly and IP defragmentation are
off, and of the generated captures five are used, each with all expressions.

| Captures | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| synthetic | 408 of 410, 303 with matches | 405 of 410, 300 with matches | 405 of 410, 300 with matches |
| loopback | 407 of 410, 133 with matches | 405 of 410, 131 with matches | 405 of 410, 131 with matches |
| generated | 2,047 of 2,050, 659 with matches | 2,047 of 2,050, 658 with matches | 2,047 of 2,050, 658 with matches |

## Fields

`-T fields` with all 1213 fields of oxishark, default preferences, 115 captures,
38,622 frames. Each cell: differing values out of the values printed by either program.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `arp` | 0 / 5,924 | 0 / 5,924 | 0 / 5,924 |
| `ber` | 0 / 126 | 0 / 126 | 0 / 129 |
| `dhcp` | 11 / 255 | 11 / 255 | 11 / 255 |
| `dns` | 1 / 160,747 | 0 / 161,619 | 0 / 162,246 |
| `eth` | 4 / 538,835 | 104 / 538,832 | 104 / 538,832 |
| `frame` | 0 / 273,186 | 0 / 273,186 | 0 / 272,956 |
| `http` | 0 / 22,183 | 12 / 22,195 | 12 / 22,347 |
| `icmp` | 74 / 13,170 | 74 / 13,170 | 74 / 13,170 |
| `icmpv6` | 0 / 11,971 | 0 / 11,971 | 0 / 11,981 |
| `ieee8021ad` | 73 / 1,773 | 73 / 1,773 | 73 / 1,773 |
| `ip` | 0 / 594,728 | 0 / 594,736 | 0 / 594,736 |
| `ipv6` | 0 / 127,604 | 0 / 127,604 | 0 / 127,604 |
| `ns_cert_exts` | 0 / 16 | 0 / 16 | 0 / 16 |
| `ns` | 0 / 16 | 0 / 16 | 0 / 16 |
| `ntp` | 0 / 1,715 | 0 / 1,715 | 0 / 1,715 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ocsp` | 0 / 191 | 0 / 191 | 0 / 191 |
| `pkix1explicit` | 0 / 11 | 0 / 11 | 0 / 15 |
| `pkix1implicit` | 0 / 40 | 0 / 40 | 0 / 40 |
| `pkixalgs` | no example | no example | 0 / 259 |
| `pkixqualified` | 0 / 4 | 0 / 4 | 0 / 4 |
| `ppp` | 0 / 24 | 0 / 24 | 0 / 24 |
| `radiotap` | 0 / 95 | 0 / 95 | 0 / 95 |
| `sll` | 0 / 215 | 0 / 215 | 0 / 215 |
| `tcp.analysis` | 0 / 35,725 | 0 / 35,539 | 0 / 19,075 |
| `tcp.segment, tcp.reassembled` | 4 / 488 | 0 / 496 | 0 / 488 |
| `tcp` | 583 / 354,066 | 583 / 354,066 | 592 / 355,649 |
| `tls` | 0 / 12,792 | 0 / 13,258 | 9 / 14,241 |
| `udp` | 181 / 92,133 | 181 / 94,175 | 181 / 94,175 |
| `vlan` | 0 / 4,884 | 15 / 4,883 | 15 / 4,883 |
| `wlan` | 0 / 154 | 0 / 154 | 0 / 154 |
| `x509af` | 0 / 2,305 | 0 / 2,305 | 0 / 2,403 |
| `x509ce` | 0 / 327 | 0 / 335 | 0 / 335 |
| `x509if` | 0 / 504 | 0 / 504 | 0 / 507 |
| `x509sat` | 0 / 271 | 0 / 271 | 0 / 273 |

## JSON

`-T json` with the same fields. Each cell: packets where a value of the protocol differs, out of
the packets that have one. The first table has the totals for `-T ek` too.

| Protocol | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 |
| `ber` | 0 / 131 | 0 / 131 | 0 / 134 |
| `dhcp` | 11 / 11 | 11 / 11 | 11 / 11 |
| `dns` | 0 / 6,882 | 0 / 6,882 | 0 / 6,919 |
| `eth` | 1 / 76,019 | 61 / 76,019 | 61 / 76,019 |
| `frame` | 0 / 81,024 | 0 / 81,024 | 0 / 81,024 |
| `http` | 0 / 8,792 | 605 / 8,786 | 637 / 8,851 |
| `icmp` | 10 / 2,079 | 10 / 2,079 | 10 / 2,079 |
| `icmpv6` | 0 / 2,149 | 0 / 2,149 | 0 / 2,149 |
| `ieee8021ad` | 73 / 591 | 73 / 591 | 73 / 591 |
| `ip` | 0 / 79,290 | 0 / 79,290 | 0 / 79,290 |
| `ipv6` | 0 / 12,264 | 0 / 12,264 | 0 / 12,264 |
| `ns_cert_exts` | 0 / 9 | 0 / 9 | 0 / 9 |
| `ns` | 0 / 2 | 0 / 2 | 0 / 2 |
| `ntp` | 0 / 389 | 0 / 389 | 0 / 389 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 |
| `ocsp` | 0 / 13 | 0 / 13 | 0 / 13 |
| `pkix1explicit` | 0 / 7 | 0 / 7 | 0 / 7 |
| `pkix1implicit` | 0 / 6 | 0 / 6 | 0 / 6 |
| `pkixalgs` | no example | no example | 0 / 119 |
| `pkixqualified` | 0 / 2 | 0 / 2 | 0 / 2 |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 |
| `tcp.analysis` | 0 / 53,409 | 0 / 53,508 | 0 / 38,707 |
| `tcp.segment, tcp.reassembled` | 1 / 1,845 | 0 / 1,852 | 0 / 1,826 |
| `tcp` | 212 / 58,165 | 212 / 58,165 | 221 / 58,165 |
| `tls` | 0 / 797 | 0 / 797 | 9 / 1,173 |
| `udp` | 111 / 10,284 | 111 / 10,284 | 111 / 10,284 |
| `vlan` | 0 / 1,177 | 15 / 1,177 | 15 / 1,177 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 |
| `x509af` | 0 / 135 | 0 / 135 | 0 / 135 |
| `x509ce` | 0 / 50 | 0 / 50 | 0 / 50 |
| `x509if` | 0 / 132 | 0 / 132 | 0 / 133 |
| `x509sat` | 0 / 131 | 0 / 131 | 0 / 132 |

Files whose whole JSON output is the same byte for byte: 130 of 138 (4.2.2), 111 of 138 (4.4.7), 109 of 138 (4.6.4).
JSON without `-e`, the full packet tree, is not supported yet.

## Reassembly

HTTP, DNS and TLS messages that span TCP segments, default preferences. Each cell counts the
fields that reassembly fills: `http.*`, `dns.*`, `tls.*`, `tcp.segment*` and `tcp.reassembled.*`.

| Scenario | Frames | 4.2.2 | 4.4.7 | 4.6.4 |
|---|---:|---:|---:|---:|
| HTTP over several segments, no loss | 3,811 | 100% (0 of 2,450) | 93.87% (160 of 2,610) | 93.87% (160 of 2,610) |
| HTTP with pipelining, loss, reordering, repeats, tiny segments | 12,201 | 100% (0 of 3,199) | 96.24% (125 of 3,324) | 96.22% (125 of 3,304) |
| Segments that overlap | 1,442 | 100% (0 of 4,058) | 100% (0 of 4,058) | 100% (0 of 4,058) |
| Header ends, FIN placement, long chunked bodies | 13,380 | 100% (0 of 11,847) | 97.75% (273 of 12,151) | 97.61% (307 of 12,865) |
| HTTP and DNS found by content, ports of other protocols | 4,023 | 100% (0 of 11,256) | 99.69% (35 of 11,274) | 99.70% (33 of 11,039) |
| HTTP next to HART-IP | 2,682 | 100% (0 of 2,920) | 100% (0 of 2,920) | 100% (0 of 2,920) |
| TLS records split over segments | 4,863 | 100% (0 of 1,531) | 100% (0 of 1,553) | 100% (0 of 1,724) |
| HTTP on a real loopback connection | 51 | 100% (0 of 97) | 96.04% (4 of 101) | 96.04% (4 of 101) |

oxishark keeps a limited amount of TCP history. [tcp-history.md](tcp-history.md) shows how to see
that a capture did not fit, and which fields that affects.

## Known differences

The causes found so far:

- **Filters by protocol name.** Field values agree far better than the names `http`, `tls`, `_ws.malformed` and `_ws.short` do, so filter on a field where you can, for example `tls.record.content_type`. `http`: a segment that only continues a body, or holds bytes that are hardly HTTP ([#43](https://github.com/vchernoy/oxishark/issues/43), [#264](https://github.com/vchernoy/oxishark/issues/264), [#88](https://github.com/vchernoy/oxishark/issues/88)).
- `tls`: an SSL 2 header at the start of a conversation, and rare cases after repeated or late segments ([#796](https://github.com/vchernoy/oxishark/issues/796), [#836](https://github.com/vchernoy/oxishark/issues/836)).
- `_ws.malformed` and `_ws.short`: which damaged or cut-short packets are marked ([#726](https://github.com/vchernoy/oxishark/issues/726)).
- HTTP messages with lost, repeated or reordered segments ([#720](https://github.com/vchernoy/oxishark/issues/720)).
- tshark 4.4 and 4.6 repeat `http.request.uri` on the response. In captures without loss this is the only reassembly difference ([#64](https://github.com/vchernoy/oxishark/issues/64)).
- tshark 4.6 reads HTTP in some retransmitted segments with damaged TCP headers ([#728](https://github.com/vchernoy/oxishark/issues/728)).
- IPv4 fragments: a first fragment quoted in an ICMP error, a ping reply in fragments, TCP inside fragments. An extra quoted packet also shifts later `tcp.stream` and `udp.stream` numbers of the capture ([#693](https://github.com/vchernoy/oxishark/issues/693), [#775](https://github.com/vchernoy/oxishark/issues/775), [#691](https://github.com/vchernoy/oxishark/issues/691)).
- Two 802.1ad tags in one frame ([#792](https://github.com/vchernoy/oxishark/issues/792)).
- tshark 4.2 prints BEL and a few other control characters as they are ([#686](https://github.com/vchernoy/oxishark/issues/686)).
- The reserved DHCP flags are printed as `0`, not `0x0000` ([#793](https://github.com/vchernoy/oxishark/issues/793)).
- Ethernet padding and trailers that tshark gives to another protocol, since 4.4 mostly to PRP ([#682](https://github.com/vchernoy/oxishark/issues/682), [#794](https://github.com/vchernoy/oxishark/issues/794)).

The fields behind these counts are [at the end](#differing-values-by-field) of the page.

## Not tested here

- **Fields without an example.** tshark never printed 204 of the fields, so this page says nothing about them: `ah` 4, `dccp` 8, `dhcp` 74, `dhcpv6` 2, `dns` 4, `esp` 2, `frame` 18, `icmp` 4, `icmpv6` 4, `igmp` 3, `ip` 5, `ipv6` 10, `lldp` 3, `mpls` 4, `ospf` 5, `sctp` 4, `tls` 39, `vlan` 1, `vrrp` 6, `x509ce` 4. [All names](#fields-without-an-example).
- **Protocols without an example** (no frame matches the name as a filter in tshark either): `ber`, `dccp`, `dhcpv6`, `igmp`, `ah`, `esp`, `lldp`, `mpls`, `ns_cert_exts`, `ospf`, `pkix1explicit`, `pkix1implicit`, `pkixalgs`, `pkixqualified`, `sctp`, `vrrp`, `x509af`, `x509ce`, `x509if`, `x509sat`. `make oracle` compares most of these and the DHCP options on packets built in memory; the certificate protocols have their fields in the table above.
- **Listed, but not accepted as a filter:** `ber`, `ipv6.dstopts`, `ipv6.fraghdr`, `ipv6.hopopts`, `ipv6.routing`, `ns_cert_exts`, `ocsp`, `pkix1explicit`, `pkix1implicit`, `pkixalgs`, `pkixqualified`, `x509af`, `x509ce`, `x509if`, `x509sat` ([#797](https://github.com/vchernoy/oxishark/issues/797)).
- **Not decoded.** tshark also found these in the same captures, oxishark does not know them: `ssh`, `hart_ip`, `isakmp`, `llc`, `smux`, `mbudp`, `dtls`, `openvpn`, `rpc`, `stp`, `mptcp`, `prp`, `hipercontracer`, `modbus`, `sapni`, `sapigs`, `ardp`, `pkcs-1`, `cldap`, `wg`, `http2`, `megaco`, `icq`, `spice`, `cflow`, `rtps`, `echo`, `gre`, `iperf3`, `json`, `lbmsrs`, `msnms`, `sapenqueue`, `tfp`, `bfd`, `busmirroring`, `cdp`, `distcc`, `geneve`, `gtp`, `gtpv2`, `idp`, `jxta`, `ldap`, `loop`, `nsrp`, `osi`, `ple`, `rdp`, `tftp`, `x11`.
- **Other output.** Text, PDML, hex dumps, `-z` statistics, saved captures, `-2`, name resolution and Decode As are compared by `make oracle`, not here.
- **Other systems.** Everything here ran on Linux. The macOS and Windows programs are only checked on the small DNS samples ([dns-compatibility.md](dns-compatibility.md)).
- **Encrypted content.** Decryption is not supported ([#49](https://github.com/vchernoy/oxishark/issues/49)).
- **Other releases.** tshark 4.0.17, 4.2.6, 4.4.19, 4.6.10 are not in this snapshot. The [tshark versions workflow](../.github/workflows/tshark-versions.yml) measures them and shows the page with them in its summary.
- tshark 4.2.2 does not have `dns.opt.agent_domain`, `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `pkix1explicit.oid`, `pkixalgs.HashAlgorithm_element`, `pkixalgs.RSASSA_PSS_params_element`, `pkixalgs.ECParameters`, `pkixalgs.Prime_p`, `pkixalgs.modulus`, `pkixalgs.publicExponent`, `pkixalgs.seed`, `pkixalgs.hashAlgorithm_element`, `pkixalgs.maskGenAlgorithm_element`, `pkixalgs.saltLength`, `pkixalgs.trailerField`, `pkixalgs.specifiedCurve_element`, `pkixalgs.namedCurve`, `pkixalgs.version`, `pkixalgs.fieldID_element`, `pkixalgs.curve_element`, `pkixalgs.base`, `pkixalgs.order`, `pkixalgs.cofactor`, `pkixalgs.fieldType`, `pkixalgs.a`, `pkixalgs.b`, `tcp.analysis.partial_ack`, `tcp.analysis.ambiguous_ack`, `tls.stream`, `tls.handshake.extension`, `tls.handshake.extensions_ech_outer_extensions_length`, `tls.handshake.extensions_ech_outer_extensions`, `tls.handshake.extensions.psk.binder`, `tls.handshake.extensions.psk.binder.binder_length`, `tls.handshake.extensions.psk.binder.binder`, `tls.handshake.trusted_ca.keys_length`, `tls.handshake.trusted_ca.keys`, `tls.handshake.trusted_ca.key`, `tls.handshake.trusted_ca.key_type`, `tls.handshake.trusted_ca.key_hash`, `tls.handshake.trusted_ca.key_dname_len`, `tls.handshake.trusted_ca.key_dname`, `tls.handshake.legacy_version`, `x509af.subjectPublicKey.dsa`, `x509af.subjectPublicKey.rsa`, `x509ce.IPAddress.ipv4_mask`, `x509ce.IPAddress.ipv6_mask`, `x509ce.IPAddress.unknown`; left out there.
- tshark 4.4.7 does not have `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `pkix1explicit.oid`, `pkixalgs.HashAlgorithm_element`, `pkixalgs.RSASSA_PSS_params_element`, `pkixalgs.ECParameters`, `pkixalgs.Prime_p`, `pkixalgs.modulus`, `pkixalgs.publicExponent`, `pkixalgs.seed`, `pkixalgs.hashAlgorithm_element`, `pkixalgs.maskGenAlgorithm_element`, `pkixalgs.saltLength`, `pkixalgs.trailerField`, `pkixalgs.specifiedCurve_element`, `pkixalgs.namedCurve`, `pkixalgs.version`, `pkixalgs.fieldID_element`, `pkixalgs.curve_element`, `pkixalgs.base`, `pkixalgs.order`, `pkixalgs.cofactor`, `pkixalgs.fieldType`, `pkixalgs.a`, `pkixalgs.b`, `tcp.analysis.ambiguous_ack`, `tls.stream`, `tls.handshake.extensions_ech_outer_extensions_length`, `tls.handshake.extensions_ech_outer_extensions`, `tls.handshake.extensions.psk.binder`, `tls.handshake.extensions.psk.binder.binder_length`, `tls.handshake.extensions.psk.binder.binder`, `tls.handshake.trusted_ca.keys_length`, `tls.handshake.trusted_ca.keys`, `tls.handshake.trusted_ca.key`, `tls.handshake.trusted_ca.key_type`, `tls.handshake.trusted_ca.key_hash`, `tls.handshake.trusted_ca.key_dname_len`, `tls.handshake.trusted_ca.key_dname`, `x509af.subjectPublicKey.dsa`, `x509af.subjectPublicKey.rsa`; left out there.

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
`3cb6c6908363e0b51bd733d2c02251a45937e439d751b5b3f814296e98642877`.

## Differing values by field

| tshark | Check | Differing cells by field |
|---|---|---|
| 4.2.2 | Each packet on its own | `ieee8021ad.id` 73, `dhcp.flags.reserved` 11, `dns.opt.chain.fqdn` 1, `eth.padding` 1, `eth.trailer` 1, `eth.fcs` 1, `eth.fcs.status` 1 |
| 4.2.2 | TCP analysis and reassembly | `ieee8021ad.id` 73, `dhcp.flags.reserved` 11, `dns.opt.chain.fqdn` 1, `eth.padding` 1, `eth.trailer` 1, `eth.fcs` 1, `eth.fcs.status` 1, `tcp.segment.count` 1 and 3 more fields |
| 4.2.2 | Default preferences | `tcp.stream` 212, `udp.stream` 111, `ieee8021ad.id` 73, `tcp.srcport` 19, `tcp.dstport` 19, `tcp.port` 19, `tcp.seq` 19, `tcp.ack` 19 and 43 more fields |
| 4.4.7 | Each packet on its own | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `dhcp.flags.reserved` 11, `http.request.uri` 11, `eth.padding` 1 |
| 4.4.7 | TCP analysis and reassembly | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `http.request.uri` 12, `dhcp.flags.reserved` 11, `eth.padding` 1 |
| 4.4.7 | Default preferences | `tcp.stream` 212, `udp.stream` 111, `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `tcp.srcport` 19, `tcp.dstport` 19 and 40 more fields |
| 4.4.7 | HTTP over several segments, no loss | `http.request.uri` 160 |
| 4.4.7 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `http.request.uri` 125 |
| 4.4.7 | Header ends, FIN placement, long chunked bodies | `http.request.uri` 273 |
| 4.4.7 | HTTP and DNS found by content, ports of other protocols | `http.request.uri` 35 |
| 4.4.7 | HTTP on a real loopback connection | `http.request.uri` 4 |
| 4.6.4 | Each packet on its own | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `dhcp.flags.reserved` 11, `http.request.uri` 11, `eth.padding` 1 |
| 4.6.4 | TCP analysis and reassembly | `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `vlan.trailer` 15, `http.request.uri` 12, `dhcp.flags.reserved` 11, `tls.stream` 9 and 1 more fields |
| 4.6.4 | Default preferences | `tcp.stream` 221, `udp.stream` 111, `ieee8021ad.id` 73, `eth.trailer` 61, `eth.fcs` 21, `eth.fcs.status` 21, `tcp.srcport` 19, `tcp.dstport` 19 and 41 more fields |
| 4.6.4 | HTTP over several segments, no loss | `http.request.uri` 160 |
| 4.6.4 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `http.request.uri` 125 |
| 4.6.4 | Header ends, FIN placement, long chunked bodies | `http.request.uri` 307 |
| 4.6.4 | HTTP and DNS found by content, ports of other protocols | `http.request.uri` 33 |
| 4.6.4 | HTTP on a real loopback connection | `http.request.uri` 4 |

## Fields without an example

`dccp.srcport`, `dccp.dstport`, `dccp.port`, `dccp.data_offset`, `dccp.ccval`, `dccp.cscov`, `dccp.checksum`, `dccp.type`, `dhcp.server`, `dhcp.file`, `dhcp.fqdn.s`, `dhcp.fqdn.o`, `dhcp.fqdn.e`, `dhcp.fqdn.n`, `dhcp.fqdn.flags`, `dhcp.fqdn.mbz`, `dhcp.fqdn.rcode1`, `dhcp.fqdn.rcode2`, `dhcp.fqdn.name`, `dhcp.option.time_server`, `dhcp.option.name_server`, `dhcp.option.log_server`, `dhcp.option.quotes_server`, `dhcp.option.lpr_server`, `dhcp.option.impress_server`, `dhcp.option.resource_location_server`, `dhcp.option.boot_file_size`, `dhcp.option.merit_dump_file`, `dhcp.option.swap_server`, `dhcp.option.root_path`, `dhcp.option.extension_path`, `dhcp.option.ip_forwarding`, `dhcp.option.policy_filter.ip`, `dhcp.option.policy_filter.subnet_mask`, `dhcp.option.non_local_source_routing`, `dhcp.option.max_datagram_reassembly_size`, `dhcp.option.default_ip_ttl`, `dhcp.option.path_mtu_aging_timeout`, `dhcp.option.path_mtu_plateau_table_item`, `dhcp.option.interface_mtu`, `dhcp.option.all_subnets_are_local`, `dhcp.option.broadcast_address`, `dhcp.option.perform_mask_discovery`, `dhcp.option.mask_supplier`, `dhcp.option.perform_router_discover`, `dhcp.option.router_solicitation_address`, `dhcp.option.static_route.ip`, `dhcp.option.static_route.router`, `dhcp.option.trailer_encapsulation`, `dhcp.option.arp_cache_timeout`, `dhcp.option.ethernet_encapsulation`, `dhcp.option.tcp_default_ttl`, `dhcp.option.tcp_keepalive_interval`, `dhcp.option.tcp_keepalive_garbage`, `dhcp.option.nis_domain`, `dhcp.option.nis_server`, `dhcp.option.ntp_server`, `dhcp.option.netbios_over_tcpip_name_server`, `dhcp.option.netbios_over_tcpip_dd_name_server`, `dhcp.option.netbios_over_tcpip_node_type`, `dhcp.option.netbios_over_tcpip_scope`, `dhcp.option.xwindows_system_font_server`, `dhcp.option.xwindows_system_display_manager`, `dhcp.option.option_overload`, `dhcp.option.message`, `dhcp.option.dhcp_max_message_size`, `dhcp.option.vendor_class_id`, `dhcp.option.nis_plus_domain`, `dhcp.option.nis_plus_server`, `dhcp.option.tftp_server_name`, `dhcp.option.bootfile_name`, `dhcp.option.mobile_ip_home_agent`, `dhcp.option.smtp_server`, `dhcp.option.pop3_server`, `dhcp.option.nntp_server`, `dhcp.option.default_www_server`, `dhcp.option.default_finger_server`, `dhcp.option.default_irc_server`, `dhcp.option.streettalk_server`, `dhcp.option.streettalk_da_server`, `dhcp.option.client_system_architecture`, `dhcp.option.private_proxy_autodiscovery`, `dhcpv6.msgtype`, `dhcpv6.xid`, `dns.mb`, `dns.mg`, `dns.mr`, `dns.dname`, `frame.interface_description`, `frame.interface_queue`, `frame.packet_flags`, `frame.packet_flags_direction`, `frame.packet_flags_reception_type`, `frame.packet_flags_fcs_length`, `frame.packet_flags_reserved`, `frame.packet_flags_crc_error`, `frame.packet_flags_packet_too_error`, `frame.packet_flags_packet_too_short_error`, `frame.packet_flags_wrong_inter_frame_gap_error`, `frame.packet_flags_unaligned_frame_error`, `frame.packet_flags_start_frame_delimiter_error`, `frame.packet_flags_preamble_error`, `frame.packet_flags_symbol_error`, `frame.comment`, `frame.packet_id`, `frame.drop_count`, `icmp.mpls.data`, `icmp.resp_in`, `icmp.no_resp`, `icmp.int_ident.address`, `icmpv6.resp_in`, `icmpv6.no_resp`, `icmpv6.resp_to`, `icmpv6.resptime`, `igmp.type`, `igmp.version`, `igmp.maddr`, `ip.fragment.overlap`, `ip.fragment.overlap.conflict`, `ip.fragment.multipletails`, `ip.fragment.toolongfragment`, `ip.fragment.error`, `ah.next_header`, `ah.length`, `ah.spi`, `ah.sequence`, `esp.spi`, `esp.sequence`, `ipv6.fragment`, `ipv6.fragment.overlap`, `ipv6.fragment.overlap.conflict`, `ipv6.fragment.multipletails`, `ipv6.fragment.toolongfragment`, `ipv6.fragment.error`, `ipv6.fragment.count`, `ipv6.fragments`, `ipv6.reassembled.length`, `ipv6.reassembled.data`, `lldp.chassis.subtype`, `lldp.port.subtype`, `lldp.time_to_live`, `mpls.label`, `mpls.exp`, `mpls.bottom`, `mpls.ttl`, `ospf.version`, `ospf.msg`, `ospf.packet_length`, `ospf.srcrouter`, `ospf.area_id`, `sctp.srcport`, `sctp.dstport`, `sctp.port`, `sctp.verification_tag`, `tls.handshake.modulus_len`, `tls.handshake.exponent_len`, `tls.handshake.modulus`, `tls.handshake.exponent`, `tls.handshake.session_ticket_age_add`, `tls.handshake.session_ticket_nonce_length`, `tls.handshake.session_ticket_nonce`, `tls.handshake.certificate_request_context_length`, `tls.handshake.certificate_request_context`, `tls.sct.sct_extensions`, `tls.early_data.max_early_data_size`, `tls.extension.oid_filters.oid_length`, `tls.extension.oid_filters.values_length`, `tls.handshake.cred.valid_time`, `tls.handshake.cred.pubkey`, `tls.handshake.cred.pubkey_len`, `tls.handshake.cred.signature`, `tls.handshake.cred.signature_len`, `tls.ech.echconfiglist_length`, `tls.ech.echconfig`, `tls.ech.echconfig.version`, `tls.ech.echconfig.length`, `tls.ech.echconfigcontents.maximum_name_length`, `tls.ech.echconfigcontents.public_name_length`, `tls.ech.echconfigcontents.public_name`, `tls.ech.echconfigcontents.extensions_length`, `tls.ech.echconfigcontents.extensions`, `tls.ech.hpke.keyconfig`, `tls.ech.hpke.keyconfig.config_id`, `tls.ech.hpke.keyconfig.kem_id`, `tls.ech.hpke.keyconfig.public_key_length`, `tls.ech.hpke.keyconfig.public_key`, `tls.ech.hpke.keyconfig.cipher_suites`, `tls.ech.hpke.keyconfig.cipher_suites_length`, `tls.ech.retry_configs`, `tls.handshake.extensions_alps.settings`, `tls.ignored_unknown_record`, `tls.record.length.invalid`, `tls.ech_echconfig_invalid_version`, `vlan.len`, `vrrp.typever`, `vrrp.version`, `vrrp.type`, `vrrp.virt_rtr_id`, `vrrp.prio`, `vrrp.addr_count`, `x509ce.CRLNumber`, `x509ce.x400Address_element`, `x509ce.ediPartyName_element`, `x509ce.maximum`
