# Compatibility matrix

How closely oxishark follows tshark, measured on 2026-12-31 at
[663e87f](https://github.com/vchernoy/oxishark/commit/663e87fe4ec170fb383c86d6898be9a7a0b20c53)
with tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19, 4.6.10.
Both programs get the same capture and the same arguments, and their output is compared. oxishark
imitates each release in turn (`OXISHARK_COMPAT=<version>`).

The 139 captures are made for this project: tidy conversations, and seeded random and
damaged packets. So a share below tells how much of a hard test agrees, not how much of your
traffic. Results on other people's captures are in [blind-checks.md](blind-checks.md).

## At a glance

Each cell is the share that agrees, then how many differ out of how many compared. No known
difference is left out.

|  | 4.0.17 | 4.2.2 | 4.2.6 | 4.4.19 | 4.6.10 |
|---|---:|---:|---:|---:|---:|
| Parsing: frames of each protocol | 99.73% (730 of 274,053) | 99.99% (34 of 273,621) | 99.99% (34 of 273,621) | 99.99% (35 of 273,633) | 99.98% (64 of 273,721) |
| Parsing: frames marked malformed or cut short | 92.85% (894 of 12,495) | 94.86% (631 of 12,274) | 94.86% (631 of 12,274) | 94.21% (715 of 12,350) | 94.04% (741 of 12,436) |
| Filters: expressions that select the same frames | 97.73% (79 of 3,479) | 100% (0 of 3,479) | 100% (0 of 3,479) | 100% (0 of 3,479) | 100% (0 of 3,479) |
| Fields: Each packet on its own | 99.96% (901 of 2,322,462) | 100% (0 of 2,322,307) | 100% (0 of 2,322,307) | >99.99% (115 of 2,325,724) | >99.99% (115 of 2,328,754) |
| Fields: TCP analysis and reassembly | 99.97% (769 of 2,348,704) | >99.99% (50 of 2,348,944) | >99.99% (50 of 2,348,944) | 99.99% (161 of 2,352,194) | 99.99% (132 of 2,339,001) |
| Fields: Default preferences | 99.97% (770 of 2,338,400) | >99.99% (51 of 2,338,640) | >99.99% (51 of 2,338,640) | 99.99% (162 of 2,341,866) | 99.99% (133 of 2,328,641) |
| JSON: equal packets | 98.20% (1,585 of 87,844) | 99.66% (301 of 87,844) | 99.66% (301 of 87,844) | 99.57% (375 of 87,844) | 99.61% (345 of 87,844) |
| EK (Elasticsearch JSON): equal packets | 98.20% (1,585 of 87,844) | 99.66% (301 of 87,844) | 99.66% (301 of 87,844) | 99.57% (375 of 87,844) | 99.61% (345 of 87,844) |
| Reassembly: all scenarios without loss | 95.21% (2,387 of 49,862) | 99.50% (248 of 49,472) | 99.50% (248 of 49,472) | 99.51% (248 of 50,169) | 99.51% (248 of 50,838) |
| Reassembly: pipelining, loss, reordering | 98.87% (41 of 3,622) | 99.86% (5 of 3,620) | 99.86% (5 of 3,620) | 99.87% (5 of 3,745) | 99.89% (4 of 3,724) |

- **Each packet on its own** is without TCP analysis, TCP reassembly and IP defragmentation.
- **TCP analysis and reassembly** adds these two, still without IP defragmentation.
- **Default preferences** is what a plain command does in both programs.

## Parsing

In how many frames the two programs disagree about a protocol, out of the frames where either
finds it (`-Y <protocol>`, default preferences, 87,844 frames).
"Refused" means that oxishark does not accept the name as a filter; all its frames count as
differing.

| Protocol | 4.0.17 | 4.2.2 | 4.2.6 | 4.4.19 | 4.6.10 |
|---|---:|---:|---:|---:|---:|
| `_ws.short` | 34 / 5,266 | 34 / 5,266 | 34 / 5,266 | 42 / 5,259 | 56 / 5,338 |
| `_ws.malformed` | 860 / 7,229 | 597 / 7,008 | 597 / 7,008 | 673 / 7,091 | 685 / 7,098 |
| `_ws.unreassembled` | 1 / 86 | 2 / 87 | 2 / 87 | 3 / 88 | 13 / 101 |
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 | 0 / 663 | 0 / 663 |
| `dhcp` | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 11 |
| `dns` | 55 / 5,740 | 0 / 5,711 | 0 / 5,711 | 0 / 5,711 | 0 / 5,748 |
| `mdns` | 0 / 986 | 0 / 986 | 0 / 986 | 0 / 986 | 0 / 986 |
| `llmnr` | 0 / 508 | 0 / 508 | 0 / 508 | 0 / 508 | 0 / 508 |
| `eth` | 0 / 82,839 | 0 / 82,839 | 0 / 82,839 | 0 / 82,839 | 0 / 82,839 |
| `frame` | 0 / 87,844 | 0 / 87,844 | 0 / 87,844 | 0 / 87,844 | 0 / 87,844 |
| `http` | 648 / 12,620 | 7 / 12,216 | 7 / 12,216 | 7 / 12,206 | 26 / 12,228 |
| `ssdp` | 0 / 129 | 0 / 129 | 0 / 129 | 0 / 129 | 0 / 129 |
| `icmp` | 0 / 2,100 | 0 / 2,100 | 0 / 2,100 | 0 / 2,100 | 0 / 2,100 |
| `icmpv6` | 0 / 2,193 | 0 / 2,193 | 0 / 2,193 | 0 / 2,193 | 0 / 2,193 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 | 0 / 37 | 0 / 37 |
| `ieee8021ad` | 0 / 592 | 0 / 592 | 0 / 592 | 0 / 592 | 0 / 592 |
| `ip` | 0 / 74,266 | 0 / 74,266 | 0 / 74,266 | 0 / 74,266 | 0 / 74,266 |
| `ipv6` | 0 / 12,198 | 0 / 12,198 | 0 / 12,198 | 0 / 12,198 | 0 / 12,198 |
| `ipv6.hopopts` | 0 / 470 | 0 / 470 | 0 / 470 | 0 / 470 | 0 / 470 |
| `ipv6.routing` | 0 / 1 | 0 / 1 | 0 / 1 | 0 / 1 | 0 / 1 |
| `ipv6.fraghdr` | 0 / 222 | 0 / 222 | 0 / 222 | 0 / 222 | 0 / 222 |
| `ipv6.dstopts` | 0 / 317 | 0 / 317 | 0 / 317 | 0 / 317 | 0 / 317 |
| `ntp` | 0 / 389 | 0 / 389 | 0 / 389 | 0 / 389 | 0 / 389 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 | 0 / 38 | 0 / 38 |
| `ocsp` | 15 / 15 (refused) | 15 / 15 (refused) | 15 / 15 (refused) | 15 / 15 (refused) | 15 / 15 (refused) |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 | 0 / 46 | 0 / 47 |
| `tcp` | 0 / 64,609 | 0 / 64,609 | 0 / 64,609 | 0 / 64,609 | 0 / 64,609 |
| `tls` | 10 / 1,151 | 9 / 1,151 | 9 / 1,151 | 9 / 1,172 | 9 / 1,187 |
| `udp` | 1 / 10,591 | 1 / 10,591 | 1 / 10,591 | 1 / 10,591 | 1 / 10,591 |
| `vlan` | 0 / 1,177 | 0 / 1,177 | 0 / 1,177 | 0 / 1,177 | 0 / 1,177 |

### Malformed and short frames

The table shows totals and groups with differences. **Both** counts frames marked by both programs,
**Missed** by tshark alone and **Extra** by oxishark alone. Count each filter separately.
The group is the last protocol in tshark's `frame.protocols` after ignoring `_ws.*`,
`frame`, `data`, `ethertype` and `raw`. This context alone cannot establish the cause.

| tshark | Filter | Last protocol | Both | Missed | Extra |
|---|---:|---:|---:|---:|---:|
| 4.0.17 | `_ws.short` | All | 5,232 | 33 | 1 |
| 4.0.17 | `_ws.short` | `jxta` | 0 | 1 | 0 |
| 4.0.17 | `_ws.short` | `openvpn` | 1 | 28 | 0 |
| 4.0.17 | `_ws.short` | `rtps` | 0 | 4 | 0 |
| 4.0.17 | `_ws.short` | `ssdp` | 4 | 0 | 1 |
| 4.0.17 | `_ws.malformed` | All | 6,369 | 832 | 28 |
| 4.0.17 | `_ws.malformed` | `cdp` | 0 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `cldap` | 0 | 20 | 0 |
| 4.0.17 | `_ws.malformed` | `dns` | 1,470 | 15 | 0 |
| 4.0.17 | `_ws.malformed` | `geneve` | 0 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `gtpv2` | 0 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `hart_ip` | 0 | 2 | 0 |
| 4.0.17 | `_ws.malformed` | `http` | 135 | 20 | 3 |
| 4.0.17 | `_ws.malformed` | `http2` | 0 | 12 | 0 |
| 4.0.17 | `_ws.malformed` | `icmp` | 11 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `icq` | 1 | 5 | 0 |
| 4.0.17 | `_ws.malformed` | `ipv6.hopopts` | 168 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `isakmp` | 0 | 387 | 0 |
| 4.0.17 | `_ws.malformed` | `ldap` | 0 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `media` | 0 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `ntp` | 227 | 12 | 0 |
| 4.0.17 | `_ws.malformed` | `ocsp` | 0 | 0 | 1 |
| 4.0.17 | `_ws.malformed` | `openvpn` | 7 | 14 | 0 |
| 4.0.17 | `_ws.malformed` | `smux` | 0 | 62 | 0 |
| 4.0.17 | `_ws.malformed` | `ssdp` | 48 | 0 | 1 |
| 4.0.17 | `_ws.malformed` | `stp` | 0 | 53 | 0 |
| 4.0.17 | `_ws.malformed` | `tcp` | 723 | 214 | 23 |
| 4.0.17 | `_ws.malformed` | `tls` | 9 | 2 | 0 |
| 4.0.17 | `_ws.malformed` | `x509ce` | 2 | 1 | 0 |
| 4.0.17 | `_ws.malformed` | `x509sat` | 1 | 6 | 0 |
| 4.2.2 | `_ws.short` | All | 5,232 | 33 | 1 |
| 4.2.2 | `_ws.short` | `jxta` | 0 | 1 | 0 |
| 4.2.2 | `_ws.short` | `openvpn` | 1 | 28 | 0 |
| 4.2.2 | `_ws.short` | `rtps` | 0 | 4 | 0 |
| 4.2.2 | `_ws.short` | `ssdp` | 4 | 0 | 1 |
| 4.2.2 | `_ws.malformed` | All | 6,411 | 595 | 2 |
| 4.2.2 | `_ws.malformed` | `cdp` | 0 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `cldap` | 0 | 20 | 0 |
| 4.2.2 | `_ws.malformed` | `dns` | 1,479 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `geneve` | 0 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `gtpv2` | 0 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `hart_ip` | 0 | 11 | 0 |
| 4.2.2 | `_ws.malformed` | `http2` | 0 | 12 | 0 |
| 4.2.2 | `_ws.malformed` | `icmp` | 11 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `icq` | 1 | 5 | 0 |
| 4.2.2 | `_ws.malformed` | `ipv6.hopopts` | 168 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `isakmp` | 0 | 387 | 0 |
| 4.2.2 | `_ws.malformed` | `lbmsrs` | 0 | 2 | 0 |
| 4.2.2 | `_ws.malformed` | `ldap` | 0 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `media` | 0 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `ntp` | 227 | 12 | 0 |
| 4.2.2 | `_ws.malformed` | `ocsp` | 0 | 0 | 1 |
| 4.2.2 | `_ws.malformed` | `openvpn` | 7 | 14 | 0 |
| 4.2.2 | `_ws.malformed` | `smux` | 0 | 62 | 0 |
| 4.2.2 | `_ws.malformed` | `ssdp` | 48 | 0 | 1 |
| 4.2.2 | `_ws.malformed` | `stp` | 0 | 53 | 0 |
| 4.2.2 | `_ws.malformed` | `tls` | 9 | 2 | 0 |
| 4.2.2 | `_ws.malformed` | `x509ce` | 2 | 1 | 0 |
| 4.2.2 | `_ws.malformed` | `x509sat` | 1 | 6 | 0 |
| 4.2.6 | `_ws.short` | All | 5,232 | 33 | 1 |
| 4.2.6 | `_ws.short` | `jxta` | 0 | 1 | 0 |
| 4.2.6 | `_ws.short` | `openvpn` | 1 | 28 | 0 |
| 4.2.6 | `_ws.short` | `rtps` | 0 | 4 | 0 |
| 4.2.6 | `_ws.short` | `ssdp` | 4 | 0 | 1 |
| 4.2.6 | `_ws.malformed` | All | 6,411 | 595 | 2 |
| 4.2.6 | `_ws.malformed` | `cdp` | 0 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `cldap` | 0 | 20 | 0 |
| 4.2.6 | `_ws.malformed` | `dns` | 1,479 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `geneve` | 0 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `gtpv2` | 0 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `hart_ip` | 0 | 11 | 0 |
| 4.2.6 | `_ws.malformed` | `http2` | 0 | 12 | 0 |
| 4.2.6 | `_ws.malformed` | `icmp` | 11 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `icq` | 1 | 5 | 0 |
| 4.2.6 | `_ws.malformed` | `ipv6.hopopts` | 168 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `isakmp` | 0 | 387 | 0 |
| 4.2.6 | `_ws.malformed` | `lbmsrs` | 0 | 2 | 0 |
| 4.2.6 | `_ws.malformed` | `ldap` | 0 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `media` | 0 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `ntp` | 227 | 12 | 0 |
| 4.2.6 | `_ws.malformed` | `ocsp` | 0 | 0 | 1 |
| 4.2.6 | `_ws.malformed` | `openvpn` | 7 | 14 | 0 |
| 4.2.6 | `_ws.malformed` | `smux` | 0 | 62 | 0 |
| 4.2.6 | `_ws.malformed` | `ssdp` | 48 | 0 | 1 |
| 4.2.6 | `_ws.malformed` | `stp` | 0 | 53 | 0 |
| 4.2.6 | `_ws.malformed` | `tls` | 9 | 2 | 0 |
| 4.2.6 | `_ws.malformed` | `x509ce` | 2 | 1 | 0 |
| 4.2.6 | `_ws.malformed` | `x509sat` | 1 | 6 | 0 |
| 4.4.19 | `_ws.short` | All | 5,217 | 40 | 2 |
| 4.4.19 | `_ws.short` | `dns` | 513 | 0 | 1 |
| 4.4.19 | `_ws.short` | `dtls` | 1 | 7 | 0 |
| 4.4.19 | `_ws.short` | `jxta` | 0 | 1 | 0 |
| 4.4.19 | `_ws.short` | `openvpn` | 1 | 28 | 0 |
| 4.4.19 | `_ws.short` | `rtps` | 0 | 4 | 0 |
| 4.4.19 | `_ws.short` | `ssdp` | 4 | 0 | 1 |
| 4.4.19 | `_ws.malformed` | All | 6,418 | 671 | 2 |
| 4.4.19 | `_ws.malformed` | `cdp` | 0 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `cldap` | 0 | 20 | 0 |
| 4.4.19 | `_ws.malformed` | `dns` | 1,478 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `dtls` | 14 | 4 | 0 |
| 4.4.19 | `_ws.malformed` | `geneve` | 0 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `gtpv2` | 0 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `hart_ip` | 0 | 11 | 0 |
| 4.4.19 | `_ws.malformed` | `http2` | 0 | 12 | 0 |
| 4.4.19 | `_ws.malformed` | `icmp` | 11 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `icq` | 1 | 5 | 0 |
| 4.4.19 | `_ws.malformed` | `ipv6.hopopts` | 168 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `isakmp` | 0 | 387 | 0 |
| 4.4.19 | `_ws.malformed` | `ldap` | 0 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `media` | 0 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `ntp` | 227 | 12 | 0 |
| 4.4.19 | `_ws.malformed` | `ocsp` | 0 | 0 | 1 |
| 4.4.19 | `_ws.malformed` | `openvpn` | 7 | 14 | 0 |
| 4.4.19 | `_ws.malformed` | `prp` | 0 | 78 | 0 |
| 4.4.19 | `_ws.malformed` | `smux` | 0 | 62 | 0 |
| 4.4.19 | `_ws.malformed` | `ssdp` | 48 | 0 | 1 |
| 4.4.19 | `_ws.malformed` | `stp` | 0 | 49 | 0 |
| 4.4.19 | `_ws.malformed` | `tls` | 9 | 2 | 0 |
| 4.4.19 | `_ws.malformed` | `x509ce` | 2 | 1 | 0 |
| 4.4.19 | `_ws.malformed` | `x509sat` | 1 | 6 | 0 |
| 4.6.10 | `_ws.short` | All | 5,282 | 54 | 2 |
| 4.6.10 | `_ws.short` | `dns` | 529 | 1 | 1 |
| 4.6.10 | `_ws.short` | `jxta` | 0 | 1 | 0 |
| 4.6.10 | `_ws.short` | `openvpn` | 2 | 27 | 0 |
| 4.6.10 | `_ws.short` | `rtps` | 0 | 4 | 0 |
| 4.6.10 | `_ws.short` | `sapenqueue` | 0 | 2 | 0 |
| 4.6.10 | `_ws.short` | `sapigs` | 0 | 18 | 0 |
| 4.6.10 | `_ws.short` | `sapni` | 0 | 1 | 0 |
| 4.6.10 | `_ws.short` | `ssdp` | 4 | 0 | 1 |
| 4.6.10 | `_ws.malformed` | All | 6,413 | 683 | 2 |
| 4.6.10 | `_ws.malformed` | `bfd` | 0 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `cdp` | 0 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `cldap` | 0 | 20 | 0 |
| 4.6.10 | `_ws.malformed` | `dns` | 1,490 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `geneve` | 0 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `gtpv2` | 0 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `hart_ip` | 0 | 11 | 0 |
| 4.6.10 | `_ws.malformed` | `http` | 146 | 15 | 0 |
| 4.6.10 | `_ws.malformed` | `http2` | 0 | 12 | 0 |
| 4.6.10 | `_ws.malformed` | `icmp` | 21 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `icq` | 1 | 5 | 0 |
| 4.6.10 | `_ws.malformed` | `ipv6.hopopts` | 168 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `isakmp` | 0 | 387 | 0 |
| 4.6.10 | `_ws.malformed` | `ldap` | 0 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `media` | 0 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `modbus` | 1 | 2 | 0 |
| 4.6.10 | `_ws.malformed` | `ntp` | 227 | 12 | 0 |
| 4.6.10 | `_ws.malformed` | `ocsp` | 0 | 0 | 1 |
| 4.6.10 | `_ws.malformed` | `openvpn` | 9 | 12 | 0 |
| 4.6.10 | `_ws.malformed` | `prp` | 0 | 78 | 0 |
| 4.6.10 | `_ws.malformed` | `smux` | 0 | 62 | 0 |
| 4.6.10 | `_ws.malformed` | `ssdp` | 48 | 0 | 1 |
| 4.6.10 | `_ws.malformed` | `stp` | 0 | 49 | 0 |
| 4.6.10 | `_ws.malformed` | `tls` | 8 | 2 | 0 |
| 4.6.10 | `_ws.malformed` | `x509ce` | 2 | 1 | 0 |
| 4.6.10 | `_ws.malformed` | `x509sat` | 1 | 6 | 0 |

## Filters

497 fixed display filters on three sets of captures. Some are invalid on
purpose, and both programs must refuse those. The filters name 246 of the 1239
fields; the other 993 are not tried in a filter here. TCP reassembly and IP defragmentation are
off, and of the generated captures five are used, each with all expressions.

| Captures | 4.0.17 | 4.2.2 | 4.2.6 | 4.4.19 | 4.6.10 |
|---|---:|---:|---:|---:|---:|
| synthetic | 453 of 497, 325 with matches | 497 of 497, 366 with matches | 497 of 497, 366 with matches | 497 of 497, 366 with matches | 497 of 497, 366 with matches |
| loopback | 492 of 497, 162 with matches | 497 of 497, 165 with matches | 497 of 497, 165 with matches | 497 of 497, 165 with matches | 497 of 497, 165 with matches |
| generated | 2,455 of 2,485, 758 with matches | 2,485 of 2,485, 776 with matches | 2,485 of 2,485, 776 with matches | 2,485 of 2,485, 775 with matches | 2,485 of 2,485, 775 with matches |

## Fields

`-T fields` with all 1239 fields of oxishark, default preferences, 116 captures,
39,111 frames. Each cell: differing values out of the values printed by either program.

| Protocol | 4.0.17 | 4.2.2 | 4.2.6 | 4.4.19 | 4.6.10 |
|---|---:|---:|---:|---:|---:|
| `arp` | 0 / 5,924 | 0 / 5,924 | 0 / 5,924 | 0 / 5,924 | 0 / 5,924 |
| `ber` | 0 / 126 | 0 / 126 | 0 / 126 | 0 / 126 | 0 / 129 |
| `dhcp` | 0 / 255 | 0 / 255 | 0 / 255 | 0 / 255 | 0 / 255 |
| `dns` | 326 / 168,654 | 0 / 168,454 | 0 / 168,454 | 0 / 169,326 | 0 / 169,933 |
| `eth` | 0 / 546,659 | 0 / 546,659 | 0 / 546,659 | 100 / 546,656 | 100 / 546,656 |
| `frame` | 0 / 276,609 | 0 / 276,609 | 0 / 276,609 | 0 / 276,609 | 0 / 276,377 |
| `http` | 39 / 22,407 | 0 / 22,368 | 0 / 22,368 | 0 / 22,380 | 0 / 22,573 |
| `icmp` | 0 / 13,198 | 0 / 13,198 | 0 / 13,198 | 0 / 13,198 | 0 / 13,198 |
| `icmpv6` | 0 / 12,576 | 0 / 12,576 | 0 / 12,576 | 0 / 12,576 | 0 / 12,617 |
| `ieee8021ad` | 0 / 1,846 | 0 / 1,846 | 0 / 1,846 | 0 / 1,846 | 0 / 1,846 |
| `ip` | 0 / 604,882 | 0 / 604,882 | 0 / 604,882 | 0 / 604,890 | 0 / 604,890 |
| `ipv6` | 0 / 128,024 | 0 / 128,024 | 0 / 128,024 | 0 / 128,024 | 0 / 128,024 |
| `ns_cert_exts` | 0 / 16 | 0 / 16 | 0 / 16 | 0 / 16 | 0 / 16 |
| `ns` | 16 / 16 | 0 / 16 | 0 / 16 | 0 / 16 | 0 / 16 |
| `ntp` | 0 / 1,715 | 0 / 1,715 | 0 / 1,715 | 0 / 1,715 | 0 / 1,715 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 | 0 / 38 | 0 / 38 |
| `ocsp` | 0 / 191 | 0 / 191 | 0 / 191 | 0 / 191 | 0 / 191 |
| `pkix1explicit` | 1 / 11 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 15 |
| `pkix1implicit` | 0 / 40 | 0 / 40 | 0 / 40 | 0 / 40 | 0 / 40 |
| `pkixalgs` | no example | no example | no example | no example | 0 / 259 |
| `pkixqualified` | 0 / 4 | 0 / 4 | 0 / 4 | 0 / 4 | 0 / 4 |
| `ppp` | 0 / 24 | 0 / 24 | 0 / 24 | 0 / 24 | 0 / 24 |
| `radiotap` | 0 / 95 | 0 / 95 | 0 / 95 | 0 / 95 | 0 / 95 |
| `sll` | 0 / 215 | 0 / 215 | 0 / 215 | 0 / 215 | 0 / 219 |
| `tcp.analysis` | 101 / 36,523 | 0 / 36,463 | 0 / 36,463 | 0 / 36,277 | 0 / 19,551 |
| `tcp.segment, tcp.reassembled` | 124 / 492 | 50 / 534 | 50 / 534 | 46 / 542 | 8 / 496 |
| `tcp` | 0 / 401,903 | 0 / 401,903 | 0 / 401,903 | 0 / 401,903 | 0 / 403,486 |
| `tls` | 61 / 12,295 | 0 / 12,792 | 0 / 12,792 | 0 / 13,258 | 9 / 14,240 |
| `udp` | 1 / 95,217 | 1 / 95,217 | 1 / 95,217 | 1 / 97,259 | 1 / 97,259 |
| `vlan` | 0 / 4,884 | 0 / 4,884 | 0 / 4,884 | 15 / 4,883 | 15 / 4,883 |
| `wlan` | 0 / 154 | 0 / 154 | 0 / 154 | 0 / 154 | 0 / 154 |
| `x509af` | 19 / 2,305 | 0 / 2,305 | 0 / 2,305 | 0 / 2,305 | 0 / 2,403 |
| `x509ce` | 80 / 327 | 0 / 327 | 0 / 327 | 0 / 335 | 0 / 335 |
| `x509if` | 0 / 504 | 0 / 504 | 0 / 504 | 0 / 504 | 0 / 507 |
| `x509sat` | 2 / 271 | 0 / 271 | 0 / 271 | 0 / 271 | 0 / 273 |

## JSON

`-T json` with the same fields. Each cell: packets where a value of the protocol differs, out of
the packets that have one. The first table has the totals for `-T ek` too.

| Protocol | 4.0.17 | 4.2.2 | 4.2.6 | 4.4.19 | 4.6.10 |
|---|---:|---:|---:|---:|---:|
| `arp` | 0 / 663 | 0 / 663 | 0 / 663 | 0 / 663 | 0 / 663 |
| `ber` | 0 / 131 | 0 / 131 | 0 / 131 | 0 / 131 | 0 / 134 |
| `dhcp` | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 11 | 0 / 11 |
| `dns` | 55 / 7,234 | 0 / 7,205 | 0 / 7,205 | 0 / 7,205 | 0 / 7,242 |
| `eth` | 0 / 82,839 | 0 / 82,839 | 0 / 82,839 | 60 / 82,839 | 60 / 82,839 |
| `frame` | 0 / 87,844 | 0 / 87,844 | 0 / 87,844 | 0 / 87,844 | 0 / 87,844 |
| `http` | 264 / 10,795 | 0 / 10,673 | 0 / 10,673 | 0 / 10,663 | 0 / 10,737 |
| `icmp` | 0 / 2,100 | 0 / 2,100 | 0 / 2,100 | 0 / 2,100 | 0 / 2,100 |
| `icmpv6` | 0 / 2,178 | 0 / 2,178 | 0 / 2,178 | 0 / 2,178 | 0 / 2,178 |
| `ieee8021ad` | 0 / 591 | 0 / 591 | 0 / 591 | 0 / 591 | 0 / 591 |
| `ip` | 0 / 86,110 | 0 / 86,110 | 0 / 86,110 | 0 / 86,110 | 0 / 86,110 |
| `ipv6` | 0 / 12,294 | 0 / 12,294 | 0 / 12,294 | 0 / 12,294 | 0 / 12,294 |
| `ns_cert_exts` | 0 / 9 | 0 / 9 | 0 / 9 | 0 / 9 | 0 / 9 |
| `ns` | 2 / 2 | 0 / 2 | 0 / 2 | 0 / 2 | 0 / 2 |
| `ntp` | 0 / 389 | 0 / 389 | 0 / 389 | 0 / 389 | 0 / 389 |
| `null` | 0 / 38 | 0 / 38 | 0 / 38 | 0 / 38 | 0 / 38 |
| `ocsp` | 0 / 13 | 0 / 13 | 0 / 13 | 0 / 13 | 0 / 13 |
| `pkix1explicit` | 1 / 7 | 0 / 7 | 0 / 7 | 0 / 7 | 0 / 7 |
| `pkix1implicit` | 0 / 6 | 0 / 6 | 0 / 6 | 0 / 6 | 0 / 6 |
| `pkixalgs` | no example | no example | no example | no example | 0 / 119 |
| `pkixqualified` | 0 / 2 | 0 / 2 | 0 / 2 | 0 / 2 | 0 / 2 |
| `ppp` | 0 / 12 | 0 / 12 | 0 / 12 | 0 / 12 | 0 / 12 |
| `radiotap` | 0 / 47 | 0 / 47 | 0 / 47 | 0 / 47 | 0 / 47 |
| `sll` | 0 / 46 | 0 / 46 | 0 / 46 | 0 / 46 | 0 / 47 |
| `tcp.analysis` | 584 / 58,637 | 0 / 58,634 | 0 / 58,634 | 0 / 58,732 | 0 / 43,917 |
| `tcp.segment, tcp.reassembled` | 145 / 2,388 | 300 / 2,677 | 300 / 2,677 | 299 / 2,684 | 260 / 2,619 |
| `tcp` | 449 / 64,609 | 0 / 64,609 | 0 / 64,609 | 0 / 64,609 | 0 / 64,609 |
| `tls` | 139 / 797 | 0 / 797 | 0 / 797 | 0 / 797 | 9 / 1,187 |
| `udp` | 1 / 10,591 | 1 / 10,591 | 1 / 10,591 | 1 / 10,591 | 1 / 10,591 |
| `vlan` | 0 / 1,177 | 0 / 1,177 | 0 / 1,177 | 15 / 1,177 | 15 / 1,177 |
| `wlan` | 0 / 37 | 0 / 37 | 0 / 37 | 0 / 37 | 0 / 37 |
| `x509af` | 24 / 135 | 0 / 135 | 0 / 135 | 0 / 135 | 0 / 135 |
| `x509ce` | 25 / 50 | 0 / 50 | 0 / 50 | 0 / 50 | 0 / 50 |
| `x509if` | 0 / 132 | 0 / 132 | 0 / 132 | 0 / 132 | 0 / 133 |
| `x509sat` | 2 / 131 | 0 / 131 | 0 / 131 | 0 / 131 | 0 / 132 |

Files whose whole JSON output is the same byte for byte: 81 of 139 (4.0.17), 126 of 139 (4.2.2), 126 of 139 (4.2.6), 125 of 139 (4.4.19), 125 of 139 (4.6.10).
JSON without `-e`, the full packet tree, is not supported yet.

## Reassembly

HTTP, DNS and TLS messages that span TCP segments, default preferences. Each cell counts the
fields that reassembly fills: `http.*`, `dns.*`, `tls.*`, `tcp.segment*` and `tcp.reassembled.*`.

| Scenario | Frames | 4.0.17 | 4.2.2 | 4.2.6 | 4.4.19 | 4.6.10 |
|---|---:|---:|---:|---:|---:|---:|
| HTTP over several segments, no loss | 3,811 | 99.72% (8 of 2,900) | 100% (0 of 2,892) | 100% (0 of 2,892) | 100% (0 of 3,052) | 100% (0 of 3,052) |
| HTTP with pipelining, loss, reordering, repeats, tiny segments | 12,201 | 98.87% (41 of 3,622) | 99.86% (5 of 3,620) | 99.86% (5 of 3,620) | 99.87% (5 of 3,745) | 99.89% (4 of 3,724) |
| Segments that overlap | 1,442 | 87.85% (493 of 4,059) | 94.72% (226 of 4,284) | 94.72% (226 of 4,284) | 94.72% (226 of 4,284) | 94.72% (226 of 4,284) |
| Header ends, FIN placement, long chunked bodies | 19,711 | 95.45% (1,206 of 26,499) | 99.92% (22 of 26,473) | 99.92% (22 of 26,473) | 99.92% (22 of 26,966) | 99.92% (22 of 27,699) |
| HTTP and DNS found by content, ports of other protocols | 4,023 | 94.96% (597 of 11,856) | 100% (0 of 11,259) | 100% (0 of 11,259) | 100% (0 of 11,277) | 100% (0 of 11,042) |
| HTTP next to HART-IP | 2,682 | 100% (0 of 2,920) | 100% (0 of 2,920) | 100% (0 of 2,920) | 100% (0 of 2,920) | 100% (0 of 2,920) |
| TLS records split over segments | 4,863 | 94.52% (83 of 1,515) | 100% (0 of 1,531) | 100% (0 of 1,531) | 100% (0 of 1,553) | 100% (0 of 1,724) |
| HTTP on a real loopback connection | 51 | 100% (0 of 113) | 100% (0 of 113) | 100% (0 of 113) | 100% (0 of 117) | 100% (0 of 117) |

oxishark keeps a limited amount of TCP history. [tcp-history.md](tcp-history.md) shows how to see
that a capture did not fit, and which fields that affects.

## Known differences

The causes found so far:

- **Filters by protocol name.** Field values agree far better than the names `http`, `tls`, `_ws.malformed` and `_ws.short` do, so filter on a field where you can, for example `tls.record.content_type`. `http`: a few cut segments, and segments quoted in an ICMP error ([#264](https://github.com/vchernoy/oxishark/issues/264)).
- `tls`: an SSL 2 header at the start of a conversation, and rare cases after repeated or late segments ([#796](https://github.com/vchernoy/oxishark/issues/796), [#836](https://github.com/vchernoy/oxishark/issues/836)).
- `_ws.malformed` and `_ws.short`: which damaged or cut-short packets are marked ([#726](https://github.com/vchernoy/oxishark/issues/726)).
- HTTP messages with lost, repeated or reordered segments ([#720](https://github.com/vchernoy/oxishark/issues/720)).
- tshark 4.6 reads HTTP in some retransmitted segments with damaged TCP headers ([#728](https://github.com/vchernoy/oxishark/issues/728)).
- IPv4 fragments: a first fragment quoted in an ICMP error, a ping reply in fragments, TCP inside fragments. An extra quoted packet also shifts later `tcp.stream` and `udp.stream` numbers of the capture ([#693](https://github.com/vchernoy/oxishark/issues/693), [#775](https://github.com/vchernoy/oxishark/issues/775), [#691](https://github.com/vchernoy/oxishark/issues/691)).
- Two 802.1ad tags in one frame ([#792](https://github.com/vchernoy/oxishark/issues/792)).
- tshark 4.2 prints BEL and a few other control characters as they are ([#686](https://github.com/vchernoy/oxishark/issues/686)).
- The reserved DHCP flags are printed as `0`, not `0x0000` ([#793](https://github.com/vchernoy/oxishark/issues/793)).
- Ethernet padding and trailers that tshark gives to another protocol, since 4.4 mostly to PRP ([#682](https://github.com/vchernoy/oxishark/issues/682), [#794](https://github.com/vchernoy/oxishark/issues/794)).

The fields behind these counts are [at the end](#differing-values-by-field) of the page.

## Not tested here

- **Fields without an example.** tshark never printed 210 of the fields, so this page says nothing about them: `ah` 6, `dccp` 8, `dhcp` 74, `dhcpv6` 2, `dns` 4, `esp` 2, `frame` 18, `http` 2, `icmp` 4, `icmpv6` 4, `igmp` 3, `ip` 6, `ipv6` 11, `lldp` 3, `mpls` 4, `ospf` 5, `sctp` 4, `tls` 39, `vlan` 1, `vrrp` 6, `x509ce` 4. [All names](#fields-without-an-example).
- **Protocols without an example** (no frame matches the name as a filter in tshark either): `ber`, `dccp`, `dhcpv6`, `igmp`, `ah`, `esp`, `lldp`, `mpls`, `ns_cert_exts`, `ospf`, `pkix1explicit`, `pkix1implicit`, `pkixalgs`, `pkixqualified`, `sctp`, `vrrp`, `x509af`, `x509ce`, `x509if`, `x509sat`. `make oracle` compares most of these and the DHCP options on packets built in memory; the certificate protocols have their fields in the table above.
- **Listed, but not accepted as a filter:** `ber`, `ns_cert_exts`, `ocsp`, `pkixalgs`, `pkixqualified` ([#797](https://github.com/vchernoy/oxishark/issues/797)).
- **Not decoded.** tshark also found these in the same captures, oxishark does not know them: `ssh`, `hart_ip`, `isakmp`, `image-gif`, `llc`, `smux`, `mbudp`, `dtls`, `openvpn`, `rpc`, `mptcp`, `stp`, `prp`, `http2`, `png`, `sapni`, `sapigs`, `ardp`, `pkcs-1`, `modbus`, `json`, `cldap`, `wg`, `megaco`, `xml`, `icq`, `spice`, `cflow`, `rtps`, `echo`, `hipercontracer`, `cipio`, `enip`, `gre`, `iperf3`, `lbmsrs`, `media`, `msnms`, `sapenqueue`, `tfp`, `bfd`, `busmirroring`, `cdp`, `distcc`, `geneve`, `gtp`, `gtpv2`, `idp`, `jxta`, `ldap`, `loop`, `nsrp`, `osi`, `ple`, `rdp`, `tftp`, `x11`.
- **Other output.** Text, PDML, hex dumps, `-z` statistics, saved captures, `-2`, name resolution and Decode As are compared by `make oracle`, not here.
- **Other systems.** Everything here ran on Linux. The macOS and Windows programs are only checked on the small DNS samples ([dns-compatibility.md](dns-compatibility.md)).
- **Encrypted content.** Decryption is not supported ([#49](https://github.com/vchernoy/oxishark/issues/49)).
- tshark 4.0.17 does not have `dns.srv.instance`, `dns.a.ch.domain`, `dns.a.ch.addr`, `dns.svcb.svcparam.dohpath`, `dns.opt.agent_domain`, `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `dns.a.class.undecoded`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `pkix1explicit.oid`, `pkixalgs.HashAlgorithm_element`, `pkixalgs.RSASSA_PSS_params_element`, `pkixalgs.ECParameters`, `pkixalgs.Prime_p`, `pkixalgs.modulus`, `pkixalgs.publicExponent`, `pkixalgs.seed`, `pkixalgs.hashAlgorithm_element`, `pkixalgs.maskGenAlgorithm_element`, `pkixalgs.saltLength`, `pkixalgs.trailerField`, `pkixalgs.specifiedCurve_element`, `pkixalgs.namedCurve`, `pkixalgs.version`, `pkixalgs.fieldID_element`, `pkixalgs.curve_element`, `pkixalgs.base`, `pkixalgs.order`, `pkixalgs.cofactor`, `pkixalgs.fieldType`, `pkixalgs.a`, `pkixalgs.b`, `tcp.analysis.partial_ack`, `tcp.analysis.ambiguous_ack`, `tls.stream`, `tls.handshake.extension`, `tls.handshake.extensions_ech_outer_extensions_length`, `tls.handshake.extensions_ech_outer_extensions`, `tls.handshake.extensions.psk.binder`, `tls.handshake.extensions.psk.binder.binder_length`, `tls.handshake.extensions.psk.binder.binder`, `tls.handshake.extensions.session_ticket`, `tls.handshake.ja4`, `tls.handshake.ja4_r`, `tls.token_binding.version_major`, `tls.token_binding.version_minor`, `tls.token_binding.key_parameters`, `tls.token_binding.key_parameters_length`, `tls.token_binding.key_parameter`, `tls.handshake.trusted_ca.keys_length`, `tls.handshake.trusted_ca.keys`, `tls.handshake.trusted_ca.key`, `tls.handshake.trusted_ca.key_type`, `tls.handshake.trusted_ca.key_hash`, `tls.handshake.trusted_ca.key_dname_len`, `tls.handshake.trusted_ca.key_dname`, `tls.ech.echconfiglist_length`, `tls.ech.echconfig`, `tls.ech.echconfig.version`, `tls.ech.echconfig.length`, `tls.ech.echconfigcontents.maximum_name_length`, `tls.ech.echconfigcontents.public_name_length`, `tls.ech.echconfigcontents.public_name`, `tls.ech.echconfigcontents.extensions_length`, `tls.ech.echconfigcontents.extensions`, `tls.ech.hpke.keyconfig`, `tls.ech.hpke.keyconfig.config_id`, `tls.ech.hpke.keyconfig.kem_id`, `tls.ech.hpke.keyconfig.public_key_length`, `tls.ech.hpke.keyconfig.public_key`, `tls.ech.hpke.keyconfig.cipher_suites`, `tls.ech.hpke.keyconfig.cipher_suites_length`, `tls.ech.hpke.keyconfig.cipher_suite`, `tls.ech.hpke.keyconfig.cipher_suite.kdf_id`, `tls.ech.hpke.keyconfig.cipher_suite.aead_id`, `tls.ech.client_hello_type`, `tls.ech.config_id`, `tls.ech.enc_length`, `tls.ech.enc`, `tls.ech.payload_length`, `tls.ech.payload`, `tls.ech.confirmation`, `tls.ech.retry_configs`, `tls.handshake.legacy_version`, `tls.ech_echconfig_invalid_version`, `x509af.subjectPublicKey.dsa`, `x509af.subjectPublicKey.rsa`, `x509ce.IPAddress.ipv4_mask`, `x509ce.IPAddress.ipv6_mask`, `x509ce.IPAddress.unknown`; left out there.
- tshark 4.2.2 does not have `dns.opt.agent_domain`, `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `pkix1explicit.oid`, `pkixalgs.HashAlgorithm_element`, `pkixalgs.RSASSA_PSS_params_element`, `pkixalgs.ECParameters`, `pkixalgs.Prime_p`, `pkixalgs.modulus`, `pkixalgs.publicExponent`, `pkixalgs.seed`, `pkixalgs.hashAlgorithm_element`, `pkixalgs.maskGenAlgorithm_element`, `pkixalgs.saltLength`, `pkixalgs.trailerField`, `pkixalgs.specifiedCurve_element`, `pkixalgs.namedCurve`, `pkixalgs.version`, `pkixalgs.fieldID_element`, `pkixalgs.curve_element`, `pkixalgs.base`, `pkixalgs.order`, `pkixalgs.cofactor`, `pkixalgs.fieldType`, `pkixalgs.a`, `pkixalgs.b`, `tcp.analysis.partial_ack`, `tcp.analysis.ambiguous_ack`, `tls.stream`, `tls.handshake.extension`, `tls.handshake.extensions_ech_outer_extensions_length`, `tls.handshake.extensions_ech_outer_extensions`, `tls.handshake.extensions.psk.binder`, `tls.handshake.extensions.psk.binder.binder_length`, `tls.handshake.extensions.psk.binder.binder`, `tls.handshake.trusted_ca.keys_length`, `tls.handshake.trusted_ca.keys`, `tls.handshake.trusted_ca.key`, `tls.handshake.trusted_ca.key_type`, `tls.handshake.trusted_ca.key_hash`, `tls.handshake.trusted_ca.key_dname_len`, `tls.handshake.trusted_ca.key_dname`, `tls.handshake.legacy_version`, `x509af.subjectPublicKey.dsa`, `x509af.subjectPublicKey.rsa`, `x509ce.IPAddress.ipv4_mask`, `x509ce.IPAddress.ipv6_mask`, `x509ce.IPAddress.unknown`; left out there.
- tshark 4.2.6 does not have `dns.opt.agent_domain`, `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `pkix1explicit.oid`, `pkixalgs.HashAlgorithm_element`, `pkixalgs.RSASSA_PSS_params_element`, `pkixalgs.ECParameters`, `pkixalgs.Prime_p`, `pkixalgs.modulus`, `pkixalgs.publicExponent`, `pkixalgs.seed`, `pkixalgs.hashAlgorithm_element`, `pkixalgs.maskGenAlgorithm_element`, `pkixalgs.saltLength`, `pkixalgs.trailerField`, `pkixalgs.specifiedCurve_element`, `pkixalgs.namedCurve`, `pkixalgs.version`, `pkixalgs.fieldID_element`, `pkixalgs.curve_element`, `pkixalgs.base`, `pkixalgs.order`, `pkixalgs.cofactor`, `pkixalgs.fieldType`, `pkixalgs.a`, `pkixalgs.b`, `tcp.analysis.partial_ack`, `tcp.analysis.ambiguous_ack`, `tls.stream`, `tls.handshake.extension`, `tls.handshake.extensions_ech_outer_extensions_length`, `tls.handshake.extensions_ech_outer_extensions`, `tls.handshake.extensions.psk.binder`, `tls.handshake.extensions.psk.binder.binder_length`, `tls.handshake.extensions.psk.binder.binder`, `tls.handshake.trusted_ca.keys_length`, `tls.handshake.trusted_ca.keys`, `tls.handshake.trusted_ca.key`, `tls.handshake.trusted_ca.key_type`, `tls.handshake.trusted_ca.key_hash`, `tls.handshake.trusted_ca.key_dname_len`, `tls.handshake.trusted_ca.key_dname`, `tls.handshake.legacy_version`, `x509af.subjectPublicKey.dsa`, `x509af.subjectPublicKey.rsa`, `x509ce.IPAddress.ipv4_mask`, `x509ce.IPAddress.ipv6_mask`, `x509ce.IPAddress.unknown`; left out there.
- tshark 4.4.19 does not have `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.version`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `pkix1explicit.oid`, `pkixalgs.HashAlgorithm_element`, `pkixalgs.RSASSA_PSS_params_element`, `pkixalgs.ECParameters`, `pkixalgs.Prime_p`, `pkixalgs.modulus`, `pkixalgs.publicExponent`, `pkixalgs.seed`, `pkixalgs.hashAlgorithm_element`, `pkixalgs.maskGenAlgorithm_element`, `pkixalgs.saltLength`, `pkixalgs.trailerField`, `pkixalgs.specifiedCurve_element`, `pkixalgs.namedCurve`, `pkixalgs.version`, `pkixalgs.fieldID_element`, `pkixalgs.curve_element`, `pkixalgs.base`, `pkixalgs.order`, `pkixalgs.cofactor`, `pkixalgs.fieldType`, `pkixalgs.a`, `pkixalgs.b`, `tcp.analysis.ambiguous_ack`, `tls.stream`, `tls.handshake.extensions_ech_outer_extensions_length`, `tls.handshake.extensions_ech_outer_extensions`, `tls.handshake.extensions.psk.binder`, `tls.handshake.extensions.psk.binder.binder_length`, `tls.handshake.extensions.psk.binder.binder`, `tls.handshake.trusted_ca.keys_length`, `tls.handshake.trusted_ca.keys`, `tls.handshake.trusted_ca.key`, `tls.handshake.trusted_ca.key_type`, `tls.handshake.trusted_ca.key_hash`, `tls.handshake.trusted_ca.key_dname_len`, `tls.handshake.trusted_ca.key_dname`, `x509af.subjectPublicKey.dsa`, `x509af.subjectPublicKey.rsa`; left out there.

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
`c2f1b9bcc137693887ebb8fe897177c057cbfc1eb6727681968d490b64395144`.

SHA-256 of the canonical path-to-hash map: `dcdb5a784eeb0fa6fc4718464829cd24a9eac0941d2a1230aee906c71bcaccd8`.
Prepared corpus manifest SHA-256: `37dbbc4b9556cb96505f2115bdcb08c4a6e0df9f696b0267238198ac52901f5f`.

## Differing values by field

| tshark | Check | Differing cells by field |
|---|---|---|
| 4.0.17 | Each packet on its own | `http.request` 95, `http.request.method` 70, `http.request.uri` 65, `http.request.version` 57, `tls.handshake.extension.data` 52, `http.host` 44, `http.response` 38, `http.response.code` 29 and 57 more fields |
| 4.0.17 | TCP analysis and reassembly | `tls.handshake.extension.data` 52, `tcp.analysis.ack_lost_segment` 34, `tcp.segment.count` 31, `tcp.segment` 31, `tcp.segments` 31, `tcp.reassembled.length` 31, `tcp.analysis.flags` 27, `http.request` 22 and 65 more fields |
| 4.0.17 | Default preferences | `tls.handshake.extension.data` 52, `tcp.analysis.ack_lost_segment` 34, `tcp.segment.count` 31, `tcp.segment` 31, `tcp.segments` 31, `tcp.reassembled.length` 31, `tcp.analysis.flags` 27, `http.request` 22 and 66 more fields |
| 4.0.17 | HTTP over several segments, no loss | `http.user_agent` 1, `http.host` 1, `http.response` 1, `http.response.code` 1, `tcp.segment.count` 1, `tcp.segment` 1, `tcp.segments` 1, `tcp.reassembled.length` 1 |
| 4.0.17 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `tcp.analysis.ack_lost_segment` 270, `tcp.analysis.flags` 267, `tcp.analysis.rto` 125, `tcp.analysis.rto_frame` 125, `tcp.segment.count` 8, `tcp.segment` 8, `tcp.analysis.retransmission` 6, `tcp.analysis.out_of_order` 6 and 12 more fields |
| 4.0.17 | Segments that overlap | `http.content_length` 83, `http.request` 82, `http.request.method` 82, `http.request.uri` 82, `http.request.version` 82, `http.host` 82, `tcp.analysis.rto` 56, `tcp.analysis.rto_frame` 56 and 2 more fields |
| 4.0.17 | Header ends, FIN placement, long chunked bodies | `tcp.stream` 120, `tcp.segment.count` 105, `tcp.segment` 105, `tcp.segments` 74, `tcp.reassembled.length` 74, `tcp.analysis.rto` 57, `tcp.analysis.rto_frame` 57, `http.response.code` 52 and 78 more fields |
| 4.0.17 | HTTP and DNS found by content, ports of other protocols | `tcp.stream` 329, `http.request.method` 87, `http.request.uri` 87, `http.request.version` 87, `http.request` 78, `http.host` 23, `http.response` 12, `http.response.code` 12 and 35 more fields |
| 4.0.17 | TLS records split over segments | `tls.segment.data` 70, `tls.handshake.extension.data` 13, `x509af.critical` 5, `x509ce.cA` 5 |
| 4.2.2 | TCP analysis and reassembly | `tcp.reassembled_in` 46, `tcp.segment.count` 1, `tcp.segment` 1, `tcp.segments` 1, `tcp.reassembled.length` 1 |
| 4.2.2 | Default preferences | `tcp.reassembled_in` 46, `udp.stream` 1, `tcp.segment.count` 1, `tcp.segment` 1, `tcp.segments` 1, `tcp.reassembled.length` 1 |
| 4.2.2 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `tcp.reassembled_in` 5 |
| 4.2.2 | Segments that overlap | `tcp.reassembled_in` 226 |
| 4.2.2 | Header ends, FIN placement, long chunked bodies | `tcp.reassembled_in` 22 |
| 4.2.6 | TCP analysis and reassembly | `tcp.reassembled_in` 46, `tcp.segment.count` 1, `tcp.segment` 1, `tcp.segments` 1, `tcp.reassembled.length` 1 |
| 4.2.6 | Default preferences | `tcp.reassembled_in` 46, `udp.stream` 1, `tcp.segment.count` 1, `tcp.segment` 1, `tcp.segments` 1, `tcp.reassembled.length` 1 |
| 4.2.6 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `tcp.reassembled_in` 5 |
| 4.2.6 | Segments that overlap | `tcp.reassembled_in` 226 |
| 4.2.6 | Header ends, FIN placement, long chunked bodies | `tcp.reassembled_in` 22 |
| 4.4.19 | Each packet on its own | `eth.trailer` 60, `eth.fcs` 20, `eth.fcs.status` 20, `vlan.trailer` 15 |
| 4.4.19 | TCP analysis and reassembly | `eth.trailer` 60, `tcp.reassembled_in` 46, `eth.fcs` 20, `eth.fcs.status` 20, `vlan.trailer` 15 |
| 4.4.19 | Default preferences | `eth.trailer` 60, `tcp.reassembled_in` 46, `eth.fcs` 20, `eth.fcs.status` 20, `vlan.trailer` 15, `udp.stream` 1 |
| 4.4.19 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `tcp.reassembled_in` 5 |
| 4.4.19 | Segments that overlap | `tcp.reassembled_in` 226 |
| 4.4.19 | Header ends, FIN placement, long chunked bodies | `tcp.reassembled_in` 22 |
| 4.6.10 | Each packet on its own | `eth.trailer` 60, `eth.fcs` 20, `eth.fcs.status` 20, `vlan.trailer` 15 |
| 4.6.10 | TCP analysis and reassembly | `eth.trailer` 60, `eth.fcs` 20, `eth.fcs.status` 20, `vlan.trailer` 15, `tls.stream` 9, `tcp.reassembled_in` 8 |
| 4.6.10 | Default preferences | `eth.trailer` 60, `eth.fcs` 20, `eth.fcs.status` 20, `vlan.trailer` 15, `tls.stream` 9, `tcp.reassembled_in` 8, `udp.stream` 1 |
| 4.6.10 | HTTP with pipelining, loss, reordering, repeats, tiny segments | `tcp.reassembled_in` 4 |
| 4.6.10 | Segments that overlap | `tcp.reassembled_in` 226 |
| 4.6.10 | Header ends, FIN placement, long chunked bodies | `tcp.reassembled_in` 22 |

## Fields without an example

`dccp.srcport`, `dccp.dstport`, `dccp.port`, `dccp.data_offset`, `dccp.ccval`, `dccp.cscov`, `dccp.checksum`, `dccp.type`, `dhcp.server`, `dhcp.file`, `dhcp.fqdn.s`, `dhcp.fqdn.o`, `dhcp.fqdn.e`, `dhcp.fqdn.n`, `dhcp.fqdn.flags`, `dhcp.fqdn.mbz`, `dhcp.fqdn.rcode1`, `dhcp.fqdn.rcode2`, `dhcp.fqdn.name`, `dhcp.option.time_server`, `dhcp.option.name_server`, `dhcp.option.log_server`, `dhcp.option.quotes_server`, `dhcp.option.lpr_server`, `dhcp.option.impress_server`, `dhcp.option.resource_location_server`, `dhcp.option.boot_file_size`, `dhcp.option.merit_dump_file`, `dhcp.option.swap_server`, `dhcp.option.root_path`, `dhcp.option.extension_path`, `dhcp.option.ip_forwarding`, `dhcp.option.policy_filter.ip`, `dhcp.option.policy_filter.subnet_mask`, `dhcp.option.non_local_source_routing`, `dhcp.option.max_datagram_reassembly_size`, `dhcp.option.default_ip_ttl`, `dhcp.option.path_mtu_aging_timeout`, `dhcp.option.path_mtu_plateau_table_item`, `dhcp.option.interface_mtu`, `dhcp.option.all_subnets_are_local`, `dhcp.option.broadcast_address`, `dhcp.option.perform_mask_discovery`, `dhcp.option.mask_supplier`, `dhcp.option.perform_router_discover`, `dhcp.option.router_solicitation_address`, `dhcp.option.static_route.ip`, `dhcp.option.static_route.router`, `dhcp.option.trailer_encapsulation`, `dhcp.option.arp_cache_timeout`, `dhcp.option.ethernet_encapsulation`, `dhcp.option.tcp_default_ttl`, `dhcp.option.tcp_keepalive_interval`, `dhcp.option.tcp_keepalive_garbage`, `dhcp.option.nis_domain`, `dhcp.option.nis_server`, `dhcp.option.ntp_server`, `dhcp.option.netbios_over_tcpip_name_server`, `dhcp.option.netbios_over_tcpip_dd_name_server`, `dhcp.option.netbios_over_tcpip_node_type`, `dhcp.option.netbios_over_tcpip_scope`, `dhcp.option.xwindows_system_font_server`, `dhcp.option.xwindows_system_display_manager`, `dhcp.option.option_overload`, `dhcp.option.message`, `dhcp.option.dhcp_max_message_size`, `dhcp.option.vendor_class_id`, `dhcp.option.nis_plus_domain`, `dhcp.option.nis_plus_server`, `dhcp.option.tftp_server_name`, `dhcp.option.bootfile_name`, `dhcp.option.mobile_ip_home_agent`, `dhcp.option.smtp_server`, `dhcp.option.pop3_server`, `dhcp.option.nntp_server`, `dhcp.option.default_www_server`, `dhcp.option.default_finger_server`, `dhcp.option.default_irc_server`, `dhcp.option.streettalk_server`, `dhcp.option.streettalk_da_server`, `dhcp.option.client_system_architecture`, `dhcp.option.private_proxy_autodiscovery`, `dhcpv6.msgtype`, `dhcpv6.xid`, `dns.mb`, `dns.mg`, `dns.mr`, `dns.dname`, `frame.interface_description`, `frame.interface_queue`, `frame.packet_flags`, `frame.packet_flags_direction`, `frame.packet_flags_reception_type`, `frame.packet_flags_fcs_length`, `frame.packet_flags_reserved`, `frame.packet_flags_crc_error`, `frame.packet_flags_packet_too_error`, `frame.packet_flags_packet_too_short_error`, `frame.packet_flags_wrong_inter_frame_gap_error`, `frame.packet_flags_unaligned_frame_error`, `frame.packet_flags_start_frame_delimiter_error`, `frame.packet_flags_preamble_error`, `frame.packet_flags_symbol_error`, `frame.comment`, `frame.packet_id`, `frame.drop_count`, `http.authorization`, `http.x_forwarded_for`, `icmp.mpls.data`, `icmp.resp_in`, `icmp.no_resp`, `icmp.int_ident.address`, `icmpv6.resp_in`, `icmpv6.no_resp`, `icmpv6.resp_to`, `icmpv6.resptime`, `igmp.type`, `igmp.version`, `igmp.maddr`, `ip.fragment.overlap`, `ip.fragment.overlap.conflict`, `ip.fragment.multipletails`, `ip.fragment.toolongfragment`, `ip.fragment.error`, `ip.reassembled_in`, `ah.next_header`, `ah.length`, `ah.reserved`, `ah.spi`, `ah.icv`, `ah.sequence`, `esp.spi`, `esp.sequence`, `ipv6.fragment`, `ipv6.fragment.overlap`, `ipv6.fragment.overlap.conflict`, `ipv6.fragment.multipletails`, `ipv6.fragment.toolongfragment`, `ipv6.fragment.error`, `ipv6.fragment.count`, `ipv6.fragments`, `ipv6.reassembled.in`, `ipv6.reassembled.length`, `ipv6.reassembled.data`, `lldp.chassis.subtype`, `lldp.port.subtype`, `lldp.time_to_live`, `mpls.label`, `mpls.exp`, `mpls.bottom`, `mpls.ttl`, `ospf.version`, `ospf.msg`, `ospf.packet_length`, `ospf.srcrouter`, `ospf.area_id`, `sctp.srcport`, `sctp.dstport`, `sctp.port`, `sctp.verification_tag`, `tls.handshake.modulus_len`, `tls.handshake.exponent_len`, `tls.handshake.modulus`, `tls.handshake.exponent`, `tls.handshake.session_ticket_age_add`, `tls.handshake.session_ticket_nonce_length`, `tls.handshake.session_ticket_nonce`, `tls.handshake.certificate_request_context_length`, `tls.handshake.certificate_request_context`, `tls.sct.sct_extensions`, `tls.early_data.max_early_data_size`, `tls.extension.oid_filters.oid_length`, `tls.extension.oid_filters.values_length`, `tls.handshake.cred.valid_time`, `tls.handshake.cred.pubkey`, `tls.handshake.cred.pubkey_len`, `tls.handshake.cred.signature`, `tls.handshake.cred.signature_len`, `tls.ech.echconfiglist_length`, `tls.ech.echconfig`, `tls.ech.echconfig.version`, `tls.ech.echconfig.length`, `tls.ech.echconfigcontents.maximum_name_length`, `tls.ech.echconfigcontents.public_name_length`, `tls.ech.echconfigcontents.public_name`, `tls.ech.echconfigcontents.extensions_length`, `tls.ech.echconfigcontents.extensions`, `tls.ech.hpke.keyconfig`, `tls.ech.hpke.keyconfig.config_id`, `tls.ech.hpke.keyconfig.kem_id`, `tls.ech.hpke.keyconfig.public_key_length`, `tls.ech.hpke.keyconfig.public_key`, `tls.ech.hpke.keyconfig.cipher_suites`, `tls.ech.hpke.keyconfig.cipher_suites_length`, `tls.ech.retry_configs`, `tls.handshake.extensions_alps.settings`, `tls.ignored_unknown_record`, `tls.record.length.invalid`, `tls.ech_echconfig_invalid_version`, `vlan.len`, `vrrp.typever`, `vrrp.version`, `vrrp.type`, `vrrp.virt_rtr_id`, `vrrp.prio`, `vrrp.addr_count`, `x509ce.CRLNumber`, `x509ce.x400Address_element`, `x509ce.ediPartyName_element`, `x509ce.maximum`
