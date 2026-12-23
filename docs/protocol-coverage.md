# Protocol coverage against tshark

How much of each protocol oxishark dissects, measured against tshark 4.2.2 with `tools/oracle/protocol_coverage.py`. The weekly *Protocol coverage* workflow reruns it, so the history of this file shows the trend.

- **tshark fields**: fields tshark registers for the protocol (`tshark -G fields`).
- **seen**: fields tshark fills on the tracked captures (104 files: `corpus/`, `docs/samples/`, `web/examples/`).
- **cells**: populated cells (either side) that are byte-identical, `-n -T fields` with the same selection on both sides, stage-0 and flows modes added together.

| Protocol | tshark fields | oxishark | % of tshark | seen | oxishark of seen | % of seen | cells |
|---|---:|---:|---:|---:|---:|---:|---:|
| 802.11 Radiotap (`radiotap`) | 629 | 3 | 0.5% | 46 | 3 | 6.5% | 190/190 (100.0%) |
| AH (`ah`) | 6 | 4 | 66.7% | 0 | 0 | – | 0/0 (–) |
| ARP/RARP (`arp`) | 51 | 16 | 31.4% | 14 | 14 | 100.0% | 1672/1672 (100.0%) |
| DCCP (`dccp`) | 77 | 8 | 10.4% | 0 | 0 | – | 0/0 (–) |
| DHCP/BOOTP (`dhcp`) | 575 | 104 | 18.1% | 34 | 32 | 94.1% | 976/1020 (95.7%) |
| DHCPv6 (`dhcpv6`) | 211 | 2 | 0.9% | 0 | 0 | – | 0/0 (–) |
| DNS (`dns`) | 334 | 174 | 52.1% | 177 | 170 | 96.0% | 144822/144824 (100.0%) |
| ESP (`esp`) | 15 | 2 | 13.3% | 0 | 0 | – | 0/0 (–) |
| Ethernet (`eth`) | 30 | 22 | 73.3% | 28 | 22 | 78.6% | 352324/352332 (100.0%) |
| Frame (`frame`) | 149 | 28 | 18.8% | 17 | 10 | 58.8% | 159256/159256 (100.0%) |
| HTTP (`http`) | 98 | 8 | 8.2% | 39 | 8 | 20.5% | 1262/1262 (100.0%) |
| ICMP (`icmp`) | 97 | 64 | 66.0% | 63 | 60 | 95.2% | 3402/3402 (100.0%) |
| ICMPv6 (`icmpv6`) | 450 | 84 | 18.7% | 87 | 80 | 92.0% | 3006/3006 (100.0%) |
| IEEE 802.11 (`wlan`) | 3744 | 7 | 0.2% | 68 | 7 | 10.3% | 308/308 (100.0%) |
| IEEE 802.1AD (`ieee8021ad`) | 5 | 3 | 60.0% | 3 | 3 | 100.0% | 510/510 (100.0%) |
| IGMP (`igmp`) | 44 | 3 | 6.8% | 0 | 0 | – | 0/0 (–) |
| IPv4 (`ip`) | 131 | 32 | 24.4% | 61 | 27 | 44.3% | 439320/439320 (100.0%) |
| IPv6 (`ipv6`) | 238 | 21 | 8.8% | 36 | 21 | 58.3% | 20578/20578 (100.0%) |
| IPv6 Destination (`ipv6.dstopts`) | 3 | 3 | 100.0% | 3 | 3 | 100.0% | 6/6 (100.0%) |
| IPv6 Fragment (`ipv6.fraghdr`) | 6 | 6 | 100.0% | 6 | 6 | 100.0% | 180/180 (100.0%) |
| IPv6 Hop-by-Hop (`ipv6.hopopts`) | 4 | 3 | 75.0% | 3 | 3 | 100.0% | 102/102 (100.0%) |
| IPv6 Routing (`ipv6.routing`) | 38 | 5 | 13.2% | 8 | 5 | 62.5% | 10/10 (100.0%) |
| LLDP (`lldp`) | 414 | 3 | 0.7% | 0 | 0 | – | 0/0 (–) |
| LLMNR (`llmnr`) | 0 | 0 | – | 0 | 0 | – | 0/0 (–) |
| Malformed packet (`_ws.malformed`) | 4 | 0 | 0.0% | 1 | 0 | 0.0% | 0/0 (–) |
| mDNS (`mdns`) | 0 | 0 | – | 0 | 0 | – | 0/0 (–) |
| MPLS (`mpls`) | 15 | 4 | 26.7% | 0 | 0 | – | 0/0 (–) |
| NTP (`ntp`) | 294 | 7 | 2.4% | 19 | 7 | 36.8% | 40/40 (100.0%) |
| Null (`null`) | 2 | 2 | 100.0% | 2 | 2 | 100.0% | 76/76 (100.0%) |
| OSPF (`ospf`) | 325 | 5 | 1.5% | 0 | 0 | – | 0/0 (–) |
| PPP (`ppp`) | 16 | 3 | 18.8% | 3 | 3 | 100.0% | 48/48 (100.0%) |
| SCTP (`sctp`) | 163 | 4 | 2.5% | 0 | 0 | – | 0/0 (–) |
| Short frame (`_ws.short`) | 0 | 0 | – | 0 | 0 | – | 0/0 (–) |
| SLL (`sll`) | 12 | 8 | 66.7% | 10 | 8 | 80.0% | 430/430 (100.0%) |
| SSDP (`ssdp`) | 0 | 0 | – | 0 | 0 | – | 0/0 (–) |
| TCP (`tcp`) | 249 | 55 | 22.1% | 111 | 51 | 45.9% | 317884/317884 (100.0%) |
| TLS (`tls`) | 339 | 97 | 28.6% | 110 | 97 | 88.2% | 6114/6114 (100.0%) |
| UDP (`udp`) | 27 | 10 | 37.0% | 14 | 10 | 71.4% | 64674/64674 (100.0%) |
| VLAN (`vlan`) | 10 | 6 | 60.0% | 7 | 6 | 85.7% | 2122/2122 (100.0%) |
| VRRP (`vrrp`) | 17 | 6 | 35.3% | 0 | 0 | – | 0/0 (–) |
| **Total** | 8822 | 812 | 9.2% | 970 | 658 | 67.8% | 1519312/1519366 (100.0%) |

Protocols with no field seen above do not occur in the tracked captures. Their fields are checked on generated captures by the per-protocol scripts in `make oracle` instead.
Protocols with zero tshark fields reuse another protocol's fields (mDNS and LLMNR use `dns.*`, SSDP uses `http.*`).
Results on captures from outside the repository are in [blind checks](blind-checks.md), speed over time in [speed history](speed-history.md).
Not in the tracked captures: AH, DCCP, DHCPv6, ESP, IGMP, LLDP, MPLS, OSPF, SCTP, VRRP.
Emitted by oxishark but not registered in tshark 4.2.2 (left out of the counts): `dns.opt.agent_domain`, `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.version`, `dns.svcb.svcparam.echconfig`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `tcp.analysis.ambiguous_ack`, `tcp.analysis.partial_ack`.

Measured on 2026-12-23 at commit `2bd3d292`.
