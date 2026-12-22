# Protocol coverage against tshark

How much of each protocol oxishark dissects, measured against tshark 4.2.2 with `tools/oracle/protocol_coverage.py`. The weekly *Protocol coverage* workflow reruns it, so the history of this file shows the trend.

- **tshark fields**: fields tshark registers for the protocol (`tshark -G fields`).
- **seen**: fields tshark fills on the tracked captures (39 files: `corpus/`, `docs/samples/`, `web/examples/`).
- **cells**: populated cells (either side) that are byte-identical, `-n -T fields` with the same selection on both sides, stage-0 and flows modes added together.

| Protocol | tshark fields | oxishark | % of tshark | seen | oxishark of seen | % of seen | cells |
|---|---:|---:|---:|---:|---:|---:|---:|
| 802.11 Radiotap (`radiotap`) | 629 | 3 | 0.5% | 46 | 3 | 6.5% | 190/190 (100.0%) |
| AH (`ah`) | 6 | 4 | 66.7% | 0 | 0 | – | 0/0 (–) |
| ARP/RARP (`arp`) | 51 | 4 | 7.8% | 11 | 4 | 36.4% | 34/34 (100.0%) |
| DCCP (`dccp`) | 77 | 8 | 10.4% | 0 | 0 | – | 0/0 (–) |
| DHCP/BOOTP (`dhcp`) | 575 | 9 | 1.6% | 0 | 0 | – | 0/0 (–) |
| DHCPv6 (`dhcpv6`) | 211 | 2 | 0.9% | 0 | 0 | – | 0/0 (–) |
| DNS (`dns`) | 334 | 14 | 4.2% | 45 | 14 | 31.1% | 3886/3886 (100.0%) |
| ESP (`esp`) | 15 | 2 | 13.3% | 0 | 0 | – | 0/0 (–) |
| Ethernet (`eth`) | 30 | 7 | 23.3% | 22 | 7 | 31.8% | 27802/27804 (100.0%) |
| Frame (`frame`) | 149 | 28 | 18.8% | 17 | 10 | 58.8% | 33760/33760 (100.0%) |
| HTTP (`http`) | 98 | 6 | 6.1% | 34 | 6 | 17.6% | 816/816 (100.0%) |
| ICMP (`icmp`) | 97 | 2 | 2.1% | 12 | 2 | 16.7% | 508/508 (100.0%) |
| ICMPv6 (`icmpv6`) | 450 | 2 | 0.4% | 14 | 2 | 14.3% | 562/562 (100.0%) |
| IEEE 802.11 (`wlan`) | 3744 | 7 | 0.2% | 68 | 7 | 10.3% | 308/308 (100.0%) |
| IGMP (`igmp`) | 44 | 3 | 6.8% | 0 | 0 | – | 0/0 (–) |
| IPv4 (`ip`) | 131 | 18 | 13.7% | 60 | 18 | 30.0% | 50416/50416 (100.0%) |
| IPv6 (`ipv6`) | 238 | 10 | 4.2% | 17 | 10 | 58.8% | 9938/9938 (100.0%) |
| LLDP (`lldp`) | 414 | 3 | 0.7% | 0 | 0 | – | 0/0 (–) |
| LLMNR (`llmnr`) | 0 | 0 | – | 0 | 0 | – | 0/0 (–) |
| mDNS (`mdns`) | 0 | 0 | – | 0 | 0 | – | 0/0 (–) |
| MPLS (`mpls`) | 15 | 4 | 26.7% | 0 | 0 | – | 0/0 (–) |
| NTP (`ntp`) | 294 | 7 | 2.4% | 19 | 7 | 36.8% | 40/40 (100.0%) |
| Null (`null`) | 2 | 2 | 100.0% | 2 | 2 | 100.0% | 76/76 (100.0%) |
| OSPF (`ospf`) | 325 | 5 | 1.5% | 0 | 0 | – | 0/0 (–) |
| PPP (`ppp`) | 16 | 3 | 18.8% | 3 | 3 | 100.0% | 48/48 (100.0%) |
| SCTP (`sctp`) | 163 | 4 | 2.5% | 0 | 0 | – | 0/0 (–) |
| SLL (`sll`) | 12 | 8 | 66.7% | 10 | 8 | 80.0% | 430/430 (100.0%) |
| SSDP (`ssdp`) | 0 | 0 | – | 0 | 0 | – | 0/0 (–) |
| TCP (`tcp`) | 249 | 55 | 22.1% | 107 | 49 | 45.8% | 36384/36384 (100.0%) |
| UDP (`udp`) | 27 | 5 | 18.5% | 13 | 5 | 38.5% | 3994/3994 (100.0%) |
| VRRP (`vrrp`) | 17 | 6 | 35.3% | 0 | 0 | – | 0/0 (–) |
| **Total** | 8413 | 231 | 2.7% | 500 | 157 | 31.4% | 169192/169194 (100.0%) |

Protocols with no field seen above do not occur in the tracked captures. Their fields are checked on generated captures by the per-protocol scripts in `make oracle` instead.
Protocols with zero tshark fields reuse another protocol's fields (mDNS and LLMNR use `dns.*`, SSDP uses `http.*`).
Results on captures from outside the repository are in [blind checks](blind-checks.md), speed over time in [speed history](speed-history.md).
Not in the tracked captures: AH, DCCP, DHCP/BOOTP, DHCPv6, ESP, IGMP, LLDP, MPLS, OSPF, SCTP, VRRP.
Emitted by oxishark but not registered in tshark 4.2.2 (left out of the counts): `tcp.analysis.ambiguous_ack`, `tcp.analysis.partial_ack`.

Measured on 2026-12-22 at commit `9cab553`.
