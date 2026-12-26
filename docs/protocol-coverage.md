# Protocol coverage against tshark

How much of each protocol oxishark dissects, measured against tshark 4.2.2 with `tools/oracle/protocol_coverage.py`. The weekly *Protocol coverage* workflow reruns it, so the history of this file shows the trend.

Terms (each column counts something different, so the percentages are not interchangeable):

- **registered**: fields tshark registers for the protocol (`tshark -G fields`).
- **supported**: registered fields oxishark can emit.
- **observed**: registered fields tshark fills on the tracked captures (118 files: `corpus/`, `docs/samples/`, `web/examples/`).
- **supported of observed**: observed fields that oxishark also emits.
- **untested**: supported fields with no populated cell on the tracked captures, so their agreement is not measured here.
- **cells**: populated cells (either side) that are byte-identical, `-n -T fields` with the same selection on both sides, stage-0 and flows modes added together. Written `matched/compared (agreement, differing cells)`. An unqualified `100%` means exactly zero differing cells; a near-perfect result is shown as a bound (`>99.99%`) with the count of differing cells, and `no sample` means nothing was compared.

Measured with TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3); modes `stage-0` (no reassembly, no sequence analysis) and `flows` (sequence analysis on), `-n -T fields`. The revision and date are on the last line.

| Protocol | registered | supported | % supported | observed | supported of observed | % of observed | untested | cells |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 802.11 Radiotap (`radiotap`) | 629 | 3 | 0.5% | 46 | 3 | 6.5% | 0 | 190/190 (100%, 0 differ) |
| AH (`ah`) | 6 | 4 | 66.7% | 0 | 0 | – | 4 | 0/0 (no sample) |
| ARP/RARP (`arp`) | 51 | 16 | 31.4% | 14 | 14 | 100.0% | 2 | 1676/1676 (100%, 0 differ) |
| BER (`ber`) | 92 | 1 | 1.1% | 10 | 1 | 10.0% | 0 | 252/252 (100%, 0 differ) |
| DCCP (`dccp`) | 77 | 8 | 10.4% | 0 | 0 | – | 8 | 0/0 (no sample) |
| DHCP/BOOTP (`dhcp`) | 575 | 104 | 18.1% | 34 | 32 | 94.1% | 74 | 1020/1020 (100%, 0 differ) |
| DHCPv6 (`dhcpv6`) | 211 | 2 | 0.9% | 0 | 0 | – | 2 | 0/0 (no sample) |
| DNS (`dns`) | 334 | 177 | 53.0% | 179 | 173 | 96.6% | 4 | 161318/161318 (100%, 0 differ) |
| ESP (`esp`) | 15 | 2 | 13.3% | 0 | 0 | – | 2 | 0/0 (no sample) |
| Ethernet (`eth`) | 30 | 22 | 73.3% | 28 | 22 | 78.6% | 0 | 399148/399148 (100%, 0 differ) |
| Frame (`frame`) | 149 | 28 | 18.8% | 17 | 10 | 58.8% | 18 | 179738/179738 (100%, 0 differ) |
| HTTP (`http`) | 98 | 8 | 8.2% | 39 | 8 | 20.5% | 0 | 1262/1262 (100%, 0 differ) |
| ICMP (`icmp`) | 97 | 64 | 66.0% | 63 | 60 | 95.2% | 4 | 3538/3538 (100%, 0 differ) |
| ICMPv6 (`icmpv6`) | 450 | 84 | 18.7% | 87 | 80 | 92.0% | 4 | 3006/3006 (100%, 0 differ) |
| IEEE 802.11 (`wlan`) | 3744 | 7 | 0.2% | 68 | 7 | 10.3% | 0 | 308/308 (100%, 0 differ) |
| IEEE 802.1AD (`ieee8021ad`) | 5 | 5 | 100.0% | 3 | 3 | 100.0% | 2 | 510/510 (100%, 0 differ) |
| IGMP (`igmp`) | 44 | 3 | 6.8% | 0 | 0 | – | 3 | 0/0 (no sample) |
| IPv4 (`ip`) | 131 | 33 | 25.2% | 61 | 27 | 44.3% | 11 | 503692/503692 (100%, 0 differ) |
| IPv6 (`ipv6`) | 238 | 32 | 13.4% | 36 | 21 | 58.3% | 11 | 20634/20634 (100%, 0 differ) |
| IPv6 Destination (`ipv6.dstopts`) | 3 | 3 | 100.0% | 3 | 3 | 100.0% | 0 | 6/6 (100%, 0 differ) |
| IPv6 Fragment (`ipv6.fraghdr`) | 6 | 6 | 100.0% | 6 | 6 | 100.0% | 0 | 180/180 (100%, 0 differ) |
| IPv6 Hop-by-Hop (`ipv6.hopopts`) | 4 | 3 | 75.0% | 3 | 3 | 100.0% | 0 | 102/102 (100%, 0 differ) |
| IPv6 Routing (`ipv6.routing`) | 38 | 5 | 13.2% | 8 | 5 | 62.5% | 0 | 10/10 (100%, 0 differ) |
| LLDP (`lldp`) | 414 | 3 | 0.7% | 0 | 0 | – | 3 | 0/0 (no sample) |
| LLMNR (`llmnr`) | 0 | 0 | – | 0 | 0 | – | 0 | 0/0 (no sample) |
| Malformed packet (`_ws.malformed`) | 4 | 0 | 0.0% | 2 | 0 | 0.0% | 0 | 0/0 (no sample) |
| mDNS (`mdns`) | 0 | 0 | – | 0 | 0 | – | 0 | 0/0 (no sample) |
| MPLS (`mpls`) | 15 | 4 | 26.7% | 0 | 0 | – | 4 | 0/0 (no sample) |
| NS_CERT_EXTS (`ns_cert_exts`) | 16 | 16 | 100.0% | 16 | 16 | 100.0% | 0 | 32/32 (100%, 0 differ) |
| NTP (`ntp`) | 294 | 7 | 2.4% | 19 | 7 | 36.8% | 0 | 40/40 (100%, 0 differ) |
| Null (`null`) | 2 | 2 | 100.0% | 2 | 2 | 100.0% | 0 | 76/76 (100%, 0 differ) |
| OCSP (`ocsp`) | 53 | 32 | 60.4% | 32 | 32 | 100.0% | 0 | 382/382 (100%, 0 differ) |
| OSPF (`ospf`) | 325 | 5 | 1.5% | 0 | 0 | – | 5 | 0/0 (no sample) |
| PKCS-1 (`pkcs-1`) | 36 | 22 | 61.1% | 22 | 22 | 100.0% | 0 | 518/518 (100%, 0 differ) |
| PKIX1EXPLICIT (`pkix1explicit`) | 45 | 5 | 11.1% | 6 | 5 | 83.3% | 0 | 16/16 (100%, 0 differ) |
| PKIX1IMPLICIT (`pkix1implicit`) | 15 | 14 | 93.3% | 14 | 14 | 100.0% | 0 | 52/52 (100%, 0 differ) |
| PKIX1IMPLICIT (`pkix1implicit`) | 15 | 14 | 93.3% | 14 | 14 | 100.0% | 0 | 52/52 (100%, 0 differ) |
| PKIXALGS (`pkixalgs`) | 0 | 0 | – | 0 | 0 | – | 0 | 0/0 (no sample) |
| PKIXQUALIFIED (`pkixqualified`) | 21 | 2 | 9.5% | 2 | 2 | 100.0% | 0 | 4/4 (100%, 0 differ) |
| PPP (`ppp`) | 16 | 3 | 18.8% | 3 | 3 | 100.0% | 0 | 48/48 (100%, 0 differ) |
| SCTP (`sctp`) | 163 | 4 | 2.5% | 0 | 0 | – | 4 | 0/0 (no sample) |
| Short frame (`_ws.short`) | 0 | 0 | – | 0 | 0 | – | 0 | 0/0 (no sample) |
| SLL (`sll`) | 12 | 8 | 66.7% | 10 | 8 | 80.0% | 0 | 430/430 (100%, 0 differ) |
| SSDP (`ssdp`) | 0 | 0 | – | 0 | 0 | – | 0 | 0/0 (no sample) |
| TCP (`tcp`) | 249 | 55 | 22.1% | 111 | 51 | 45.9% | 8 | 373974/373974 (100%, 0 differ) |
| TLS (`tls`) | 339 | 236 | 69.6% | 197 | 197 | 100.0% | 38 | 28502/28502 (100%, 0 differ) |
| UDP (`udp`) | 27 | 10 | 37.0% | 14 | 10 | 71.4% | 0 | 71066/71066 (100%, 0 differ) |
| VLAN (`vlan`) | 10 | 6 | 60.0% | 7 | 6 | 85.7% | 0 | 2122/2122 (100%, 0 differ) |
| VRRP (`vrrp`) | 17 | 6 | 35.3% | 0 | 0 | – | 6 | 0/0 (no sample) |
| X509AF (`x509af`) | 71 | 29 | 40.8% | 29 | 29 | 100.0% | 0 | 4610/4610 (100%, 0 differ) |
| X509CE (`x509ce`) | 203 | 81 | 39.9% | 77 | 77 | 100.0% | 4 | 512/512 (100%, 0 differ) |
| X509IF (`x509if`) | 123 | 5 | 4.1% | 5 | 5 | 100.0% | 0 | 1006/1006 (100%, 0 differ) |
| X509SAT (`x509sat`) | 157 | 15 | 9.6% | 15 | 15 | 100.0% | 0 | 534/534 (100%, 0 differ) |
| **Total** | 9669 | 1204 | 12.5% | 1302 | 993 | 76.3% | 221 | 1760566/1760566 (100%, 0 differ) |

Protocols with no field seen above do not occur in the tracked captures. Their fields are checked on generated captures by the per-protocol scripts in `make oracle` instead.
Protocols with zero tshark fields reuse another protocol's fields (mDNS and LLMNR use `dns.*`, SSDP uses `http.*`).
Results on captures from outside the repository are in [blind checks](blind-checks.md), speed over time in [speed history](speed-history.md).
Not in the tracked captures: AH, DCCP, DHCPv6, ESP, IGMP, LLDP, MPLS, OSPF, SCTP, VRRP.
Emitted by oxishark but not registered in tshark 4.2.2 (left out of the counts): `dns.opt.agent_domain`, `dns.opt.zoneversion.labelcount`, `dns.opt.zoneversion.soa`, `dns.opt.zoneversion.type`, `dns.opt.zoneversion.version`, `dns.svcb.svcparam.echconfig`, `icmpv6.nd.ra.flag.s`, `icmpv6.opt.prefix.flag.p`, `pkix1explicit.oid`, `pkixalgs.ECParameters`, `pkixalgs.HashAlgorithm_element`, `pkixalgs.Prime_p`, `pkixalgs.RSASSA_PSS_params_element`, `pkixalgs.a`, `pkixalgs.b`, `pkixalgs.base`, `pkixalgs.cofactor`, `pkixalgs.curve_element`, `pkixalgs.fieldID_element`, `pkixalgs.fieldType`, `pkixalgs.hashAlgorithm_element`, `pkixalgs.maskGenAlgorithm_element`, `pkixalgs.modulus`, `pkixalgs.namedCurve`, `pkixalgs.order`, `pkixalgs.publicExponent`, `pkixalgs.saltLength`, `pkixalgs.seed`, `pkixalgs.specifiedCurve_element`, `pkixalgs.trailerField`, `pkixalgs.version`, `tcp.analysis.ambiguous_ack`, `tcp.analysis.partial_ack`, `tls.handshake.extension`, `tls.handshake.extensions.psk.binder`, `tls.handshake.extensions.psk.binder.binder`, `tls.handshake.extensions.psk.binder.binder_length`, `tls.handshake.extensions_ech_outer_extensions`, `tls.handshake.extensions_ech_outer_extensions_length`, `tls.handshake.legacy_version`, `tls.handshake.trusted_ca.key`, `tls.handshake.trusted_ca.key_dname`, `tls.handshake.trusted_ca.key_dname_len`, `tls.handshake.trusted_ca.key_hash`, `tls.handshake.trusted_ca.key_type`, `tls.handshake.trusted_ca.keys`, `tls.handshake.trusted_ca.keys_length`, `tls.stream`, `x509af.subjectPublicKey.dsa`, `x509af.subjectPublicKey.rsa`, `x509ce.IPAddress.ipv4_mask`, `x509ce.IPAddress.ipv6_mask`, `x509ce.IPAddress.unknown`.

Measured on 2026-12-26 at commit `78fa33d`.
Previous measurement: 2026-12-24 at commit `de9bb0c6`.
