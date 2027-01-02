#!/usr/bin/env python3
"""Display-filter check (`-Y`, issue #35): the set of frame numbers that pass the filter must be the
same for `tshark -r - -Y expr -T fields -e frame.number` and `oxishark -r file -Y expr ...`.

The files of a corpus directory are merged with `mergecap -a` into one pcapng (one tshark run per
expression instead of one per file and expression); both tools read the same file. Checks:

  fixed        ~230 expressions on supported fields (plus some invalid ones: both must refuse)
  fuzz         seeded random expressions against tshark: the reference evaluator vs the real thing
  computed     (part of fixed) slices, functions, masks, negated sets and literals of #1397
  unsupported  Wireshark syntax we do not implement yet must exit with code 2 ("not supported yet")
  all          everything above with threshold 100 (what `make oracle` runs)

Metric: share of agreeing cases (expression x corpus unit). The fixed threshold is 100.

Differences caused by dissection (not by the filter language) are not hidden: they are recorded
below with an issue number, left out of the count explicitly and printed in the report.
"""

import concurrent.futures
import functools
import glob
import ipaddress
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
import openvpn_evidence
from fields import TSHARK_OPTS_FLOWS, TSHARK_OPTS_STAGE0
from tshark_table import our_env

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OURS = f"{ROOT}/target/release/oxishark"
WORKERS = os.cpu_count() or 4
# All checks run and the verdict comes at the end, so CI shows the differences of every corpus.
FAILURES = []

# Field types (as in crates/oxishark-filter/src/registry.rs): u = integer, h = integer printed in
# hex, s = string, v4/v6/mac = addresses, t = time.
TYPES = {
    "frame.number": "u",
    "frame.len": "u",
    "frame.cap_len": "u",
    "frame.time_epoch": "t",
    "eth.dst": "mac",
    "eth.src": "mac",
    "eth.type": "h",
    "arp.opcode": "u",
    "arp.src.hw_mac": "mac",
    "arp.src.proto_ipv4": "v4",
    "arp.dst.proto_ipv4": "v4",
    "ip.version": "u",
    "ip.hdr_len": "u",
    "ip.len": "u",
    "ip.id": "h",
    "ip.flags": "h",
    "ip.frag_offset": "u",
    "ip.ttl": "u",
    "ip.proto": "u",
    "ip.checksum": "h",
    "ip.src": "v4",
    "ip.dst": "v4",
    "ipv6.version": "u",
    "ipv6.plen": "u",
    "ipv6.nxt": "u",
    "ipv6.hlim": "u",
    "ipv6.src": "v6",
    "ipv6.dst": "v6",
    "icmp.type": "u",
    "icmp.code": "u",
    "icmpv6.type": "u",
    "icmpv6.code": "u",
    "tcp.srcport": "u",
    "tcp.dstport": "u",
    "tcp.stream": "u",
    "tcp.seq": "u",
    "tcp.ack": "u",
    "tcp.nxtseq": "u",
    "tcp.analysis.acks_frame": "u",
    "tcp.analysis.duplicate_ack_num": "u",
    "tcp.analysis.bytes_in_flight": "u",
    "tcp.seq_raw": "u",
    "tcp.ack_raw": "u",
    "tcp.hdr_len": "u",
    "tcp.flags": "h",
    "tcp.window_size_value": "u",
    "tcp.window_size": "u",
    "tcp.checksum": "h",
    "tcp.checksum.status": "u",
    "tcp.flags.str": "s",
    "tcp.flags.ace": "u",
    "tcp.urgent_pointer": "u",
    "tcp.len": "u",
    "tcp.options.mss_val": "u",
    "tcp.options.wscale.shift": "u",
    "tcp.options.timestamp.tsval": "u",
    "udp.srcport": "u",
    "udp.dstport": "u",
    "udp.length": "u",
    "udp.checksum": "h",
    "dns.id": "h",
    "dns.flags": "h",
    "dns.count.queries": "u",
    "dns.count.answers": "u",
    "dns.qry.name": "s",
    "dns.qry.type": "u",
    "dns.a": "v4",
    "http.request.method": "s",
    "http.request.uri": "s",
    "http.request.uri.path": "s",
    "http.request.uri.path.segment": "s",
    "http.request.uri.query": "s",
    "http.request.uri.query.parameter": "s",
    "http.request.full_uri": "s",
    "http.request.version": "s",
    "http.response.code": "u",
    "http.host": "s",
    "http.content_length": "u",
    "http.user_agent": "s",
    "http.content_type": "s",
    "http.server": "s",
    "http.referer": "s",
    "http.cookie": "s",
    "http.set_cookie": "s",
    "http.location": "s",
    "http.content_encoding": "s",
    "http.date": "s",
    "http.authorization": "s",
    "http.x_forwarded_for": "s",
    "http.accept": "s",
    "http.accept_encoding": "s",
    "http.accept_language": "s",
    "http.connection": "s",
    "http.transfer_encoding": "s",
    "http.cache_control": "s",
    "http.last_modified": "s",
    "http.upgrade": "s",
    "http.range": "s",
    "http.content_range": "s",
    "http.proxy_authenticate": "s",
    "http.proxy_authorization": "s",
    "http.www_authenticate": "s",
    "http.sec_websocket_accept": "s",
    "http.sec_websocket_extensions": "s",
    "http.sec_websocket_key": "s",
    "http.sec_websocket_protocol": "s",
    "http.sec_websocket_version": "s",
}
BOOLS = [
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.fin",
    "tcp.flags.reset",
    "tcp.flags.push",
    "tcp.flags.res",
    "tcp.flags.ae",
    "ip.flags.df",
    "ip.flags.mf",
    "dns.flags.response",
    "dns.flags.recdesired",
    "http.request",
    "http.response",
]
DERIVED_UINT = ["dns.flags.opcode", "dns.flags.rcode"]
MULTI = {"ip.addr": "v4", "tcp.port": "u", "udp.port": "u", "eth.addr": "mac", "ipv6.addr": "v6"}
PROTOS = ["frame", "eth", "arp", "ip", "ipv6", "icmp", "icmpv6", "tcp", "udp", "dns", "http"]
PROTOS += ["mdns", "llmnr", "ssdp"]
# Files of `generated` run one by one: tshark remembers stream state (HTTP/DNS guessing) between
# frames, and merging seed1+seed2 would carry it from file to file. We need independent dissection.
GENERATED_UNITS = [
    "dns_seed1",
    "http_seed1",
    "nested_seed1",
    "random_seed1",
    "rawip_101_seed1",
]

# Differences caused by field dissection in oxishark-core, not by the filter language.
# (unit, frame number) -> issue. An expression whose differing frames are ALL such frames counts as
# "known": it does not fail the threshold but is printed with its issue number. Anything else fails.
# Empty: no difference is left.
KNOWN_GAPS = {}

FIXED = [
    # protocols
    "frame",
    "eth",
    "arp",
    "ip",
    "ipv6",
    "icmp",
    "icmpv6",
    "tcp",
    "udp",
    "dns",
    "http",
    "not ip",
    "ip and not tcp",
    "tcp or udp",
    "!(tcp || udp || icmp)",
    "ip xor tcp",
    "(ip) && (udp)",
    "",
    " ",
    # integers, all operators and spellings
    "ip.ttl == 64",
    "ip.ttl eq 64",
    "ip.ttl != 64 && ip.ttl",
    "ip.ttl > 60",
    "ip.ttl gt 60",
    "ip.ttl >= 64",
    "ip.ttl < 64",
    "ip.ttl lt 64",
    "ip.ttl <= 64",
    "ip.ttl le 64 and ip",
    "ip.ttl == 0x40",
    "ip.ttl == 0100",
    "ip.ttl in {64, 128}",
    "ip.ttl in {60..70}",
    "ip.ttl in {1, 60..70, 255}",
    "ip.ttl",
    "not ip.ttl",
    "ip.proto == 6",
    "ip.proto in {6, 17}",
    "ip.version == 4",
    "ip.version == 6",
    "ip.hdr_len == 20",
    "ip.len > 100",
    "ip.id > 0x1000",
    "ip.flags == 0x2",
    "ip.flags == 0",
    "ip.frag_offset > 0",
    "ip.checksum == 0x0000",
    "ip.ttl == 'a'",
    "ip.ttl == 'd'",
    "ip.ttl == 0b1000000",
    "ip.ttl in {0B1..0b1000000}",
    "tcp.flags & 0b10",
    "tcp.flags.syn == 0b1",
    "tcp.flags.syn == 0b0",
    "frame.number == 3",
    "frame.number >= 10 and frame.number <= 20",
    "frame.number in {1, 5, 9}",
    "frame.len > 1000",
    "frame.len == frame.cap_len",
    "frame.len != frame.cap_len && frame.len",
    "frame.cap_len < 60",
    "frame.time_epoch > 1",
    "frame.time_epoch >= 1000000000.5",
    'frame.time > "2020-01-01"',
    'frame.time in {2010-01-01 .. "2023-11-14 22:13:20 UTC"}',
    "radiotap.version == 0 and radiotap.length == 8",
    "radiotap.flags == 0x10",
    "wlan.fc.type == 2 and wlan.fc.subtype == 8",
    "wlan.ra == wlan.da",
    "wlan.sa == wlan.ta",
    "wlan.bssid == 02:bb:cc:dd:ee:ff",
    "null.family == 2",
    "null.type == 0x0800",
    "ppp.address == 0xff and ppp.control == 3",
    "ppp.protocol == 0x0021",
    "sll.pkttype == 4",
    "sll.hatype == 1 and sll.halen == 6",
    "sll.src.eth == 10:20:30:40:50:60",
    "sll.src.ipv4 == 16.32.48.64",
    "sll.ifindex == 61",
    "sll.etype == 0x0800",
    "sll.ltype == 4",
    "eth.type == 0x0800",
    "eth.type == 0x86dd",
    "eth.type == 2054",
    "eth.type != 0x0800 && eth.type",
    "arp.opcode == 1",
    "arp.opcode == 2",
    "arp.opcode",
    "ipv6.nxt == 6",
    "ipv6.nxt == 58",
    "ipv6.hlim > 32",
    "ipv6.plen == 0",
    "ipv6.version == 6",
    "icmp.type == 8",
    "icmp.type == 3 and icmp.code == 1",
    "icmp.type in {0, 3, 8, 11}",
    "icmp.code",
    "icmpv6.type == 128",
    "icmpv6.type in {1, 2, 3, 4}",
    "icmpv6.code == 0",
    # tcp
    "tcp.srcport == 80",
    "tcp.dstport == 80",
    "tcp.port == 80",
    "tcp.port != 80 && tcp",
    "tcp.port in {80, 443, 8080}",
    "tcp.srcport > 1024",
    "tcp.srcport == tcp.dstport",
    "tcp.srcport > tcp.dstport",
    "tcp.flags.str",
    'tcp.flags.str contains "-"',
    'tcp.flags.str contains "A"',
    'tcp.flags.str == "\u00b7\u00b7\u00b7\u00b7\u00b7\u00b7\u00b7A\u00b7\u00b7\u00b7\u00b7"',
    "tcp.flags.res",
    "tcp.flags.ae",
    "tcp.flags.ae == 1",
    "tcp.flags.ace",
    "tcp.flags.ace == 0",
    "tcp.flags.ace > 3",
    "tcp.checksum.status",
    "tcp.checksum.status == 2",
    "tcp.flags == 0x002",
    "tcp.flags == 0x012",
    "tcp.flags == 0x010",
    "tcp.flags & 0x02",
    "tcp.flags & 0x04",
    "tcp.flags & 0x12",
    "tcp.flags.syn == 1",
    "ipv6.hopopts",
    "ipv6.routing",
    "ipv6.fraghdr",
    "ipv6.dstopts",
    "ipv6 and not ipv6.fraghdr",
    "icmpv6.mld.qqi",
    "icmpv6.mld.qqi == 125",
    "icmpv6.mld.flag.s == 1",
    "icmpv6.mld.multicast_address == ff02::1:ff00:1",
    "icmpv6.mld.source_address == 2001:db8::1",
    "icmpv6.mldr.mar.record_type in {2, 4}",
    "icmpv6.mldr.nb_mcast_records > 1",
    "icmpv6.nd.ra.flag.m",
    "icmpv6.nd.ra.flag.m == 1",
    "icmpv6.nd.ra.router_lifetime == 1800",
    "icmpv6.nd.ra.flag.prf == 2",
    "icmpv6.nd.ns.target_address == 2001:db8::1",
    "icmpv6.nd.na.flag.r == 1",
    "icmpv6.opt.type in {1, 5}",
    "icmpv6.opt.prefix == 2001:db8:0:1::",
    "icmpv6.opt.prefix.flag.a == 1",
    "icmpv6.opt.mtu == 1500",
    'icmpv6.opt.captive_portal contains "portal"',
    "tcp.flags.syn in {1}",
    "tcp.flags.syn in {0}",
    "tcp.flags.syn in {0..1}",
    "tcp.flags.syn == 2",
    "tcp.flags.syn == TRUE",
    "tcp.flags.syn == 0x10",
    "tcp.flags.syn == 'a'",
    "tcp.flags.syn != 2",
    "tcp.flags.syn > 0",
    "any tcp.flags.syn == 1",
    "all tcp.flags.syn == 1",
    "any ip.addr != 10.0.0.1",
    "all ip.addr != 10.0.0.1",
    "all ip.addr == 10.0.0.1",
    "any ip.addr !== 10.0.0.1",
    "all ip.addr > 10.0.0.1",
    "all ip.addr >= 10.0.0.1",
    "any ip.addr < 10.0.0.1",
    "all tcp.port > 1024",
    "all tcp.port < 1024",
    "tcp.flags.syn == 0 and tcp",
    "tcp.flags.ack == 1 and tcp.flags.syn == 1",
    "tcp.flags.fin",
    "tcp.flags.reset == 1",
    "tcp.flags.push == 1",
    "tcp.flags.ack",
    "tcp.stream == 0",
    "tcp.stream == 3 and tcp.len > 0",
    "tcp.stream in {1, 5, 9}",
    "tcp.stream > tcp.srcport",
    "tcp.seq == 1",
    "tcp.seq > 1000",
    "tcp.ack == 1 and tcp.flags.ack == 1",
    "tcp.nxtseq > 1",
    "tcp.nxtseq == tcp.seq",
    "tcp.analysis.flags",
    "tcp.analysis.ack_rtt == 0.000012000",
    "tcp.analysis.initial_rtt == 0.000022000",
    "tcp.analysis.rto == 0.010000000",
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.out_of_order",
    "tcp.analysis.lost_segment",
    "tcp.analysis.ack_lost_segment",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.duplicate_ack_num >= 3",
    "tcp.analysis.window_update",
    "tcp.analysis.window_full",
    "tcp.analysis.zero_window",
    "tcp.analysis.zero_window_probe",
    "tcp.analysis.keep_alive",
    "tcp.analysis.keep_alive_ack",
    "tcp.analysis.reused_ports",
    "tcp.analysis.acks_frame",
    "tcp.analysis.bytes_in_flight > 1000",
    "tcp.analysis.flags and not tcp.analysis.retransmission",
    "tcp.seq_raw == 0",
    "tcp.seq_raw > 1000000000",
    "tcp.ack_raw > 0",
    "tcp.hdr_len == 20",
    "tcp.hdr_len > 20",
    "tcp.window_size_value > 1000",
    "tcp.window_size > 65535",
    "tcp.window_size == tcp.window_size_value",
    "tcp.window_size in {0..1000, 501000..70000000}",
    "tcp.time_relative == 0",
    "tcp.time_relative > 0.001 and tcp.time_delta < 0.0001",
    "tcp.time_delta >= 0.010000000",
    "tcp.time_delta < 0",
    "tcp.time_delta != tcp.time_relative",
    "tcp.checksum",
    "tcp.urgent_pointer == 0",
    "tcp.len == 0",
    "tcp.len > 100",
    "tcp.options.mss_val == 1460",
    "tcp.options.mss_val",
    "tcp.options.wscale.shift",
    "tcp.options.timestamp.tsval > 0",
    # DHCPv6
    "dhcpv6",
    "not dhcpv6",
    "dhcpv6.msgtype == 1",
    "dhcpv6.xid == 0xabcdef",
    "dhcpv6 && !dhcpv6.xid",
    # DHCPv4
    "dhcp",
    "not dhcp",
    "dhcp.type == 1",
    "dhcp.hw.type == 0x01",
    "dhcp.hw.len == 6",
    "dhcp.hops == 1",
    "dhcp.id == 0x01223344",
    "dhcp.ip.client == 10.0.0.1",
    "dhcp.ip.your == 10.0.0.2",
    "dhcp.ip.server == 10.0.0.3",
    "dhcp.ip.relay == 10.0.0.4",
    # LLDP
    "lldp",
    "not lldp",
    "lldp.chassis.subtype == 4",
    "lldp.port.subtype == 5",
    "lldp.time_to_live == 120",
    "lldp.port.subtype == 7 && lldp.time_to_live == 0",
    # MPLS stack
    "mpls",
    "not mpls",
    "mpls.label == 12345",
    "mpls.exp == 6",
    "mpls.bottom == 1",
    "mpls.ttl == 64",
    "mpls.label == 1048575 && mpls.ttl == 3",
    # DCCP common header
    "dccp",
    "not dccp",
    "dccp.port == 9876",
    "dccp.srcport == 4567",
    "dccp.dstport == 4567",
    "dccp.data_offset == 3",
    "dccp.ccval == 10",
    "dccp.cscov == 11",
    "dccp.checksum == 0x0123",
    "dccp.type == 2",
    "ipv6 && dccp.type == 15",
    # OSPF common header
    "ospf",
    "not ospf",
    "ospf.version == 2",
    "ipv6 && ospf.version == 3",
    "ospf.msg == 5",
    "ospf.packet_length == 44",
    "ospf.srcrouter == 192.0.2.1",
    "ospf.area_id == 10.0.0.1",
    "ospf.area_id == 0.0.0.0",
    # SCTP common header
    "sctp",
    "sctp.srcport == 4567",
    "sctp.dstport == 9876",
    "sctp.port == 4567",
    "sctp.verification_tag == 0x12345678",
    # udp / dns
    "udp.srcport == 53",
    "ntp",
    "ntp.flags == 0x23",
    "ntp.flags.mode == 7 && !ntp.flags.li",
    "ntp.flags.vn == 4",
    "udp.dstport == 53",
    "udp.port == 53",
    "udp.port in {53, 5353, 5355}",
    "udp.length > 50",
    "udp.length == 8",
    "udp.checksum == 0x0000",
    "dns.id == 0x1234",
    "dns.flags == 0x8180",
    "dns.flags & 0x8000",
    "dns.flags.response == 1",
    "dns.flags.response == 0 and dns",
    "dns.flags.recdesired == 1",
    "dns.flags.opcode == 0",
    "dns.flags.rcode == 3",
    "dns.flags.rcode != 0 and dns",
    "dns.count.queries == 1",
    "dns.count.answers > 0",
    "dns.qry.name",
    'dns.qry.name contains "example"',
    'dns.qry.name contains "com"',
    'dns.qry.name matches "^[a-z]+\\\\.com$"',
    'dns.qry.name matches "EXAMPLE"',
    'dns.qry.name == "example.com"',
    "dns.qry.type == 1",
    "dns.qry.type in {1, 28, 15}",
    "dns.a",
    "dns.a == 1.2.3.4",
    "dns.a == 10.0.0.0/8",
    # http
    'http.request.method == "GET"',
    "http.request.method == GET",
    'http.request.method in {"GET", "POST"}',
    'http.request.method contains "ET"',
    'http.request.method matches "^p"',
    'http.request.method matches "(?-i)^p"',
    'http.request.method matches "(?-i)zz|get"',
    'http.request.method matches "(?-i)zz|GET"',
    'http.request.method matches "^(?-i)zz|get$"',
    'http.request.method matches "(?:(?-i)zz|G)eT"',
    'http.request.method matches "(?-i)zz|(?:(?i)get)|post"',
    'http.request.method matches "zz|(?-i)get|(?i)post"',
    'http.request.uri == "/"',
    "http.request.uri",
    'http.request.uri contains "a"',
    "http.request.full_uri",
    'http.request.full_uri contains "http://"',
    'http.request.uri matches "\\\\d"',
    'http.request.version == "HTTP/1.1"',
    'http.request.version contains "1.0"',
    "http.response.code == 200",
    "http.response.code >= 400",
    "http.response.code in {200..299}",
    "http.host",
    'http.host contains "example"',
    'http.host == "example.com"',
    "http.content_length > 10",
    "http.content_length == 0",
    "http.user_agent",
    'http.user_agent matches "^python|curl"',
    'http.user_agent contains "/" and not http.referer',
    'http.content_type == "text/html"',
    'http.content_type contains "html"',
    'http.content_type matches "^TEXT/.*;"',
    'http.server contains "Python"',
    'http.server != "x"',
    "http.referer",
    'http.referer contains "://"',
    "http.cookie or http.set_cookie",
    'http.cookie contains "="',
    'http.set_cookie == "a=b"',
    'http.location matches "^(http:/)?/"',
    "http.request",
    "http.response",
    "http.request or http.response",
    "http and not http.request",
    "http.request == 1",
    "http.request == true",
    "http.request == 0",
    "http.response != 1",
    "http.request == http.response",
    "http.request and http.host",
    'http.request contains "1"',
    "http and not tcp.port == 80",
    "tls",
    "x509ce",
    "x509af",
    "x509if",
    "pkix1explicit",
    "pkix1implicit",
    "pkcs-1",
    "x509sat || tls.handshake.type == 11",
    "not x509sat",
    "tls.handshake.type == 1",
    "tls.handshake.type == 2",
    "tls.handshake.type in {11 12 14}",
    'tls.handshake.extensions_server_name == "example.com"',
    'tls.handshake.extensions_server_name contains "example"',
    "tls.handshake.extensions_server_name",
    'tls.handshake.extensions_alpn_str == "h2"',
    "tls.handshake.extensions.supported_version == 0x0304",
    "tls.handshake.ciphersuite == 0x1302",
    "tls.record.content_type == 23",
    "tls.record.opaque_type == 23",
    "tls.record.version == 0x0303 && tls.record.length > 100",
    "tls and tcp.port == 443",
    "tls.handshake",
    "tls.record && !tls.handshake",
    "tls.handshake.extension.type in {27 28 65037}",
    "tls.handshake.extensions_status_request_type == 1",
    "tls.handshake.ocsp_response_len > 100",
    "tls.handshake.fragment.count >= 2",
    "tls.handshake.max_fragment_length == 1",
    'tls.handshake.extensions_npn == "foo"',
    'tls.handshake.extensions_srp_username contains "user"',
    "tls.ech.config_id == 42 || tls.ech.hpke.keyconfig.cipher_suite.aead_id == 3",
    "tls.compress_certificate.algorithm == 2",
    "tls.record_size_limit > 1024",
    "tls.sct.sct_version == 0",
    "tls.handshake.identity_len == 2",
    "tls.heartbeat_message.type == 2",
    "tls.heartbeat_message.payload_length.invalid",
    "tls.malformed.vector_length || tls.malformed.trailing_data",
    "tls.resumed",
    "tls.ignored_unknown_record",
    "tls.record.length.invalid",
    # certificates
    'x509ce.dNSName == "a.example"',
    'x509ce.dNSName contains "example" && x509ce.GeneralName == 7',
    'x509sat.uTF8String == "Dir Name" or x509sat.printableString matches "^U"',
    "x509ce.cA == 1",
    "x509ce.cA == 0",
    "x509af.critical && x509ce.KeyUsage.keyCertSign == 1",
    "x509ce.pathLenConstraint >= 3",
    "x509af.version != 2",
    "x509af.extensions > 1",
    "x509af.notBefore == 1",
    'x509af.utcTime contains "1950"',
    "x509ce.IPAddress.ipv4 == 1.2.3.0/24",
    "x509ce.IPAddress.ipv6 == ::1",
    "x509af.signedCertificate_element && !x509ce.GeneralNames",
    "ocsp.responseStatus == 3 || ocsp.certStatus in {1 2}",
    "ocsp.revocationReason",
    "ns_cert_exts.Comment",
    # addresses
    "ip.src == 10.0.0.1",
    "ip.src == 10.0.0.0/8",
    "ip.src == 192.168.0.0/16",
    "ip.src in {10.0.0.0/8, 172.16.0.0/12}",
    "ip.dst == 127.0.0.1",
    "ip.addr == 10.0.0.1",
    "ip.addr == 10.0.0.0/8",
    "ip.addr != 10.0.0.1 && ip",
    "ip.src == ip.dst",
    "ip.src != ip.dst && ip.src",
    "ip.src > 10.0.0.1",
    "ip.dst < 128.0.0.0",
    "ip.src == 0.0.0.0/0 and not arp",
    "ipv6.src == ::1",
    "ipv6.addr == ::1",
    "ipv6.dst == fe80::/10",
    "ipv6.src in {::1, fe80::/10}",
    "ipv6.src == ipv6.dst",
    "ipv6.addr == 2001:db8::/32",
    "eth.src == 00:00:00:00:00:00",
    "eth.dst == ff:ff:ff:ff:ff:ff",
    "eth.addr == 00:00:00:00:00:00",
    "eth.src == eth.dst",
    "eth.dst contains ff:ff",
    "eth.src contains 00:00",
    "arp.src.hw_mac == 00:11:22:33:44:55",
    "arp.src.proto_ipv4 == 10.0.0.1",
    "arp.dst.proto_ipv4 == 10.0.0.0/24",
    # combinations and precedence
    "ip.ttl == 64 and tcp or udp",
    "ip.ttl == 64 and (tcp or udp)",
    "not tcp and not udp",
    "!ip.ttl == 64 || ip.ttl == 64",
    "tcp.port == 80 && ip.src == 10.0.0.0/8 || dns",
    "not (ip.ttl > 10 and ip.ttl < 100)",
    "((tcp))",
    "ip.flags.df == 1 and ip.flags.mf == 0",
    "ip.flags.df",
    "ip.flags.mf == 1",
    "ip && !tcp && !udp && !icmp",
    "ip.ttl == 64 xor tcp",
    "ip.ttl == 64 ^^ tcp",
    "tcp && udp",
]


def legend_chip_filters() -> list[str]:
    """Filters of the web page's row-color legend chips (web/legend.mjs, issue #231).

    They compare two fields (`frame.cap_len < frame.len`) and combine `!`, `&&`, `||` and
    parentheses, so tshark must select the same frames as oxishark.
    """
    script = (
        'import("./web/legend.mjs").then((m) => '
        "console.log(JSON.stringify(m.CHIPS.map((c) => c.filter))))"
    )
    out = subprocess.run(
        ["node", "-e", script], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    return json.loads(out)


FIXED += legend_chip_filters()

# What a filter computes, and forms that releases read differently (#1397). Run on the synthetic
# and the generated HTTP and DNS files; a release that refuses one must be refused by us too.
COMPUTED = [
    # slices
    "eth.src[0:3] == 00:00:00",
    "eth.src[0:3]",
    "eth.addr[-1] == 01",
    "eth.dst[0] == ff:",
    "eth.dst[3:] == eth.src[3:]",
    "eth.dst[1-2,5] == 00:00:02",
    "eth.src[4:3]",
    "eth.src[:2] > 00:00",
    "ip.src[0] == 10",
    "ip.src[0] == 0a",
    "ip.src[0:2] == 0a00",
    "ip.addr[3] == 1",
    "ip.src[0:3] == ip.dst[0:3]",
    "ipv6.src[0:2] == fe80",
    'http.host[0:3] == "www"',
    'http.host[-3:] == "com"',
    "http.host[1:]",
    "not http.host[4]",
    'http.host[0:2] > "b"',
    'http.host[0] == "e"',
    "http.host[0] == 65",
    'dns.qry.name[0:3] == "www"',
    'dns.qry.name[0:3] matches "^w+$"',
    'dns.qry.name[4:] contains "m"',
    'http.host[1:2,50:9] == "ww"',
    # functions
    "len(dns.qry.name) > 11",
    "len(http.host) == 0",
    "len(http.host)",
    "len(ip.src) == 4 and len(eth.src) == 6",
    "len(http.request.uri[1:]) > 3",
    "len(http.host) == len(http.request.uri)",
    "count(ip.addr) > 2",
    "count(dns.a) == 0",
    "count(dns.a) in {1}",
    "count(tcp.port) == count(ip.addr)",
    'lower(dns.qry.name) contains "example"',
    "lower(http.host) != http.host",
    'upper(http.request.method) == "GET"',
    'upper(lower(http.host)) == "A"',
    # masks
    "eth.dst[0] & 1",
    "ip.src & 255.255.255.0 == 10.0.0.0",
    "ip.addr & 0.0.0.1",
    "tcp.flags & 0x12 & 0x02 == 2",
    "tcp.flags & tcp.flags",
    "ip.src & ip.dst == ip.dst",
    # arithmetic
    "ip.ttl + 1 == 65",
    "ip.ttl * 2 > 128",
    "ip.ttl % 2 == 0",
    "{ip.ttl} == 64",
    "ip.ttl - 64",
    "ip.ttl == 60 + {2 * 2}",
    "tcp.dstport - tcp.srcport < 0",
    "tcp.dstport - tcp.srcport == -1000",
    "tcp.port + tcp.port > 60000",
    "all tcp.port * 2 > 200",
    "frame.len - {ip.len + 14}",
    "frame.len - ip.len - 14 == 0",
    "frame.cap_len - ip.len != 14",
    "tcp.seq_raw * tcp.ack_raw % 10 == 3",
    "tcp.ack_raw & 1 + 2",
    "-ip.ttl < -63",
    "- -ip.ttl == 64",
    "ip.ttl == -1",
    "ip.ttl > -1",
    "all ip.ttl >= -64",
    "ip.ttl in {60 + 4, 1 .. ip.ttl - 1}",
    "ip.ttl in {-1 .. 64}",
    "len(ip.src) + 1 == 5",
    "len({eth.src}) * 2 == 12",
    "1 + ip.ttl == 65",
    "100 - 36 == ip.ttl",
    "1 < ip.ttl + 1 < 100",
    "ip.ttl == 'a' - 33",
    "udp.srcport + 1 != 5",
    "frame.time_relative + 1.5 > 2",
    "frame.time_relative - 0.5 < 0",
    "-frame.time_relative < -0.01",
    "frame.time_epoch - 1 > 0",
    "frame.time_epoch - frame.time_relative > 0",
    # functions of several values, and values as texts
    "max(tcp.srcport, tcp.dstport) == 1000",
    "max(tcp.port) == 53 || min(udp.port) == 53",
    "max(tcp.port) - min(tcp.port) > 900",
    "min(ip.ttl, 5) == 5",
    "max(5, ip.ttl) == 64",
    "max(ip.ttl, 5) + 1 == 65",
    "max(ip.ttl, 2 * 50) == 100",
    "max(udp.srcport, 7) == 7",
    "max(udp.srcport) != 5",
    "max(ip.src, ip.dst) == 10.0.0.2",
    "min(ip.src, 10.0.0.0/8) == 10.0.0.1",
    "max(eth.src, eth.dst) == eth.src",
    "max(eth.addr)[0:3] == eth.dst[0:3]",
    "http.request.uri contains max(http.host)",
    'max(http.host, a) > "b"',
    'max(http.host, "b") == "b"',
    "max(len(frame), 60) == 60",
    "max(count(ip.addr), 1) == 2",
    "max(ip.ttl)",
    "ip.ttl in {1 .. max(5, 64)}",
    "max(frame.time_relative, 0.5) == 0.5",
    "abs(tcp.dstport - tcp.srcport) < 1000",
    "abs(ip.ttl - 100) == 36",
    "abs(ip.ttl - 64)",
    "ip.ttl == abs(-64)",
    "abs(frame.time_relative - 1) < 0.99",
    "abs(tcp.flags.syn) == 1",
    'string(ip.ttl) matches "4$"',
    'string(ip.src) contains ".0.0."',
    'string(ipv6.src) == "::1"',
    'string(eth.src)[0:2] == "00"',
    'string(tcp.port) == "80"',
    'string(tcp.flags) == "24"',
    'string(udp.srcport) != "5"',
    'hex(ip.ttl) == "0x40"',
    'dec(tcp.flags) == "24"',
    'upper(hex(tcp.srcport)) contains "X0"',
    "ip_rfc1918(ip.src) and not ip_multicast(ip.dst)",
    'ip_special_name(ip.dst) contains "Use"',
    "ip_special_mask(ipv6.src) & 1",
    # names of values
    "ip.proto == TCP",
    'ip.proto == "udp"',
    "ip.proto != UDP",
    "ip.proto in {ICMP, UDP}",
    "ip.proto in {ICMP .. TCP}",
    "ip.proto == Unassigned",
    "ip.proto !== unassigned",
    '"UDP" == ip.proto',
    "TCP == ip.proto",
    "eth.type == ARP",
    'eth.type in {IPv4, "ipv6"}',
    'arp.opcode == "request"',
    "dns.qry.type == AAAA",
    "dns.qry.type in {A, AAAA, MX}",
    "dns.qry.class == IN",
    'dns.flags.rcode == "No such name"',
    "ip.proto + 1 == IGMP",
    'vlan.priority == "Spare"',
    "vlan.priority == Spare",
    "tcp.flags.syn == Set",
    'tcp.flags.syn in {"not set"}',
    'dns.flags.response == "Message is a query"',
    "tcp.flags.syn == true",
    'tcp.flags.syn == "True"',
    'tcp.flags.syn == "f"',
    'ip.proto matches "^(tcp|udp)$"',
    'ip.proto contains "MP"',
    'tcp.flags.syn matches "not"',
    'eth.type matches "^ip"',
    'vals(ip.proto) == "TCP"',
    'vals(tcp.flags.ack) == "Set"',
    "len(vals(dns.qry.type)) == 4",
    "vals(arp.opcode)",
    'lower(vals(eth.type)) contains "ipv"',
    # sets
    "ip.ttl not in {64}",
    "tcp.port not in {80, 443}",
    "ip.ttl !in {60 .. 70}",
    "all tcp.port in {80}",
    "any tcp.port not in {80}",
    "tcp.srcport in {tcp.dstport}",
    "ip.ttl in {1 ..64, 128}",
    'http.host in {"a".."m"}',
    # any and all
    'all http.host contains "a"',
    "all ip.addr > 10.0.0.0",
    "any ip.addr !== 10.0.0.1",
    # literals and strings
    "80 == tcp.dstport",
    "1024 <= tcp.srcport <= 50000",
    "10 < ip.ttl < 100 < tcp.port",
    'http.host contains r"."',
    r'http.host matches r"^\w+\.\w+$"',
    'eth.src matches "^\\x00"',
    "http.host == 10",
    "http.host == 'a'",
    'http.host contains ""',
    "http.host contains http.request.method",
    "eth.src[0:2] & 0a-00",
    "ip.src & 255.0.0.0/8 == 10.0.0.0",
    'eth.dst[0] & "a"',
    # the bytes of the frame
    'frame matches "^.{12}\\x08"',
    'frame contains "HTTP/1.1"',
    "frame contains 0d:0a:0d:0a",
    'frame contains ""',
    'frame[0:3] contains ""',
    'frame matches "get.*http"',
    r'frame matches r"^\x00{2}"',
    'all frame ~ "(?-i)host: www"',
    "frame[0:6] == eth.dst",
    "ip.src == frame[26:4]",
    "frame[12:2] == 08:00 and frame[-1]",
    "frame[90:2]",
    "frame[0] & 1",
    "frame > ff:ff",
    "frame[0:3] > ff:ff",
    "frame[0:3] > 00:00",
    "frame in {00:00..frame}",
    "frame not in {00:01}",
    "len(frame) == frame.cap_len",
    "len(frame[14:]) > 40",
    "frame contains 47",
    "frame contains eth.src[0:3]",
    "frame == frame[0:]",
    # the bytes of protocols
    'tcp contains "HTTP/1.1"',
    'tcp contains "http/1.1"',
    'tcp matches "host: ?[a-z]"',
    'udp contains "example"',
    "udp contains 01:00:00:01",
    "ip contains 45:00 and not udp contains 45:00",
    'tcp contains ""',
    'udp[0:2] contains ""',
    "all ip contains 00:50",
    "eth contains eth",
    "eth contains arp",
    "arp contains ip",
    "udp[2:2] == 00:35",
    "udp[:2] == 00:35 or tcp[0:2] == 00:50",
    "tcp[13] & 2",
    "tcp[-1]",
    "tcp[19:2]",
    "ip[12:4] == ip.src",
    "ip.dst == ip[16:4]",
    "ip[0] == 45",
    "ip[0:1] == 45: and ip[9] == 06:",
    "eth[12:2] == 08:00",
    "vlan[0:2] == 00:05",
    "arp[6:2] == 00:01",
    "ipv6[6] == 11:",
    "ipv6[40:2]",
    "icmp[0] == 08:",
    "icmpv6[0:2] > 80:00",
    "len(tcp) > 20",
    "len(tcp) == 20 or len(udp) == 8",
    "len(ip) != 20",
    "len(eth) == 14 and len(ipv6) == 40",
    "len(ipv6) > 40",
    "len(icmp) > 8",
    "len(arp) == 28",
    "count(ip) == 2",
    "count(udp) == 0",
    "udp > 80:00",
    "udp < 00:36 and udp",
    "udp in {00:00..00:36}",
    "tcp not in {00:50}",
    "udp == udp",
    "ip > tcp",
    "udp contains udp[0:4]",
    "udp == udp[0:]",
    "udp contains udp.payload[0:2]",
    "tcp contains 47",
    'dns contains "example"',
    "dns contains 03:77:77:77",
    'dns matches "www|mail"',
    "dns[2:2] == 01:00",
    "dns[2] & 0x80",
    "len(dns) > 40",
    "count(dns) == 2",
    "dns[-4:] == 00:01:00:01",
    "dns < 10:00 or mdns > 00:01",
    'mdns contains "local"',
    "len(llmnr) < 60",
    "dhcp[236:4] == 63:82:53:63",
    "len(dhcp) >= 240",
    "dhcp contains 35:01:01",
    "dhcpv6[0] == 01:",
    "count(dhcpv6) == 1",
    "ntp[0] == 23: or ntp[1] == 02:",
    "len(ntp) == 48",
    "tcp.payload",
    'tcp.payload contains "GET"',
    "tcp.payload[0:4] == 48:54:54:50",
    "len(tcp.payload) == tcp.len",
    "udp.payload[2:2] == 01:00",
    "len(udp.payload) > 40",
    "ip.src#1 == 10.0.0.0/8",
    "ip.src#2 or ipv6.src#2",
    "ip.ttl#1 != ip.ttl#2",
    "count(ip.addr#[-1]) == 2 and !udp#1",
    "udp#[1-2][2:2] == 00:35",
]
# The units of [`COMPUTED`].
COMPUTED_UNITS = ("synthetic", "http_seed1", "dns_seed1")

# Invalid expressions: tshark refuses (exit 4) and so do we (exit 4).
BAD = [
    "ip.ttl ==",
    "(",
    ")",
    "ip and",
    "and ip",
    "ip.ttl == 1 1",
    "foo.bar",
    "nosuchproto",
    'ip.ttl == "a',
    "ip.ttl == 256",
    'ip.ttl == "64"',
    'ip.src == "10.0.0.1"',
    'ip.addr != "10.0.0.0/8"',
    'ipv6.src in {"fe80::1"}',
    'eth.src == "02:00:00:00:00:01"',
    "ip.ttl == 0b100000000",
    "ip.ttl == 0b102",
    "ip.src == 1.2.3",
    "ip.src == 1.2.3.4.5",
    "ip.src contains 10",
    'ip.src matches "a"',
    "ip.ttl == 64.0",
    'dns.qry.name matches "("',
    "eth.src == 00:11",
    "ip.ttl in {}",
    "ip.ttl in {64 65}",
    "ip.ttl in 64",
    "tcp.flags.syn > 1",
    "1 == 1",
    '"a" == "a"',
    "ip.ttl = 64",
    "ip.ttl ~= 64",
    "ip.ttl == 64 ||",
    "!",
    "ip.ttl == }",
    "ip.ttl { 64 }",
    "ip.ttl == 99999999999",
    # Fields without a value (#1108; a test of the CLI has all of them).
    "tcp.analysis.retransmission == 1",
    "tcp.analysis.retransmission == 0",
    "!(tcp.analysis.flags eq true)",
    "tcp.analysis.flags != tcp.analysis.window_update",
    "udp or tls.resumed in {1}",
    "icmp.no_resp == 1",
    "icmpv6.no_resp > 0",
    "arp.isprobe == icmp.no_resp",
    "ip.ttl[0:1] == 40",
    "eth.src[0:0]",
    "eth.src[3-1]",
    "eth.src[1:2:3]",
    "eth.src[0:3",
    "len(ip.src, ip.dst) == 4",
    "len() == 4",
    "nosuch(ip.src) == 4",
    "lower(eth.src) == 1",
    "count(eth.src[0]) == 1",
    "len(ip.src) in {4}",
    "ip.ttl & 1.5",
    "ip.ttl & 1 == 300",
    "ip.ttl + 1 == 300",
    "ip.ttl +",
    "{ip.ttl",
    "ip.ttl + 1}",
    "{} == 64",
    "{ip.ttl == 64}",
    "(ip.ttl + 1) == 65",
    "{ip.ttl} in {64}",
    "ip.ttl & 64 in {64}",
    '{http.host} contains "a"',
    "ip.src + 1 == 10.0.0.2",
    "-ip.src == 1",
    'http.host + "a" == "a"',
    "tcp.flags.syn + 1 == 2",
    "eth.src[0] + 1 == 03",
    "ip.src & eth.src",
    "ip.ttl + frame.time_relative == 1",
    "frame.time_relative % 2 == 0",
    "ip.ttl-1 == 63",
    "1 + 1 == 2",
    "-64",
    "count(ip.ttl + 1) == 1",
    "max() == 1",
    "max(5, 6) == 6",
    "max(ip.ttl,) == 64",
    "max(ip.ttl, 300) == 64",
    "max(ip.ttl, ip.src) == 64",
    "max(ip.ttl) in {64}",
    "abs(ip.ttl, 5) == 64",
    "abs(ip.src) == 10.0.0.1",
    'string(http.host) == "a"',
    'string(ip.ttl + 1) == "65"',
    'hex(ip.src) == "1"',
    "ip_rfc1918(ipv6.src)",
    "ip_ula(ip.src)",
    "ip_multicast(eth.dst)",
    "MAX(ip.ttl) == 64",
    "ip.proto == tcp",
    "ip.proto == pim",
    'ip.proto == "TC"',
    'ip.proto == "6"',
    'ip.proto == ""',
    "ip.ttl == UDP",
    'tcp.port == "http"',
    'tcp.flags.syn == "yes"',
    "ip.proto == TCP + 1",
    "count(vals(ip.proto)) == 1",
    'vals(ip.ttl) == "64"',
    'vals(ip.proto) in {"TCP"}',
    "http.host == any",
    "http.host in {eq}",
    "http.host & 1",
    r'http.host matches "\d"',
    "http.host matches www",
    "ip.ttl == 64 == 64",
    "all ip.ttl",
    "1 == icmp.no_resp",
    "icmp.no_resp not in {1}",
    r'http.host matches r"\b*a"',
    "frame & 00:01",
    "frame == eth.dst",
    "eth.dst == frame",
    "http.host contains frame",
    "frame contains get",
    'upper(frame) == "A"',
    "frame[0:6] in {eth.dst}",
    "eth.src in {eth.dst[0:6]}",
    "udp & 00:01",
    "ip == ip.src",
    "udp.payload == udp",
    "udp contains eth.src",
    "udp.payload contains udp",
    "http.host contains tcp",
    "tcp contains get",
    "tcp contains GET",
    'upper(udp) == "A"',
    "udp + 1 == 2",
    'string(udp) == "a"',
    "udp == 1.5",
]

# Wireshark syntax we do not implement: exit 2 ("not supported yet"); tshark accepts it.
UNSUPPORTED = [
    'http matches "x"',
    'http contains "x"',
    "http[0:4] == 47:45:54:20",
    "count(http) == 1",
    "@ip.ttl == 40",
    'http.host#1 == "a"',
    "dns#2",
]


def tshark(data, expr):
    cmd = [
        "tshark",
        "-r",
        "-",
        *TSHARK_OPTS_FLOWS,
        "-Y",
        expr,
        "-T",
        "fields",
        "-e",
        "frame.number",
    ]
    r = subprocess.run(cmd, input=data, capture_output=True, check=False)
    return r.returncode, r.stdout.split()


def ours(path, expr):
    cmd = [OURS, "-r", path, *TSHARK_OPTS_FLOWS, "-Y", expr, "-T", "fields", "-e", "frame.number"]
    r = subprocess.run(cmd, capture_output=True, check=False, env=our_env())
    return r.returncode, r.stdout.split()


def compare_one(path, data, expr, known):
    """-> (status, details): ok | known | diff | unsupported | badrc."""
    trc, tout = tshark(data, expr)
    orc, oout = ours(path, expr)
    if orc == 2 and trc == 0:
        return "unsupported", (len(tout), 0)
    if trc == 0 and orc == 0:
        a, b = set(tout), set(oout)
        if a == b and tout == oout:
            return "ok", (len(tout), len(tout))
        wrong = {int(f) for f in a ^ b}
        issues = {known.get(f) for f in wrong}
        if None not in issues:
            return "known", (sorted(issues), sorted(wrong)[:6])
        return "diff", (sorted(a - b, key=int)[:5], sorted(b - a, key=int)[:5], len(a), len(b))
    if trc != 0 and orc == 4:
        return "ok", (None, None)  # both refused
    return "badrc", (trc, orc)


def known_frames(name):
    """Frames of known differences of a unit: the table above."""
    return {f: n for (u, f), n in KNOWN_GAPS.items() if u == name}


def merge(name, files, tmp):
    out = f"{tmp}/{name}.pcapng"
    r = subprocess.run(
        ["mergecap", "-a", "-F", "pcapng", "-w", out, *files], capture_output=True, check=False
    )
    if r.returncode != 0:
        sys.exit(f"mergecap: {r.stderr.decode()[:200]}")
    return out


def corpus_files(sub):
    return sorted(
        glob.glob(f"{ROOT}/corpus/{sub}/*.pcap") + glob.glob(f"{ROOT}/corpus/{sub}/*.pcapng")
    )


def run_cases(name, path, exprs):
    data = Path(path).read_bytes()
    known = known_frames(name)

    def one(e):
        return (e, *compare_one(path, data, e, known))

    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
        return list(ex.map(one, exprs))


def report(title, results, minimum):
    ok = sum(r[1] == "ok" for r in results)
    known = [r for r in results if r[1] == "known"]
    nontrivial = sum(r[1] == "ok" and bool(r[2][0]) for r in results)
    counted = len(results) - len(known)
    pct = 100 * ok / max(counted, 1)
    print(
        f"{title}: {ok}/{counted} agree ({pct:.2f}%), non-empty results: {nontrivial}, "
        f"known dissection differences (not counted): {len(known)}"
    )
    for e, _, (issues, frames) in known[:12]:
        print(f"   known #{issues}: {e!r}: frames {frames}")
    bad = [r for r in results if r[1] not in ("ok", "known")]
    for e, st, det in bad[:25]:
        print(f"   {st}: {e!r}: {det}")
    if pct < minimum:
        FAILURES.append(f"{title} {pct:.2f}% < threshold {minimum}%")


def units(sub, tmp):
    """[(name, path)]: the merged directory or, for generated, single files."""
    if sub == "generated":
        paths = [f"{ROOT}/corpus/generated/{n}.pcap" for n in GENERATED_UNITS]
        return [(os.path.basename(p), p) for p in paths if os.path.exists(p)]
    files = corpus_files(sub)
    if not files:
        sys.exit(f"no files in corpus/{sub}")
    return [(sub, merge(sub, files, tmp))]


def cmd_fixed(sub, minimum):
    with tempfile.TemporaryDirectory() as tmp:
        results = []
        for name, path in units(sub, tmp):
            exprs = FIXED + BAD + (COMPUTED if name in COMPUTED_UNITS else [])
            results += [(f"{e} @{name}", *r) for e, *r in run_cases(name, path, exprs)]
    report(f"filters/{sub}", results, minimum)


def fieldless_headers():
    """Keep #43 header regressions outside the known-gap allowance, even for ICMPv6."""
    root = Path(ROOT) / "corpus"
    cases = [
        (root / "synthetic/rawip_229_malformed.pcap", 1, "ipv6"),
        # Malformed expert items without a hierarchy exception (#726).
        (root / "synthetic/rawip_229.pcap", 4, "_ws.malformed"),
        (root.parent / "web/examples/bad.pcap", 108, "_ws.malformed"),
        (root.parent / "web/examples/bad.pcap", 109, "_ws.malformed"),
        (root.parent / "web/examples/bad.pcap", 110, "_ws.malformed"),
        (root.parent / "web/examples/bad.pcap", 111, "_ws.malformed"),
        (root / "synthetic/link_fields.pcap", 14, "_ws.malformed"),
    ]
    # IPv6 UDP lengths below eight or beyond the declared payload (#726).
    cases.extend(
        (root / "synthetic/edge_seed100.pcap", number, "_ws.malformed")
        for number in (79, 83, 85, 87, 89, 99)
    )
    for name, number, proto in (
        ("dns", 37, "ipv6"),
        ("http", 1144, "ipv6"),
        ("random", 1389, "arp"),
        ("nested", 422, "icmpv6"),
    ):
        path = root / "generated" / f"{name}_seed1.pcap"
        if path.exists():
            cases.append((path, number, proto))
    env = our_env()
    for path, number, proto in cases:
        expr = f"frame.number == {number} and {proto}"
        args = ["-nr-", *TSHARK_OPTS_STAGE0, "-Y", expr, "-Tfields", "-eframe.number"]
        for cmd in (["tshark"], [OURS], [OURS, "--reference"]):
            result = subprocess.check_output([*cmd, *args], input=path.read_bytes(), env=env)
            if result.split() != [str(number).encode()]:
                sys.exit(f"fieldless header: {cmd} {path.name} {expr}: {result!r}")
    print(f"Fieldless headers: {len(cases)} exact selections with both evaluators")


def link_exceptions():
    """Check exact malformed and short selections for each link type (#726)."""
    env = our_env()
    for name, malformed, short in (
        ("sll.pcap", [10], range(13, 30)),
        ("sll2.pcap", [10], range(13, 34)),
        ("radiotap.pcap", [12, 48, 49, 50, 51], range(15, 48)),
    ):
        data = (Path(ROOT) / "corpus/synthetic" / name).read_bytes()
        for expr, frames in (("_ws.malformed", malformed), ("_ws.short", short)):
            args = ["-nr-", *TSHARK_OPTS_STAGE0, "-Y", expr, "-Tfields", "-eframe.number"]
            for cmd in (["tshark"], [OURS], [OURS, "--reference"]):
                result = subprocess.check_output([*cmd, *args], input=data, env=env)
                if list(map(int, result.split())) != list(frames):
                    sys.exit(f"link exceptions: {cmd} {name} {expr}: {result!r}")
    print("SLL, SLL2 and Radiotap: exact malformed and short selections with both evaluators")


def unreassembled():
    """Check the exact selection of data whose rest is in another packet (#1281)."""
    env = our_env()
    off = ["-o", "ip.defragment:FALSE", "-o", "tcp.desegment_tcp_streams:FALSE"]
    found = 0
    for name in (
        "corpus/synthetic/rawip_228.pcap",
        "corpus/synthetic/dns_match.pcap",
        "corpus/synthetic/dns_tcp_retrans.pcap",
        "corpus/synthetic/http_pipelining_chunked.pcap",
        "corpus/synthetic/http_reassembly.pcap",
        "web/examples/reassembly.pcap",
    ):
        data = (Path(ROOT) / name).read_bytes()
        for options in (off, []):
            args = ["-nr-", *options, "-Y_ws.unreassembled", "-Tfields", "-eframe.number"]
            want, *got = (
                subprocess.check_output([*cmd, *args], input=data, env=env)
                for cmd in (["tshark"], [OURS], [OURS, "--reference"])
            )
            # Nothing is missing when the parts are put together.
            if bool(want) != bool(options) or got != [want, want]:
                sys.exit(f"unreassembled: {name} {options}: {want!r}, ours {got!r}")
            found += len(want.split())
    print(f"_ws.unreassembled: {found} exact selections with both evaluators")


# Missing from oxishark on edge_seed100.pcap, by TShark version (#726).
# See docs/tshark-behaviour.md. A fix can remove a miss but cannot trade it for another.
EDGE_MISSING = {
    "4.6.4": {
        "_ws.malformed": set(),
        "_ws.short": set(),
    },
}


# Bounded diagnostics from the public reference binary, on the committed synthetic edge PCAP
# only. These are context for investigating a difference, not an additional agreement metric.
EDGE_EXPERT_FIELDS = (
    "frame.number",
    "frame.protocols",
    "_ws.expert.group",
    "_ws.expert.severity",
    "_ws.expert.message",
)
EDGE_EXPERT_LIMIT = 16


def edge_expert_rows(raw, frames):
    """Check original frame identities before reporting the independent field arrays."""
    rows = {}
    for packet in json.loads(raw):
        layers = packet["_source"]["layers"]
        numbers = layers["frame.number"]
        if not isinstance(numbers, list) or len(numbers) != 1 or not isinstance(numbers[0], str):
            raise ValueError("unexpected evidence frame format")
        frame = int(numbers[0])
        if frame not in frames or frame in rows:
            raise ValueError("unexpected or duplicate evidence frame")
        values = {name: layers.get(name, []) for name in EDGE_EXPERT_FIELDS[1:]}
        if any(
            not isinstance(value, list) or not all(isinstance(item, str) for item in value)
            for value in values.values()
        ):
            raise ValueError("unexpected evidence field format")
        rows[frame] = values
    if set(rows) != set(frames):
        raise ValueError("missing evidence frame")
    return rows


def edge_expert_evidence(data, expr, missing, extra, env):
    """Print a bounded reference diagnostic, without changing the comparison verdict."""
    differing = sorted(set(missing) | set(extra))
    frames = differing[:EDGE_EXPERT_LIMIT]
    if not frames:
        return
    label = f"#726 {expr} tshark {env['OXISHARK_COMPAT']} expert evidence"
    # A display filter on the whole input preserves original frame IDs and dissection context.
    # Do not cut out packets or reassemble a smaller capture: that can change the expert items.
    selection = "frame.number in {" + ", ".join(map(str, frames)) + "}"
    cmd = [
        "tshark",
        "-nr-",
        "-Y",
        selection,
        "-T",
        "json",
        *[arg for field in EDGE_EXPERT_FIELDS for arg in ("-e", field)],
    ]
    try:
        raw = subprocess.check_output(cmd, input=data, env=env, stderr=subprocess.PIPE, timeout=30)
        rows = edge_expert_rows(raw, frames)
    except (
        OSError,
        subprocess.SubprocessError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
    ) as exc:
        # A reference may not provide these fields. Never hide the failed diagnostic as zero
        # expert items, and never change the existing frame-set verdict because of it.
        print(f"{label}: unavailable ({type(exc).__name__})")
        return
    print(f"{label}: {len(frames)} of {len(differing)} differing frames (ascending frame order)")
    for frame in frames:
        direction = "missing" if frame in missing else "extra"
        # JSON-escape diagnostic text and keep each field's occurrences independent; they need
        # not be aligned expert records. No raw packet bytes or payload are requested.
        print(f"   frame {frame} {direction}: {json.dumps(rows[frame], sort_keys=True)}")


def openvpn_session_boundary():
    """Gate only the measured initial session-ID reads, not later OpenVPN fields."""
    env = our_env()
    if env["OXISHARK_COMPAT"] != "4.6.4":
        return
    data, rows = openvpn_evidence.boundary_capture()
    boundary = {n for n, (_, cap, _) in enumerate(rows, 1) if cap < 9}
    expectations = {
        "_ws.malformed": {
            n for n, (_, cap, wire) in enumerate(rows, 1) if 0 < cap < 9 and cap == wire
        },
        "_ws.short": {n for n, (_, cap, wire) in enumerate(rows, 1) if cap < 9 and cap < wire},
    }
    for expr, expected in expectations.items():
        args = ["-nr-", "-Y", expr, "-Tfields", "-eframe.number"]
        for cmd in (["tshark"], [OURS], [OURS, "--reference"]):
            raw = subprocess.check_output([*cmd, *args], input=data, env=env)
            actual = openvpn_evidence.selected_frames(raw, len(rows)) & boundary
            if actual != expected:
                FAILURES.append(
                    f"#726 OpenVPN initial session ID: {cmd} {expr}: "
                    f"missing {sorted(expected - actual)}, extra {sorted(actual - expected)}"
                )
    print("#726 OpenVPN: 36 initial session-ID boundary cases checked with both evaluators")


def openvpn_array_overrun():
    """Gate both measured complete array layouts, not later fields."""
    env = our_env()
    if env["OXISHARK_COMPAT"] != "4.6.4":
        return
    data, rows = openvpn_evidence.layout_holdout_capture()
    # Exact 4.6.4 selections from the independent holdout run (288 cases).
    # Exclude only the 32 shorter/snapshot controls. The four ranges below
    # are the 64 measured plain-layout overruns, independent of the new code.
    scope = {n for n, (name, _, _) in enumerate(rows, 1) if name.startswith("full-")}
    plain_overruns = set(range(129, 153)) | set(range(161, 169))
    plain_overruns |= set(range(193, 217)) | set(range(225, 233))
    malformed = {
        91,
        95,
        107,
        111,
        115,
        119,
        123,
        127,
        155,
        159,
        171,
        175,
        179,
        183,
        187,
        191,
        219,
        223,
        235,
        239,
        243,
        247,
        251,
        255,
    } | plain_overruns
    for expr, expected in (("_ws.malformed", malformed), ("_ws.short", set())):
        args = ["-nr-", "-Y", expr, "-Tfields", "-eframe.number"]
        for cmd in (["tshark"], [OURS], [OURS, "--reference"]):
            raw = subprocess.check_output([*cmd, *args], input=data, env=env)
            actual = openvpn_evidence.selected_frames(raw, len(rows)) & scope
            if actual != expected:
                FAILURES.append(
                    f"#726 OpenVPN complete array boundary: {cmd} {expr}: "
                    f"missing {sorted(expected - actual)}, extra {sorted(actual - expected)}"
                )
    print("#726 OpenVPN: 256 complete array boundary cases checked with both evaluators")


def openvpn_snapshot_boundary():
    """Gate the observed snapshot exception read-order, not short-wire cases."""
    env = our_env()
    if env["OXISHARK_COMPAT"] != "4.6.4":
        return
    total = 0
    for name, data, count, scope, malformed in openvpn_evidence.snapshot_cases():
        total += len(scope)
        for expr, expected in (("_ws.malformed", malformed), ("_ws.short", scope - malformed)):
            args = ["-nr-", "-Y", expr, "-Tfields", "-eframe.number"]
            for cmd in (["tshark"], [OURS], [OURS, "--reference"]):
                raw = subprocess.check_output([*cmd, *args], input=data, env=env)
                actual = openvpn_evidence.selected_frames(raw, count) & scope
                if actual != expected:
                    FAILURES.append(
                        f"#726 OpenVPN snapshot {name}: {cmd} {expr}: "
                        f"missing {sorted(expected - actual)}, extra {sorted(actual - expected)}"
                    )
    print(f"#726 OpenVPN: {total} measured snapshot boundary cases checked with both evaluators")


def openvpn_short_complete_boundary():
    """Gate the complete short-wire controls, independently of snapshot reads."""
    env = our_env()
    if env["OXISHARK_COMPAT"] != "4.6.4":
        return
    total = 0
    for name, data, count, scope, malformed in openvpn_evidence.short_complete_cases():
        total += len(scope)
        for expr, expected in (("_ws.malformed", malformed), ("_ws.short", set())):
            args = ["-nr-", "-Y", expr, "-Tfields", "-eframe.number"]
            for cmd in (["tshark"], [OURS], [OURS, "--reference"]):
                raw = subprocess.check_output([*cmd, *args], input=data, env=env)
                actual = openvpn_evidence.selected_frames(raw, count) & scope
                if actual != expected:
                    FAILURES.append(
                        f"#726 OpenVPN short complete {name}: {cmd} {expr}: "
                        f"missing {sorted(expected - actual)}, extra {sorted(actual - expected)}"
                    )
    print(
        f"#726 OpenVPN: {total} measured short complete boundary cases checked with both evaluators"
    )


def capture_exceptions():
    """Use the default reassembly settings and original frame numbers from #726."""
    env = our_env()
    for name in ("dns_tcp_retrans.pcap", "edge_seed100.pcap"):
        data = (Path(ROOT) / "corpus/synthetic" / name).read_bytes()
        for expr in ("_ws.malformed", "_ws.short"):
            args = ["-nr-", "-Y", expr, "-Tfields", "-eframe.number"]
            label = f"#726 {name} {expr}"
            selections = []
            for cmd in (["tshark"], [OURS], [OURS, "--reference"]):
                result = subprocess.check_output([*cmd, *args], input=data, env=env)
                frames = list(map(int, result.split()))
                if not frames or frames != sorted(set(frames)):
                    FAILURES.append(f"{label}: empty, duplicate or unordered frames from {cmd}")
                selections.append(frames)
            expected, actual, reference = selections
            if actual != reference:
                diff = sorted(set(actual) ^ set(reference))
                FAILURES.append(f"{label}: optimized and reference differ at {diff}")
            if actual == expected:
                print(f"{label}: {len(actual)} frames match tshark")
                continue
            missing = sorted(set(expected) - set(actual))
            extra = sorted(set(actual) - set(expected))
            counts = f"tshark={len(expected)}, oxishark={len(actual)}"
            detail = f"{label} ({counts}): missing {missing}, extra {extra}"
            # The edge corpus still has open dissector gaps. Keep its frame lists visible
            # outside the fixed metric. DNS over TCP must agree exactly, including order.
            if name == "edge_seed100.pcap":
                version = env["OXISHARK_COMPAT"]
                print(f"Open comparison {detail} (tshark {version})")
                edge_expert_evidence(data, expr, missing, extra, env)
                if version in EDGE_MISSING:
                    new = sorted(set(missing) - EDGE_MISSING[version][expr])
                    if new or extra:
                        FAILURES.append(
                            f"{label} (tshark {version}): new missing {new}, extra {extra}"
                        )
                    continue
                # Keep the targeted checks on releases without a measured baseline.
                controls = {79, 83, 85, 87, 89, 91, 99}
                if any(676 <= frame <= 682 for frame in missing + extra):
                    FAILURES.append(f"{label}: TCP SACK truncation boundary differs")
                if expr == "_ws.malformed" and controls.intersection(missing + extra):
                    FAILURES.append(f"{label}: IPv6 UDP controls differ")
            else:
                FAILURES.append(detail)


def cmd_unsupported():
    with tempfile.TemporaryDirectory() as tmp:
        path = merge("u", corpus_files("synthetic"), tmp)
        data = Path(path).read_bytes()
        bad = []
        for e in UNSUPPORTED:
            orc, _ = ours(path, e)
            trc, _ = tshark(data, e)
            # (an expression that this release does not know either has the exit code 4)
            if orc != 2 and not orc == trc == 4:
                bad.append((e, f"our exit code {orc} (tshark {trc}), expected 2"))
    print(f"filters/unsupported: {len(UNSUPPORTED) - len(bad)}/{len(UNSUPPORTED)} are refused")
    for e, why in bad:
        print(f"   {e!r}: {why}")
    if bad:
        FAILURES.append("filters/unsupported")


# --- random expressions -------------------------------------------------------------------


def value_pool(path):
    """Field values found in the corpus (from the oxishark table): the source of literals."""
    r = subprocess.run(
        [OURS, "table", path], capture_output=True, text=True, check=True, env=our_env()
    )
    lines = r.stdout.split("\n")
    cols = lines[0].split("\t")
    pool = {c: set() for c in cols}
    for line in lines[1:]:
        for c, cell in zip(cols, line.split("\t"), strict=False):
            for v in cell.split("|") if cell else []:
                pool[c].add(v)
    return {c: sorted(v) for c, v in pool.items() if v}


SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ./:-_=?&%")


def lit(rng, ty, field, pool):
    vals = pool.get(field, [])
    if ty == "t":
        return rng.choice(["1", "1.5", "1000000000", "1700000000.123456"])
    if ty == "s":
        good = [v for v in vals if v and all(c in SAFE for c in v)]
        return '"' + rng.choice(good) + '"' if good else '"a"'
    if not vals:
        return {"u": "1", "h": "0x1", "v4": "10.0.0.1", "v6": "::1", "mac": "00:00:00:00:00:00"}[ty]
    v = rng.choice(vals)
    if ty in ("u", "h"):
        n = int(v, 0) if v.startswith("0x") else int(v)
        return rng.choice([str(n), hex(n)])
    return v


def hex_of(ty, value):
    """The bytes of an address as hexadecimal pairs."""
    if ty == "mac":
        return value.split(":")
    return [f"{b:02x}" for b in ipaddress.ip_address(value).packed]


# The protocols whose bytes a filter can read.
LAYERS = [
    "eth",
    "vlan",
    "arp",
    "ip",
    "ipv6",
    "icmp",
    "icmpv6",
    "tcp",
    "udp",
    "dns",
    "mdns",
    "llmnr",
]
LAYERS += ["dhcp", "dhcpv6", "ntp"]


def frame_bytes(rng, pool):
    """A test of the bytes of the frame or of a protocol."""
    f = rng.choice([n for n, ty in TYPES.items() if ty in ("s", "v4", "v6", "mac")])
    text = lit(rng, TYPES[f], f, pool).strip('"')
    pairs = [f"{b:02x}" for b in text.encode()] if TYPES[f] == "s" else hex_of(TYPES[f], text)
    at = rng.randint(0, max(len(pairs) - 2, 0))
    part = ":".join(pairs[at : at + 4]) or "00:01"
    part += "" if ":" in part else ":"  # (a pair on its own reads as a number)
    first, n = rng.randint(-20, 60), rng.randint(1, 6)
    whole = rng.choice(["frame", *LAYERS])
    size = rng.choice([8, 20, 28, 32, 40, 54, 60, 100])
    return rng.choice(
        [
            f"{whole} contains {part}",
            f"{rng.choice(['', 'any ', 'all '])}{whole} contains {part}",
            f"{whole}[{first}:{n}] {rng.choice(['==', '!=', '<', '>='])} {part}",
            f"{whole}[{first}:] contains {part}",
            f"{whole} {rng.choice(['<', '>', '!=', '=='])} {part}",
            f"len({whole}) {rng.choice(['<', '>=', '=='])} {size}",
            f'{whole} matches "{rng.choice(["host: ?[a-c]", "^.{12}", "www|com", "[^a-z]$"])}"',
        ]
    )


def calculation(rng, pool):
    """A comparison of calculated integers.

    Every result fits: 4.6.4 crashes on some that do not (a negative number on the right of an
    unsigned one), and 4.2 on a division by zero. No chains, which 4.0 gets wrong.
    """
    fields = [n for n, ty in TYPES.items() if ty in ("u", "h") and pool.get(n)]
    if not fields:
        return "frame.len - 14 > 40"
    f = rng.choice(fields)

    def value(depth):
        kind = rng.random()
        if kind < 0.4:
            return rng.choice(["1", "2", "3", "0x0f", "0b101"])
        if kind < 0.7 or not depth:
            return rng.choice(["frame.len", *fields])
        return "{" + total("+*/%&", depth - 1) + "}"

    def total(ops, depth, first=None):
        out = first or rng.choice(fields)
        for _ in range(rng.randint(1, 2)):
            op = rng.choice(ops)
            out += f" {op} {rng.choice('123') if op in '*/%' else value(depth)}"
        return out

    left = rng.choice(["", "", "-"]) + total("+-*/%&", 1, f)
    right = rng.choice([lit(rng, TYPES[f], f, pool), "1", "-1", value(1), f"-{value(1)}"])
    op = rng.choice(["==", "!=", "===", "!==", "<", "<=", ">", ">="])
    return rng.choice([f"{rng.choice(['', 'any ', 'all '])}{left} {op} {right}", left])


def picked(rng, pool):
    """A test of `max`, `min` or `abs`, or of a value as text.

    The operands of a function have the same width, which 4.0 asks for. (A calculation in one is
    always of a field that is there: 4.2 crashes otherwise.)
    """
    op = rng.choice(["==", "!=", "<", ">=", "===", "!=="])
    kind = rng.random()
    if kind < 0.3:
        f = rng.choice([n for n, ty in TYPES.items() if ty in ("u", "h", "v4", "v6", "mac")])
        text = lit(rng, TYPES[f], f, pool)
        text = str(int(text, 0)) if TYPES[f] in ("u", "h") else text
        at = rng.randint(0, 3)
        return rng.choice(
            [
                f'string({f}) {op} "{text}"',
                f'string({f}) contains "{text[at:][:3] or "0"}"',
                f'string({f}) matches "{rng.choice(["^1", "0$", "[a-f5]", "::", "^..$"])}"',
                f'string({f})[{at}:2] == "{text[at:][:2] or "0"}"',
            ]
        )
    which = rng.choice(["max", "min"])
    if kind < 0.6:
        a, b = rng.choice([("ip.src", "ip.dst"), ("eth.src", "eth.dst"), ("ipv6.src", "ipv6.dst")])
        value = lit(rng, TYPES[a], a, pool)
        return f"{which}({a}, {rng.choice([b, value])}) {op} {rng.choice([a, b, value])}"
    a, b = rng.choice([("tcp.srcport", "tcp.dstport"), ("tcp.seq_raw", "tcp.ack_raw")])
    if kind < 0.75:
        a, b = "frame.len", "frame.cap_len"
        return f"abs({a} - {rng.randint(50, 1500)}) {op} {which}({b} / 3, {rng.randint(0, 200)})"
    more = ", ".join(rng.choice([a, b, lit(rng, "u", a, pool)]) for _ in range(rng.randint(0, 2)))
    left = f"{which}({a}{', ' if more else ''}{more})"
    return f"{rng.choice(['', 'all '])}{left} {op} {rng.choice([b, lit(rng, 'u', b, pool), left])}"


# Fields whose values have names.
NAMED = ("ip.proto", "eth.type", "arp.opcode", "icmp.type", "dns.qry.type", "dns.flags.opcode")
NAMED_FLAGS = ("tcp.flags.syn", "tcp.flags.ack", "ip.flags.df", "dns.flags.response")


@functools.cache
def names_of(field):
    """The names of a field in this release, as (value, name)."""
    r = subprocess.run(
        [OURS, "-G", "values"], capture_output=True, text=True, check=True, env=our_env()
    )
    rows = [line.split("\t") for line in r.stdout.split("\n")]
    rows = [row for row in rows if len(row) == 4 and row[1] == field]
    if field in NAMED_FLAGS:
        return [pair for row in rows for pair in ((1, row[2]), (0, row[3]))]
    return [(int(row[2], 0), row[3]) for row in rows if row[0] == "V"]


def named(rng, pool):
    """A comparison with the name of a value."""
    f = rng.choice(NAMED + NAMED_FLAGS)
    seen = {int(v, 0) for v in pool.get(f, []) if v[:1].isdigit()}
    # (up to 4.4 `icmp.type` has no names: every name is an error)
    names = names_of(f) or [(1, "UDP")]

    def name():
        # (one name for several values in a set crashes some releases)
        near = [n for v, n in names if v in seen]
        found = rng.choice(near if near and rng.random() < 0.6 else [n for _, n in names])
        found = "UDP" if f == "ip.proto" and found.lower() in {"unassigned", "reserved"} else found
        return "request" if found == "reserved" else found

    def literal():
        text = rng.choice([str, str, str.lower, str.upper])(name())
        # (a word in lower case can be a protocol, which is an error)
        if text.isalnum() and text[0].isalpha() and not text.islower() and rng.random() < 0.6:
            return text
        return f'"{text}"'

    some = rng.choice(["", "", "any ", "all "])
    if rng.random() < 0.4:
        text = name()
        at = rng.randrange(len(text))
        part = "".join(c if c.isalnum() else "." for c in text[at : at + 4])
        which = rng.choice([f, f"vals({f})"])
        return rng.choice(
            [
                f'{some}{which} matches "{part}"',
                f'{some}vals({f}) {rng.choice(["==", "!=", "<"])} "{text}"',
                f"len(vals({f})) > {rng.randint(1, 20)}",
            ]
        )
    if rng.random() < 0.3:
        return f"{some}{f} {rng.choice(['in', 'not in'])} {{{literal()}, {literal()}}}"
    return f"{some}{f} {rng.choice(['==', '!=', '===', '!==', '<', '>='])} {literal()}"


def computed(rng, pool):  # noqa: PLR0911
    """A test of something that the filter computes (#1397)."""
    if rng.random() < 0.15:
        return picked(rng, pool)
    if rng.random() < 0.15:
        return named(rng, pool)
    if rng.random() < 0.2:
        return frame_bytes(rng, pool)
    if rng.random() < 0.25:
        return calculation(rng, pool)
    f = rng.choice([n for n, ty in TYPES.items() if ty in ("s", "s", "v4", "v6", "mac")])
    ty = TYPES[f]
    at, n = rng.randint(-4, 5), rng.randint(1, 3)
    cut = rng.choice([f"{at}:{n}", f"{at}", f":{n}", f"{at}:", f"{abs(at)}-{abs(at) + n}"])
    op = rng.choice(["==", "==", "!=", ">", "<", "<="])
    kind = rng.random()
    if kind < 0.15:
        return f"{f}[{cut}]"
    if kind < 0.3:
        return f"len({f}) {op} {rng.choice([0, 1, 4, 5, 6, 11, 16])}"
    if kind < 0.4:
        return f"count({rng.choice([f, 'ip.addr', 'tcp.port'])}) {op} {rng.randint(0, 3)}"
    if kind < 0.5:
        g = rng.choice([n for n, t in TYPES.items() if t == ty])
        return f"{f}[{cut}] {op} {g}[{cut}]"
    value = lit(rng, ty, f, pool)
    if kind < 0.6:
        some = rng.choice(["", "any ", "all "])
        return f"{some}{f} {rng.choice(['in', 'not in'])} {{{value}, {lit(rng, ty, f, pool)}}}"
    if ty == "s":
        text = value.strip('"')
        part = text[at:][:n] if at < 0 else text[at : at + n]
        case = rng.choice(["upper", "lower"])
        return rng.choice(
            [
                f'{f}[{at}:{n}] {op} "{part}"',
                f'{f}[{cut}] contains "{part or "a"}"',
                f'{case}({f}) {op} "{getattr(text, case)()}"',
                f'{case}({f}) contains "{getattr(text[:4], case)() or "a"}"',
            ]
        )
    pairs = hex_of(ty, value)
    part = rng.choice([":", "-"]).join(pairs[at:][:n] if at < 0 else pairs[at : at + n]) or "00"
    # (no mask of an IPv6 address: tshark then also selects frames that cannot match)
    if ty == "v4" and kind < 0.7:
        mask = rng.choice(["255.255.0.0", "0.0.0.255"])
        return f"{f} & {mask} {rng.choice(['==', '!='])} {value}"
    return rng.choice(
        [
            f"{f}[{at}:{n}] {op} {part}",
            f"{f}[{at}:{n}] & {part.replace('-', ':') if ':' in part else part + ':'}",
            f"{f}[{cut}] contains {part}",
        ]
    )


def atom(rng, pool):  # noqa: PLR0911, PLR0912
    k = rng.random()
    if k < 0.12:
        return rng.choice(PROTOS)
    if k < 0.35:
        return computed(rng, pool)
    names = list(TYPES) + BOOLS + DERIVED_UINT + list(MULTI)
    f = rng.choice([n for n in names if n != "frame.number"] + ["frame.number"] * 2)
    if f in BOOLS:
        return rng.choice([f, f"{f} == 1", f"{f} == 0", f"not {f}"])
    ty = TYPES.get(f) or MULTI.get(f) or "u"
    pf = (
        f
        if f in pool
        else {
            "ip.addr": "ip.src",
            "tcp.port": "tcp.srcport",
            "udp.port": "udp.srcport",
            "eth.addr": "eth.src",
            "ipv6.addr": "ipv6.src",
        }.get(f, f)
    )
    if f in DERIVED_UINT:
        pf, ty = "dns.id", "u"
        return f"{f} == {rng.randint(0, 15)}"
    kind = rng.random()
    if kind < 0.12:
        return f
    if ty in ("u", "h", "t"):
        if kind < 0.2 and ty != "t":
            return f"{f} & {rng.choice(['0x1', '0x2', '0x10', '0xff', '0x8000'])}"
        if kind < 0.3 and ty != "t":
            return f"{f} in {{{lit(rng, ty, pf, pool)}, {lit(rng, ty, pf, pool)}}}"
        op = rng.choice(["==", "==", ">", ">=", "<", "<=", "!="])
    elif ty in ("v4", "v6"):
        if kind < 0.3:
            v = lit(rng, ty, pf, pool)
            return f"{f} == {v}/{rng.choice([8, 16, 24, 32] if ty == 'v4' else [16, 32, 64])}"
        op = rng.choice(["==", "==", "!=", ">", "<"])
    elif ty == "mac":
        if kind < 0.3:
            return f"{f} contains {lit(rng, ty, pf, pool)[:5]}"
        op = rng.choice(["==", "!="])
    else:  # string
        if kind < 0.4:
            v = lit(rng, "s", pf, pool).strip('"')
            piece = v[: rng.randint(1, max(1, len(v)))] if v else "a"
            return f'{f} contains "{piece}"'
        if kind < 0.55:
            v = lit(rng, "s", pf, pool).strip('"')
            piece = "".join(c for c in v[:3] if c.isalnum()) or "a"
            pre, post = rng.choice(["^", "", "(?-i)"]), rng.choice(["", "$", ".*"])
            return f'{f} matches "{pre}{piece}{post}"'
        op = rng.choice(["==", "==", "!="])
    rhs = lit(rng, ty, pf, pool)
    if (
        op == "!="
    ):  # on an absent field 4.2 gives false, other versions may differ: guard with presence
        return f"({f} && {f} != {rhs})"
    return f"{f} {op} {rhs}"


def expr(rng, pool, depth):
    if depth == 0 or rng.random() < 0.3:
        return atom(rng, pool)
    k = rng.random()
    if k < 0.15:
        return f"not ({expr(rng, pool, depth - 1)})"
    op = rng.choice(["and", "or", "&&", "||"])  # no xor: tshark 4.2.2 crashes on nested ones
    return f"({expr(rng, pool, depth - 1)}) {op} ({expr(rng, pool, depth - 1)})"


def cmd_fuzz(per_unit, seed, minimum):
    """per_unit random expressions for each corpus unit; literals come from its values."""
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        all_units = [u for sub in ("synthetic", "loopback", "generated") for u in units(sub, tmp)]
        for ix, (name, path) in enumerate(all_units):
            pool = value_pool(path)
            rng = random.Random(seed * 1000 + ix)
            exprs = [expr(rng, pool, rng.randint(0, 3)) for _ in range(per_unit)]
            results += [(f"{e} @{name}", *r) for e, *r in run_cases(name, path, exprs)]
    # A crash is no answer (4.2.2: `any http.response.code * 3 == -1` without the field).
    crashes = [r for r in results if r[1] == "badrc" and r[2][0] < 0]
    for e, _, (code, _) in crashes:
        print(f"   tshark crashed, not counted: {e!r}: {code}")
    results = [r for r in results if r not in crashes]
    report(f"filters/fuzz(seed={seed}, {per_unit} per file)", results, minimum)


def main():
    if not os.path.exists(OURS):
        sys.exit("no binary: cargo build --release")
    cmd = sys.argv[1]
    if cmd == "fixed":
        cmd_fixed(sys.argv[2], float(sys.argv[3]))
    elif cmd == "unsupported":
        cmd_unsupported()
    elif cmd == "fuzz":
        cmd_fuzz(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]))
    elif (
        cmd == "list"
    ):  # the fixed expressions, one per line (tools/wasm/check.mjs runs them through Wasm)
        print("\n".join(FIXED + COMPUTED))
    elif cmd == "all":  # everything, threshold 100: what `make oracle` calls
        fieldless_headers()
        link_exceptions()
        unreassembled()
        capture_exceptions()
        openvpn_session_boundary()
        openvpn_array_overrun()
        openvpn_snapshot_boundary()
        openvpn_short_complete_boundary()
        openvpn_evidence.observe(our_env())
        cmd_unsupported()
        for sub in ("synthetic", "loopback", "generated"):
            if sub == "generated" and not os.path.isdir(f"{ROOT}/corpus/generated"):
                continue
            cmd_fixed(sub, 100.0)
        if os.path.isdir(f"{ROOT}/corpus/generated"):
            cmd_fuzz(20, 1, 100.0)
    else:
        sys.exit(__doc__)
    if FAILURES:
        sys.exit("FAIL: " + "; ".join(FAILURES))


if __name__ == "__main__":
    main()
