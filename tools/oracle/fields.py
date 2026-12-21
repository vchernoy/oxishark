"""Fields we compare against tshark, grouped by protocol.

Rule: only what the analyzer declares as supported goes into this list.
While there is no analyzer, the list is a "target map". Field names are tshark names.
"""

PROTOCOLS = {
    "frame": [
        "frame.len",
        "frame.cap_len",
        "frame.time_epoch",
        "frame.section_number",
        "frame.interface_id",
    ],
    "eth": ["eth.dst", "eth.src", "eth.type"],
    "sll": [
        "sll.pkttype",
        "sll.hatype",
        "sll.halen",
        "sll.ifindex",
        "sll.src.eth",
        "sll.src.ipv4",
        "sll.etype",
        "sll.ltype",
    ],
    "null": ["null.family", "null.type"],
    "ppp": ["ppp.address", "ppp.control", "ppp.protocol"],
    "radiotap": ["radiotap.version", "radiotap.length", "radiotap.flags"],
    "wlan": [
        "wlan.fc.type",
        "wlan.fc.subtype",
        "wlan.ra",
        "wlan.ta",
        "wlan.da",
        "wlan.sa",
        "wlan.bssid",
    ],
    "arp": ["arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.proto_ipv4"],
    "ip": [
        "ip.version",
        "ip.hdr_len",
        "ip.len",
        "ip.id",
        "ip.flags",
        "ip.frag_offset",
        "ip.ttl",
        "ip.proto",
        "ip.checksum",
        "ip.src",
        "ip.dst",
    ],
    "ipv6": ["ipv6.version", "ipv6.plen", "ipv6.nxt", "ipv6.hlim", "ipv6.src", "ipv6.dst"],
    "icmp": ["icmp.type", "icmp.code"],
    "icmpv6": ["icmpv6.type", "icmpv6.code"],
    "tcp": [
        "tcp.srcport",
        "tcp.dstport",
        "tcp.seq_raw",
        "tcp.ack_raw",
        "tcp.hdr_len",
        "tcp.flags",
        "tcp.window_size_value",
        "tcp.checksum",
        "tcp.urgent_pointer",
        "tcp.len",
        "tcp.options.mss_val",
        "tcp.options.wscale.shift",
        "tcp.options.timestamp.tsval",
        "tcp.stream",
        "tcp.seq",
        "tcp.ack",
        "tcp.nxtseq",
    ],
    # Sequence analysis (empty on both sides unless tcp.analyze_sequence_numbers is TRUE).
    "tcp_analysis": [
        "tcp.analysis.flags",
        "tcp.analysis.reused_ports",
        "tcp.analysis.retransmission",
        "tcp.analysis.fast_retransmission",
        "tcp.analysis.spurious_retransmission",
        "tcp.analysis.out_of_order",
        "tcp.analysis.lost_segment",
        "tcp.analysis.ack_lost_segment",
        "tcp.analysis.window_update",
        "tcp.analysis.window_full",
        "tcp.analysis.keep_alive",
        "tcp.analysis.keep_alive_ack",
        "tcp.analysis.zero_window",
        "tcp.analysis.zero_window_probe",
        "tcp.analysis.zero_window_probe_ack",
        "tcp.analysis.duplicate_ack",
        "tcp.analysis.duplicate_ack_num",
        "tcp.analysis.duplicate_ack_frame",
        "tcp.analysis.acks_frame",
        "tcp.analysis.ack_rtt",
        "tcp.analysis.initial_rtt",
        "tcp.analysis.rto",
        "tcp.analysis.rto_frame",
        "tcp.analysis.bytes_in_flight",
        "tcp.analysis.push_bytes_sent",
        # tshark 4.6 (the oracle leaves them out for older releases)
        "tcp.analysis.partial_ack",
        "tcp.analysis.ambiguous_ack",
    ],
    # TCP reassembly (only with tcp.desegment_tcp_streams, see MODES["reasm"])
    "tcp_reasm": [
        "tcp.reassembled.length",
        "tcp.segment.count",
        "tcp.segment",
        "tcp.segments",
    ],
    "udp": ["udp.srcport", "udp.dstport", "udp.length", "udp.checksum"],
    "dns": [
        "dns.id",
        "dns.flags",
        "dns.count.queries",
        "dns.count.answers",
        "dns.qry.name",
        "dns.qry.type",
        "dns.a",
    ],
    "http": [
        "http.request.method",
        "http.request.uri",
        "http.request.version",
        "http.response.code",
        "http.host",
        "http.content_length",
    ],
    "ah": ["ah.next_header", "ah.length", "ah.spi", "ah.sequence"],
    "esp": ["esp.spi", "esp.sequence"],
    "ospf": ["ospf.version", "ospf.msg", "ospf.packet_length", "ospf.srcrouter", "ospf.area_id"],
    "sctp": ["sctp.srcport", "sctp.dstport", "sctp.verification_tag"],
    "vrrp": [
        "vrrp.typever",
        "vrrp.version",
        "vrrp.type",
        "vrrp.virt_rtr_id",
        "vrrp.prio",
        "vrrp.addr_count",
    ],
    "igmp": ["igmp.type", "igmp.version", "igmp.maddr"],
    "ntp": [
        "ntp.flags",
        "ntp.flags.li",
        "ntp.flags.vn",
        "ntp.flags.mode",
        "ntp.stratum",
        "ntp.ppoll",
        "ntp.precision",
    ],
}

KEY = "frame.number"  # row key, always present

# Stage 0 mode: no TCP/IP reassembly, no tshark "expert" analysis.
# Otherwise tshark attributes fields to other frames (e.g. HTTP to the last segment).
TSHARK_OPTS_STAGE0 = [
    "-o",
    "tcp.desegment_tcp_streams:FALSE",
    "-o",
    "ip.defragment:FALSE",
    "-o",
    "tcp.analyze_sequence_numbers:FALSE",
    "-o",
    "tcp.relative_sequence_numbers:FALSE",
]

# Sequence analysis on (tshark's default), reassembly still off: stream numbers, relative
# seq/ack and the tcp.analysis.* findings are compared in this mode.
TSHARK_OPTS_FLOWS = [
    "-o",
    "tcp.desegment_tcp_streams:FALSE",
    "-o",
    "ip.defragment:FALSE",
    "-o",
    "tcp.analyze_sequence_numbers:TRUE",
    "-o",
    "tcp.relative_sequence_numbers:TRUE",
]
# Reassembly on (tshark's default): the frame that completes an HTTP message carries it.
TSHARK_OPTS_REASM = [
    "-o",
    "tcp.desegment_tcp_streams:TRUE",
    "-o",
    "ip.defragment:FALSE",
    "-o",
    "tcp.analyze_sequence_numbers:TRUE",
    "-o",
    "tcp.relative_sequence_numbers:TRUE",
]
MODES = {"stage0": TSHARK_OPTS_STAGE0, "flows": TSHARK_OPTS_FLOWS, "reasm": TSHARK_OPTS_REASM}
