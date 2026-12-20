"""Поля, по которым мы сравниваемся с tshark, сгруппированы по протоколам.

Правило: в этот список попадает только то, что анализатор заявил как поддерживаемое.
Пока анализатора нет, список -- это "карта целей". Имена полей = имена tshark.
"""

PROTOCOLS = {
    "frame": ["frame.len", "frame.cap_len", "frame.time_epoch"],
    "eth": ["eth.dst", "eth.src", "eth.type"],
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
}

KEY = "frame.number"  # ключ строки, всегда присутствует

# Режим этапа 0: без пересборки TCP/IP, без "экспертного" анализа tshark.
# Иначе tshark приписывает поля другим кадрам (напр. HTTP -- последнему сегменту).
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
