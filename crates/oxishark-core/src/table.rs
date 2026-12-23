//! TSV output in the format `oracle/compare.py` reads: header row, one row per frame,
//! columns named after tshark fields. Columns missing here count as "unsupported".

use crate::capture::Frame;
use crate::dissect::{Compat, Fields};
use crate::flow::{Flows, Limits, Prefs};

/// Every field stage 0 can emit. Keep in sync with the "supported" set in `oracle/fields.py`.
pub const COLUMNS: &[&str] = &[
    "frame.number",
    "frame.len",
    "frame.cap_len",
    "frame.time_epoch",
    "frame.section_number",
    "frame.interface_id",
    "eth.dst",
    "eth.src",
    "eth.type",
    "sll.pkttype",
    "sll.hatype",
    "sll.halen",
    "sll.ifindex",
    "sll.src.eth",
    "sll.src.ipv4",
    "sll.etype",
    "sll.ltype",
    "null.family",
    "null.type",
    "ppp.address",
    "ppp.control",
    "ppp.protocol",
    "radiotap.version",
    "radiotap.length",
    "radiotap.flags",
    "wlan.fc.type",
    "wlan.fc.subtype",
    "wlan.ra",
    "wlan.ta",
    "wlan.da",
    "wlan.sa",
    "wlan.bssid",
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "ip.version",
    "ip.hdr_len",
    "ip.len",
    "ip.id",
    "ip.flags",
    "ip.frag_offset",
    "ip.ttl",
    "ip.proto",
    "ip.dsfield",
    "ip.dsfield.dscp",
    "ip.dsfield.ecn",
    "ip.checksum",
    "ip.checksum.status",
    "ip.fragments",
    "ip.fragment",
    "ip.fragment.overlap",
    "ip.fragment.overlap.conflict",
    "ip.fragment.multipletails",
    "ip.fragment.toolongfragment",
    "ip.fragment.error",
    "ip.fragment.count",
    "ip.reassembled.length",
    "ip.reassembled.data",
    "ip.src",
    "ip.dst",
    "ipv6.tclass",
    "ipv6.tclass.dscp",
    "ipv6.tclass.ecn",
    "ipv6.flow",
    "ipv6.fragments",
    "ipv6.fragment",
    "ipv6.fragment.overlap",
    "ipv6.fragment.overlap.conflict",
    "ipv6.fragment.multipletails",
    "ipv6.fragment.toolongfragment",
    "ipv6.fragment.error",
    "ipv6.fragment.count",
    "ipv6.reassembled.length",
    "ipv6.reassembled.data",
    "ipv6.fraghdr.nxt",
    "ipv6.fraghdr.reserved_octet",
    "ipv6.fraghdr.offset",
    "ipv6.fraghdr.reserved_bits",
    "ipv6.fraghdr.more",
    "ipv6.fraghdr.ident",
    "ipv6.hopopts.nxt",
    "ipv6.hopopts.len",
    "ipv6.hopopts.len_oct",
    "ipv6.dstopts.nxt",
    "ipv6.dstopts.len",
    "ipv6.dstopts.len_oct",
    "ipv6.routing.nxt",
    "ipv6.routing.len",
    "ipv6.routing.len_oct",
    "ipv6.routing.type",
    "ipv6.routing.segleft",
    "ipv6.opt.type",
    "ipv6.opt.type.action",
    "ipv6.opt.type.change",
    "ipv6.opt.type.rest",
    "ipv6.opt.length",
    "ipv6.opt.router_alert",
    "ipv6.opt.jumbo",
    "ipv6.version",
    "ipv6.plen",
    "ipv6.nxt",
    "ipv6.hlim",
    "ipv6.src",
    "ipv6.dst",
    "icmp.type",
    "icmp.code",
    "icmp.checksum",
    "icmp.checksum.status",
    "icmp.checksum_bad",
    "icmp.resp_in",
    "icmp.no_resp",
    "icmp.resp_to",
    "icmp.resptime",
    "icmp.ident",
    "icmp.ident_le",
    "icmp.seq",
    "icmp.seq_le",
    "icmp.unused",
    "icmp.mtu",
    "icmp.pointer",
    "icmp.redir_gw",
    "icmp.originate_timestamp",
    "icmp.receive_timestamp",
    "icmp.transmit_timestamp",
    "icmp.address_mask",
    "icmp.num_addrs",
    "icmp.addr_entry_size",
    "icmp.lifetime",
    "icmp.router_address",
    "icmp.pref_level",
    "icmp.length",
    "icmp.length.original_datagram",
    "icmp.ext",
    "icmp.ext.version",
    "icmp.ext.res",
    "icmp.ext.checksum",
    "icmp.ext.checksum.status",
    "icmp.ext.checksum_bad",
    "icmp.ext.length",
    "icmp.ext.class",
    "icmp.ext.ctype",
    "icmp.ext.data",
    "icmp.mpls.label",
    "icmp.mpls.exp",
    "icmp.mpls.s",
    "icmp.mpls.ttl",
    "icmp.mpls.data",
    "icmp.int_info.role",
    "icmp.int_info.reserved",
    "icmp.int_info.ifindex",
    "icmp.int_info.ipaddr",
    "icmp.int_info.name_present",
    "icmp.int_info.mtu_present",
    "icmp.int_info.index",
    "icmp.int_info.afi",
    "icmp.int_info.ipv4",
    "icmp.int_info.ipv6",
    "icmp.int_info.name_length",
    "icmp.int_info.name",
    "icmp.int_info.mtu",
    "icmp.int_ident.name",
    "icmp.int_ident.index",
    "icmp.int_ident.afi",
    "icmp.int_ident.addr_length",
    "icmp.int_ident.reserved",
    "icmp.int_ident.ipv4",
    "icmp.int_ident.ipv6",
    "icmp.int_ident.address",
    "icmpv6.type",
    "icmpv6.code",
    "icmpv6.checksum",
    "icmpv6.checksum.status",
    "icmpv6.checksum_bad.expert",
    "icmpv6.resp_in",
    "icmpv6.no_resp",
    "icmpv6.resp_to",
    "icmpv6.resptime",
    "icmpv6.echo.identifier",
    "icmpv6.echo.sequence_number",
    "icmpv6.reserved",
    "icmpv6.nd.ra.cur_hop_limit",
    "icmpv6.nd.ra.flag",
    "icmpv6.nd.ra.flag.m",
    "icmpv6.nd.ra.flag.o",
    "icmpv6.nd.ra.flag.h",
    "icmpv6.nd.ra.flag.prf",
    "icmpv6.nd.ra.flag.p",
    "icmpv6.nd.ra.flag.s",
    "icmpv6.nd.ra.flag.rsv",
    "icmpv6.nd.ra.router_lifetime",
    "icmpv6.nd.ra.reachable_time",
    "icmpv6.nd.ra.retrans_timer",
    "icmpv6.nd.ns.target_address",
    "icmpv6.nd.na.flag",
    "icmpv6.nd.na.flag.r",
    "icmpv6.nd.na.flag.s",
    "icmpv6.nd.na.flag.o",
    "icmpv6.nd.na.flag.rsv",
    "icmpv6.nd.na.target_address",
    "icmpv6.nd.rd.target_address",
    "icmpv6.rd.na.destination_address",
    "icmpv6.opt",
    "icmpv6.opt.type",
    "icmpv6.opt.length",
    "icmpv6.opt.reserved",
    "icmpv6.opt.linkaddr",
    "icmpv6.opt.src_linkaddr",
    "icmpv6.opt.target_linkaddr",
    "icmpv6.opt.prefix.length",
    "icmpv6.opt.prefix.flag",
    "icmpv6.opt.prefix.flag.l",
    "icmpv6.opt.prefix.flag.a",
    "icmpv6.opt.prefix.flag.r",
    "icmpv6.opt.prefix.flag.p",
    "icmpv6.opt.prefix.flag.reserved",
    "icmpv6.opt.prefix.valid_lifetime",
    "icmpv6.opt.prefix.preferred_lifetime",
    "icmpv6.opt.prefix",
    "icmpv6.opt.route_info.flag",
    "icmpv6.opt.route_info.flag.route_preference",
    "icmpv6.opt.route_info.flag.reserved",
    "icmpv6.opt.route_lifetime",
    "icmpv6.opt.mtu",
    "icmpv6.opt.advertisement_interval",
    "icmpv6.opt.rdnss.lifetime",
    "icmpv6.opt.rdnss",
    "icmpv6.unknown_data.expert",
    "icmpv6.undecoded.option",
    "icmpv6.mtu",
    "icmpv6.pointer",
    "icmpv6.mld.maximum_response_delay",
    "icmpv6.mld.multicast_address",
    "icmpv6.mld.maximum_response_code",
    "icmpv6.mld.flag",
    "icmpv6.mld.flag.s",
    "icmpv6.mld.flag.qrv",
    "icmpv6.mld.flag.reserved",
    "icmpv6.mld.qqi",
    "icmpv6.mld.nb_sources",
    "icmpv6.mld.source_address",
    "icmpv6.mldr.nb_mcast_records",
    "icmpv6.mldr.mar",
    "icmpv6.mldr.mar.record_type",
    "icmpv6.mldr.mar.aux_data_len",
    "icmpv6.mldr.mar.nb_sources",
    "icmpv6.mldr.mar.multicast_address",
    "icmpv6.mldr.mar.source_address",
    "icmpv6.mldr.mar.auxiliary_data",
    "icmpv6.opt.home_agent_preference",
    "icmpv6.opt.home_agent_lifetime",
    "icmpv6.opt.captive_portal",
    "icmpv6.opt.pref64.scaled_lifetime",
    "icmpv6.opt.pref64.plc",
    "icmpv6.opt.pref64.prefix",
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
    "tcp.analysis.partial_ack",
    "tcp.analysis.ambiguous_ack",
    "tcp.reassembled.length",
    "tcp.segment.count",
    "tcp.segment",
    "tcp.segments",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "udp.checksum",
    "udp.checksum.status",
    "udp.stream",
    "udp.time_relative",
    "udp.time_delta",
    "udp.payload",
    "dns.id",
    "dns.flags",
    "dns.count.queries",
    "dns.count.answers",
    "dns.qry.name",
    "dns.qry.type",
    "dns.a",
    "dns.srv.instance",
    "dns.srv.service",
    "dns.srv.proto",
    "dns.srv.name",
    "dns.srv.priority",
    "dns.srv.weight",
    "dns.srv.port",
    "dns.srv.target",
    "dns.qry.class",
    "dns.qry.name.len",
    "dns.count.labels",
    "dns.count.auth_rr",
    "dns.count.add_rr",
    "dns.count.zones",
    "dns.count.prerequisites",
    "dns.count.updates",
    "dns.resp.name",
    "dns.resp.type",
    "dns.resp.class",
    "dns.resp.ttl",
    "dns.resp.len",
    "dns.resp.ext_rcode",
    "dns.resp.edns0_version",
    "dns.resp.z",
    "dns.resp.z.reserved",
    "dns.rr.udp_payload_size",
    "dns.aaaa",
    "dns.cname",
    "dns.ns",
    "dns.mb",
    "dns.mg",
    "dns.mr",
    "dns.dname",
    "dns.ptr.domain_name",
    "dns.mx.preference",
    "dns.mx.mail_exchange",
    "dns.txt",
    "dns.txt.length",
    "dns.soa.mname",
    "dns.soa.rname",
    "dns.soa.serial_number",
    "dns.soa.refresh_interval",
    "dns.soa.retry_interval",
    "dns.soa.expire_limit",
    "dns.soa.minimum_ttl",
    "dns.naptr.order",
    "dns.naptr.preference",
    "dns.naptr.flags_length",
    "dns.naptr.flags",
    "dns.naptr.service_length",
    "dns.naptr.service",
    "dns.naptr.regex_length",
    "dns.naptr.regex",
    "dns.naptr.replacement_length",
    "dns.naptr.replacement",
    "dns.hinfo.cpu_length",
    "dns.hinfo.cpu",
    "dns.hinfo.os_length",
    "dns.hinfo.os",
    "dns.wks.address",
    "dns.wks.protocol",
    "dns.wks.bits",
    "dns.minfo.r",
    "dns.minfo.e",
    "dns.null",
    "dns.caa.flags",
    "dns.caa.issue",
    "dns.caa.issuewild",
    "dns.caa.iodef",
    "dns.caa.unknown",
    "dns.caa.tag_length",
    "dns.caa.tag",
    "dns.caa.value",
    "dns.extraneous.data",
    "dns.extraneous.length",
    "dns.extraneous",
    "dns.rrsig.type_covered",
    "dns.rrsig.algorithm",
    "dns.rrsig.labels",
    "dns.rrsig.original_ttl",
    "dns.rrsig.signature_expiration",
    "dns.rrsig.signature_inception",
    "dns.rrsig.key_tag",
    "dns.rrsig.signers_name",
    "dns.rrsig.signature",
    "dns.dnskey.flags",
    "dns.dnskey.protocol",
    "dns.dnskey.algorithm",
    "dns.dnskey.key_id",
    "dns.dnskey.public_key",
    "dns.key_id_buffer_too_short",
    "dns.ds.key_id",
    "dns.ds.algorithm",
    "dns.ds.digest_type",
    "dns.ds.digest",
    "dns.nsec.next_domain_name",
    "dns.nsec3.algo",
    "dns.nsec3.flags",
    "dns.nsec3.iterations",
    "dns.nsec3.salt_length",
    "dns.nsec3.salt_value",
    "dns.nsec3.hash_length",
    "dns.nsec3.hash_value",
    "dns.svcb.svcpriority",
    "dns.svcb.targetname",
    "dns.svcb.svcparam.key",
    "dns.svcb.svcparam.value.length",
    "dns.svcb.svcparam.value",
    "dns.svcb.svcparam",
    "dns.svcb.svcparam.mandatory.key",
    "dns.svcb.svcparam.alpn.length",
    "dns.svcb.svcparam.alpn",
    "dns.svcb.svcparam.port",
    "dns.svcb.svcparam.ipv4hint.ip",
    "dns.svcb.svcparam.ipv6hint.ip",
    "dns.svcb.svcparam.dohpath",
    "dns.svcb.svcparam.odohconfig",
    "dns.svcb.svcparam.echconfig",
    "dns.opt",
    "dns.opt.code",
    "dns.opt.len",
    "dns.opt.data",
    "dns.opt.dau",
    "dns.opt.dhu",
    "dns.opt.n3u",
    "dns.opt.client.family",
    "dns.opt.client.netmask",
    "dns.opt.client.scope",
    "dns.opt.client.addr",
    "dns.opt.client.addr4",
    "dns.opt.client.addr6",
    "dns.opt.cookie.client",
    "dns.opt.cookie.server",
    "dns.opt.edns_tcp_keepalive.timeout",
    "dns.opt.padding",
    "dns.opt.chain.fqdn",
    "dns.opt.ext_error.info_code",
    "dns.opt.ext_error.extra_text",
    "dns.opt.agent_domain",
    "dns.opt.zoneversion.labelcount",
    "dns.opt.zoneversion.type",
    "dns.opt.zoneversion.soa",
    "dns.opt.zoneversion.version",
    "dns.qry.qu",
    "dns.resp.cache_flush",
    "dns.length",
    "dns.unsolicited",
    "dns.response_to",
    "dns.time",
    "dns.retransmission",
    "dns.retransmit_request_in",
    "dns.retransmit_response_in",
    "dns.retransmit_request",
    "dns.retransmit_response",
    "dns.spf",
    "dns.spf.length",
    "http.request.method",
    "http.request.uri",
    "http.request.version",
    "http.response.code",
    "http.host",
    "http.content_length",
    "http.request",
    "http.response",
    "ah.next_header",
    "ah.length",
    "ah.spi",
    "ah.sequence",
    "esp.spi",
    "esp.sequence",
    "ntp.flags",
    "ntp.flags.li",
    "ntp.flags.vn",
    "ntp.flags.mode",
    "ntp.stratum",
    "ntp.ppoll",
    "ntp.precision",
    "igmp.type",
    "igmp.version",
    "igmp.maddr",
    "vrrp.typever",
    "vrrp.version",
    "vrrp.type",
    "vrrp.virt_rtr_id",
    "vrrp.prio",
    "vrrp.addr_count",
    "sctp.srcport",
    "sctp.dstport",
    "sctp.verification_tag",
    "ospf.version",
    "ospf.msg",
    "ospf.packet_length",
    "ospf.srcrouter",
    "ospf.area_id",
    "dhcpv6.msgtype",
    "dhcpv6.xid",
    "dhcp.type",
    "dhcp.hw.type",
    "dhcp.hw.len",
    "dhcp.hops",
    "dhcp.id",
    "dhcp.ip.client",
    "dhcp.ip.your",
    "dhcp.ip.server",
    "dhcp.ip.relay",
    "dhcp.hw.mac_addr",
    "dhcp.option.subnet_mask",
    "dhcp.option.router",
    "dhcp.option.time_server",
    "dhcp.option.name_server",
    "dhcp.option.domain_name_server",
    "dhcp.option.log_server",
    "dhcp.option.quotes_server",
    "dhcp.option.lpr_server",
    "dhcp.option.impress_server",
    "dhcp.option.resource_location_server",
    "dhcp.option.hostname",
    "dhcp.option.boot_file_size",
    "dhcp.option.merit_dump_file",
    "dhcp.option.domain_name",
    "dhcp.option.swap_server",
    "dhcp.option.root_path",
    "dhcp.option.extension_path",
    "dhcp.option.ip_forwarding",
    "dhcp.option.non_local_source_routing",
    "dhcp.option.policy_filter.ip",
    "dhcp.option.policy_filter.subnet_mask",
    "dhcp.option.max_datagram_reassembly_size",
    "dhcp.option.default_ip_ttl",
    "dhcp.option.path_mtu_aging_timeout",
    "dhcp.option.path_mtu_plateau_table_item",
    "dhcp.option.interface_mtu",
    "dhcp.option.all_subnets_are_local",
    "dhcp.option.broadcast_address",
    "dhcp.option.perform_mask_discovery",
    "dhcp.option.mask_supplier",
    "dhcp.option.perform_router_discover",
    "dhcp.option.router_solicitation_address",
    "dhcp.option.static_route.ip",
    "dhcp.option.static_route.router",
    "dhcp.option.trailer_encapsulation",
    "dhcp.option.arp_cache_timeout",
    "dhcp.option.ethernet_encapsulation",
    "dhcp.option.tcp_default_ttl",
    "dhcp.option.tcp_keepalive_interval",
    "dhcp.option.tcp_keepalive_garbage",
    "dhcp.option.nis_domain",
    "dhcp.option.nis_server",
    "dhcp.option.ntp_server",
    "dhcp.option.netbios_over_tcpip_name_server",
    "dhcp.option.netbios_over_tcpip_dd_name_server",
    "dhcp.option.netbios_over_tcpip_node_type",
    "dhcp.option.netbios_over_tcpip_scope",
    "dhcp.option.xwindows_system_font_server",
    "dhcp.option.xwindows_system_display_manager",
    "dhcp.option.requested_ip_address",
    "dhcp.option.ip_address_lease_time",
    "dhcp.option.option_overload",
    "dhcp.option.dhcp",
    "dhcp.option.dhcp_server_id",
    "dhcp.option.request_list_item",
    "dhcp.option.message",
    "dhcp.option.dhcp_max_message_size",
    "dhcp.option.renewal_time_value",
    "dhcp.option.rebinding_time_value",
    "dhcp.option.vendor_class_id",
    "dhcp.option.nis_plus_domain",
    "dhcp.option.nis_plus_server",
    "dhcp.option.tftp_server_name",
    "dhcp.option.bootfile_name",
    "dhcp.option.mobile_ip_home_agent",
    "dhcp.option.smtp_server",
    "dhcp.option.pop3_server",
    "dhcp.option.nntp_server",
    "dhcp.option.default_www_server",
    "dhcp.option.default_finger_server",
    "dhcp.option.default_irc_server",
    "dhcp.option.streettalk_server",
    "dhcp.option.streettalk_da_server",
    "dhcp.option.client_system_architecture",
    "dhcp.option.private_proxy_autodiscovery",
    "dhcp.secs",
    "dhcp.flags",
    "dhcp.server",
    "dhcp.file",
    "dhcp.cookie",
    "dhcp.option.type",
    "dhcp.option.end",
    "dhcp.option.length",
    "dhcp.fqdn.flags",
    "dhcp.fqdn.mbz",
    "dhcp.fqdn.n",
    "dhcp.fqdn.e",
    "dhcp.fqdn.o",
    "dhcp.fqdn.s",
    "dhcp.fqdn.rcode1",
    "dhcp.fqdn.rcode2",
    "dhcp.fqdn.name",
    "lldp.chassis.subtype",
    "lldp.port.subtype",
    "lldp.time_to_live",
    "mpls.label",
    "mpls.exp",
    "mpls.bottom",
    "mpls.ttl",
    "dccp.srcport",
    "dccp.dstport",
    "dccp.data_offset",
    "dccp.ccval",
    "dccp.cscov",
    "dccp.checksum",
    "dccp.type",
    "tls.record.content_type",
    "tls.record.opaque_type",
    "tls.record.version",
    "tls.record.length",
    "tls.handshake.type",
    "tls.handshake.length",
    "tls.handshake.version",
    "tls.handshake.session_id_length",
    "tls.handshake.session_id",
    "tls.handshake.cipher_suites_length",
    "tls.handshake.ciphersuite",
    "tls.handshake.comp_methods_length",
    "tls.handshake.comp_method",
    "tls.handshake.extensions_length",
    "tls.handshake.extension.type",
    "tls.handshake.extension.len",
    "tls.handshake.extensions_server_name_list_len",
    "tls.handshake.extensions_server_name_type",
    "tls.handshake.extensions_server_name_len",
    "tls.handshake.extensions_server_name",
    "tls.handshake.extensions_alpn_len",
    "tls.handshake.extensions_alpn_str_len",
    "tls.handshake.extensions_alpn_str",
    "tls.handshake.extensions.supported_versions_len",
    "tls.handshake.extensions.supported_version",
    "tls.handshake.random",
    "tls.handshake.random_time",
    "tls.handshake.random_bytes",
    "tls.handshake.extensions_supported_groups_length",
    "tls.handshake.extensions_supported_group",
    "tls.handshake.extensions_ec_point_formats_length",
    "tls.handshake.extensions_ec_point_format",
    "tls.handshake.sig_hash_alg_len",
    "tls.handshake.sig_hash_alg",
    "tls.handshake.sig_hash_hash",
    "tls.handshake.sig_hash_sig",
    "tls.handshake.extensions.session_ticket",
    "tls.extension.psk_ke_modes_length",
    "tls.extension.psk_ke_mode",
    "tls.handshake.extensions_key_share_client_length",
    "tls.handshake.extensions_key_share_group",
    "tls.handshake.extensions_key_share_key_exchange_length",
    "tls.handshake.extensions_key_share_key_exchange",
    "tls.handshake.extensions_key_share_selected_group",
    "tls.handshake.extensions_reneg_info_len",
    "tls.handshake.ja3_full",
    "tls.handshake.ja3",
    "tls.handshake.ja3s_full",
    "tls.handshake.ja3s",
    "tls.handshake.ja4",
    "tls.handshake.ja4_r",
    "tls.handshake.extensions.psk.identities.length",
    "tls.handshake.extensions.psk.identity.identity_length",
    "tls.handshake.extensions.psk.identity.identity",
    "tls.handshake.extensions.psk.identity.obfuscated_ticket_age",
    "tls.handshake.extensions.psk.binders_len",
    "tls.handshake.extensions.psk.binders",
    "tls.handshake.extensions.psk.identity.selected",
    "tls.alert_message",
    "tls.alert_message.level",
    "tls.alert_message.desc",
    "tls.change_cipher_spec",
    "tls.app_data",
    "tls.app_data_proto",
    "tls.handshake.server_curve_type",
    "tls.handshake.server_named_curve",
    "tls.handshake.server_point_len",
    "tls.handshake.server_point",
    "tls.handshake.sig_len",
    "tls.handshake.sig",
    "tls.handshake.p_len",
    "tls.handshake.p",
    "tls.handshake.g_len",
    "tls.handshake.g",
    "tls.handshake.ys_len",
    "tls.handshake.ys",
    "tls.handshake.yc_len",
    "tls.handshake.yc",
    "tls.handshake.client_point_len",
    "tls.handshake.client_point",
    "tls.handshake.epms_len",
    "tls.handshake.epms",
    "tls.handshake.cert_types_count",
    "tls.handshake.cert_type",
    "tls.handshake.dnames_len",
    "tls.handshake.dname_len",
    "tls.handshake.dname",
    "tls.handshake.client_cert_vrfy.sig_len",
    "tls.handshake.client_cert_vrfy.sig",
    "tls.handshake.session_ticket_lifetime_hint",
    "tls.handshake.session_ticket_length",
    "tls.handshake.session_ticket",
    "tls.resumed",
    "tls.handshake.certificates_length",
    "tls.handshake.certificates",
    "tls.handshake.certificate",
    "tls.handshake.certificate_length",
];

/// Fields `-e` can print and filters can test but the default table has no column for: link-layer
/// detail (address bits and OUIs, 802.3 lengths, VLAN tags, ARP sizes and kinds).
pub const EXTRA: &[&str] = &[
    "eth.padding",
    "eth.trailer",
    "eth.fcs",
    "eth.fcs.status",
    "vlan.trailer",
    "eth.len",
    "eth.invalid_lentype",
    "eth.dst.oui",
    "eth.src.oui",
    "eth.addr.oui",
    "vlan.len",
    "vlan.etype",
    "arp.hw.type",
    "arp.proto.type",
    "arp.hw.size",
    "arp.proto.size",
    "arp.dst.hw_mac",
    "arp.src.hw",
    "arp.dst.hw",
    "arp.src.proto",
    "arp.dst.proto",
    "arp.isgratuitous",
    "arp.isprobe",
    "arp.isannouncement",
];

/// Values the dissector records only for filter fields derived from them (`vlan.id` reads
/// `vlan.tci`). Not fields of tshark, so `-e` does not accept them.
pub const HIDDEN: &[&str] = &["vlan.tci", "ieee8021ad.tci"];

/// Endpoint selectors available to -e in addition to the fixed TSV schema.
pub const ENDPOINTS: &[(&str, &str, &str)] = &[
    ("eth.addr", "eth.dst", "eth.src"),
    ("ip.addr", "ip.src", "ip.dst"),
    ("ipv6.addr", "ipv6.src", "ipv6.dst"),
    ("tcp.port", "tcp.srcport", "tcp.dstport"),
    ("dccp.port", "dccp.srcport", "dccp.dstport"),
    ("sctp.port", "sctp.srcport", "sctp.dstport"),
    ("udp.port", "udp.srcport", "udp.dstport"),
    // With resolution disabled, the host fields present numeric addresses.
    ("eth.dst_resolved", "eth.dst", "eth.dst"),
    ("eth.src_resolved", "eth.src", "eth.src"),
    ("eth.addr_resolved", "eth.dst", "eth.src"),
    ("ip.src_host", "ip.src", "ip.src"),
    ("ip.dst_host", "ip.dst", "ip.dst"),
    ("ip.host", "ip.src", "ip.dst"),
    ("ipv6.src_host", "ipv6.src", "ipv6.src"),
    ("ipv6.dst_host", "ipv6.dst", "ipv6.dst"),
    ("ipv6.host", "ipv6.src", "ipv6.dst"),
];

/// True if a selector reads one or both endpoint fields under another name.
#[must_use]
pub fn is_endpoint(name: &str) -> bool {
    ENDPOINTS.iter().any(|&(alias, _, _)| alias == name)
}

/// The fields whose values `name` shows: two for `ip.addr` and the like, else twice the same.
#[must_use]
pub fn sources(name: &str) -> (&str, &str) {
    ENDPOINTS
        .iter()
        .find(|&&(alias, _, _)| alias == name)
        .map_or((name, name), |&(_, a, b)| (a, b))
}

/// Endpoint pairs retain the frame's dissection order, including quotes.
pub fn output_values<'a>(fields: &'a Fields, name: &'a str) -> impl Iterator<Item = &'a str> {
    let (a, b) = sources(name);
    fields
        .0
        .iter()
        .filter_map(move |(n, v)| (*n == a || *n == b).then_some(v.as_str()))
}

/// True if `name` is a field this analyzer can emit (the oracle's "supported" set).
#[must_use]
pub fn is_supported_field(name: &str) -> bool {
    COLUMNS.contains(&name) || EXTRA.contains(&name) || is_endpoint(name)
}

/// All values of field `name` in a dissected frame, in dissection order (empty if absent).
///
/// `frame.number` comes from the frame itself, everything else from the dissector. An empty value
/// is a value (`Host:` with nothing after it): it shows as an empty place between aggregators.
#[must_use]
pub fn field_values(fr: &Frame<'_>, fields: &Fields, name: &str) -> Vec<String> {
    if name == "frame.number" {
        return vec![fr.number.to_string()];
    }
    output_values(fields, name).map(str::to_owned).collect()
}

/// The values of `name` inside its `layer`-th protocol instance (counting from 1), as `field#N`
/// selects them. IP version fields mark IP layers. Other instances are consecutive runs, so the packet
/// quoted inside an ICMP error is the second `ip` layer.
#[must_use]
pub fn field_layer_values(
    fr: &Frame<'_>,
    fields: &Fields,
    name: &str,
    layer: usize,
) -> Vec<String> {
    if name == "frame.number" {
        return if layer == 1 {
            vec![fr.number.to_string()]
        } else {
            Vec::new()
        };
    }
    field_layer_iter(fields, name, layer)
        .map(str::to_owned)
        .collect()
}

/// Borrow the dissected values in a single protocol instance. The synthetic
/// frame number lives on the frame and is handled by the caller.
pub fn field_layer_iter<'a>(
    fields: &'a Fields,
    name: &'a str,
    layer: usize,
) -> impl Iterator<Item = &'a str> {
    let (a, b) = sources(name);
    let proto = name.split('.').next().unwrap_or(name);
    let mut count = 0;
    let mut prev: Option<&str> = None;
    let mut v4 = 0;
    let mut v6 = 0;
    let mut hidden = false;
    // tshark groups ip.version#N by family: IPv4 first, then the
    // generated version from IPv6 layer N, regardless of wire order.
    let generated = (name == "ip.version")
        .then(|| {
            layer
                .checked_sub(1)
                .and_then(|i| fields.get_all("ipv6.version").nth(i))
        })
        .flatten();
    fields
        .0
        .iter()
        .filter_map(move |(n, v)| {
            if matches!(proto, "ip" | "ipv6") {
                let ipv6_version = hidden && *n == "ip.version";
                hidden = *n == "ipv6.version";
                if hidden {
                    v6 += 1;
                } else if ipv6_version {
                    return None;
                } else if *n == "ip.version" {
                    v4 += 1;
                }
                let current = if proto == "ipv6" { v6 } else { v4 };
                return (current == layer && (*n == a || *n == b)).then_some(v.as_str());
            }
            let p = n.split('.').next().unwrap_or(n);
            if p == proto && prev != Some(proto) {
                count += 1;
            }
            prev = Some(p);
            (count == layer && (*n == a || *n == b)).then_some(v.as_str())
        })
        .chain(generated)
}

/// Dissect a capture record for a table, including its Ethernet payload
/// boundary and interface, before discarding the original packet block.
#[must_use]
pub fn record_fields(
    fr: &Frame<'_>,
    info: &crate::capture::RecordInfo<'_>,
    flows: &mut Flows,
    compat: Compat,
) -> Fields {
    let mut fields = Fields::default();
    crate::dissect::FieldPlan::default().extract_record(
        fr,
        compat,
        &mut fields,
        false,
        None,
        Some(info),
    );
    if let Some(note) = flows.annotate(fr, &fields) {
        note.apply(&mut fields);
    }
    info.interface.add_fields(&mut fields);
    fields
}

/// Writes the TSV header row ([`COLUMNS`]).
///
/// # Errors
///
/// Only the errors of `out`.
pub fn write_tsv_header(out: &mut impl std::io::Write) -> std::io::Result<()> {
    out.write_all(COLUMNS.join("\t").as_bytes())?;
    out.write_all(b"\n")
}

/// A table cell with the controls from BEL to CR written as C escapes, as tshark does.
#[must_use]
pub fn escape_controls(v: &str) -> std::borrow::Cow<'_, str> {
    if !v.bytes().any(|b| (7..=13).contains(&b)) {
        return std::borrow::Cow::Borrowed(v);
    }
    let mut out = String::with_capacity(v.len() + 2);
    for c in v.chars() {
        let letter = match c {
            '\x07' => Some('a'),
            '\x08' => Some('b'),
            '\t' => Some('t'),
            '\n' => Some('n'),
            '\x0b' => Some('v'),
            '\x0c' => Some('f'),
            '\r' => Some('r'),
            _ => None,
        };
        match letter {
            Some(l) => {
                out.push('\\');
                out.push(l);
            }
            None => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Writes the TSV row of a frame already dissected into `fields`.
///
/// # Errors
///
/// Only the errors of `out`.
pub fn write_tsv_row(
    out: &mut impl std::io::Write,
    fr: &Frame<'_>,
    fields: &Fields,
) -> std::io::Result<()> {
    for (i, c) in COLUMNS.iter().enumerate() {
        if i > 0 {
            out.write_all(b"\t")?;
        }
        if *c == "frame.number" {
            write!(out, "{}", fr.number)?;
        } else {
            for (k, v) in fields.get_all(c).enumerate() {
                if k > 0 {
                    out.write_all(b"|")?;
                }
                out.write_all(escape_controls(v).as_bytes())?;
            }
        }
    }
    out.write_all(b"\n")
}

/// Renders frames (in file order) as TSV with tshark's default preferences: a header row of
/// [`COLUMNS`], then one row per frame.
#[must_use]
pub fn to_tsv(frames: &[Frame<'_>], compat: Compat) -> String {
    to_tsv_with(frames, compat, Prefs::default())
}

/// [`to_tsv`] with the sequence analysis preferences given.
#[must_use]
pub fn to_tsv_with(frames: &[Frame<'_>], compat: Compat, prefs: Prefs) -> String {
    let mut out = Vec::new();
    let mut flows = Flows::new(prefs, Limits::default());
    // Writing to a Vec cannot fail.
    let _ = write_tsv_header(&mut out);
    for fr in frames {
        let fields = flows.dissect(fr, compat);
        let _ = write_tsv_row(&mut out, fr, &fields);
    }
    String::from_utf8_lossy(&out).into_owned()
}
