//! Which protocol tshark names for a TCP or UDP port. `tools/oracle/scan_protocols.py` writes the
//! tables: port, bits of the releases (see `bit`) where it is the destination port and where it is
//! the source port, name.

use crate::dissect::Compat;

pub(crate) const TCP: &[(u16, u8, u8, &str)] = &[
    (7, 31, 31, "echo"),
    (9, 23, 23, "discard"),
    (13, 31, 31, "daytime"),
    (19, 31, 31, "chargen"),
    (20, 31, 31, "ftp-data"),
    (21, 31, 31, "ftp"),
    (22, 31, 31, "ssh"),
    (23, 31, 31, "telnet"),
    (25, 31, 31, "smtp"),
    (37, 31, 31, "time"),
    (42, 31, 31, "winsrepl"),
    (49, 31, 31, "tacplus"),
    (53, 31, 31, "dns"),
    (70, 31, 31, "gopher"),
    (88, 31, 31, "kerberos"),
    (102, 31, 31, "tpkt"),
    (110, 31, 31, "pop"),
    (111, 31, 31, "rpc"),
    (119, 31, 31, "nntp"),
    (123, 31, 31, "ntp"),
    (139, 31, 31, "nbss"),
    (143, 31, 31, "imap"),
    (161, 31, 31, "snmp"),
    (162, 31, 31, "snmp"),
    (179, 8, 8, "bgp"),
    (199, 31, 31, "smux"),
    (210, 31, 31, "z3950"),
    (324, 31, 31, "tls"),
    (443, 31, 31, "tls"),
    (445, 31, 31, "nbss"),
    (464, 31, 31, "kpasswd"),
    (465, 31, 31, "tls"),
    (500, 31, 31, "isakmp"),
    (502, 20, 20, "mbtcp"),
    (512, 31, 31, "exec"),
    (513, 31, 31, "rlogin"),
    (514, 31, 31, "rsh"),
    (515, 31, 31, "lpd"),
    (524, 31, 31, "ncp"),
    (547, 31, 31, "dhcpv6.bulk_leasequery"),
    (548, 31, 31, "dsi"),
    (554, 31, 31, "rtsp"),
    (587, 31, 31, "smtp"),
    (631, 23, 23, "tls"),
    (636, 31, 31, "tls"),
    (639, 31, 31, "msdp"),
    (674, 31, 31, "acap"),
    (705, 31, 31, "agentx"),
    (802, 31, 31, "tls"),
    (853, 31, 31, "tls"),
    (854, 31, 31, "dlep"),
    (862, 31, 31, "twamp.control"),
    (873, 31, 31, "rsync"),
    (925, 11, 11, "acdr"),
    (993, 31, 31, "tls"),
    (995, 31, 31, "tls"),
    (1080, 31, 31, "socks"),
    (1099, 31, 31, "rmi"),
    (1102, 31, 31, "idmp"),
    (1153, 31, 31, "c1222"),
    (1194, 31, 31, "openvpn"),
    (1213, 31, 31, "gift"),
    (1300, 31, 31, "tls"),
    (1344, 31, 31, "icap"),
    (1533, 31, 31, "sametime"),
    (1547, 31, 31, "laplink"),
    (1723, 31, 31, "pptp"),
    (1861, 31, 31, "vicp"),
    (1863, 31, 31, "msnms"),
    (1883, 31, 31, "mqtt"),
    (1935, 31, 31, "rtmpt"),
    (1998, 31, 31, "xot"),
    (2099, 31, 31, "h501"),
    (2123, 31, 31, "gtp"),
    (2152, 31, 31, "gtp"),
    (2221, 31, 31, "tls"),
    (2234, 31, 31, "slsk"),
    (2240, 31, 31, "slsk"),
    (2269, 31, 31, "mikey"),
    (2321, 31, 31, "tpm"),
    (2322, 31, 31, "tpm"),
    (2345, 31, 31, "knet"),
    (2401, 31, 31, "cvspserver"),
    (2404, 31, 31, "iec60870_104"),
    (2427, 31, 31, "mgcp"),
    (2443, 31, 31, "tls"),
    (2501, 31, 31, "kismet"),
    (2502, 31, 31, "kdsp"),
    (2571, 31, 31, "r3"),
    (2600, 8, 8, "zebra"),
    (2727, 31, 31, "mgcp"),
    (2812, 31, 31, "atmtcp"),
    (2944, 31, 31, "megaco"),
    (2945, 31, 31, "h248"),
    (3002, 31, 31, "gsm_ipa"),
    (3003, 31, 31, "gsm_ipa"),
    (3006, 31, 31, "gsm_ipa"),
    (3014, 31, 31, "ndps"),
    (3016, 31, 31, "ndps"),
    (3017, 31, 31, "ndps"),
    (3018, 31, 31, "ndps"),
    (3019, 31, 31, "ndps"),
    (3050, 31, 31, "gdsdb"),
    (3200, 23, 23, "sapni"),
    (3249, 31, 31, "tls"),
    (3250, 31, 31, "tls"),
    (3251, 31, 31, "tls"),
    (3252, 31, 31, "tls"),
    (3300, 22, 22, "saprfc"),
    (3306, 31, 31, "mysql"),
    (3357, 31, 31, "ax4000"),
    (3369, 31, 31, "ndps"),
    (3386, 31, 31, "gtpprime"),
    (3452, 31, 31, "sabp"),
    (3478, 31, 31, "stun"),
    (3496, 31, 31, "tls"),
    (3567, 31, 31, "dof"),
    (3632, 31, 31, "distcc"),
    (3724, 31, 31, "wow"),
    (3863, 31, 31, "asap"),
    (3868, 31, 31, "diameter"),
    (4059, 20, 20, "dlms"),
    (4222, 31, 31, "gsm_ipa"),
    (4223, 31, 31, "tfp"),
    (4249, 31, 31, "gsm_ipa"),
    (4250, 31, 31, "gsm_ipa"),
    (4551, 31, 31, "mih"),
    (4555, 31, 31, "rsip"),
    (4556, 31, 31, "tcpcl"),
    (4730, 31, 31, "gearman"),
    (4739, 31, 31, "cflow"),
    (4788, 31, 31, "xmcp"),
    (4880, 31, 31, "hislip"),
    (5000, 31, 31, "gsm_ipa"),
    (5010, 31, 31, "ipsictl"),
    (5060, 31, 31, "sip"),
    (5061, 31, 31, "tls"),
    (5201, 23, 23, "iperf3"),
    (5253, 31, 31, "netsync"),
    (5353, 31, 31, "dns"),
    (5445, 31, 31, "artemis"),
    (5500, 31, 31, "vnc"),
    (5501, 31, 31, "vnc"),
    (5534, 31, 31, "slsk"),
    (5671, 31, 31, "tls"),
    (5683, 31, 31, "coap"),
    (5684, 31, 31, "tls"),
    (5701, 31, 31, "hzlcst"),
    (5868, 31, 31, "tls"),
    (5900, 31, 31, "vnc"),
    (5901, 31, 31, "vnc"),
    (5997, 31, 31, "elcom"),
    (6000, 31, 31, "x11"),
    (6001, 31, 31, "x11"),
    (6002, 31, 31, "x11"),
    (6003, 31, 31, "x11"),
    (6004, 31, 31, "x11"),
    (6005, 31, 31, "x11"),
    (6006, 31, 31, "x11"),
    (6007, 31, 31, "x11"),
    (6008, 31, 31, "x11"),
    (6009, 31, 31, "x11"),
    (6010, 31, 31, "x11"),
    (6011, 31, 31, "x11"),
    (6012, 31, 31, "x11"),
    (6013, 31, 31, "x11"),
    (6014, 31, 31, "x11"),
    (6015, 31, 31, "x11"),
    (6016, 31, 31, "x11"),
    (6017, 31, 31, "x11"),
    (6018, 31, 31, "x11"),
    (6019, 31, 31, "x11"),
    (6020, 31, 31, "x11"),
    (6021, 31, 31, "x11"),
    (6022, 31, 31, "x11"),
    (6023, 31, 31, "x11"),
    (6024, 31, 31, "x11"),
    (6025, 31, 31, "x11"),
    (6026, 31, 31, "x11"),
    (6027, 31, 31, "x11"),
    (6028, 31, 31, "x11"),
    (6029, 31, 31, "x11"),
    (6030, 31, 31, "x11"),
    (6031, 31, 31, "x11"),
    (6032, 31, 31, "x11"),
    (6033, 31, 31, "x11"),
    (6034, 31, 31, "x11"),
    (6035, 31, 31, "x11"),
    (6036, 31, 31, "x11"),
    (6037, 31, 31, "x11"),
    (6038, 31, 31, "x11"),
    (6039, 31, 31, "x11"),
    (6040, 31, 31, "x11"),
    (6041, 31, 31, "x11"),
    (6042, 31, 31, "x11"),
    (6043, 31, 31, "x11"),
    (6044, 31, 31, "x11"),
    (6045, 31, 31, "x11"),
    (6046, 31, 31, "x11"),
    (6047, 31, 31, "x11"),
    (6048, 31, 31, "x11"),
    (6049, 31, 31, "x11"),
    (6050, 31, 31, "x11"),
    (6051, 31, 31, "x11"),
    (6052, 31, 31, "x11"),
    (6053, 31, 31, "x11"),
    (6054, 31, 31, "x11"),
    (6055, 31, 31, "x11"),
    (6056, 31, 31, "x11"),
    (6057, 31, 31, "x11"),
    (6058, 31, 31, "x11"),
    (6059, 31, 31, "x11"),
    (6060, 31, 31, "x11"),
    (6061, 31, 31, "x11"),
    (6062, 31, 31, "x11"),
    (6063, 31, 31, "x11"),
    (6068, 31, 31, "ancp"),
    (6084, 31, 31, "reload-framing"),
    (6121, 31, 31, "spdy"),
    (6160, 31, 31, "ecmp"),
    (6346, 31, 31, "gnutella"),
    (6379, 31, 31, "resp"),
    (6566, 22, 0, "sane"),
    (6667, 31, 31, "irc"),
    (6668, 31, 31, "ipdc"),
    (6881, 31, 31, "bittorrent"),
    (6882, 31, 31, "bittorrent"),
    (6883, 31, 31, "bittorrent"),
    (6884, 31, 31, "bittorrent"),
    (6885, 31, 31, "bittorrent"),
    (6886, 31, 31, "bittorrent"),
    (6887, 31, 31, "bittorrent"),
    (6888, 31, 31, "bittorrent"),
    (6889, 31, 31, "bittorrent"),
    (7000, 7, 7, "gryphon"),
    (7000, 16, 16, "uci"),
    (7075, 31, 31, "nano"),
    (7171, 31, 31, "tibia"),
    (7172, 31, 31, "tibia"),
    (7236, 31, 31, "rtsp"),
    (7680, 23, 23, "msdo"),
    (7871, 31, 31, "dpp"),
    (7911, 31, 31, "omapi"),
    (8009, 11, 11, "ajp13"),
    (8023, 31, 31, "r3"),
    (8074, 31, 31, "gadu-gadu"),
    (8085, 8, 8, "woww"),
    (8554, 31, 31, "rtsp"),
    (8567, 31, 31, "dtps"),
    (8883, 31, 31, "tls"),
    (9042, 20, 20, "cql"),
    (9092, 31, 31, "kafka"),
    (9300, 31, 31, "elasticsearch"),
    (9389, 1, 1, "mc-nmf"),
    (9389, 22, 22, "nmf"),
    (9418, 31, 31, "git"),
    (9955, 31, 31, "ardp"),
    (9956, 31, 31, "ajns"),
    (10288, 31, 31, "beep"),
    (10809, 20, 20, "nbd"),
    (11207, 31, 31, "tls"),
    (11211, 31, 31, "memcache"),
    (13400, 31, 31, "doip"),
    (14001, 31, 31, "uma"),
    (15740, 31, 31, "ptpip"),
    (16321, 23, 23, "dect_mitel_rfp"),
    (17500, 31, 31, "db-lsp"),
    (19999, 31, 31, "tls"),
    (24800, 31, 31, "synergy"),
    (27017, 9, 9, "tls"),
    (29418, 9, 9, "ssh"),
    (30013, 23, 23, "saphdb"),
    (30015, 23, 23, "saphdb"),
    (34980, 7, 7, "ecatf"),
    (40000, 23, 23, "sapni"),
    (44322, 31, 31, "pmproxy"),
    (44818, 31, 31, "enip"),
    (48049, 31, 31, "cbsp"),
    (48898, 7, 7, "ams"),
    (57000, 31, 31, "irc"),
];

pub(crate) const UDP: &[(u16, u8, u8, &str)] = &[
    (7, 31, 31, "echo"),
    (9, 23, 23, "discard"),
    (13, 31, 31, "daytime"),
    (19, 31, 31, "chargen"),
    (37, 31, 31, "time"),
    (49, 31, 31, "tacacs"),
    (53, 31, 31, "dns"),
    (67, 31, 31, "dhcp"),
    (68, 31, 31, "dhcp"),
    (69, 31, 31, "tftp"),
    (88, 31, 31, "kerberos"),
    (111, 31, 31, "rpc"),
    (123, 31, 31, "ntp"),
    (137, 31, 31, "nbns"),
    (138, 31, 31, "nbdgm"),
    (173, 31, 31, "xyplex"),
    (213, 31, 31, "ipx"),
    (269, 31, 31, "packetbb"),
    (319, 31, 31, "ptp"),
    (320, 31, 31, "ptp"),
    (389, 31, 31, "cldap"),
    (427, 31, 31, "srvloc"),
    (434, 31, 31, "mip"),
    (464, 31, 31, "kpasswd"),
    (496, 31, 31, "auto_rp"),
    (500, 31, 31, "isakmp"),
    (502, 20, 20, "mbudp"),
    (513, 31, 31, "who"),
    (514, 31, 31, "syslog"),
    (520, 31, 31, "rip"),
    (521, 31, 31, "ripng"),
    (524, 31, 31, "ncp"),
    (525, 31, 31, "tsp"),
    (546, 31, 31, "dhcpv6"),
    (547, 31, 31, "dhcpv6"),
    (631, 31, 31, "cups"),
    (664, 31, 31, "rsp"),
    (698, 31, 31, "olsr"),
    (701, 31, 31, "lmp"),
    (853, 11, 11, "dtls"),
    (854, 31, 31, "dlep"),
    (902, 23, 23, "vmware_hb"),
    (910, 31, 31, "kink"),
    (921, 31, 31, "lwres"),
    (925, 31, 31, "acdr"),
    (1001, 31, 31, "find"),
    (1052, 31, 31, "ddtp"),
    (1113, 31, 31, "ltp"),
    (1153, 31, 31, "c1222"),
    (1194, 31, 31, "openvpn"),
    (1293, 31, 31, "pktc"),
    (1628, 31, 31, "cnip"),
    (1629, 31, 31, "cnip"),
    (1701, 31, 31, "l2tp"),
    (1718, 31, 31, "h225"),
    (1719, 31, 31, "h225"),
    (1745, 31, 31, "msproxy"),
    (1755, 31, 0, "msmms"),
    (2002, 20, 20, "roughtime"),
    (2003, 20, 20, "roughtime"),
    (2099, 31, 31, "h501"),
    (2123, 31, 31, "gtp"),
    (2152, 31, 31, "gtp"),
    (2157, 31, 31, "gprs-ns"),
    (2221, 31, 31, "dtls"),
    (2222, 9, 9, "cipio"),
    (2222, 22, 22, "enip"),
    (2246, 31, 31, "pktc.mtafqdn"),
    (2268, 31, 31, "amt"),
    (2269, 31, 31, "mikey"),
    (2313, 31, 31, "iapp"),
    (2345, 31, 31, "knet"),
    (2887, 31, 31, "wlccp"),
    (2944, 31, 31, "megaco"),
    (2945, 31, 31, "h248"),
    (2948, 31, 31, "wsp"),
    (2949, 31, 31, "wtls"),
    (3000, 31, 31, "dis"),
    (3130, 31, 31, "icp"),
    (3250, 31, 31, "hicp"),
    (3343, 31, 31, "msrcp"),
    (3357, 31, 31, "ax4000"),
    (3386, 31, 31, "gtpprime"),
    (3389, 31, 31, "rdpudp"),
    (3452, 31, 31, "sabp"),
    (3455, 31, 31, "rsvp"),
    (3544, 31, 31, "teredo"),
    (3567, 31, 31, "dof"),
    (3671, 31, 31, "kip"),
    (3702, 22, 22, "xml"),
    (3784, 31, 31, "bfd"),
    (3785, 31, 31, "bfd_echo"),
    (3804, 31, 31, "hiqnet"),
    (3863, 31, 31, "asap"),
    (4059, 20, 20, "dlms"),
    (4305, 31, 31, "bat"),
    (4306, 31, 31, "bat.gw"),
    (4307, 31, 31, "bat.vis"),
    (4341, 31, 31, "lisp-data"),
    (4342, 31, 31, "lisp"),
    (4500, 31, 31, "udpencap"),
    (4533, 31, 31, "armagetronad"),
    (4534, 31, 31, "armagetronad"),
    (4551, 31, 31, "mih"),
    (4555, 31, 31, "rsip"),
    (4569, 31, 31, "iax2"),
    (4729, 31, 31, "gsmtap"),
    (4754, 31, 31, "gre"),
    (4784, 31, 31, "bfd"),
    (4789, 31, 31, "vxlan"),
    (4791, 31, 31, "infiniband"),
    (4937, 23, 23, "lls"),
    (4991, 31, 31, "vrt"),
    (5000, 31, 31, "tapa"),
    (5031, 31, 31, "dmp"),
    (5072, 31, 31, "ayiya"),
    (5094, 31, 31, "hart_ip"),
    (5201, 23, 23, "iperf3"),
    (5246, 31, 31, "capwap"),
    (5247, 31, 31, "capwap.data"),
    (5350, 31, 31, "portcontrol"),
    (5351, 31, 31, "portcontrol"),
    (5353, 31, 31, "mdns"),
    (5355, 31, 31, "llmnr"),
    (5404, 31, 31, "corosync_totemnet"),
    (5405, 31, 31, "corosync_totemnet"),
    (5436, 31, 31, "mipv6"),
    (5567, 31, 31, "dof"),
    (5678, 11, 11, "mndp"),
    (5683, 31, 31, "coap"),
    (5684, 31, 31, "dtls"),
    (5868, 31, 31, "dtls"),
    (6073, 31, 31, "dpnet"),
    (6081, 31, 31, "geneve"),
    (6118, 31, 31, "tipc"),
    (6160, 31, 31, "ecmp"),
    (6277, 31, 31, "dcc"),
    (6635, 31, 31, "mpls"),
    (6784, 31, 31, "bfd"),
    (6970, 31, 31, "rdt"),
    (7074, 31, 31, "tetra"),
    (7075, 31, 31, "nano"),
    (7255, 31, 31, "idn"),
    (7275, 31, 31, "ulp"),
    (7784, 31, 31, "bfd"),
    (7943, 20, 20, "c2p"),
    (8200, 31, 31, "adp"),
    (8472, 22, 22, "vxlan"),
    (8600, 31, 31, "asterix"),
    (8611, 31, 31, "bjnp"),
    (8612, 31, 31, "bjnp"),
    (8613, 31, 31, "bjnp"),
    (8614, 31, 31, "bjnp"),
    (8755, 0, 31, "opensafety"),
    (8767, 31, 31, "ts2"),
    (8805, 31, 31, "pfcp"),
    (8848, 31, 31, "ipvs"),
    (9200, 31, 31, "wsp"),
    (9201, 31, 31, "wtp"),
    (9202, 31, 31, "wtls"),
    (9203, 31, 31, "wtls"),
    (9214, 31, 31, "dvb_ipdc"),
    (9600, 31, 31, "omron"),
    (9875, 31, 31, "sap"),
    (9877, 31, 31, "opensafety_udp"),
    (9899, 31, 31, "sctp"),
    (9901, 31, 31, "enrp"),
    (9955, 31, 31, "ardp"),
    (9956, 31, 31, "ajns"),
    (10253, 31, 31, "wisun.eapol_relay"),
    (10500, 31, 31, "hip"),
    (11211, 31, 31, "memcache"),
    (11273, 31, 31, "vuze-dht"),
    (12000, 31, 31, "llc"),
    (12001, 31, 31, "llc"),
    (12002, 31, 31, "llc"),
    (12003, 31, 31, "llc"),
    (12004, 31, 31, "llc"),
    (12220, 31, 31, "eth"),
    (12222, 31, 31, "lwapp"),
    (12223, 31, 31, "lwapp"),
    (13400, 31, 31, "doip"),
    (14390, 31, 0, "lbtrm"),
    (14391, 31, 0, "lbtrm"),
    (14392, 31, 0, "lbtrm"),
    (14393, 31, 0, "lbtrm"),
    (14394, 31, 0, "lbtrm"),
    (14395, 31, 0, "lbtrm"),
    (14396, 31, 0, "lbtrm"),
    (14397, 31, 0, "lbtrm"),
    (14398, 31, 0, "lbtrm"),
    (14399, 31, 0, "lbtrm"),
    (17220, 31, 31, "ieee1722"),
    (17224, 23, 23, "trdp"),
    (17225, 23, 23, "trdp"),
    (17500, 31, 31, "db-lsp-disc"),
    (17755, 31, 31, "scop"),
    (17756, 31, 31, "scop"),
    (19132, 31, 31, "raknet"),
    (19948, 31, 31, "kdp"),
    (19999, 31, 31, "gprs-ns"),
    (21105, 1, 1, "z21"),
    (21106, 1, 1, "z21"),
    (23272, 31, 31, "a21"),
    (24576, 31, 31, "mint"),
    (24577, 31, 31, "mint"),
    (25826, 31, 31, "collectd"),
    (26000, 31, 31, "quake"),
    (27500, 31, 31, "quakeworld"),
    (27910, 31, 31, "quake2"),
    (27950, 31, 31, "quake3"),
    (27951, 31, 31, "quake3"),
    (27952, 31, 31, "quake3"),
    (27953, 31, 31, "quake3"),
    (27960, 31, 31, "quake3"),
    (27961, 31, 31, "quake3"),
    (27962, 31, 31, "quake3"),
    (27963, 31, 31, "quake3"),
    (30511, 22, 22, "busmirroring"),
    (32000, 31, 31, "uaudp"),
    (32512, 31, 31, "uaudp"),
    (34962, 7, 7, "pn_rt"),
    (34980, 7, 7, "ecatf"),
    (37008, 31, 31, "tzsp"),
    (41170, 31, 31, "manolito"),
    (44818, 31, 31, "enip"),
    (47000, 31, 31, "hcrt"),
    (54328, 31, 31, "elasticsearch"),
    (60001, 31, 31, "ssyncp"),
];

/// The bit of a release in the two tables.
fn bit(compat: Compat) -> u8 {
    match compat {
        Compat::V42 => 1,
        Compat::V44 => 2,
        Compat::V46 => 4,
        Compat::V40 => 8,
        Compat::V46Early => 16,
    }
}

/// The protocol a port selects, as destination (`dst`) or source port.
pub(crate) fn name(
    table: &'static [(u16, u8, u8, &'static str)],
    port: u16,
    dst: bool,
    compat: Compat,
) -> Option<&'static str> {
    let start = table.partition_point(|e| e.0 < port);
    table
        .get(start..)?
        .iter()
        .take_while(|e| e.0 == port)
        .find(|e| (if dst { e.1 } else { e.2 }) & bit(compat) != 0)
        .map(|e| e.3)
}

/// Whether the protocol of a port reads its whole payload, so that any cut of it is short. Swept on
/// 4.2.2, 4.4.19 and 4.6.10 with every protocol of the tables, 8 payloads and 14 cuts; the others
/// read a part that depends on the payload.
pub(crate) fn reads_all(name: &str, tcp: bool, compat: Compat) -> bool {
    match name {
        "chargen" | "discard" => true,
        "memcache" | "rsync" | "rtsp" | "ssh" => tcp,
        "bfd_echo" => !tcp,
        "syslog" => !tcp && !matches!(compat, Compat::V40 | Compat::V42),
        _ => false,
    }
}

/// Whether the protocol of a port waits for the rest of a message that a segment cuts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Waits {
    /// It never does, or what it waits for is modelled elsewhere (HTTP, DNS, TLS).
    #[default]
    No,
    Maybe,
    /// A message starts with its length in these bits of four bytes: a segment that ends before the
    /// first message does shows nothing (observed on 4.2.2, 4.4.7 and 4.6.4 with 21 payloads).
    Length(u32),
    /// See [`Ssh`].
    Ssh,
}

impl Waits {
    /// Swept on 4.2.2, 4.4.7 and 4.6.4 with some 400 payloads and with random conversations of them
    /// for every protocol of [`TCP`]: the ones here never left a segment to the reassembly.
    pub(crate) fn of(name: &str) -> Self {
        match name {
            "ssh" => Self::Ssh,
            "sapni" => Self::Length(u32::MAX),
            "kerberos" => Self::Length(u32::MAX >> 1),
            "chargen" | "cvspserver" | "daytime" | "discard" | "echo" | "exec" | "ftp"
            | "ftp-data" | "gopher" | "irc" | "lpd" | "msnms" | "nntp" | "ntp" | "pop"
            | "rlogin" | "rsh" | "rsync" | "socks" | "telnet" | "time" | "vnc" => Self::No,
            _ => Self::Maybe,
        }
    }

    /// Whether the first message in `payload` goes on in a later segment.
    pub(crate) fn cuts(self, payload: &[u8]) -> bool {
        let Self::Length(bits) = self else {
            return false;
        };
        payload.first_chunk().is_none_or(|length| {
            let length = u32::from_be_bytes(*length) & bits;
            // (SAP: this length is an error)
            length != u32::MAX && length as usize > payload.len() - 4
        })
    }
}

/// What one direction of an SSH connection waits for: from the identification line to the
/// NEWKEYS message the packets are in clear and tshark puts them together, whatever length they
/// claim; after it every segment is dissected on its own (4.2.2, 4.4.7 and 4.6.4).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) enum Ssh {
    #[default]
    Start,
    /// The bytes of a packet that are still to come (as many as fit the counter).
    Clear(u16),
    Encrypted,
}

impl Ssh {
    pub(crate) fn waits(self) -> bool {
        matches!(self, Self::Clear(1..))
    }

    /// Reads a segment. Returns whether its last byte is part of a packet of several segments.
    pub(crate) fn feed(&mut self, mut d: &[u8]) -> bool {
        if let Self::Start = self {
            let line = d
                .starts_with(b"SSH-")
                .then(|| d.iter().position(|&b| b == b'\n'));
            let Some(rest) = line.flatten().and_then(|end| d.get(end + 1..)) else {
                return false;
            };
            (*self, d) = (Self::Clear(0), rest);
        }
        let Self::Clear(left) = *self else {
            return false;
        };
        let later = d.get(usize::from(left)..);
        let Some(mut rest) = later.filter(|rest| left == 0 || !rest.is_empty()) else {
            *self = Self::Clear(left.saturating_sub(u16::try_from(d.len()).unwrap_or(u16::MAX)));
            return true;
        };
        while !rest.is_empty() {
            let end = match rest.first_chunk() {
                Some(length) => u32::from_be_bytes(*length).saturating_add(4) as usize,
                None => 4,
            };
            let Some(next) = rest.get(end..) else {
                *self = Self::Clear(u16::try_from(end - rest.len()).unwrap_or(u16::MAX));
                return true;
            };
            if rest.get(5) == Some(&21) {
                *self = Self::Encrypted;
                return false;
            }
            rest = next;
        }
        *self = Self::Clear(0);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::Waits;

    #[test]
    fn a_length_in_front_of_a_message_says_whether_it_goes_on() {
        let sap = Waits::of("sapni");
        let kerberos = Waits::of("kerberos");
        for (payload, cut) in [
            (&b"abc"[..], true),
            (b"\0\0\0\x04abcd", false),
            (b"\0\0\0\x05abcd", true),
            (b"GET / HTTP/1.1\r\n\r\n", true),
        ] {
            assert_eq!(sap.cuts(payload), cut);
            assert_eq!(kerberos.cuts(payload), cut);
            assert!(!Waits::of("ftp").cuts(payload));
        }
        // Kerberos leaves out the top bit.
        assert!(sap.cuts(b"\x80\0\0\x04abcd"));
        assert!(!kerberos.cuts(b"\x80\0\0\x04abcd"));
        assert!(!sap.cuts(b"\xff\xff\xff\xffabcd"));
    }
}
