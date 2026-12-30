//! Which protocol tshark names for a TCP or UDP port (see `tools/oracle/scan_protocols.py`).

use crate::dissect::Compat;

pub(crate) const TCP: &[(u16, u8, u8, &str)] = &[
    (7, 7, 7, "echo"),
    (9, 7, 7, "discard"),
    (13, 7, 7, "daytime"),
    (19, 7, 7, "chargen"),
    (20, 7, 7, "ftp-data"),
    (21, 7, 7, "ftp"),
    (22, 7, 7, "ssh"),
    (23, 7, 7, "telnet"),
    (25, 7, 7, "smtp"),
    (37, 7, 7, "time"),
    (42, 7, 7, "winsrepl"),
    (49, 7, 7, "tacplus"),
    (53, 7, 7, "dns"),
    (70, 7, 7, "gopher"),
    (88, 7, 7, "kerberos"),
    (102, 7, 7, "tpkt"),
    (110, 7, 7, "pop"),
    (111, 7, 7, "rpc"),
    (119, 7, 7, "nntp"),
    (123, 7, 7, "ntp"),
    (139, 7, 7, "nbss"),
    (143, 7, 7, "imap"),
    (161, 7, 7, "snmp"),
    (162, 7, 7, "snmp"),
    (199, 7, 7, "smux"),
    (210, 7, 7, "z3950"),
    (324, 7, 7, "tls"),
    (443, 7, 7, "tls"),
    (445, 7, 7, "nbss"),
    (464, 7, 7, "kpasswd"),
    (465, 7, 7, "tls"),
    (500, 7, 7, "isakmp"),
    (502, 4, 4, "mbtcp"),
    (512, 7, 7, "exec"),
    (513, 7, 7, "rlogin"),
    (514, 7, 7, "rsh"),
    (515, 7, 7, "lpd"),
    (524, 7, 7, "ncp"),
    (547, 7, 7, "dhcpv6.bulk_leasequery"),
    (548, 7, 7, "dsi"),
    (554, 7, 7, "rtsp"),
    (587, 7, 7, "smtp"),
    (631, 7, 7, "tls"),
    (636, 7, 7, "tls"),
    (639, 7, 7, "msdp"),
    (674, 7, 7, "acap"),
    (705, 7, 7, "agentx"),
    (802, 7, 7, "tls"),
    (853, 7, 7, "tls"),
    (854, 7, 7, "dlep"),
    (862, 7, 7, "twamp.control"),
    (873, 7, 7, "rsync"),
    (925, 3, 3, "acdr"),
    (993, 7, 7, "tls"),
    (995, 7, 7, "tls"),
    (1080, 7, 7, "socks"),
    (1099, 7, 7, "rmi"),
    (1102, 7, 7, "idmp"),
    (1153, 7, 7, "c1222"),
    (1194, 7, 7, "openvpn"),
    (1213, 7, 7, "gift"),
    (1300, 7, 7, "tls"),
    (1344, 7, 7, "icap"),
    (1533, 7, 7, "sametime"),
    (1547, 7, 7, "laplink"),
    (1723, 7, 7, "pptp"),
    (1861, 7, 7, "vicp"),
    (1863, 7, 7, "msnms"),
    (1883, 7, 7, "mqtt"),
    (1935, 7, 7, "rtmpt"),
    (1998, 7, 7, "xot"),
    (2099, 7, 7, "h501"),
    (2123, 7, 7, "gtp"),
    (2152, 7, 7, "gtp"),
    (2221, 7, 7, "tls"),
    (2234, 7, 7, "slsk"),
    (2240, 7, 7, "slsk"),
    (2269, 7, 7, "mikey"),
    (2321, 7, 7, "tpm"),
    (2322, 7, 7, "tpm"),
    (2345, 7, 7, "knet"),
    (2401, 7, 7, "cvspserver"),
    (2404, 7, 7, "iec60870_104"),
    (2427, 7, 7, "mgcp"),
    (2443, 7, 7, "tls"),
    (2501, 7, 7, "kismet"),
    (2502, 7, 7, "kdsp"),
    (2571, 7, 7, "r3"),
    (2727, 7, 7, "mgcp"),
    (2812, 7, 7, "atmtcp"),
    (2944, 7, 7, "megaco"),
    (2945, 7, 7, "h248"),
    (3002, 7, 7, "gsm_ipa"),
    (3003, 7, 7, "gsm_ipa"),
    (3006, 7, 7, "gsm_ipa"),
    (3014, 7, 7, "ndps"),
    (3016, 7, 7, "ndps"),
    (3017, 7, 7, "ndps"),
    (3018, 7, 7, "ndps"),
    (3019, 7, 7, "ndps"),
    (3050, 7, 7, "gdsdb"),
    (3200, 7, 7, "sapni"),
    (3249, 7, 7, "tls"),
    (3250, 7, 7, "tls"),
    (3251, 7, 7, "tls"),
    (3252, 7, 7, "tls"),
    (3300, 6, 6, "saprfc"),
    (3306, 7, 7, "mysql"),
    (3357, 7, 7, "ax4000"),
    (3369, 7, 7, "ndps"),
    (3386, 7, 7, "gtpprime"),
    (3452, 7, 7, "sabp"),
    (3478, 7, 7, "stun"),
    (3496, 7, 7, "tls"),
    (3567, 7, 7, "dof"),
    (3632, 7, 7, "distcc"),
    (3724, 7, 7, "wow"),
    (3863, 7, 7, "asap"),
    (3868, 7, 7, "diameter"),
    (4059, 4, 4, "dlms"),
    (4222, 7, 7, "gsm_ipa"),
    (4223, 7, 7, "tfp"),
    (4249, 7, 7, "gsm_ipa"),
    (4250, 7, 7, "gsm_ipa"),
    (4551, 7, 7, "mih"),
    (4555, 7, 7, "rsip"),
    (4556, 7, 7, "tcpcl"),
    (4730, 7, 7, "gearman"),
    (4739, 7, 7, "cflow"),
    (4788, 7, 7, "xmcp"),
    (4880, 7, 7, "hislip"),
    (5000, 7, 7, "gsm_ipa"),
    (5010, 7, 7, "ipsictl"),
    (5060, 7, 7, "sip"),
    (5061, 7, 7, "tls"),
    (5201, 7, 7, "iperf3"),
    (5253, 7, 7, "netsync"),
    (5353, 7, 7, "dns"),
    (5445, 7, 7, "artemis"),
    (5500, 7, 7, "vnc"),
    (5501, 7, 7, "vnc"),
    (5534, 7, 7, "slsk"),
    (5671, 7, 7, "tls"),
    (5683, 7, 7, "coap"),
    (5684, 7, 7, "tls"),
    (5701, 7, 7, "hzlcst"),
    (5868, 7, 7, "tls"),
    (5900, 7, 7, "vnc"),
    (5901, 7, 7, "vnc"),
    (5997, 7, 7, "elcom"),
    (6000, 7, 7, "x11"),
    (6001, 7, 7, "x11"),
    (6002, 7, 7, "x11"),
    (6003, 7, 7, "x11"),
    (6004, 7, 7, "x11"),
    (6005, 7, 7, "x11"),
    (6006, 7, 7, "x11"),
    (6007, 7, 7, "x11"),
    (6008, 7, 7, "x11"),
    (6009, 7, 7, "x11"),
    (6010, 7, 7, "x11"),
    (6011, 7, 7, "x11"),
    (6012, 7, 7, "x11"),
    (6013, 7, 7, "x11"),
    (6014, 7, 7, "x11"),
    (6015, 7, 7, "x11"),
    (6016, 7, 7, "x11"),
    (6017, 7, 7, "x11"),
    (6018, 7, 7, "x11"),
    (6019, 7, 7, "x11"),
    (6020, 7, 7, "x11"),
    (6021, 7, 7, "x11"),
    (6022, 7, 7, "x11"),
    (6023, 7, 7, "x11"),
    (6024, 7, 7, "x11"),
    (6025, 7, 7, "x11"),
    (6026, 7, 7, "x11"),
    (6027, 7, 7, "x11"),
    (6028, 7, 7, "x11"),
    (6029, 7, 7, "x11"),
    (6030, 7, 7, "x11"),
    (6031, 7, 7, "x11"),
    (6032, 7, 7, "x11"),
    (6033, 7, 7, "x11"),
    (6034, 7, 7, "x11"),
    (6035, 7, 7, "x11"),
    (6036, 7, 7, "x11"),
    (6037, 7, 7, "x11"),
    (6038, 7, 7, "x11"),
    (6039, 7, 7, "x11"),
    (6040, 7, 7, "x11"),
    (6041, 7, 7, "x11"),
    (6042, 7, 7, "x11"),
    (6043, 7, 7, "x11"),
    (6044, 7, 7, "x11"),
    (6045, 7, 7, "x11"),
    (6046, 7, 7, "x11"),
    (6047, 7, 7, "x11"),
    (6048, 7, 7, "x11"),
    (6049, 7, 7, "x11"),
    (6050, 7, 7, "x11"),
    (6051, 7, 7, "x11"),
    (6052, 7, 7, "x11"),
    (6053, 7, 7, "x11"),
    (6054, 7, 7, "x11"),
    (6055, 7, 7, "x11"),
    (6056, 7, 7, "x11"),
    (6057, 7, 7, "x11"),
    (6058, 7, 7, "x11"),
    (6059, 7, 7, "x11"),
    (6060, 7, 7, "x11"),
    (6061, 7, 7, "x11"),
    (6062, 7, 7, "x11"),
    (6063, 7, 7, "x11"),
    (6068, 7, 7, "ancp"),
    (6084, 7, 7, "reload-framing"),
    (6121, 7, 7, "spdy"),
    (6160, 7, 7, "ecmp"),
    (6346, 7, 7, "gnutella"),
    (6379, 7, 7, "resp"),
    (6566, 6, 0, "sane"),
    (6667, 7, 7, "irc"),
    (6668, 7, 7, "ipdc"),
    (6881, 7, 7, "bittorrent"),
    (6882, 7, 7, "bittorrent"),
    (6883, 7, 7, "bittorrent"),
    (6884, 7, 7, "bittorrent"),
    (6885, 7, 7, "bittorrent"),
    (6886, 7, 7, "bittorrent"),
    (6887, 7, 7, "bittorrent"),
    (6888, 7, 7, "bittorrent"),
    (6889, 7, 7, "bittorrent"),
    (7000, 7, 7, "gryphon"),
    (7075, 7, 7, "nano"),
    (7171, 7, 7, "tibia"),
    (7172, 7, 7, "tibia"),
    (7236, 7, 7, "rtsp"),
    (7680, 7, 7, "msdo"),
    (7871, 7, 7, "dpp"),
    (7911, 7, 7, "omapi"),
    (8009, 3, 3, "ajp13"),
    (8023, 7, 7, "r3"),
    (8074, 7, 7, "gadu-gadu"),
    (8554, 7, 7, "rtsp"),
    (8567, 7, 7, "dtps"),
    (8883, 7, 7, "tls"),
    (9042, 4, 4, "cql"),
    (9092, 7, 7, "kafka"),
    (9300, 7, 7, "elasticsearch"),
    (9389, 1, 1, "mc-nmf"),
    (9389, 6, 6, "nmf"),
    (9418, 7, 7, "git"),
    (9955, 7, 7, "ardp"),
    (9956, 7, 7, "ajns"),
    (10288, 7, 7, "beep"),
    (10809, 4, 4, "nbd"),
    (11207, 7, 7, "tls"),
    (11211, 7, 7, "memcache"),
    (13400, 7, 7, "doip"),
    (14001, 7, 7, "uma"),
    (15740, 7, 7, "ptpip"),
    (16321, 7, 7, "dect_mitel_rfp"),
    (17500, 7, 7, "db-lsp"),
    (19999, 7, 7, "tls"),
    (24800, 7, 7, "synergy"),
    (27017, 1, 1, "tls"),
    (29418, 1, 1, "ssh"),
    (30013, 7, 7, "saphdb"),
    (30015, 7, 7, "saphdb"),
    (34980, 7, 7, "ecatf"),
    (40000, 7, 7, "sapni"),
    (44322, 7, 7, "pmproxy"),
    (44818, 7, 7, "enip"),
    (48049, 7, 7, "cbsp"),
    (48898, 7, 7, "ams"),
    (57000, 7, 7, "irc"),
];

pub(crate) const UDP: &[(u16, u8, u8, &str)] = &[
    (7, 7, 7, "echo"),
    (9, 7, 7, "discard"),
    (13, 7, 7, "daytime"),
    (19, 7, 7, "chargen"),
    (37, 7, 7, "time"),
    (49, 7, 7, "tacacs"),
    (53, 7, 7, "dns"),
    (67, 7, 7, "dhcp"),
    (68, 7, 7, "dhcp"),
    (69, 7, 7, "tftp"),
    (88, 7, 7, "kerberos"),
    (111, 7, 7, "rpc"),
    (123, 7, 7, "ntp"),
    (137, 7, 7, "nbns"),
    (138, 7, 7, "nbdgm"),
    (173, 7, 7, "xyplex"),
    (213, 7, 7, "ipx"),
    (269, 7, 7, "packetbb"),
    (319, 7, 7, "ptp"),
    (320, 7, 7, "ptp"),
    (389, 7, 7, "cldap"),
    (427, 7, 7, "srvloc"),
    (434, 7, 7, "mip"),
    (464, 7, 7, "kpasswd"),
    (496, 7, 7, "auto_rp"),
    (500, 7, 7, "isakmp"),
    (502, 4, 4, "mbudp"),
    (513, 7, 7, "who"),
    (514, 7, 7, "syslog"),
    (520, 7, 7, "rip"),
    (521, 7, 7, "ripng"),
    (524, 7, 7, "ncp"),
    (525, 7, 7, "tsp"),
    (546, 7, 7, "dhcpv6"),
    (547, 7, 7, "dhcpv6"),
    (631, 7, 7, "cups"),
    (664, 7, 7, "rsp"),
    (698, 7, 7, "olsr"),
    (701, 7, 7, "lmp"),
    (853, 3, 3, "dtls"),
    (854, 7, 7, "dlep"),
    (902, 7, 7, "vmware_hb"),
    (910, 7, 7, "kink"),
    (921, 7, 7, "lwres"),
    (925, 7, 7, "acdr"),
    (1001, 7, 7, "find"),
    (1052, 7, 7, "ddtp"),
    (1113, 7, 7, "ltp"),
    (1153, 7, 7, "c1222"),
    (1194, 7, 7, "openvpn"),
    (1293, 7, 7, "pktc"),
    (1628, 7, 7, "cnip"),
    (1629, 7, 7, "cnip"),
    (1701, 7, 7, "l2tp"),
    (1718, 7, 7, "h225"),
    (1719, 7, 7, "h225"),
    (1745, 7, 7, "msproxy"),
    (1755, 7, 0, "msmms"),
    (2002, 4, 4, "roughtime"),
    (2003, 4, 4, "roughtime"),
    (2099, 7, 7, "h501"),
    (2123, 7, 7, "gtp"),
    (2152, 7, 7, "gtp"),
    (2157, 7, 7, "gprs-ns"),
    (2221, 7, 7, "dtls"),
    (2222, 1, 1, "cipio"),
    (2222, 6, 6, "enip"),
    (2246, 7, 7, "pktc.mtafqdn"),
    (2268, 7, 7, "amt"),
    (2269, 7, 7, "mikey"),
    (2313, 7, 7, "iapp"),
    (2345, 7, 7, "knet"),
    (2887, 7, 7, "wlccp"),
    (2944, 7, 7, "megaco"),
    (2945, 7, 7, "h248"),
    (2948, 7, 7, "wsp"),
    (2949, 7, 7, "wtls"),
    (3000, 7, 7, "dis"),
    (3130, 7, 7, "icp"),
    (3250, 7, 7, "hicp"),
    (3343, 7, 7, "msrcp"),
    (3357, 7, 7, "ax4000"),
    (3386, 7, 7, "gtpprime"),
    (3389, 7, 7, "rdpudp"),
    (3452, 7, 7, "sabp"),
    (3455, 7, 7, "rsvp"),
    (3544, 7, 7, "teredo"),
    (3567, 7, 7, "dof"),
    (3671, 7, 7, "kip"),
    (3702, 6, 6, "xml"),
    (3784, 7, 7, "bfd"),
    (3785, 7, 7, "bfd_echo"),
    (3804, 7, 7, "hiqnet"),
    (3863, 7, 7, "asap"),
    (4059, 4, 4, "dlms"),
    (4305, 7, 7, "bat"),
    (4306, 7, 7, "bat.gw"),
    (4307, 7, 7, "bat.vis"),
    (4341, 7, 7, "lisp-data"),
    (4342, 7, 7, "lisp"),
    (4500, 7, 7, "udpencap"),
    (4533, 7, 7, "armagetronad"),
    (4534, 7, 7, "armagetronad"),
    (4551, 7, 7, "mih"),
    (4555, 7, 7, "rsip"),
    (4569, 7, 7, "iax2"),
    (4729, 7, 7, "gsmtap"),
    (4754, 7, 7, "gre"),
    (4784, 7, 7, "bfd"),
    (4789, 7, 7, "vxlan"),
    (4791, 7, 7, "infiniband"),
    (4937, 7, 7, "lls"),
    (4991, 7, 7, "vrt"),
    (5000, 7, 7, "tapa"),
    (5031, 7, 7, "dmp"),
    (5072, 7, 7, "ayiya"),
    (5094, 7, 7, "hart_ip"),
    (5201, 7, 7, "iperf3"),
    (5246, 7, 7, "capwap"),
    (5247, 7, 7, "capwap.data"),
    (5350, 7, 7, "portcontrol"),
    (5351, 7, 7, "portcontrol"),
    (5353, 7, 7, "mdns"),
    (5355, 7, 7, "llmnr"),
    (5404, 7, 7, "corosync_totemnet"),
    (5405, 7, 7, "corosync_totemnet"),
    (5436, 7, 7, "mipv6"),
    (5567, 7, 7, "dof"),
    (5678, 3, 3, "mndp"),
    (5683, 7, 7, "coap"),
    (5684, 7, 7, "dtls"),
    (5868, 7, 7, "dtls"),
    (6073, 7, 7, "dpnet"),
    (6081, 7, 7, "geneve"),
    (6118, 7, 7, "tipc"),
    (6160, 7, 7, "ecmp"),
    (6277, 7, 7, "dcc"),
    (6635, 7, 7, "mpls"),
    (6784, 7, 7, "bfd"),
    (6970, 7, 7, "rdt"),
    (7074, 7, 7, "tetra"),
    (7075, 7, 7, "nano"),
    (7255, 7, 7, "idn"),
    (7275, 7, 7, "ulp"),
    (7784, 7, 7, "bfd"),
    (7943, 4, 4, "c2p"),
    (8200, 7, 7, "adp"),
    (8472, 6, 6, "vxlan"),
    (8600, 7, 7, "asterix"),
    (8611, 7, 7, "bjnp"),
    (8612, 7, 7, "bjnp"),
    (8613, 7, 7, "bjnp"),
    (8614, 7, 7, "bjnp"),
    (8755, 0, 7, "opensafety"),
    (8767, 7, 7, "ts2"),
    (8805, 7, 7, "pfcp"),
    (8848, 7, 7, "ipvs"),
    (9200, 7, 7, "wsp"),
    (9201, 7, 7, "wtp"),
    (9202, 7, 7, "wtls"),
    (9203, 7, 7, "wtls"),
    (9214, 7, 7, "dvb_ipdc"),
    (9600, 7, 7, "omron"),
    (9875, 7, 7, "sap"),
    (9877, 7, 7, "opensafety_udp"),
    (9899, 7, 7, "sctp"),
    (9901, 7, 7, "enrp"),
    (9955, 7, 7, "ardp"),
    (9956, 7, 7, "ajns"),
    (10253, 7, 7, "wisun.eapol_relay"),
    (10500, 7, 7, "hip"),
    (11211, 7, 7, "memcache"),
    (11273, 7, 7, "vuze-dht"),
    (12000, 7, 7, "llc"),
    (12001, 7, 7, "llc"),
    (12002, 7, 7, "llc"),
    (12003, 7, 7, "llc"),
    (12004, 7, 7, "llc"),
    (12220, 7, 7, "eth"),
    (12222, 7, 7, "lwapp"),
    (12223, 7, 7, "lwapp"),
    (13400, 7, 7, "doip"),
    (14390, 7, 0, "lbtrm"),
    (14391, 7, 0, "lbtrm"),
    (14392, 7, 0, "lbtrm"),
    (14393, 7, 0, "lbtrm"),
    (14394, 7, 0, "lbtrm"),
    (14395, 7, 0, "lbtrm"),
    (14396, 7, 0, "lbtrm"),
    (14397, 7, 0, "lbtrm"),
    (14398, 7, 0, "lbtrm"),
    (14399, 7, 0, "lbtrm"),
    (17220, 7, 7, "ieee1722"),
    (17224, 7, 7, "trdp"),
    (17225, 7, 7, "trdp"),
    (17500, 7, 7, "db-lsp-disc"),
    (17755, 7, 7, "scop"),
    (17756, 7, 7, "scop"),
    (19132, 7, 7, "raknet"),
    (19948, 7, 7, "kdp"),
    (19999, 7, 7, "gprs-ns"),
    (21105, 1, 1, "z21"),
    (21106, 1, 1, "z21"),
    (23272, 7, 7, "a21"),
    (24576, 7, 7, "mint"),
    (24577, 7, 7, "mint"),
    (25826, 7, 7, "collectd"),
    (26000, 7, 7, "quake"),
    (27500, 7, 7, "quakeworld"),
    (27910, 7, 7, "quake2"),
    (27950, 7, 7, "quake3"),
    (27951, 7, 7, "quake3"),
    (27952, 7, 7, "quake3"),
    (27953, 7, 7, "quake3"),
    (27960, 7, 7, "quake3"),
    (27961, 7, 7, "quake3"),
    (27962, 7, 7, "quake3"),
    (27963, 7, 7, "quake3"),
    (30511, 6, 6, "busmirroring"),
    (32000, 7, 7, "uaudp"),
    (32512, 7, 7, "uaudp"),
    (34962, 7, 7, "pn_rt"),
    (34980, 7, 7, "ecatf"),
    (37008, 7, 7, "tzsp"),
    (41170, 7, 7, "manolito"),
    (44818, 7, 7, "enip"),
    (47000, 7, 7, "hcrt"),
    (54328, 7, 7, "elasticsearch"),
    (60001, 7, 7, "ssyncp"),
];

fn bit(compat: Compat) -> u8 {
    match compat {
        Compat::V40 | Compat::V42 => 1,
        Compat::V44 => 2,
        Compat::V46 | Compat::V46Early => 4,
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
        "bfd_echo" | "who" => !tcp,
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
