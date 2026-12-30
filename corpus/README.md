# Test data

| Directory | Contents | Source | In git |
|---|---|---|---|
| `synthetic/` | 86 files: TLS handshakes (`tls*.pcap`: TLS 1.2 and 1.3 against a local `openssl s_server` on 443 and 9443, with and without SNI and with ALPN, and hand-built record sequences, `tools/corpus/gen_tls_dissect.py`; `tlsf_*.pcap`: more handshakes for the fields behind the hellos (RSA, DHE, ECDHE and PSK key exchange, resumption, a HelloRetryRequest, a client certificate, a stapled OCSP response, messages in fragments, alerts), `tools/corpus/gen_tls_fields.py`; `tls_ext*.pcap`, `tls_messages.pcap`, `tls_hrr_ech.pcap`: one hand-built hello or message for every extension and message type, `tools/corpus/gen_tls_ext.py`; `tls_x509*.pcap`, `tls_ocsp.pcap`: hand-built certificates, OCSP responses and authority names, `tools/corpus/gen_tls_x509.py`; `tls_handshakes.pcap` is the web example), DNS, TCP+HTTP, TCP options, ARP/ICMP/ICMPv6, VLAN, IPv4 fragments, malformed frames, Linux cooked (SLL, SLL2), BSD null and loopback, PPP, radiotap (`tools/corpus/gen_cooked.py`, `gen_loop.py`, `gen_radio.py`); raw IP (`rawip_*`: linktype 101, 228, 229, 12, 14, each with a file of well-formed frames and a file of malformed ones, plus a pcapng with several interfaces, `tools/corpus/gen_rawip.py`; `tcp_back_*`: TCP captures whose timestamps go backwards, `tools/corpus/gen_backts.py`) | `tools/corpus/gen_synthetic.py` (scapy), deterministic | yes |
| `tls_reasm/` | 2 files: the same TLS conversations cut into 200-byte segments, compared with reassembly on (`tools/corpus/gen_tls_dissect.py`) | recorded once, then re-segmented with scapy | yes |
| `tcp_cases/` | 1 file: hand-shaped TCP conversations (spurious retransmissions, responses ended by a FIN, HEAD state, window scales and the times of a conversation) compared in the flows and reasm modes | `tools/corpus/gen_tcp_cases.py`, deterministic | no, `make corpus` |
| `loopback/` | 4 small captures of real Linux kernel traffic (HTTP, DNS) | `tools/corpus/capture_loopback.py` (needs root and tshark) | yes; `http_big.pcap` (2 MB) no |
| `generated/` | 25 files and 32,133 frames from seeds 1 and 2: random frames, including truncated ones and ones with a corrupted byte, ICMP/ICMPv6 errors with an embedded packet (`nested_seed*.pcap`, `tools/corpus/gen_nested.py`), DNS messages assembled byte by byte (`dns_seed*.pcap`, `tools/corpus/gen_dns.py`), HTTP segments (`http_seed*.pcap`, `tools/corpus/gen_http.py`) and raw IP of every link type (`rawip_*_seed*.pcap`, `rawip_seed*.pcapng`, `tools/corpus/gen_rawip.py`) | `tools/corpus/gen_random.py <dir> <seed>`, deterministic per seed | no, `make corpus` |

The oracle also compares seeded corpora that are not in git and not created by `make corpus` (a directory that is
missing is skipped): `detect/` (`gen_detect.py`), `reasm/` and `reasm_edge/` (`gen_reasm.py`), `overlap/` (`gen_overlap.py`),
`hart/` (`gen_hart.py`), `payload_ports/` (`gen_payload_ports.py`), `http_header/` (`gen_http_header.py`), `http_cuts/` (`gen_http_cuts.py`) and the flow captures of `gen_flows.py`. Each script's docstring has its usage.
CI generates only `generated/`.

There are no third-party packet captures in the repository: everything is generated here or captured on the local
interface, so there are no data licensing questions. If you add samples from elsewhere (for example, the
Wireshark collection), first check the license of each file and put them in a separate directory
with a note on the source.

Examples for the web page live separately, in `web/examples/` (see `docs/wasm.md`), and are not checked by the oracle.
