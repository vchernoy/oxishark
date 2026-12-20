# Test data

| Directory | Contents | Source | In git |
|---|---|---|---|
| `synthetic/` | 21 files: DNS, TCP+HTTP, TCP options, ARP/ICMP/ICMPv6, VLAN, IPv4 fragments, malformed frames; raw IP (`rawip_*`: linktype 101, 228, 229, 12, 14, each with a file of well-formed frames and a file of malformed ones, plus a pcapng with several interfaces, `tools/corpus/gen_rawip.py`; `tcp_back_*`: TCP captures whose timestamps go backwards, `tools/corpus/gen_backts.py`) | `tools/corpus/gen_synthetic.py` (scapy), deterministic | yes |
| `loopback/` | 5 small captures of real Linux kernel traffic (HTTP, DNS) | `tools/corpus/capture_loopback.py` (needs root and tshark) | yes; `http_big.pcap` (2 MB) no |
| `generated/` | 3000 random frames, including truncated ones and ones with a corrupted byte, 2400 ICMP/ICMPv6 errors with an embedded packet (`nested_seed*.pcap`, `tools/corpus/gen_nested.py`), 3000 DNS messages assembled byte by byte (`dns_seed*.pcap`, `tools/corpus/gen_dns.py`), 3000 HTTP segments (`http_seed*.pcap`, `tools/corpus/gen_http.py`) and raw IP of every link type (`rawip_*_seed*.pcap`, `rawip_seed*.pcapng`, `tools/corpus/gen_rawip.py`) | `tools/corpus/gen_random.py <dir> <seed>`, deterministic per seed | no, `make corpus` |

There are no third-party packet captures in the repository: everything is generated here or captured on the local
interface, so there are no data licensing questions. If you add samples from elsewhere (for example, the
Wireshark collection), first check the license of each file and put them in a separate directory
with a note on the source.

Examples for the web page live separately, in `web/examples/` (see `docs/wasm.md`), and are not checked by the oracle.
