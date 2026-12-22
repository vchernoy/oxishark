//! `conn.log` compared with Zeek 9.0.2's output for the same captures (see `common`).

mod common;

/// Cells that differ from Zeek on purpose, as (capture, row key, field), `*` for every row: the
/// gaps are documented in `docs/oxilog.md`.
const KNOWN: &[(&str, &str, &str)] = &[
    (
        "web_examples_varied.pcap",
        "tcp 127.0.0.1 43016 127.0.0.1 4433 1797748135.301427",
        "service", // TLS is not detected yet: Zeek says "ssl".
    ),
    // Which UDP traffic Zeek's DNS, NTP and HTTP analyzers accept as their protocol differs from
    // what oxishark dissects (`service`).
    ("corpus_synthetic_edge_seed100.pcap", "*", "service"),
    ("conn_flip.pcap", "*", "service"),
    (
        "conn_timers.pcap",
        "udp 10.5.0.1 40009 10.5.0.2 9999 1700000900.000000",
        "service",
    ),
    (
        "web_examples_bad.pcap",
        "udp 10.0.0.5 5000 10.0.0.1 24124 1700000001.560000",
        "service",
    ),
    // An IPv4 packet in a frame whose Ethernet type says IPv6: Zeek reads it by the IP version,
    // the dissection does not.
    (
        "web_examples_bad.pcap",
        "tcp 10.0.0.5 40001 93.184.216.34 80 1700000000.000000",
        "orig_pkts",
    ),
    (
        "web_examples_bad.pcap",
        "tcp 10.0.0.5 40001 93.184.216.34 80 1700000000.000000",
        "orig_ip_bytes",
    ),
];

const KEY: [&str; 6] = [
    "proto",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "ts",
];

const CASES: &[(&str, &str)] = &[
    ("web_examples_varied.pcap", "web/examples/varied.pcap"),
    (
        "corpus_loopback_http_404.pcap",
        "corpus/loopback/http_404.pcap",
    ),
    (
        "corpus_loopback_dns_loopback.pcap",
        "corpus/loopback/dns_loopback.pcap",
    ),
    (
        "corpus_loopback_http_keepalive.pcap",
        "corpus/loopback/http_keepalive.pcap",
    ),
    (
        "corpus_synthetic_tcp_http.pcap",
        "corpus/synthetic/tcp_http.pcap",
    ),
];

/// Captures with retransmissions, fragments, flips, gaps, timers and malformed packets.
const EDGES: &[(&str, &str)] = &[
    (
        "corpus_synthetic_ipv4_fragments.pcap",
        "corpus/synthetic/ipv4_fragments.pcap",
    ),
    (
        "corpus_synthetic_tcp_back_fast.pcap",
        "corpus/synthetic/tcp_back_fast.pcap",
    ),
    (
        "corpus_synthetic_tcp_back_ooo.pcap",
        "corpus/synthetic/tcp_back_ooo.pcap",
    ),
    (
        "corpus_synthetic_edge_seed100.pcap",
        "corpus/synthetic/edge_seed100.pcap",
    ),
    ("web_examples_bad.pcap", "web/examples/bad.pcap"),
    // Made by tools/corpus/gen_conn_gaps.py.
    (
        "conn_tcp_history.pcap",
        "crates/oxishark-logs/tests/data/conn_tcp_history.pcap",
    ),
    (
        "conn_flip.pcap",
        "crates/oxishark-logs/tests/data/conn_flip.pcap",
    ),
    (
        "conn_fragments.pcap",
        "crates/oxishark-logs/tests/data/conn_fragments.pcap",
    ),
    (
        "conn_timers.pcap",
        "crates/oxishark-logs/tests/data/conn_timers.pcap",
    ),
    (
        "conn_checksums.pcap",
        "crates/oxishark-logs/tests/data/conn_checksums.pcap",
    ),
];

#[test]
fn conn_log_matches_zeek() {
    let checked = common::compare("conn", CASES, &KEY, KNOWN);
    assert!(checked > 900, "only {checked} cells compared");
}

#[test]
fn conn_log_edge_cases_match_zeek() {
    let checked = common::compare("conn", EDGES, &KEY, KNOWN);
    assert!(checked > 4000, "only {checked} cells compared");
}

/// With `--checksums`, against Zeek run without `-C`: bad checksums give `C`/`c` and the
/// packets are otherwise ignored (which leaves content gaps).
#[test]
fn conn_log_with_checksums_matches_zeek() {
    let cases = [(
        "conn_checksums.pcap",
        "crates/oxishark-logs/tests/data/conn_checksums.pcap",
    )];
    let checked = common::compare_with("conn", &cases, &KEY, KNOWN, true);
    assert!(checked > 100, "only {checked} cells compared");
}
