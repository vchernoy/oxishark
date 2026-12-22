//! `conn.log` compared with Zeek 9.0.2's output for the same captures (see `common`).

mod common;

/// Cells that differ from Zeek on purpose, as (capture, row key, field): the gaps are
/// documented in `docs/oxilog.md`.
const KNOWN: &[(&str, &str, &str)] = &[];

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

#[test]
fn conn_log_matches_zeek() {
    let key = [
        "proto",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "ts",
    ];
    let checked = common::compare("conn", CASES, &key, KNOWN);
    assert!(checked > 900, "only {checked} cells compared");
}
