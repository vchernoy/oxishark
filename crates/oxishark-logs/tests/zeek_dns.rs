//! `dns.log` compared with Zeek 9.0.2's output for the same captures (see `common`), and the
//! `service` that the DNS analyzer gives `conn.log`.
//!
//! `tests/data/zeek_dns_*.pcap` are written by `tools/corpus/gen_zeek_dns.py`.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;

const CASES: &[(&str, &str)] = &[
    ("web_examples_varied.pcap", "web/examples/varied.pcap"),
    (
        "corpus_loopback_dns_loopback.pcap",
        "corpus/loopback/dns_loopback.pcap",
    ),
    (
        "corpus_synthetic_dns_basic.pcap",
        "corpus/synthetic/dns_basic.pcap",
    ),
    ("docs_samples_dns_basic.pcap", "docs/samples/dns_basic.pcap"),
    (
        "docs_upstream_002-dns-a-record-short-rdlength.pcap",
        "docs/upstream/002-dns-a-record-short-rdlength.pcap",
    ),
    (
        "zeek_dns_udp.pcap",
        "crates/oxishark-logs/tests/data/zeek_dns_udp.pcap",
    ),
    (
        "zeek_dns_records.pcap",
        "crates/oxishark-logs/tests/data/zeek_dns_records.pcap",
    ),
    (
        "zeek_dns_tcp.pcap",
        "crates/oxishark-logs/tests/data/zeek_dns_tcp.pcap",
    ),
];

const KEY: [&str; 6] = [
    "ts",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "trans_id",
];

const CONN_KEY: [&str; 6] = [
    "proto",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "ts",
];

#[test]
fn dns_log_matches_zeek() {
    let checked = common::compare("dns", CASES, &KEY, &[]);
    assert!(checked > 9_000, "only {checked} cells compared");
}

/// For every connection of Zeek's `conn.log` with or without `dns` in `service`, oxilog's
/// connection with the same endpoints and start says the same. Connections are matched on their
/// endpoints in either direction: oxilog's table does not yet turn a connection around the way
/// Zeek does for DNS (issue #565).
#[test]
fn conn_service_matches_zeek() {
    let data = common::root().join("crates/oxishark-logs/tests/data");
    let mut checked = 0;
    for name in [
        "zeek_dns_udp.pcap",
        "zeek_dns_records.pcap",
        "zeek_dns_tcp.pcap",
    ] {
        let zeek = std::fs::read_to_string(data.join(format!("{name}.zeek-conn.log")))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let ours = common::oxilog(&format!("crates/oxishark-logs/tests/data/{name}"));
        let key = |r: &std::collections::BTreeMap<String, String>| {
            let mut ends = [
                format!("{} {}", r["id.orig_h"], r["id.orig_p"]),
                format!("{} {}", r["id.resp_h"], r["id.resp_p"]),
            ];
            ends.sort();
            format!("{} {} {}", r["ts"], ends[0], ends[1])
        };
        let mine: std::collections::BTreeMap<String, String> =
            common::rows(&ours["conn"], &CONN_KEY)
                .values()
                .map(|r| (key(r), r["service"].clone()))
                .collect();
        for r in common::rows(&zeek, &CONN_KEY).values() {
            let k = key(r);
            assert_eq!(
                mine.get(&k),
                Some(&r["service"]),
                "{name}: conn.log service of {k}"
            );
            checked += 1;
        }
    }
    assert!(checked > 150, "only {checked} connections compared");
}
