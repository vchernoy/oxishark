//! `http.log` compared with Zeek 9.0.2's output for the same captures (see `common`).
//!
//! `http_cases.pcap` is written by `tools/corpus/gen_http_zeek.py`: one TCP connection per case
//! (bodies by length, chunked or to the end of the connection, gzip and deflate, pipelining,
//! split and reordered segments, 1xx, HEAD/204/304, HTTP/0.9, CONNECT, upgrades, odd lines and
//! escapes). Its reference log and the others are Zeek's output, unchanged.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const CASES: &[(&str, &str)] = &[
    (
        "http_cases.pcap",
        "crates/oxishark-logs/tests/data/http_cases.pcap",
    ),
    ("web_examples_varied.pcap", "web/examples/varied.pcap"),
    ("web_examples_bad.pcap", "web/examples/bad.pcap"),
    ("web_examples_small.pcap", "web/examples/small.pcap"),
    (
        "corpus_loopback_http_404.pcap",
        "corpus/loopback/http_404.pcap",
    ),
    (
        "corpus_loopback_http_keepalive.pcap",
        "corpus/loopback/http_keepalive.pcap",
    ),
    (
        "corpus_loopback_http_small.pcapng",
        "corpus/loopback/http_small.pcapng",
    ),
    (
        "corpus_synthetic_tcp_http.pcap",
        "corpus/synthetic/tcp_http.pcap",
    ),
];

const KEY: [&str; 6] = [
    "ts",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "trans_depth",
];

/// File ids are random in Zeek and not written by oxilog (no `files.log` yet).
const IGNORED: [&str; 2] = ["orig_fuids", "resp_fuids"];

/// Zeek writes a set's elements in no fixed order.
const SETS: [&str; 2] = ["proxied", "tags"];

fn normalized(field: &str, value: &str) -> String {
    if SETS.contains(&field) {
        value
            .split(',')
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(",")
    } else {
        value.to_string()
    }
}

#[test]
fn http_log_matches_zeek() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let mut checked = 0;
    let mut rows = 0;
    for (name, capture) in CASES {
        let reference = std::fs::read_to_string(data.join(format!("{name}.zeek-http.log")))
            .unwrap_or_else(|e| panic!("{name}: no Zeek http.log: {e}"));
        let zeek = common::rows(&reference, &KEY);
        let logs = common::oxilog(capture);
        let ours = common::rows(logs.get("http").map_or("", String::as_str), &KEY);
        assert!(!zeek.is_empty(), "{name}: no reference rows");
        assert_eq!(
            ours.keys().collect::<Vec<_>>(),
            zeek.keys().collect::<Vec<_>>(),
            "{name}: rows of http.log"
        );
        for (k, z) in &zeek {
            let o: &BTreeMap<String, String> = &ours[k];
            for (field, value) in z {
                if IGNORED.contains(&field.as_str()) {
                    continue;
                }
                assert_eq!(
                    o.get(field).map(|v| normalized(field, v)),
                    Some(normalized(field, value)),
                    "{name}: http.log {k}: {field}"
                );
                checked += 1;
            }
        }
        rows += zeek.len();
    }
    assert!(rows > 120, "only {rows} rows compared");
    assert!(checked > 3000, "only {checked} cells compared");
}

/// The analyzer must not panic on any capture in the repository (malformed and truncated ones
/// included).
#[test]
fn every_capture_parses() {
    fn walk(dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path
                .extension()
                .is_some_and(|x| x == "pcap" || x == "pcapng")
            {
                out.push(path.to_string_lossy().into_owned());
            }
        }
    }
    let root = common::root();
    let mut captures = Vec::new();
    for dir in ["corpus", "web/examples", "crates/oxishark-logs/tests/data"] {
        walk(&root.join(dir), &mut captures);
    }
    assert!(
        captures.len() > 20,
        "found only {} captures",
        captures.len()
    );
    for capture in captures {
        let _ = common::oxilog(&capture);
    }
}
