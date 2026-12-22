//! `conn.log` rows compared with Zeek 9.0.2's output for the same captures
//! (`zeek -C -r <capture>`, logs in `tests/data/*.zeek-conn.log`).
//!
//! `uid` is not compared (Zeek's are random), nor are the `#open`/`#close` stamps.

#![allow(clippy::panic, clippy::indexing_slicing)]

use oxishark_core::Compat;
use oxishark_logs::{Table, log};
use std::collections::BTreeMap;
use std::path::Path;

fn rows(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut fields: Vec<String> = Vec::new();
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("#fields\t") {
            fields = rest.split('\t').map(str::to_string).collect();
        } else if !line.starts_with('#') && !line.is_empty() {
            let row: BTreeMap<String, String> = fields
                .iter()
                .cloned()
                .zip(line.split('\t').map(str::to_string))
                .filter(|(k, _)| k != "uid")
                .collect();
            let key = [
                "proto",
                "id.orig_h",
                "id.orig_p",
                "id.resp_h",
                "id.resp_p",
                "ts",
            ]
            .iter()
            .map(|k| row.get(*k).cloned().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(" ");
            out.insert(key, row);
        }
    }
    out
}

fn oxilog(capture: &Path) -> String {
    let path = capture.to_str().unwrap_or_default();
    let Ok(mut reader) = oxishark_input::open_capture(path, true, Compat::default()) else {
        panic!("cannot open {path}");
    };
    let mut table = Table::default();
    while let Ok(Some(frame)) = reader.next_frame() {
        table.frame(&frame);
    }
    let mut out = Vec::new();
    let _ = log::header(&mut out, "x");
    for c in table.finish() {
        let _ = log::row(&mut out, &c);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Cells that differ from Zeek on purpose, as (capture, row key, field): the gaps are
/// documented in `docs/oxilog.md`.
const KNOWN: &[(&str, &str, &str)] = &[(
    "web_examples_varied.pcap",
    "tcp 127.0.0.1 43016 127.0.0.1 4433 1797748135.301427",
    "service", // TLS is not detected yet: Zeek says "ssl".
)];

#[test]
fn conn_log_matches_zeek() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let mut checked = 0;
    for (name, capture) in [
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
    ] {
        let reference =
            std::fs::read_to_string(data.join(format!("{name}.zeek-conn.log"))).unwrap_or_default();
        let zeek = rows(&reference);
        let ours = rows(&oxilog(&root.join(capture)));
        assert!(!zeek.is_empty(), "{name}: no reference rows");
        assert_eq!(
            ours.keys().collect::<Vec<_>>(),
            zeek.keys().collect::<Vec<_>>(),
            "{name}: connections"
        );
        for (key, z) in &zeek {
            let o = &ours[key];
            for (field, value) in z {
                if KNOWN.contains(&(name, key.as_str(), field.as_str())) {
                    continue;
                }
                assert_eq!(o.get(field), Some(value), "{name}: {key}: {field}");
                checked += 1;
            }
        }
    }
    assert!(checked > 900, "only {checked} cells compared");
}
