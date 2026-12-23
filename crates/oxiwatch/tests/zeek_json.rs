//! `oxiwatch --json` compared with Zeek 9.0.2's JSON logs (`zeek -C -r <capture>
//! LogAscii::use_json=T`, kept as `tests/data/<capture>.zeek-json-<log>.log` beside the
//! tab-separated reference `<capture>.zeek-<log>.log` of the other tests).
//!
//! The JSON writer only changes how a row is written, so the check is: wherever oxiwatch's
//! tab-separated cell equals Zeek's, oxiwatch's JSON value is exactly Zeek's (the same number
//! text, the same string escapes, the field left out when unset). Cells that differ in the
//! tab-separated logs (uids, and the known differences of the other tests) are not compared.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;

use oxishark_core::Compat;
use oxiwatch::{Logs, writer};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// A JSON value as text: a scalar exactly as written, or the elements of an array.
#[derive(Debug, PartialEq, Eq, Clone)]
enum Value {
    Scalar(String),
    Array(Vec<String>),
}

/// The scalar starting at `s` (a string with its quotes, or a number or literal) and the rest.
fn scalar(s: &str) -> (String, &str) {
    if let Some(body) = s.strip_prefix('"') {
        let mut escaped = false;
        for (i, c) in body.char_indices() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                return (s[..i + 2].to_string(), &body[i + 1..]);
            }
        }
        panic!("unterminated string: {s}");
    }
    let end = s.find([',', '}', ']']).unwrap_or(s.len());
    (s[..end].to_string(), &s[end..])
}

/// One flat JSON object (scalars and arrays of scalars), fields in order.
fn object(line: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    let mut s = line
        .strip_prefix('{')
        .unwrap_or_else(|| panic!("not an object: {line}"));
    while !s.starts_with('}') {
        let (name, rest) = scalar(s);
        let rest = rest
            .strip_prefix(':')
            .unwrap_or_else(|| panic!("no ':' in {line}"));
        let (value, rest) = if let Some(mut items) = rest.strip_prefix('[') {
            let mut values = Vec::new();
            while !items.starts_with(']') {
                let (v, r) = scalar(items);
                values.push(v);
                items = r.strip_prefix(',').unwrap_or(r);
            }
            (Value::Array(values), &items[1..])
        } else {
            let (v, r) = scalar(rest);
            (Value::Scalar(v), r)
        };
        out.push((name.trim_matches('"').to_string(), value));
        s = rest.strip_prefix(',').unwrap_or(rest);
    }
    out
}

/// A key column's JSON value as the tab-separated log writes it.
fn key_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::Scalar(s)) if s.starts_with('"') => s.trim_matches('"').to_string(),
        Some(Value::Scalar(s)) if s == "true" || s == "false" => {
            s[..1].replace('t', "T").replace('f', "F")
        }
        Some(Value::Scalar(s)) if s.contains(['.', 'e']) => {
            format!("{:.6}", s.parse::<f64>().unwrap_or_default())
        }
        Some(Value::Scalar(s)) => s.clone(),
        _ => "-".to_string(),
    }
}

type JsonRows = BTreeMap<String, BTreeMap<String, Value>>;

fn json_rows(text: &str, key: &[&str]) -> JsonRows {
    let mut out = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let row: BTreeMap<String, Value> = object(line).into_iter().collect();
        let k = key
            .iter()
            .map(|k| key_text(row.get(*k)))
            .collect::<Vec<_>>()
            .join(" ");
        out.insert(k, row);
    }
    out
}

/// The key columns of each log, as in the other tests.
fn key(log: &str) -> &'static [&'static str] {
    const ID: [&str; 4] = ["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"];
    match log {
        "conn" => &["proto", ID[0], ID[1], ID[2], ID[3], "ts"],
        "dns" => &["ts", ID[0], ID[1], ID[2], ID[3], "trans_id"],
        "http" => &["ts", ID[0], ID[1], ID[2], ID[3], "trans_depth"],
        "ftp" => &["ts", ID[0], ID[1], ID[2], ID[3], "command"],
        "files" => &["ts", ID[0], ID[1], ID[2], ID[3], "is_orig", "seen_bytes"],
        "x509" => &["ts", "fingerprint", "host_cert", "client_cert"],
        _ => &[ID[0], ID[1], ID[2], ID[3], "ts"],
    }
}

/// Columns whose elements Zeek writes in no fixed order.
const SETS: [&str; 3] = ["proxied", "tags", "tunnel_parents"];

/// The capture behind a reference name (`web_examples_varied.pcap` is `web/examples/varied.pcap`).
fn capture(name: &str) -> String {
    let data = "crates/oxiwatch/tests/data";
    for file in [name.to_string(), format!("{name}.gz")] {
        if common::root().join(data).join(&file).exists() {
            return format!("{data}/{file}");
        }
    }
    for (prefix, dir) in [
        ("web_examples_", "web/examples/"),
        ("corpus_loopback_", "corpus/loopback/"),
        ("corpus_synthetic_", "corpus/synthetic/"),
        ("docs_samples_", "docs/samples/"),
        ("docs_upstream_", "docs/upstream/"),
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return format!("{dir}{rest}");
        }
    }
    panic!("no capture for {name}");
}

/// Every log oxiwatch writes for `capture`, by name: (tab-separated text, JSON text).
fn oxiwatch(capture: &str) -> BTreeMap<String, (String, String)> {
    let path = common::root().join(capture);
    let path = path.to_str().unwrap_or_default().to_string();
    let Ok(mut reader) = oxishark_input::open_capture(&path, true, Compat::default()) else {
        panic!("cannot open {path}");
    };
    let mut logs = Logs::default();
    while let Ok(Some(frame)) = reader.next_frame() {
        logs.frame(&frame);
    }
    logs.finish()
        .into_iter()
        .map(|o| {
            (
                o.spec.path.to_string(),
                (
                    writer::text(o.spec, &o.rows, "x", "x"),
                    writer::json(o.spec, &o.rows),
                ),
            )
        })
        .collect()
}

fn sorted(v: &str) -> String {
    let mut parts: Vec<&str> = v.split(',').collect();
    parts.sort_unstable();
    parts.join(",")
}

fn sorted_value(v: Option<&Value>) -> Option<Value> {
    match v {
        Some(Value::Array(items)) => {
            let mut items = items.clone();
            items.sort();
            Some(Value::Array(items))
        }
        other => other.cloned(),
    }
}

/// (reference name, log) of every stored Zeek JSON log.
fn references() -> Vec<(String, String)> {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let mut out = Vec::new();
    for dir in ["", "tls/"] {
        for entry in std::fs::read_dir(data.join(dir)).unwrap_or_else(|e| panic!("{e}")) {
            let file = entry.map(|e| e.file_name()).unwrap_or_default();
            let file = file.to_string_lossy();
            if let Some((name, log)) = file
                .strip_suffix(".log")
                .and_then(|f| f.split_once(".zeek-json-"))
            {
                out.push((format!("{dir}{name}"), log.to_string()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn json_logs_match_zeek() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let read =
        |f: String| std::fs::read_to_string(data.join(&f)).unwrap_or_else(|e| panic!("{f}: {e}"));
    let mut compared = 0;
    let mut logs = BTreeSet::new();
    let refs = references();
    for (name, log) in &refs {
        let key = key(log);
        let zeek_ascii = common::rows(&read(format!("{name}.zeek-{log}.log")), key);
        let zeek_json = json_rows(&read(format!("{name}.zeek-json-{log}.log")), key);
        assert_eq!(
            zeek_ascii.keys().collect::<Vec<_>>(),
            zeek_json.keys().collect::<Vec<_>>(),
            "{name}: Zeek's two {log}.log files have different rows"
        );
        let ours = oxiwatch(&capture(name));
        let (ascii, json) = ours.get(log.as_str()).cloned().unwrap_or_default();
        let our_ascii = common::rows(&ascii, key);
        let our_json = json_rows(&json, key);
        assert_eq!(
            our_ascii.keys().collect::<Vec<_>>(),
            our_json.keys().collect::<Vec<_>>(),
            "{name}: oxiwatch's two {log}.log files have different rows"
        );
        for (k, z) in &zeek_ascii {
            let (Some(o), Some(zj), Some(oj)) =
                (our_ascii.get(k), zeek_json.get(k), our_json.get(k))
            else {
                continue;
            };
            for (field, zv) in z {
                let set = SETS.contains(&field.as_str());
                let same = o
                    .get(field)
                    .is_some_and(|ov| ov == zv || (set && sorted(ov) == sorted(zv)));
                if !same {
                    continue;
                }
                let (zjv, ojv) = if set {
                    (sorted_value(zj.get(field)), sorted_value(oj.get(field)))
                } else {
                    (zj.get(field).cloned(), oj.get(field).cloned())
                };
                assert_eq!(ojv, zjv, "{name}: {log}.log {k}: {field}");
                compared += 1;
            }
            // Nothing beyond Zeek's columns.
            for field in oj.keys().filter(|f| *f != "uid") {
                assert!(
                    z.contains_key(field),
                    "{name}: {log}.log {k}: extra {field}"
                );
            }
        }
        logs.insert(log.clone());
    }
    assert_eq!(
        logs.into_iter().collect::<Vec<_>>(),
        ["conn", "dns", "files", "ftp", "http", "ssl", "x509"],
        "a log without a JSON reference"
    );
    assert!(compared > 18_000, "only {compared} values compared");
}

#[test]
fn reader_and_writer_agree() {
    let line = r#"{"a":"x,\"y\"","b":[1,"q,r"],"c":1.5e-7,"d":true}"#;
    assert_eq!(
        object(line),
        vec![
            ("a".to_string(), Value::Scalar(r#""x,\"y\"""#.to_string())),
            (
                "b".to_string(),
                Value::Array(vec!["1".to_string(), r#""q,r""#.to_string()])
            ),
            ("c".to_string(), Value::Scalar("1.5e-7".to_string())),
            ("d".to_string(), Value::Scalar("true".to_string())),
        ]
    );
}
