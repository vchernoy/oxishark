//! Shared by the tests that compare a log with Zeek 9.0.2's output for the same capture
//! (`zeek -C -r <capture>`, logs kept in `tests/data/<capture>.zeek-<log>.log`).
//!
//! `uid` is never compared (Zeek's are random), nor are the `#open`/`#close` stamps.

#![allow(clippy::panic, clippy::indexing_slicing, dead_code)]

use oxishark_core::Compat;
use oxiwatch::{Logs, Output, writer};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Rows of a Zeek-format log keyed by the values of `key` (joined by spaces), without `uid`.
#[must_use]
pub(crate) fn rows(text: &str, key: &[&str]) -> BTreeMap<String, BTreeMap<String, String>> {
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
            let k = key
                .iter()
                .map(|k| row.get(*k).cloned().unwrap_or_default())
                .collect::<Vec<_>>()
                .join(" ");
            out.insert(k, row);
        }
    }
    out
}

/// The repository root.
#[must_use]
pub(crate) fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every log oxiwatch writes for `capture` (a path from the repository root), by name.
#[must_use]
pub(crate) fn oxiwatch(capture: &str) -> BTreeMap<String, String> {
    oxiwatch_with(capture, false)
}

/// [`oxiwatch`], checking TCP and UDP checksums when `checksums` is set (`oxiwatch --checksums`).
#[must_use]
pub(crate) fn oxiwatch_with(capture: &str, checksums: bool) -> BTreeMap<String, String> {
    let path = root().join(capture);
    let path = path.to_str().unwrap_or_default().to_string();
    let Ok(mut reader) = oxishark_input::open_capture(&path, true, Compat::default()) else {
        panic!("cannot open {path}");
    };
    let mut logs = if checksums {
        Logs::checking_checksums()
    } else {
        Logs::default()
    };
    while let Ok(Some(frame)) = reader.next_frame() {
        logs.frame(&frame);
    }
    logs.finish()
        .into_iter()
        .map(|Output { spec, rows }| (spec.path.to_string(), writer::text(spec, &rows, "x", "x")))
        .collect()
}

/// Compares oxiwatch's `log` for each (reference name, capture) with Zeek's, matching rows on
/// `key`; `known` lists (reference name, row key, field) cells that differ on purpose (a row key
/// of `*` stands for every row). Returns the number of cells compared.
pub(crate) fn compare(
    log: &str,
    cases: &[(&str, &str)],
    key: &[&str],
    known: &[(&str, &str, &str)],
) -> usize {
    compare_with(log, cases, key, known, false)
}

/// [`compare`] for `oxiwatch --checksums` when `checksums` is set, against Zeek's log made
/// without `-C` (kept as `<name>.zeek-checksums-<log>.log`).
pub(crate) fn compare_with(
    log: &str,
    cases: &[(&str, &str)],
    key: &[&str],
    known: &[(&str, &str, &str)],
    checksums: bool,
) -> usize {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let kind = if checksums { "checksums-" } else { "" };
    let mut checked = 0;
    for (name, capture) in cases {
        let reference = std::fs::read_to_string(data.join(format!("{name}.zeek-{kind}{log}.log")))
            .unwrap_or_else(|e| panic!("{name}: no Zeek {log}.log: {e}"));
        let zeek = rows(&reference, key);
        let ours = rows(
            oxiwatch_with(capture, checksums)
                .get(log)
                .map_or("", String::as_str),
            key,
        );
        assert!(!zeek.is_empty(), "{name}: no reference rows");
        assert_eq!(
            ours.keys().collect::<Vec<_>>(),
            zeek.keys().collect::<Vec<_>>(),
            "{name}: rows of {log}.log"
        );
        for (k, z) in &zeek {
            let o = &ours[k];
            for (field, value) in z {
                if known.contains(&(*name, k.as_str(), field.as_str()))
                    || known.contains(&(*name, "*", field.as_str()))
                {
                    continue;
                }
                assert_eq!(o.get(field), Some(value), "{name}: {log}.log {k}: {field}");
                checked += 1;
            }
        }
    }
    checked
}
