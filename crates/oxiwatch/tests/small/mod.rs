//! Shared by the `ssh.log`, `dhcp.log` and `ntp.log` tests: whole logs compared as lists of rows
//! (Zeek writes some rows twice, which a comparison keyed on columns would not see), and the
//! `service` of `conn.log`.

#![allow(clippy::panic, clippy::indexing_slicing, dead_code)]

use crate::common;
use std::collections::BTreeMap;

/// The rows of a Zeek-format log as text lines without the columns in `skip`, sorted.
pub(crate) fn lines(text: &str, skip: &[&str]) -> Vec<String> {
    let mut fields: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("#fields\t") {
            fields = rest.split('\t').collect();
        } else if !line.starts_with('#') && !line.is_empty() {
            let cells: Vec<&str> = fields
                .iter()
                .zip(line.split('\t'))
                .filter(|(f, _)| **f != "uid" && !skip.contains(f))
                .map(|(_, c)| c)
                .collect();
            out.push(cells.join("\t"));
        }
    }
    out.sort();
    out
}

/// Compares oxiwatch's `log` for a capture under `tests/data` with Zeek's, row for row (`skip`
/// lists columns not compared); returns the number of rows.
pub(crate) fn same_rows(name: &str, log: &str, skip: &[&str]) -> usize {
    same_rows_of(
        name,
        &format!("crates/oxiwatch/tests/data/{name}"),
        log,
        skip,
    )
}

/// [`same_rows`] for a capture elsewhere (`capture` from the repository root), its Zeek log kept
/// as `tests/data/<name>.zeek-<log>.log`.
pub(crate) fn same_rows_of(name: &str, capture: &str, log: &str, skip: &[&str]) -> usize {
    let data = common::root().join("crates/oxiwatch/tests/data");
    let reference = std::fs::read_to_string(data.join(format!("{name}.zeek-{log}.log")))
        .unwrap_or_else(|e| panic!("{name}: no Zeek {log}.log: {e}"));
    let ours = common::oxiwatch(capture);
    let zeek = lines(&reference, skip);
    let mine = lines(ours.get(log).map_or("", String::as_str), skip);
    assert!(!zeek.is_empty(), "{name}: no reference rows");
    for (z, o) in zeek.iter().zip(&mine) {
        assert_eq!(o, z, "{name}: {log}.log");
    }
    assert_eq!(mine.len(), zeek.len(), "{name}: rows of {log}.log");
    zeek.len()
}

/// For every connection of Zeek's `conn.log`, oxiwatch's connection with the same start and
/// endpoints (in either direction: oxiwatch does not yet turn every connection around as Zeek
/// does) has the same `service`. Returns the number of connections.
pub(crate) fn same_services(name: &str) -> usize {
    const KEY: [&str; 6] = [
        "proto",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "ts",
    ];
    let data = common::root().join("crates/oxiwatch/tests/data");
    let zeek = std::fs::read_to_string(data.join(format!("{name}.zeek-conn.log")))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let ours = common::oxiwatch(&format!("crates/oxiwatch/tests/data/{name}"));
    let key = |r: &BTreeMap<String, String>| {
        let mut ends = [
            format!("{} {}", r["id.orig_h"], r["id.orig_p"]),
            format!("{} {}", r["id.resp_h"], r["id.resp_p"]),
        ];
        ends.sort();
        format!("{} {} {} {}", r["ts"], r["proto"], ends[0], ends[1])
    };
    let mine: BTreeMap<String, String> = common::rows(&ours["conn"], &KEY)
        .values()
        .map(|r| (key(r), r["service"].clone()))
        .collect();
    let mut checked = 0;
    for r in common::rows(&zeek, &KEY).values() {
        let k = key(r);
        assert_eq!(
            mine.get(&k),
            Some(&r["service"]),
            "{name}: conn.log service of {k}"
        );
        checked += 1;
    }
    checked
}
