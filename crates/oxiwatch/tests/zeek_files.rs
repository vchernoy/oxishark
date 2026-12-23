//! `files.log`, and the file ids in `http.log` and `ftp.log`, compared with Zeek 9.0.2's output for
//! the same capture (see `common`), row for row.
//!
//! `tests/data/http_files.pcap.gz` is written by `tools/corpus/gen_zeek_files.py`: bodies with
//! pauses of minutes, file names, multipart bodies of every shape, replies before the end of their
//! request, packets with older times. The other captures belong to the tests of `http.log`, `ftp.log` and of packets that are missing.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;
mod small;

use std::collections::BTreeMap;

const DATA: &str = "crates/oxiwatch/tests/data";

/// Name of the Zeek logs and the capture's file, with the rows of `files.log`.
const CASES: [(&str, &str, usize); 5] = [
    ("http_files.pcap", "http_files.pcap.gz", 257),
    ("http_cases.pcap", "http_cases.pcap", 51),
    ("holes.pcap", "holes.pcap.gz", 258),
    ("http_odd.pcap", "http_odd.pcap.gz", 6),
    ("ftp_cases.pcap", "ftp_cases.pcap", 15),
];

#[test]
fn files_log_matches_zeek() {
    for (name, file, rows) in CASES {
        let capture = format!("{DATA}/{file}");
        let same = small::same_rows_of(name, &capture, "files", &["fuid"]);
        assert_eq!(same, rows, "{name}");
    }
}

#[test]
fn http_and_conn_logs_match_zeek() {
    let same = |log: &str, skip: &[&str]| {
        let capture = format!("{DATA}/http_files.pcap.gz");
        small::same_rows_of("http_files.pcap", &capture, log, skip)
    };
    assert_eq!(same("http", &["orig_fuids", "resp_fuids"]), 170);
    assert_eq!(same("conn", &[]), 133);
}

/// The rows of a log as maps from column to cell.
fn table(text: &str) -> Vec<BTreeMap<&str, &str>> {
    let mut fields: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(names) = line.strip_prefix("#fields\t") {
            fields = names.split('\t').collect();
        } else if !line.starts_with('#') {
            out.push(fields.iter().copied().zip(line.split('\t')).collect());
        }
    }
    out
}

/// What a row of `log` says about files: its own time and connection, and for each file id the row
/// of `files.log` it stands for.
fn named(logs: &BTreeMap<String, String>, log: &str) -> Vec<String> {
    let mut files: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for row in table(&logs["files"]) {
        let cells = ["ts", "id.orig_p", "is_orig", "mime_type", "seen_bytes"].map(|c| row[c]);
        files.entry(row["fuid"]).or_default().push(cells.join(" "));
    }
    for rows in files.values_mut() {
        rows.sort();
    }
    let mut out: Vec<String> = table(&logs[log])
        .iter()
        .map(|row| {
            let about = |column: &str| {
                let ids = row.get(column).copied().unwrap_or("-");
                let row_of = |id| match files.get(id) {
                    Some(rows) => format!("{rows:?}"),
                    None if id == "-" => "-".to_string(),
                    None => "a file without a row".to_string(),
                };
                ids.split(',').map(row_of).collect::<Vec<_>>().join(", ")
            };
            let columns = ["orig_fuids", "resp_fuids", "fuid"].map(about);
            format!("{} {}: {columns:?}", row["ts"], row["id.orig_p"])
        })
        .collect();
    out.sort();
    out
}

#[test]
fn file_ids_name_the_same_files() {
    let data = common::root().join(DATA);
    for (name, file, _) in CASES {
        let log = if name.starts_with("ftp") {
            "ftp"
        } else {
            "http"
        };
        let zeek: BTreeMap<String, String> = ["files", log]
            .iter()
            .map(|l| {
                let path = data.join(format!("{name}.zeek-{l}.log"));
                let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
                ((*l).to_string(), text)
            })
            .collect();
        let ours = common::oxiwatch(&format!("{DATA}/{file}"));
        let (zeek, ours) = (named(&zeek, log), named(&ours, log));
        assert!(zeek.iter().any(|row| row.contains('[')), "{name}: no files");
        for (z, o) in zeek.iter().zip(&ours) {
            assert_eq!(o, z, "{name}");
        }
        assert_eq!(ours.len(), zeek.len(), "{name}");
    }
}
