//! Captures that miss packets: `conn.log`, `http.log`, `ssl.log`, `x509.log` and `ssh.log` compared
//! with Zeek 9.0.2's output for the same capture (see `common`), row for row.
//!
//! `tests/data/holes.pcap.gz` is written by `tools/corpus/gen_zeek_holes.py`: HTTP exchanges and
//! recorded TLS and SSH connections, each repeated with one packet left out at a time, and once with
//! every packet cut as by a snap length.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;
mod small;

/// Rows equal in a log; `skip` names columns not compared.
fn rows(log: &str, skip: &[&str]) -> usize {
    let capture = "crates/oxiwatch/tests/data/holes.pcap.gz";
    small::same_rows_of("holes.pcap", capture, log, skip)
}

#[test]
fn conn_log_matches_zeek() {
    assert_eq!(rows("conn", &[]), 279);
}

#[test]
fn http_log_matches_zeek() {
    // File ids are random in Zeek; `tests/zeek_files.rs` checks which files they name.
    assert_eq!(rows("http", &["orig_fuids", "resp_fuids"]), 374);
}

/// Resets that carry text, a FIN before the end, and about 100 requests waiting for a reply
/// (`gen_zeek_holes.py --only odd`).
#[test]
fn odd_http_matches_zeek() {
    let capture = "crates/oxiwatch/tests/data/http_odd.pcap.gz";
    let skip = ["orig_fuids", "resp_fuids"];
    assert_eq!(
        small::same_rows_of("http_odd.pcap", capture, "http", &skip),
        309
    );
}

#[test]
fn ssl_and_x509_logs_match_zeek() {
    assert_eq!(rows("ssl", &[]), 44);
    assert_eq!(rows("x509", &[]), 1);
}

#[test]
fn ssh_log_matches_zeek() {
    assert_eq!(rows("ssh", &[]), 45);
}
