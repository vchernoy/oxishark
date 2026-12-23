//! `ftp.log` and `conn.log` compared with Zeek 9.0.2's output for the same capture (see
//! `common`), row for row.
//!
//! `tests/data/ftp_cases.pcap` is written by `tools/corpus/gen_zeek_ftp.py`: reply and request
//! lines of every shape, pipelining, paths, failed logins, data connections by PORT, PASV, EPRT
//! and EPSV over IPv4 and IPv6, FTP on other ports, `AUTH`, sessions that never end, packets
//! missing from the capture, and connections quiet for minutes and hours.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;
mod small;

#[test]
fn ftp_log_matches_zeek() {
    // The file ids are left out: they belong to files.log, which oxiwatch does not write.
    assert_eq!(small::same_rows("ftp_cases.pcap", "ftp", &["fuid"]), 170);
}

#[test]
fn conn_log_matches_zeek() {
    assert_eq!(small::same_rows("ftp_cases.pcap", "conn", &[]), 141);
}
