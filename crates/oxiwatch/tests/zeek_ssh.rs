//! `ssh.log` compared with Zeek 9.0.2's output for the same capture (see `common`), and the
//! `service` that the SSH analyzer gives `conn.log`.
//!
//! `tests/data/zeek_ssh.pcap` is written by `tools/corpus/gen_zeek_ssh.py`.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;
mod small;

#[test]
fn ssh_log_matches_zeek() {
    let checked = common::compare(
        "ssh",
        &[("zeek_ssh.pcap", "crates/oxiwatch/tests/data/zeek_ssh.pcap")],
        &["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "ts"],
        &[],
    );
    assert!(checked > 600, "only {checked} cells compared");
    assert_eq!(small::same_rows("zeek_ssh.pcap", "ssh", &[]), 41);
}

#[test]
fn conn_service_matches_zeek() {
    assert!(small::same_services("zeek_ssh.pcap") > 40);
}
