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

/// Real OpenSSH 9.6 sessions on loopback, recorded by `tools/corpus/record_ssh_live.sh`: logins
/// by password and key that succeed or fail, every key exchange, cipher, MAC and host key the
/// server offers, compression, negotiation failures, a key scan, a client that only sends its
/// version, HTTP sent to port 22, scp, sftp, an interactive session and a multiplexed one.
/// `ssh.log`, `conn.log` and `http.log` are compared whole, row for row.
const LIVE: &str = "crates/oxiwatch/tests/data/zeek_ssh_live.pcap.gz";

#[test]
fn live_openssh_ssh_log_matches_zeek() {
    assert_eq!(
        small::same_rows_of("zeek_ssh_live.pcap", LIVE, "ssh", &[]),
        52
    );
}

#[test]
fn live_openssh_conn_and_http_logs_match_zeek() {
    assert_eq!(
        small::same_rows_of("zeek_ssh_live.pcap", LIVE, "conn", &[]),
        53
    );
    assert_eq!(
        small::same_rows_of("zeek_ssh_live.pcap", LIVE, "http", &[]),
        1
    );
}
