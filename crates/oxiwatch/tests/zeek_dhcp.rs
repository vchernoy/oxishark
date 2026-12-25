//! `dhcp.log` compared with Zeek 9.0.2's output for the same capture (see `common`), and the
//! `service` that the DHCP analyzer gives `conn.log`. `uids` holds Zeek's random uids and is not
//! compared.
//!
//! `tests/data/zeek_dhcp.pcap` is written by `tools/corpus/gen_zeek_dhcp.py`.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;
mod small;

#[test]
fn dhcp_log_matches_zeek() {
    let checked = common::compare(
        "dhcp",
        &[(
            "zeek_dhcp.pcap",
            "crates/oxiwatch/tests/data/zeek_dhcp.pcap",
        )],
        &["ts", "msg_types"],
        &[("zeek_dhcp.pcap", "*", "uids")],
    );
    assert!(checked > 900, "only {checked} cells compared");
    assert!(small::same_rows("zeek_dhcp.pcap", "dhcp", &["uids"]) > 70);
}

/// A server's broadcast keeps the server as the originator (#643).
#[test]
fn conn_log_matches_zeek() {
    let checked = common::compare(
        "conn",
        &[(
            "zeek_dhcp.pcap",
            "crates/oxiwatch/tests/data/zeek_dhcp.pcap",
        )],
        &[
            "proto",
            "id.orig_h",
            "id.orig_p",
            "id.resp_h",
            "id.resp_p",
            "ts",
        ],
        &[],
    );
    assert!(checked > 1500, "only {checked} cells compared");
}

#[test]
fn conn_service_matches_zeek() {
    assert!(small::same_services("zeek_dhcp.pcap") > 80);
}
