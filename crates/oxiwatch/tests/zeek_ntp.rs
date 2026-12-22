//! `ntp.log`, `ntp_control.log` and `ntp_private.log` compared with Zeek 9.0.2's output for the
//! same captures (see `common`), and the `service` that the NTP analyzer gives `conn.log`.
//!
//! `tests/data/zeek_ntp.pcap` is written by `tools/corpus/gen_zeek_ntp.py`.

#![allow(clippy::panic, clippy::indexing_slicing)]

mod common;
mod small;

#[test]
fn ntp_logs_match_zeek() {
    let key = [
        "ts",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "mode",
    ];
    let checked = common::compare(
        "ntp",
        &[("zeek_ntp.pcap", "crates/oxiwatch/tests/data/zeek_ntp.pcap")],
        &key,
        &[],
    );
    assert!(checked > 1000, "only {checked} cells compared");
    assert!(small::same_rows("zeek_ntp.pcap", "ntp", &[]) > 70);
    assert!(small::same_rows("zeek_ntp.pcap", "ntp_control", &[]) > 10);
    assert!(small::same_rows("zeek_ntp.pcap", "ntp_private", &[]) > 4);
    assert_eq!(
        small::same_rows_of(
            "corpus_synthetic_edge_seed100.pcap",
            "corpus/synthetic/edge_seed100.pcap",
            "ntp_private",
            &[]
        ),
        1
    );
}

#[test]
fn conn_service_matches_zeek() {
    assert!(small::same_services("zeek_ntp.pcap") > 40);
}
