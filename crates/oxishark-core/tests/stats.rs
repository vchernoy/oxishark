//! `-z conv,*` and `-z endpoints,*` against text that tshark printed for a capture of real
//! kernel traffic (two keep-alive HTTP connections on the loopback interface). The oracle
//! (`make oracle`, `run_all.py stats`) checks the same tables against tshark on large corpora.

#![allow(clippy::expect_used)]

use oxishark_core::stats::{Spec, Table};
use oxishark_core::{Compat, Flows, Limits, Prefs, read_capture};
use std::path::Path;

fn render(specs: &[&str], compat: Compat) -> String {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/loopback/http_keepalive.pcap");
    let bytes = std::fs::read(path).expect("corpus file");
    let cap = read_capture(&bytes).expect("capture");
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut tables: Vec<Table> = specs
        .iter()
        .map(|s| Table::new(Spec::parse(s).expect("spec")))
        .collect();
    for fr in &cap.frames {
        let fields = flows.dissect(fr, compat);
        for t in &mut tables {
            t.frame(fr);
            t.add(fr, &fields);
        }
    }
    tables.iter().map(|t| t.render(compat)).collect()
}

#[test]
fn tshark_4_2_text() {
    let want = include_str!("golden/stats_keepalive_4.2.txt");
    let got = render(&["conv,tcp", "conv,ip", "endpoints,tcp"], Compat::V42);
    assert_eq!(got, want);
}

#[test]
fn tshark_4_2_ethernet_text() {
    let want = include_str!("golden/stats_keepalive_eth_4.2.txt");
    assert_eq!(render(&["conv,eth"], Compat::V42), want);
}

#[test]
fn tshark_4_6_endpoints_have_units() {
    let want = include_str!("golden/stats_keepalive_4.6_endpoints.txt");
    let got = render(&["endpoints,tcp", "endpoints,ip"], Compat::V46);
    assert_eq!(got, want);
}

#[test]
fn no_matching_packets_print_only_the_header() {
    let got = render(&["conv,udp"], Compat::V42);
    assert_eq!(got.lines().count(), 6);
    assert!(got.starts_with("====="));
}
