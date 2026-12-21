//! `-z conv,*` and `-z endpoints,*` against text that tshark printed for a capture of real
//! kernel traffic (two keep-alive HTTP connections on the loopback interface). The oracle
//! (`make oracle`, `run_all.py stats`) checks the same tables against tshark on large corpora.

#![allow(clippy::expect_used)]

use oxishark_core::iostat::{IoSpec, IoStat, column_filter};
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

#[test]
fn source_routes_must_be_fully_captured_even_with_an_invalid_pointer() {
    for kind in [131, 137] {
        let mut bytes = vec![
            0x4a, 0, 0, 48, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, kind, 20, 3,
        ];
        bytes.resize(40, 0);
        for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
            for len in 34..=40 {
                let frame = oxishark_core::Frame {
                    number: 1,
                    ts_sec: 0,
                    ts_nsec: 0,
                    linktype: 228,
                    orig_len: 48,
                    data: bytes.get(..len).expect("prefix"),
                };
                let fields = oxishark_core::dissect::dissect_as(&frame, compat);
                assert_eq!(fields.get("ip.dst"), Some("10.0.0.2"));
                for spec in ["conv,ip", "endpoints,ip"] {
                    let mut table = Table::new(Spec::parse(spec).expect("IP table"));
                    table.frame(&frame);
                    table.add(&frame, &fields);
                    assert_eq!(
                        table.render(compat).contains("10.0.0.1"),
                        len == 40,
                        "{compat:?} {spec} option {kind} length {len}"
                    );
                }
            }
        }
    }
}

/// `io,stat` with only the default column (the filter columns need the filter engine, which the
/// oracle covers), in the order tshark prints several statistics: the last one given first.
fn render_io(args: &[&str], compat: Compat) -> String {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/loopback/http_keepalive.pcap");
    let bytes = std::fs::read(path).expect("corpus file");
    let cap = read_capture(&bytes).expect("capture");
    let mut stats: Vec<IoStat> = args
        .iter()
        .map(|a| IoStat::new(IoSpec::parse(a, compat).expect("io,stat").expect("valid")))
        .collect();
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    for fr in &cap.frames {
        let fields = flows.dissect(fr, compat);
        for s in &mut stats {
            let matched = vec![true; s.spec().columns.len()];
            s.add_fields(fr, &fields, &matched, true);
        }
    }
    stats.iter().rev().map(|s| s.render(compat)).collect()
}

#[test]
fn tshark_4_2_io_stat_text() {
    let want = include_str!("golden/iostat_keepalive_4.2.txt");
    assert_eq!(
        render_io(&["io,stat,0.0005", "io,stat,0"], Compat::V42),
        want
    );
}

#[test]
fn tshark_4_6_io_stat_text() {
    let want = include_str!("golden/iostat_keepalive_4.6.txt");
    assert_eq!(
        render_io(&["io,stat,1", "io,stat,0.0005"], Compat::V46),
        want
    );
}

#[test]
fn io_aggregates() {
    let cols = "io,stat,0,COUNT(tcp.srcport)tcp.srcport,SUM(frame.len)frame.len,MIN(frame.len)frame.len,MAX(frame.len)frame.len,AVG(frame.len)frame.len";
    let text = render_io(&[cols], Compat::V46);
    assert!(
        text.contains("| COUNT |  SUM | MIN | MAX | AVG |"),
        "{text}"
    );
    assert!(
        text.contains("|    24 | 2172 |  66 | 252 |  90 |"),
        "{text}"
    );

    for unsupported in [
        "COUNT(ip.src)tcp",
        "SUM(ip.src)ip.src",
        "COUNT(missing)missing",
        "COUNT(ip.src)",
    ] {
        assert_eq!(column_filter(unsupported), unsupported);
    }
}
