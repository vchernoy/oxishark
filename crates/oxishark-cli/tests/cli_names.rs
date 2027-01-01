//! Host names and `-H` files in tables and fields.
//! Split from the former `cli.rs`; the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{run, run_as, sample_pcap};

#[test]
fn ipv6_hosts_keep_both_endpoints_in_descending_order_on_ties() {
    let cap = include_bytes!("../../../docs/samples/dns_basic.pcap");
    let (code, out, err) = run(
        &["-nq", "-r-", "-z", "ipv6_hosts,tree,frame.number == 3"],
        cap,
    );
    assert_eq!(code, Some(0), "{err}");
    let rows: Vec<_> = out
        .lines()
        .filter(|line| line.starts_with(" 2001:"))
        .collect();
    assert_eq!(rows.len(), 2);
    for (line, address) in rows.iter().zip(["2001:db8::2", "2001:db8::1"]) {
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            [address, "1", "100.00%", "0.0100", "2.000"]
        );
    }
}

#[test]
fn explicit_hosts_label_tables_after_grouping() {
    let pcap = sample_pcap();
    let args = [
        "-qr",
        "-",
        "-z",
        "conv,udp",
        "-z",
        "endpoints,ip",
        "-Nn",
        "-H",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hosts.txt"),
    ];
    for version in ["4.0", "4.2", "4.4", "4.6"] {
        let (code, out, err) = run_as(version, &args, &pcap);
        assert_eq!(code, Some(0), "{err}");
        let numeric = run_as(version, &[args.as_slice(), &["-n"]].concat(), &pcap).1;
        assert!(numeric.contains("10.0.0.1:1234"));
        let expected = if version == "4.2" {
            numeric
        } else {
            numeric
                .replace("10.0.0.1:1234   ", "source.test:1234")
                .replace("10.0.0.1   ", "source.test")
        };
        assert_eq!(out, expected);
    }
}

#[test]
fn offline_hosts_only_change_selected_host_fields() {
    let pcap = sample_pcap();
    let base = [
        "-r",
        "-",
        "-c1",
        "-Tfields",
        "-eip.host",
        "-eip.src_host",
        "-eip.src",
    ];
    let hosts = [
        "-H",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hosts.txt"),
    ];
    let args = [base.as_slice(), &hosts, &["-N", "n"]].concat();
    let numeric = "10.0.0.1,10.0.0.2\t10.0.0.1\t10.0.0.1\n";
    for version in ["4.0", "4.4", "4.6"] {
        let (code, out, err) = run_as(version, &args, &pcap);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, "source.test,10.0.0.2\tsource.test\t10.0.0.1\n");
    }
    assert_eq!(run_as("4.2", &args, &pcap).1, numeric);
    assert_eq!(
        run_as("4.6", &[args.as_slice(), &["-n"]].concat(), &pcap).1,
        numeric
    );
    assert_eq!(
        run_as("4.6", &[base.as_slice(), &hosts].concat(), &pcap).1,
        numeric
    );
    assert_eq!(
        run_as("4.6", &[base.as_slice(), &["-N", "n"]].concat(), &pcap).1,
        numeric
    );
    // N without n changes nothing: no external resolver is ever used.
    assert_eq!(
        run_as("4.6", &[base.as_slice(), &["-N", "N"]].concat(), &pcap).1,
        numeric
    );
    for bad in [["-N", "x"], ["-H", "tests/missing-hosts"]] {
        assert_ne!(
            run_as("4.6", &[base.as_slice(), &bad].concat(), &pcap).0,
            Some(0)
        );
    }
}
