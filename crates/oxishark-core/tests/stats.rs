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

/// An IPv4 or IPv6 packet between hosts number `src` and `dst`.
fn ip_packet(v6: bool, src: u8, dst: u8, protocol: u8, content: &[u8]) -> Vec<u8> {
    let len = u16::try_from(content.len()).expect("small packet");
    let mut p = Vec::new();
    if v6 {
        p.extend([0x60, 0, 0, 0]);
        p.extend(len.to_be_bytes());
        p.extend([protocol, 64]);
        for host in [src, dst] {
            p.extend([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, host,
            ]);
        }
    } else {
        p.extend([0x45, 0]);
        p.extend((len + 20).to_be_bytes());
        p.extend([0, 1, 0, 0, 64, protocol, 0, 0]);
        p.extend([192, 0, 2, src, 192, 0, 2, dst]);
    }
    p.extend(content);
    p
}

fn probe(v6: bool) -> Vec<u8> {
    let mut udp = vec![0x9c, 0xa4, 0x82, 0x9a, 0, 40, 0, 0]; // 40100 -> 33434
    udp.resize(40, 0);
    ip_packet(v6, 1, 2, 17, &udp)
}

/// A time-exceeded error from a router that quotes `quote`.
fn time_exceeded(v6: bool, quote: &[u8]) -> Vec<u8> {
    let mut icmp = vec![if v6 { 3 } else { 11 }, 0, 0, 0, 0, 0, 0, 0];
    icmp.extend(quote);
    ip_packet(v6, 3, 1, if v6 { 58 } else { 1 }, &icmp)
}

/// The rows of a table for raw IP packets at whole seconds.
fn raw_ip_rows(spec: &str, packets: &[(u64, &[u8])]) -> Vec<String> {
    let mut table = Table::new(Spec::parse(spec).expect("spec"));
    for (i, (second, data)) in packets.iter().enumerate() {
        let frame = oxishark_core::Frame {
            number: u64::try_from(i).expect("small") + 1,
            ts_sec: *second,
            ts_nsec: 0,
            linktype: 101,
            orig_len: u32::try_from(data.len()).expect("small"),
            data,
        };
        let fields = oxishark_core::dissect::dissect_as(&frame, Compat::V42);
        table.frame(&frame);
        table.add(&frame, &fields);
    }
    let text = table.render(Compat::V42);
    let rows: Vec<String> = text
        .lines()
        .filter(|l| l.starts_with("192") || l.starts_with("2001"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(table.data(Compat::V42).rows.len(), rows.len());
    rows
}

/// #649, #731: the time, the direction and the place of a conversation come from its own packets,
/// never from an ICMP or `ICMPv6` error that quotes one. The rows are what tshark 4.2.2 prints.
#[test]
fn quoted_packets_do_not_touch_their_conversation() {
    for (v6, tables, a, b, r, bytes, error_bytes) in [
        (false, "ip", "192.0.2.1", "192.0.2.2", "192.0.2.3", 60, 88),
        (
            true,
            "ipv6",
            "2001:db8::1",
            "2001:db8::2",
            "2001:db8::3",
            80,
            128,
        ),
    ] {
        let probe = probe(v6);
        let error = time_exceeded(v6, &probe);
        let row = |start: &str, duration: &str, frames: u32| {
            let n = frames * bytes;
            format!(
                "{a}:40100 <-> {b}:33434 0 0 bytes {frames} {n} bytes {frames} {n} bytes {start} {duration}"
            )
        };
        // After, before and between the packets of the conversation.
        for (packets, want) in [
            (
                vec![(0, &probe), (3, &error)],
                row("0.000000000", "0.0000", 1),
            ),
            (
                vec![(0, &error), (5, &probe), (6, &probe)],
                row("5.000000000", "1.0000", 2),
            ),
            (
                vec![(5, &probe), (1, &error), (6, &probe)],
                row("0.000000000", "1.0000", 2),
            ),
        ] {
            let packets: Vec<(u64, &[u8])> =
                packets.iter().map(|(t, p)| (*t, p.as_slice())).collect();
            assert_eq!(raw_ip_rows("conv,udp", &packets), [want]);
            // The errors are a conversation of their own; the quoted hosts add nothing to it.
            let ip = raw_ip_rows(&format!("conv,{tables}"), &packets);
            assert_eq!(ip.len(), 2, "{ip:?}");
            assert!(
                ip.iter().any(|l| l.starts_with(&format!(
                    "{r} <-> {a} 0 0 bytes 1 {error_bytes} bytes 1 {error_bytes} bytes"
                )) && l.ends_with(" 0.0000")),
                "{ip:?}"
            );
        }
        // Quoted only: no row. An error that quotes an error is one packet of the outer hosts.
        let nested = time_exceeded(v6, &error);
        assert_eq!(
            raw_ip_rows("conv,udp", &[(0, &error), (1, &nested)]),
            [""; 0]
        );
        assert_eq!(
            raw_ip_rows("endpoints,udp", &[(0, &error), (1, &nested)]),
            [""; 0]
        );
        assert_eq!(
            raw_ip_rows(&format!("endpoints,{tables}"), &[(0, &nested)]).len(),
            2
        );
    }
}

/// #671: behind a routing header with segments left the conversation is with an address of that
/// header, the IP tables keep the destination of the IPv6 header (tshark 4.2.2).
#[test]
fn a_routing_header_names_the_other_end() {
    let datagram = [0x03, 0xe8, 0x07, 0xd0, 0, 8, 0, 0]; // 1000 -> 2000
    // (length in units of eight bytes: a type 3 header with half an address more)
    for (kind, length, left, host) in [
        (0, 4, 1, 0x11),
        (2, 4, 1, 0x10),
        (3, 4, 1, 0x11),
        (3, 3, 1, 0x10),
        (4, 4, 2, 0x10),
        (0, 4, 0, 2),
        (253, 4, 1, 2),
    ] {
        let mut header = vec![17, length, kind, left, 0, 0, 0, 0];
        for address in [0x10, 0x11] {
            header.extend([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, address,
            ]);
        }
        header.truncate(8 + usize::from(length) * 8);
        header.extend(datagram);
        let packet = ip_packet(true, 1, 2, 43, &header);
        let packets: [(u64, &[u8]); 1] = [(0, &packet)];
        let udp = raw_ip_rows("conv,udp", &packets);
        let want = format!("2001:db8::1:1000 <-> 2001:db8::{host:x}:2000 ");
        assert!(
            udp.iter().all(|row| row.starts_with(&want)),
            "{kind} {udp:?}"
        );
        assert_eq!(udp.len(), 1);
        let ip = raw_ip_rows("conv,ipv6", &packets);
        assert!(
            ip.iter()
                .all(|row| row.starts_with("2001:db8::1 <-> 2001:db8::2 "))
        );
    }
}

/// The rows of `conv,udp` for a packet with these routing headers.
fn behind_routing(headers: &[&[u8]]) -> Vec<String> {
    let datagram = [0x03, 0xe8, 0x07, 0xd0, 0, 8, 0, 0]; // 1000 -> 2000
    let mut content = Vec::new();
    for (at, header) in headers.iter().enumerate() {
        let next = if at + 1 == headers.len() { 17 } else { 43 };
        content.push(next);
        content.push(u8::try_from(header.len() / 8).expect("small"));
        content.extend(*header);
    }
    content.extend(datagram);
    let packet = ip_packet(true, 1, 2, 43, &content);
    raw_ip_rows("conv,udp", &[(0, &packet)])
}

#[test]
fn a_shortened_address_lacks_the_prefix_of_the_hop_before() {
    let mut first = [0; 22];
    first[..2].copy_from_slice(&[2, 1]);
    first[6..].copy_from_slice(&[0xfd, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 9]);
    // Type 3: the one address leaves out eight bytes.
    let second = [3, 1, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let to = |headers: &[&[u8]], host: &str| {
        let rows = behind_routing(headers);
        let want = format!("2001:db8::1:1000 <-> {host}:2000 ");
        assert!(rows.iter().all(|row| row.starts_with(&want)), "{rows:?}");
        assert_eq!(rows.len(), 1);
    };
    to(&[&second], "2001:db8::7");
    to(&[&first, &second], "fd01:203:405:607::7");
    // With no segments left the first header says nothing.
    first[1] = 0;
    to(&[&first, &second], "2001:db8::7");
    // More padding than data: no address in it.
    let mut padded = [0x11; 22];
    padded[..6].copy_from_slice(&[3, 1, 0xf0, 0x70, 0, 0]);
    to(&[&padded], "2001:db8::2");
}

#[test]
fn a_routing_header_too_short_for_its_contents_is_malformed() {
    // Type, segments left, two bytes; how long it is in units of eight bytes; whether it fits.
    for (start, length, fits) in [
        ([2, 0, 0, 0], 0, false),
        ([2, 1, 0, 0], 1, false),
        ([2, 1, 0, 0], 2, true),
        ([3, 1, 0, 0], 0, true),
        ([3, 1, 0, 0], 1, false),
        ([3, 1, 0, 0], 2, true),
        ([4, 0, 0, 0], 1, false),
        ([4, 1, 0, 0], 2, true),
        ([4, 1, 1, 0], 2, false),
        ([4, 1, 1, 0], 4, true),
        ([5, 1, 0, 0], 0, true),
        ([5, 2, 0, 0], 0, false),
        ([5, 9, 0, 0], 1, false),
        ([5, 9, 0, 0], 2, true),
        ([6, 0, 0, 0], 0, true),
        // (an identifier that is not zero has another one behind it)
        ([6, 0, 1, 0], 0, false),
        ([6, 9, 0, 0], 4, false),
        ([6, 9, 0, 0], 5, true),
        ([0, 1, 0, 0], 0, true),
        ([253, 9, 0, 0], 0, true),
    ] {
        let mut header = start.to_vec();
        header.resize(6 + length * 8, 0);
        let rows = behind_routing(&[&header]).len();
        assert_eq!(rows, usize::from(fits), "{start:?} {length}");
    }
}
