//! The address trees of `-z` in a tunnel (#1541): every IP header of the family counts, with the
//! addresses of the innermost one. All expected rows are those of tshark 4.2.2 and 4.6.10.

#![allow(clippy::unwrap_used)]

mod common;

use common::run_as;

const UDP: [u8; 8] = [0, 1, 0, 2, 0, 8, 0, 0];

fn ipv4(protocol: u8, ttl: u8, hosts: [[u8; 4]; 2], payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(20 + payload.len()).unwrap();
    let mut packet = vec![0x45, 0, 0, length, 0, 1, 0, 0, ttl, protocol, 0, 0];
    packet.extend(hosts.concat());
    packet.extend(payload);
    packet
}

fn ipv6(next: u8, hosts: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(payload.len()).unwrap();
    let mut packet = vec![0x60, 0, 0, 0, 0, length, next, 64];
    for host in hosts {
        packet.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, host]);
    }
    packet.extend(payload);
    packet
}

/// The rows of a tree for one packet without a link layer, of which `captured` bytes are there: what
/// they count and how often.
fn rows(tree: &str, packet: &[u8], captured: usize) -> Vec<String> {
    let mut capture = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 101, 1, 0] {
        capture.extend(word.to_le_bytes());
    }
    for length in [captured, packet.len()] {
        capture.extend(u32::try_from(length).unwrap().to_le_bytes());
    }
    capture.extend(packet.get(..captured).unwrap());
    let mut releases = ["4.2", "4.6"].map(|release| {
        let args = ["-nqr", "-", "-z", &format!("{tree},tree")];
        let (code, out, err) = run_as(release, &args, &capture);
        assert_eq!(code, Some(0), "{err}");
        out.lines()
            .filter(|line| line.contains(['.', ':']) && line.contains('%'))
            .map(|line| {
                line.split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|row| row.starts_with(|c: char| c.is_ascii_digit()))
            .collect::<Vec<_>>()
    });
    releases.sort();
    let [one, other] = releases;
    assert_eq!(one, other);
    one
}

#[test]
fn the_innermost_addresses_count_for_every_header() {
    let outer = [[10, 0, 0, 1], [10, 0, 0, 2]];
    let inner = [[192, 168, 0, 1], [192, 168, 0, 2]];
    let in_ipv4 = ipv4(4, 7, outer, &ipv4(17, 9, inner, &UDP));
    let all = in_ipv4.len();
    assert_eq!(
        rows("ip_hosts", &in_ipv4, all),
        ["192.168.0.2 2", "192.168.0.1 2"]
    );
    assert_eq!(
        rows("ip_srcdst", &in_ipv4, all),
        ["192.168.0.1 2", "192.168.0.2 2"]
    );
    assert_eq!(rows("dests", &in_ipv4, all), ["192.168.0.2 2", "2 2"]);
    // Each header has its own TTL.
    let ttl = [
        "192.168.0.1 2",
        "9 1",
        "192.168.0.2 1",
        "7 1",
        "192.168.0.2 1",
    ];
    assert_eq!(rows("ip_ttl", &in_ipv4, all), ttl);
    // The tree of one family has the addresses of the other one.
    let in_ipv6 = ipv6(4, [1, 2], &ipv4(17, 9, inner, &UDP));
    let all = in_ipv6.len();
    assert_eq!(
        rows("ipv6_hosts", &in_ipv6, all),
        ["192.168.0.2 1", "192.168.0.1 1"]
    );
    assert_eq!(
        rows("ip_hosts", &in_ipv6, all),
        ["192.168.0.2 1", "192.168.0.1 1"]
    );
}

/// A capture that ends inside the inner header has its source, or nothing of it.
#[test]
fn a_cut_header_gives_the_addresses_that_are_there() {
    let outer = [[10, 0, 0, 1], [10, 0, 0, 2]];
    let packet = ipv4(41, 7, outer, &ipv6(17, [1, 2], &UDP));
    for (captured, want) in [
        (43, ["10.0.0.1 1", "10.0.0.2 1"]),
        (44, ["2001:db8::1 1", "10.0.0.2 1"]),
        (59, ["2001:db8::1 1", "10.0.0.2 1"]),
        (60, ["2001:db8::1 1", "2001:db8::2 1"]),
    ] {
        assert_eq!(rows("ip_srcdst", &packet, captured), want, "{captured}");
    }
}
