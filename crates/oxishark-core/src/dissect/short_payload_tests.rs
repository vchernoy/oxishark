//! Packets that end in or before the header of the protocol that IP names (#1467): the mark they get
//! and from which byte on the protocol is there. Recorded from tshark 4.0.17, 4.2.2 and 4.6.10; the
//! comparison with all numbers and releases is `tools/oracle/ip_payloads.py`.

use super::{Compat, dissect_as};
use crate::capture::Frame;

/// Release, protocol number, the longest payload, IPv6, whether the capture ends there (else the packet
/// does), and the protocols above IP from the lengths on at which they change.
type Case = (Compat, u8, usize, bool, bool, &'static str);

const CASES: &[Case] = &[
    (
        Compat::V46,
        9,
        11,
        false,
        false,
        "0:, 1: igrp _ws.malformed",
    ),
    (
        Compat::V46,
        9,
        11,
        false,
        true,
        "0: _ws.short, 1: igrp _ws.short",
    ),
    (
        Compat::V46,
        33,
        8,
        false,
        false,
        "0:, 1: _ws.malformed, 4: dccp _ws.malformed",
    ),
    (
        Compat::V46,
        33,
        8,
        false,
        true,
        "0: _ws.short, 4: dccp _ws.short",
    ),
    (Compat::V46, 36, 31, false, false, "0:, 1: data"),
    (Compat::V46, 36, 31, false, true, "0: _ws.short"),
    (Compat::V46, 47, 3, false, false, "0:, 1: _ws.malformed"),
    (Compat::V46, 47, 3, false, true, "0: _ws.short"),
    (Compat::V46, 48, 3, false, false, "0:, 1: data"),
    (Compat::V46, 48, 3, false, true, "0: dsr _ws.short"),
    (
        Compat::V46,
        50,
        8,
        false,
        false,
        "0:, 1: esp _ws.malformed, 8: esp",
    ),
    (Compat::V46, 50, 8, false, true, "0: esp _ws.short, 8: esp"),
    (Compat::V46, 54, 17, false, false, "0:, 1: _ws.malformed"),
    (Compat::V46, 54, 17, false, true, "0: _ws.short"),
    (
        Compat::V46,
        88,
        19,
        false,
        false,
        "0:, 1: _ws.malformed, 16: eigrp _ws.malformed",
    ),
    (
        Compat::V46,
        88,
        19,
        false,
        true,
        "0: _ws.short, 16: eigrp _ws.short",
    ),
    (
        Compat::V46,
        89,
        13,
        false,
        false,
        "0:, 1: _ws.malformed, 4: ospf _ws.malformed",
    ),
    (
        Compat::V46,
        89,
        13,
        false,
        true,
        "0: _ws.short, 4: ospf _ws.short",
    ),
    (
        Compat::V46,
        103,
        3,
        false,
        false,
        "0:, 1: _ws.malformed, 2: pim _ws.malformed",
    ),
    (
        Compat::V46,
        103,
        3,
        false,
        true,
        "0: _ws.short, 2: pim _ws.short",
    ),
    (
        Compat::V46,
        112,
        7,
        false,
        false,
        "0:, 1: vrrp _ws.malformed",
    ),
    (
        Compat::V46,
        112,
        7,
        false,
        true,
        "0: _ws.short, 1: vrrp _ws.short",
    ),
    (
        Compat::V46,
        113,
        19,
        false,
        false,
        "0:, 1: data, 18: pgm _ws.malformed",
    ),
    (Compat::V46, 113, 19, false, true, "0: pgm _ws.short"),
    (
        Compat::V46,
        132,
        15,
        false,
        false,
        "0:, 1: _ws.malformed, 12: sctp, 13: sctp _ws.malformed",
    ),
    (
        Compat::V46,
        132,
        15,
        false,
        true,
        "0: _ws.short, 12: sctp _ws.short",
    ),
    (Compat::V46, 143, 13, false, false, "0:, 1: _ws.malformed"),
    (Compat::V46, 143, 13, false, true, "0: _ws.short"),
    (
        Compat::V46,
        145,
        7,
        false,
        false,
        "0:, 1: nsh _ws.malformed",
    ),
    (Compat::V46, 145, 7, false, true, "0: nsh _ws.short"),
    (
        Compat::V46,
        147,
        4,
        false,
        false,
        "0:, 1: ple _ws.malformed",
    ),
    (Compat::V46, 147, 4, false, true, "0: ple _ws.short"),
    (Compat::V46, 253, 2, false, false, "0:, 1: data"),
    (Compat::V46, 253, 2, false, true, "0:, 1: data"),
    (
        Compat::V40,
        113,
        19,
        false,
        false,
        "0:, 1: data, 18: _ws.malformed",
    ),
    (
        Compat::V42,
        103,
        3,
        false,
        false,
        "0:, 1: pim _ws.malformed",
    ),
    (Compat::V42, 145, 2, false, false, "0:, 1: data"),
    (
        Compat::V46,
        2,
        1,
        true,
        false,
        "0: _ws.malformed, 1: igmp _ws.malformed",
    ),
    (
        Compat::V46,
        2,
        1,
        true,
        true,
        "0: _ws.short, 1: igmp _ws.short",
    ),
    (Compat::V46, 58, 4, true, false, "0: icmpv6 _ws.malformed"),
    (Compat::V46, 58, 4, true, true, "0: icmpv6 _ws.short"),
    (Compat::V46, 59, 2, true, false, "0:, 1: data"),
    (Compat::V46, 59, 2, true, true, "0:, 1: data"),
    (
        Compat::V46,
        62,
        5,
        true,
        false,
        "0: _ws.malformed, 2: mipv6 _ws.malformed",
    ),
    (
        Compat::V46,
        62,
        5,
        true,
        true,
        "0: _ws.short, 2: mipv6 _ws.short",
    ),
    (Compat::V46, 135, 5, true, false, "0: _ws.malformed"),
    (Compat::V46, 135, 5, true, true, "0: _ws.short"),
    (Compat::V46, 140, 2, true, false, "0: _ws.malformed"),
    (Compat::V46, 140, 2, true, true, "0: _ws.short"),
    (Compat::V46, 253, 2, true, false, "0:, 1: data"),
    (Compat::V46, 253, 2, true, true, "0:, 1: data"),
    (
        Compat::V46,
        1,
        7,
        false,
        false,
        "0:, 1: _ws.malformed, 6: icmp",
    ),
    (Compat::V46, 1, 7, false, true, "0: _ws.short, 6: icmp"),
    (
        Compat::V46,
        0,
        3,
        false,
        false,
        "0:, 1: _ws.malformed, 2: ipv6.hopopts _ws.malformed",
    ),
    (
        Compat::V46,
        0,
        3,
        false,
        true,
        "0: _ws.short, 2: ipv6.hopopts _ws.short",
    ),
    (Compat::V46, 44, 7, true, false, "0: _ws.malformed"),
    (Compat::V46, 44, 7, true, true, "0: _ws.short"),
];

/// The protocols above IP in a raw IP packet whose payload of ones holds `length` bytes, or 44 of
/// which the capture has `length`.
fn above_ip(compat: Compat, proto: u8, (length, cut): (usize, bool), v6: bool) -> String {
    let wire = if cut { 44 } else { length };
    let size = u8::try_from(wire).expect("a short payload");
    let mut packet = if v6 {
        let mut header = vec![0x60, 0, 0, 0, 0, size, proto, 64];
        header.extend([1; 15].iter().chain(&[1]).chain(&[1; 15]).chain(&[2]));
        header
    } else {
        let header = [0x45, 0, 0, 20 + size, 0, 1, 0, 0, 64, proto, 0, 0];
        [&header[..], &[192, 0, 2, 1, 192, 0, 2, 2]].concat()
    };
    let orig_len = u32::try_from(packet.len() + wire).expect("a short packet");
    packet.resize(packet.len() + length, 1);
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len,
        linktype: 101,
        data: &packet,
    };
    let fields = dissect_as(&frame, compat);
    let above = fields.chain().iter().skip(2).copied();
    above.collect::<Vec<_>>().join(" ")
}

#[test]
fn marks_by_length() {
    for &(compat, proto, last, v6, cut, expected) in CASES {
        let mut changes = Vec::new();
        let mut before = None;
        for length in 0..=last {
            let now = above_ip(compat, proto, (length, cut), v6);
            if before.as_ref() != Some(&now) {
                changes.push(format!("{length}: {now}").trim_end().to_string());
            }
            before = Some(now);
        }
        assert_eq!(
            changes.join(", "),
            expected,
            "protocol {proto}, IPv6 {v6}, cut {cut}, {compat:?}"
        );
    }
}

/// A packet can be too short for the header and cut as well: what does not fit first decides.
#[test]
fn the_first_length_that_does_not_fit_decides() {
    // (protocol, bytes on the wire, bytes captured, the protocols above IP)
    for (proto, wire, captured, expected) in [
        (47, 3, 1, "_ws.short"),
        (47, 3, 2, "_ws.malformed"),
        (113, 18, 15, "pgm _ws.short"),
        (113, 18, 16, "pgm _ws.malformed"),
        (89, 13, 11, "ospf _ws.short"),
        (89, 13, 12, "ospf _ws.malformed"),
    ] {
        let mut packet = vec![0x45, 0, 0, 20 + wire, 0, 1, 0, 0, 64, proto, 0, 0];
        packet.extend([192, 0, 2, 1, 192, 0, 2, 2]);
        packet.resize(20 + captured, 1);
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: 20 + u32::from(wire),
            linktype: 101,
            data: &packet,
        };
        let fields = dissect_as(&frame, Compat::V46);
        let above = fields.chain().iter().skip(2).copied();
        let above = above.collect::<Vec<_>>().join(" ");
        assert_eq!(above, expected, "protocol {proto}, {captured} of {wire}");
    }
}

/// An IPv6 fragment without data goes to the protocol it names, whatever its offset is.
#[test]
fn a_fragment_without_data_is_not_malformed_itself() {
    for (next, expected) in [(17, "_ws.malformed"), (59, ""), (253, "")] {
        for offset in [0, 1, 8, 9] {
            let mut packet = vec![0x60, 0, 0, 0, 0, 8, 44, 64];
            packet.extend([1; 32]);
            packet.extend([next, 0, 0, offset, 0, 0, 0, 7]);
            let frame = Frame {
                number: 1,
                ts_sec: 1,
                ts_nsec: 0,
                orig_len: 48,
                linktype: 101,
                data: &packet,
            };
            let fields = dissect_as(&frame, Compat::V46);
            let marks = fields
                .chain()
                .iter()
                .filter(|name| name.starts_with("_ws."));
            let marks = marks.copied().collect::<Vec<_>>().join(" ");
            assert_eq!(marks, expected, "next header {next}, offset {offset}");
        }
    }
}
