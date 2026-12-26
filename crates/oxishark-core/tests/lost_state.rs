//! What the bounded memories drop is counted by kind (#799): pings waiting for a reply, unfinished
//! IPv4 datagrams, and (through a small limit) TCP conversations.

#![allow(clippy::expect_used, clippy::indexing_slicing)]

use oxishark_core::{Compat, Flows, Frame, Limits, LostState, Prefs, dissect_as};

fn annotate(flows: &mut Flows, number: u64, data: &[u8]) -> oxishark_core::Fields {
    let fr = Frame {
        number,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: u32::try_from(data.len()).expect("length"),
        linktype: 1,
        data,
    };
    let mut f = dissect_as(&fr, Compat::V46);
    if let Some(note) = flows.annotate(&fr, &f) {
        note.apply(&mut f);
    }
    f
}

/// The Internet checksum of `bytes`.
fn checksum(bytes: &[u8]) -> [u8; 2] {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// An echo request (8) or reply (0) between 10.0.0.`host` and 10.0.0.9, with valid checksums.
fn echo(host: u8, reply: bool) -> Vec<u8> {
    let (src, dst) = if reply { (9, host) } else { (host, 9) };
    let mut icmp = vec![if reply { 0 } else { 8 }, 0, 0, 0, 0, 7, 0, 1];
    let sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum);
    let mut ip = vec![
        0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 0, 0, src, 10, 0, 0, dst,
    ];
    let sum = checksum(&ip);
    ip[10..12].copy_from_slice(&sum);
    let mut frame = vec![2; 12];
    frame.extend([8, 0]);
    frame.extend(ip);
    frame.extend(icmp);
    frame
}

#[test]
fn a_ping_dropped_at_the_limit_is_counted_and_its_reply_has_no_request() {
    for (room, lost, answered) in [(1, 1, false), (2, 0, true)] {
        let limits = Limits {
            max_flows: room,
            ..Limits::default()
        };
        let mut flows = Flows::new(Prefs::default(), limits);
        annotate(&mut flows, 1, &echo(1, false));
        annotate(&mut flows, 2, &echo(2, false));
        let reply = annotate(&mut flows, 3, &echo(1, true));
        assert_eq!(reply.get("icmp.resp_to").is_some(), answered, "room {room}");
        assert_eq!(flows.lost().pending_pings, lost, "room {room}");
        assert_eq!(flows.evicted(), 0);
    }
}

/// A first fragment of a datagram that never completes.
fn first_fragment(id: u16) -> Vec<u8> {
    let mut frame = vec![2; 12];
    frame.extend([8, 0, 0x45, 0]);
    for part in [28u16, id, 0x2000, 0x4011, 0] {
        frame.extend(part.to_be_bytes());
    }
    frame.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend([0x13, 0x88, 0x17, 0x70, 0x07, 0xd8, 0, 0]);
    frame
}

#[test]
fn unfinished_datagrams_over_the_limit_are_counted() {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    flows.set_ip_defrag(true);
    assert!(flows.lost().is_empty());
    for id in 0..4_200u16 {
        annotate(&mut flows, u64::from(id) + 1, &first_fragment(id));
    }
    let lost = flows.lost();
    assert_eq!(lost.ip_datagrams, 4_200 - 4_096);
    assert_eq!(
        lost,
        LostState {
            ip_datagrams: 104,
            ..LostState::default()
        }
    );
}
