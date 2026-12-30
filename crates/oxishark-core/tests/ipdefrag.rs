//! IPv4 and IPv6 defragmentation on the committed fragment captures. The expected values are observations
//! of tshark 4.2.2 (see "IPv4 defragmentation" in `docs/tshark-behaviour.md`); the exhaustive
//! comparison is `tools/oracle/ip_defrag.py`.

#![allow(clippy::expect_used)]

use oxishark_core::{Compat, Flows, Limits, Prefs, dissect_as, read_capture};

fn run(path: &str, defrag: bool) -> Vec<oxishark_core::Fields> {
    let path = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).expect("corpus");
    let cap = read_capture(&bytes).expect("capture");
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    flows.set_ip_defrag(defrag);
    cap.frames
        .iter()
        .map(|fr| {
            let mut f = dissect_as(fr, Compat::V42);
            if let Some(note) = flows.annotate(fr, &f) {
                note.apply(&mut f);
            }
            f
        })
        .collect()
}

#[test]
fn the_last_fragment_carries_the_datagram() {
    let frames = run("../../corpus/synthetic/ipv4_fragments.pcap", true);
    for f in &frames[..3] {
        assert_eq!(f.get("udp.srcport"), None);
        assert_eq!(f.get("ip.fragment"), None);
        assert_eq!(f.chain(), ["eth", "ip", "data"]);
    }
    let last = &frames[3];
    assert_eq!(
        last.get_all("ip.fragment").collect::<Vec<_>>(),
        ["1", "2", "3", "4"]
    );
    assert_eq!(last.get("ip.fragment.count"), Some("4"));
    assert_eq!(last.get("ip.reassembled.length"), Some("3008"));
    assert_eq!(last.get("udp.length"), Some("3008"));
    assert_eq!(last.chain(), ["eth", "ip", "udp", "data"]);
}

#[test]
fn out_of_order_fragments_complete_on_the_last_frame_to_arrive() {
    let frames = run("../../corpus/synthetic/ip_fragments.pcap", true);
    assert_eq!(
        frames[8].get_all("ip.fragment").collect::<Vec<_>>(),
        ["8", "9", "7"]
    );
    assert_eq!(frames[11].get("icmp.type"), Some("8"));
    assert_eq!(frames[15].get("ip.fragment"), None);
}

#[test]
fn switched_off_the_first_fragment_keeps_its_udp_fields() {
    let frames = run("../../corpus/synthetic/ipv4_fragments.pcap", false);
    assert_eq!(frames[0].get("udp.srcport"), Some("5000"));
    assert_eq!(frames[3].get("ip.fragment"), None);
}

#[test]
fn a_reassembled_datagram_has_its_udp_conversation() {
    let frames = run("../../corpus/synthetic/ipv4_fragments.pcap", true);
    let last = &frames[3];
    assert_eq!(last.get("udp.stream"), Some("0"));
    assert_eq!(last.get("udp.time_relative"), Some("0.000000000"));
    assert_eq!(last.get("udp.time_delta"), Some("0.000000000"));
    assert_eq!(frames[0].get("udp.stream"), None);
}

#[test]
fn udp_conversations_are_numbered_apart_from_each_other() {
    let frames = run("../../corpus/synthetic/ip_fields.pcap", true);
    assert_eq!(frames[0].get("udp.stream"), Some("0"));
    assert_eq!(frames[1].get("udp.time_delta"), Some("1.001000000"));
    assert_eq!(frames[8].get("udp.stream"), Some("1"));
    assert_eq!(frames[8].get("udp.time_relative"), Some("0.000000000"));
}

#[test]
fn ipv6_fragments_complete_on_the_last_frame_to_arrive() {
    let frames = run("tests/data/ipv6_fragments.pcap", true);
    for f in &frames[..3] {
        assert_eq!(f.get("udp.srcport"), None);
        assert_eq!(f.get("ipv6.fragment"), None);
        assert_eq!(f.chain(), ["eth", "ipv6", "data"]);
    }
    let last = &frames[3];
    assert_eq!(
        last.get_all("ipv6.fragment").collect::<Vec<_>>(),
        ["1", "3", "4", "2"]
    );
    assert_eq!(last.get("ipv6.fragment.count"), Some("4"));
    assert_eq!(last.get("ipv6.reassembled.length"), Some("3008"));
    assert_eq!(last.get("udp.length"), Some("3008"));
    assert_eq!(last.get("udp.stream"), Some("0"));
}

/// An Ethernet frame with a UDP fragment over IPv4.
fn fragment(id: u16, offset: u16, more: bool, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + payload.len()).expect("length");
    let word = (offset / 8) | if more { 0x2000 } else { 0 };
    let mut frame = vec![2; 12];
    frame.extend([8, 0, 0x45, 0]);
    for part in [total, id, word, 0x4011, 0] {
        frame.extend(part.to_be_bytes());
    }
    frame.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend(payload);
    frame
}

/// 40 MB (then 600,000 tiny fragments) under one identification used to push out every other
/// datagram, and the tiny ones to take minutes (#830).
#[test]
fn an_endless_datagram_costs_no_other_one() {
    let mut udp = vec![0x13, 0x88, 0x17, 0x70, 0x07, 0xd8, 0, 0];
    udp.resize(2008, 1);
    let (head, tail) = udp.split_at(1000);
    for (len, times) in [(60_000, 700), (8, 600_000)] {
        let frames = [
            (fragment(1, 0, true, head), 1),
            (fragment(2, 8, true, &vec![0; len]), times),
            (fragment(1, 1000, false, tail), 1),
        ];
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        flows.set_ip_defrag(true);
        let mut number = 0;
        let mut last = oxishark_core::Fields::default();
        for (data, times) in &frames {
            let mut fr = oxishark_core::Frame {
                number,
                ts_sec: 1,
                ts_nsec: 0,
                orig_len: u32::try_from(data.len()).expect("length"),
                linktype: 1,
                data,
            };
            // The bytes repeat: one dissection serves them all.
            last = dissect_as(&fr, Compat::V42);
            for left in (0..*times).rev() {
                number += 1;
                fr.number = number;
                let note = flows.annotate(&fr, &last).expect("a fragment");
                if left == 0 {
                    note.apply(&mut last);
                }
            }
        }
        let pieces: Vec<_> = last.get_all("ip.fragment").collect();
        assert_eq!(pieces, ["1", number.to_string().as_str()], "{len}");
        assert_eq!(last.get("udp.srcport"), Some("5000"));
    }
}

/// An IPv4 fragment of a datagram of the given protocol, behind an 802.1Q tag unless `vlan` is 0.
fn tagged_fragment(vlan: u16, id: u16, proto: u8, offset: u16, more: bool, body: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + body.len()).expect("length");
    let word = (offset / 8) | if more { 0x2000 } else { 0 };
    let mut frame = vec![2; 12];
    if vlan != 0 {
        frame.extend([0x81, 0]);
        frame.extend(vlan.to_be_bytes());
    }
    frame.extend([8, 0, 0x45, 0]);
    for part in [total, id, word, 0x4000 | u16::from(proto), 0] {
        frame.extend(part.to_be_bytes());
    }
    frame.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend(body);
    frame
}

fn dissect_frames(frames: &[Vec<u8>]) -> Vec<oxishark_core::Fields> {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    flows.set_ip_defrag(true);
    frames
        .iter()
        .zip(1..)
        .map(|(data, number)| {
            let fr = oxishark_core::Frame {
                number,
                ts_sec: 1,
                ts_nsec: 0,
                orig_len: u32::try_from(data.len()).expect("length"),
                linktype: 1,
                data,
            };
            let mut f = dissect_as(&fr, Compat::V42);
            if let Some(note) = flows.annotate(&fr, &f) {
                note.apply(&mut f);
            }
            f
        })
        .collect()
}

/// tshark joins fragments whose `id ^ protocol ^ VLAN ID` agree (#887, observed on 4.2.2).
#[test]
fn the_key_mixes_identification_protocol_and_vlan() {
    let mut udp = vec![0x13, 0x88, 0x17, 0x70, 0, 16, 0, 0];
    udp.resize(16, 1);
    let icmp = [8, 0, 0, 0, 0, 1, 0, 1];
    // UDP id 0x10 (17 ^ 0x10 = 1) and ICMP id 0 (0 ^ 1 = 1) share a key.
    let frames = dissect_frames(&[
        tagged_fragment(0, 0x10, 17, 0, true, &udp[..8]),
        tagged_fragment(0, 0, 1, 0, true, &icmp),
        tagged_fragment(0, 0x10, 17, 8, false, &udp[8..]),
        tagged_fragment(0, 0, 1, 8, false, &icmp),
    ]);
    assert_eq!(
        frames[2].get_all("ip.fragment").collect::<Vec<_>>(),
        ["1", "3"]
    );
    assert_eq!(
        frames[2].get_all("ip.fragment.error").collect::<Vec<_>>(),
        ["2"]
    );
    assert_eq!(frames[2].get("udp.srcport"), Some("5000"));
    assert_eq!(frames[3].get("ip.fragment"), None);
    // Id 1 in VLAN 6 and id 2 in VLAN 5 are one datagram, the same id in two VLANs two.
    let frames = dissect_frames(&[
        tagged_fragment(6, 1, 17, 0, true, &udp[..8]),
        tagged_fragment(5, 2, 17, 8, false, &udp[8..]),
        tagged_fragment(5, 7, 17, 0, true, &udp[..8]),
        tagged_fragment(6, 7, 17, 8, false, &udp[8..]),
    ]);
    assert_eq!(frames[1].get("udp.srcport"), Some("5000"));
    assert_eq!(frames[3].get("udp.srcport"), None);
}

/// A fragment on its own shows nothing of the headers behind the fragment header, so they do not
/// make it malformed either (4.2.2 and 4.6.4; #1264).
#[test]
fn a_damaged_header_in_an_ipv6_fragment_does_not_mark_the_frame() {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
    frame.extend([0x60, 0, 0, 0, 0, 24, 44, 64]);
    frame.extend([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    frame.extend([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    // The first fragment; its routing header of type 2 has 24 bytes, but the length says 8.
    frame.extend([43, 0, 0, 1, 0, 0, 0, 9, 17, 0, 2, 1]);
    frame.extend([0; 12]);
    let fr = oxishark_core::Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: u32::try_from(frame.len()).expect("length"),
        linktype: 1,
        data: &frame,
    };
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    flows.set_ip_defrag(true);
    // Without statistics the fragment is dissected first, and the note takes it back.
    let mut f = oxishark_core::Fields::default();
    oxishark_core::dissect::dissect_into(&fr, Compat::V42, &mut f, false);
    assert!(f.fieldless_protocol("_ws.malformed"));
    let note = flows.annotate(&fr, &f).expect("a fragment");
    note.apply(&mut f);
    assert_eq!(f.get("ipv6.fraghdr.more"), Some("True"));
    assert_eq!(f.chain().last(), Some(&"data"));
    assert!(!f.fieldless_protocol("_ws.malformed"));
}
