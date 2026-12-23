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
