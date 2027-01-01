//! What a display filter gets as the bytes of a protocol (`udp[0:2]`, `tcp contains "x"`): the length of
//! the protocol, which comparisons, slices and `len()` go by, and the data that a search looks
//! through. All expected values are what tshark 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 find with
//! such filters; `tools/oracle/filters.py` asks them on the corpus.

#![allow(clippy::expect_used, clippy::indexing_slicing)]

use oxishark_core::dissect::{FieldPlan, Fields};
use oxishark_core::layers::{LAYERS, read};
use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

const RELEASES: [Compat; 5] = [
    Compat::V40,
    Compat::V42,
    Compat::V44,
    Compat::V46Early,
    Compat::V46,
];
/// An atomic destination or hop-by-hop header in front of UDP.
const OPTIONS: [u8; 8] = [17, 0, 1, 4, 0, 0, 0, 0];

fn size(n: usize) -> [u8; 2] {
    u16::try_from(n).expect("small").to_be_bytes()
}

/// Ethernet with the type of IPv4, IPv6 or a tag, and two bytes behind the packet.
fn eth(kind: u16, packet: &[u8]) -> Vec<u8> {
    let mut f = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
    f.extend(kind.to_be_bytes());
    f.extend(packet);
    f.extend([0xaa, 0xbb]);
    f
}

fn ipv4(first: u8, protocol: u8, total: usize, content: &[u8]) -> Vec<u8> {
    let total = size(total);
    let mut p = vec![first, 0, total[0], total[1], 0, 7, 0, 0, 64, protocol];
    p.extend([0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    p.extend(content);
    p
}

fn ipv6(next: u8, content: &[u8]) -> Vec<u8> {
    let length = size(content.len());
    let mut p = vec![0x60, 0, 0, 0, length[0], length[1], next, 64];
    p.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    p.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    p.extend(content);
    p
}

fn udp() -> Vec<u8> {
    let mut d = vec![0x13, 0x88, 0x17, 0x70, 0, 16, 0, 0];
    d.extend(b"abcdefgh");
    d
}

fn tcp(header: u8, payload: &[u8]) -> Vec<u8> {
    let mut s = vec![
        0, 80, 0, 81, 0, 0, 0, 1, 0, 0, 0, 1, header, 0x18, 1, 0, 0, 0, 0, 0,
    ];
    s.extend(payload);
    s
}

/// A fragment header in front of UDP.
fn fragment(next: u8, offset: u16, more: bool, id: u8) -> Vec<u8> {
    let word = (offset << 3 | u16::from(more)).to_be_bytes();
    vec![next, 0, word[0], word[1], 0, 0, 0, id]
}

/// Every protocol of each frame, as `name length/bytes of data`.
fn layers(frames: &[Vec<u8>], linktype: u32, compat: Compat) -> Vec<String> {
    let plan = FieldPlan::new(LAYERS.iter().map(|(_, note)| *note));
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    flows.set_ip_defrag(true);
    let dissected = frames.iter().zip(1..).map(|(data, number)| {
        let frame = Frame {
            number,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).expect("small"),
            linktype,
            data,
        };
        let mut f = Fields::default();
        plan.extract(&frame, compat, &mut f, false);
        if let Some(note) = flows.annotate(&frame, &f) {
            note.apply(&mut f);
        }
        let named = |note: &str| {
            LAYERS
                .iter()
                .find(|(_, n)| *n == note)
                .map(|(name, _)| name)
        };
        let found = f.0.iter().filter_map(|(name, value)| {
            let (length, bytes) = read(value).filter(|_| named(name).is_some())?;
            Some(format!("{} {length}/{}", named(name)?, bytes.len()))
        });
        found.collect::<Vec<_>>().join(" ")
    });
    dissected.collect()
}

/// Checks one frame on 4.0 and 4.2, on 4.4 and on 4.6.
fn check(frame: &[u8], want: [&str; 3]) {
    check_all(&[frame.to_vec()], 1, want);
}

/// The same for the last of several frames.
fn check_all(frames: &[Vec<u8>], linktype: u32, want: [&str; 3]) {
    for (compat, want) in RELEASES
        .into_iter()
        .zip([want[0], want[0], want[1], want[2], want[2]])
    {
        let all = layers(frames, linktype, compat);
        assert_eq!(all.last().map(String::as_str), Some(want), "{compat:?}");
    }
}

#[test]
fn the_length_is_that_of_the_header_and_the_data_goes_on_behind_it() {
    let packet = eth(0x800, &ipv4(0x45, 17, 36, &udp()));
    check(&packet, ["eth 14/52 ip 20/36 udp 8/16"; 3]);
    let tagged = [vec![0, 5, 8, 0], ipv4(0x45, 17, 36, &udp())].concat();
    check(
        &eth(0x8100, &tagged),
        ["eth 14/56 vlan 4/42 ip 20/36 udp 8/16"; 3],
    );
    // (4.4 takes all of a TCP segment and of an ARP packet)
    let segment = eth(0x800, &ipv4(0x45, 6, 44, &tcp(0x60, b"abcd")));
    check(&segment, ["eth 14/60 ip 20/44 tcp 24/24"; 3]);
    let segment = eth(0x800, &ipv4(0x45, 6, 44, &tcp(0x50, b"abcd")));
    let want = [
        "eth 14/60 ip 20/44 tcp 20/24",
        "eth 14/60 ip 20/44 tcp 24/24",
        "eth 14/60 ip 20/44 tcp 20/24",
    ];
    check(&segment, want);
    // A header length that cannot be takes the whole segment.
    let segment = eth(0x800, &ipv4(0x45, 6, 44, &tcp(0x40, b"abcd")));
    check(&segment, ["eth 14/60 ip 20/44 tcp 24/24"; 3]);
    let ping = eth(
        0x800,
        &ipv4(0x45, 1, 32, &[8, 0, 0, 0, 0, 1, 0, 1, 7, 7, 7, 7]),
    );
    check(&ping, ["eth 14/48 ip 20/32 icmp 12/12"; 3]);
}

#[test]
fn broken_ipv4_headers() {
    // A total length that is shorter than the header says nothing about the data, nor does 0.
    for (total, data) in [(0, 38), (19, 38), (20, 20), (30, 30), (36, 36), (300, 38)] {
        let found = layers(
            &[eth(0x800, &ipv4(0x45, 253, total, &udp()))],
            1,
            Compat::V46,
        );
        assert_eq!(found, [format!("eth 14/52 ip 20/{data}")]);
    }
    // An Ethernet type leads to IPv4 whatever the version says, other ways do not.
    for (first, direct, inner) in [
        (0x45, " ip 20/38", " ip 20/36"),
        (0x43, " ip 12/38", " ip 12/36"),
        (0x05, " ip 20/38", " ip 1/36"),
        (0x3f, " ip 60/38", " ip 1/36"),
    ] {
        let packet = ipv4(first, 253, 99, &udp());
        let direct = format!("eth 14/52{direct}");
        check(&eth(0x800, &packet), [direct.as_str(); 3]);
        let inner = format!("eth 14/72 ip 20/56{inner}");
        check(
            &eth(0x800, &ipv4(0x45, 4, 56, &packet)),
            [inner.as_str(); 3],
        );
    }
}

#[test]
fn extension_headers_count_for_ipv6() {
    let plain = eth(0x86dd, &ipv6(17, &udp()));
    check(&plain, ["eth 14/72 ipv6 40/56 udp 8/16"; 3]);
    // (not on 4.4)
    for next in [0, 60] {
        let packet = eth(0x86dd, &ipv6(next, &[&OPTIONS[..], &udp()].concat()));
        let want = [
            "eth 14/80 ipv6 48/64 udp 8/16",
            "eth 14/80 ipv6 40/64 udp 8/16",
            "eth 14/80 ipv6 48/64 udp 8/16",
        ];
        check(&packet, want);
        // A cut one counts from 4.6 on with what there is of it, from its second byte on.
        for (captured, late) in [(55, "40/41"), (56, "42/42"), (60, "46/46"), (62, "48/48")] {
            let late = format!("eth 14/{captured} ipv6 {late}");
            let captured_data = captured - 14;
            let early = match captured {
                62 => format!("eth 14/62 ipv6 48/{captured_data}"),
                _ => format!("eth 14/{captured} ipv6 40/{captured_data}"),
            };
            let middle = format!("eth 14/{captured} ipv6 40/{captured_data}");
            for (compat, want) in RELEASES
                .into_iter()
                .zip([&early, &early, &middle, &late, &late])
            {
                let frame = packet[..captured].to_vec();
                assert_eq!(layers(&[frame], 1, compat), [want.as_str()], "{compat:?}");
            }
        }
    }
}

#[test]
fn icmpv6_without_a_byte_is_there_and_empty() {
    let plain = eth(0x86dd, &ipv6(58, &[]));
    check(&plain, ["eth 14/56 ipv6 40/40 icmpv6 0/0"; 3]);
    // The same when the frame ends before the message that the IPv6 header promises.
    let message = eth(0x86dd, &ipv6(58, &[128, 0, 0, 0, 0, 1, 0, 1]));
    check(&message[..54], ["eth 14/54 ipv6 40/40 icmpv6 0/0"; 3]);
    check(&message[..55], ["eth 14/55 ipv6 40/41 icmpv6 1/1"; 3]);
    // Behind IPv4 there is no message then.
    let none = eth(0x0800, &ipv4(0x45, 58, 20, &[]));
    check(&none, ["eth 14/36 ip 20/20"; 3]);
    let cut = eth(0x0800, &ipv4(0x45, 58, 28, &[128, 0, 0, 0, 0, 1, 0, 1]));
    check(&cut[..34], ["eth 14/34 ip 20/20"; 3]);
}

#[test]
fn a_fragment_header_counts_when_the_datagram_is_whole() {
    let piece = |more: bool, offset: u16, next: u8, data: &[u8]| {
        let content = [fragment(next, offset, more, 1), data.to_vec()].concat();
        eth(0x86dd, &ipv6(44, &content))
    };
    let whole = [&OPTIONS[..], &udp()].concat();
    let first = piece(true, 0, 60, &whole[..16]);
    let last = piece(false, 2, 60, &whole[16..]);
    let want = [
        "eth 14/80 ipv6 40/64",
        "eth 14/80 ipv6 40/64",
        "eth 14/80 ipv6 48/64",
    ];
    check(&first, want);
    // The headers inside the datagram count too.
    let want = [
        "eth 14/72 ipv6 56/56 udp 8/16",
        "eth 14/72 ipv6 40/56 udp 8/16",
        "eth 14/72 ipv6 56/56 udp 8/16",
    ];
    check_all(&[first, last], 1, want);
}

#[test]
fn nothing_is_noted_unless_a_filter_asks() {
    let data = eth(0x800, &ipv4(0x45, 17, 36, &udp()));
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: 52,
        linktype: 1,
        data: &data,
    };
    let noted = |plan: &FieldPlan| {
        let mut f = Fields::default();
        plan.extract(&frame, Compat::V46, &mut f, false);
        (f.0.iter().filter(|(name, _)| name.ends_with(".@"))).count()
    };
    let asks = FieldPlan::new(["udp.@"].into_iter());
    assert_eq!(noted(&asks), 1);
    assert_eq!(noted(&FieldPlan::default()), 0);
    let bare = FieldPlan::with_protocols([].into_iter(), ["udp"].into_iter());
    assert_eq!(noted(&bare), 0);
    // A plan that keeps everything for others has them too.
    assert_eq!(noted(&FieldPlan::all_but_unread([bare, asks])), 3);
}
