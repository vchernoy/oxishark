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
    flows.set_plan(plan.clone());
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

/// A datagram between two ports, in an Ethernet frame.
fn datagram(from: u16, to: u16, payload: &[u8]) -> Vec<u8> {
    let head = [
        from.to_be_bytes(),
        to.to_be_bytes(),
        size(8 + payload.len()),
    ]
    .concat();
    let udp = [head, vec![0, 0], payload.to_vec()].concat();
    eth(0x800, &ipv4(0x45, 17, 20 + udp.len(), &udp))
}

/// A DNS question for the address of `abc`.
const QUESTION: [u8; 21] = [
    0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 1, 0, 1,
];

#[test]
fn a_protocol_over_udp_is_the_whole_payload() {
    for (port, name) in [(53, "dns"), (5353, "mdns"), (5355, "llmnr")] {
        let want = format!("eth 14/65 ip 20/49 udp 8/29 {name} 21/21");
        check(&datagram(5000, port, &QUESTION), [want.as_str(); 3]);
    }
    // What comes behind the message in the datagram belongs to it, and a cut one is as long as
    // what is there. Two bytes are not yet DNS.
    let more = [&QUESTION[..], b"more"].concat();
    let found = ["eth 14/69 ip 20/53 udp 8/33 dns 25/25"; 3];
    check(&datagram(5000, 53, &more), found);
    let found = ["eth 14/58 ip 20/44 udp 8/24 dns 16/16"; 3];
    check(&datagram(5000, 53, &QUESTION)[..58], found);
    let found = ["eth 14/46 ip 20/30 udp 8/10"; 3];
    check(&datagram(5000, 53, &QUESTION[..2]), found);
    let found = ["eth 14/92 ip 20/76 udp 8/56 ntp 48/48"; 3];
    check(&datagram(123, 123, &[0x23; 48]), found);
    let found = ["eth 14/45 ip 20/29 udp 8/9 ntp 1/1"; 3];
    check(&datagram(123, 123, &[0x23]), found);
    let mut request = [0; 244];
    request[..4].copy_from_slice(&[1, 1, 6, 0]);
    request[236..].copy_from_slice(&[0x63, 0x82, 0x53, 0x63, 53, 1, 1, 255]);
    let found = ["eth 14/288 ip 20/272 udp 8/252 dhcp 244/244"; 3];
    check(&datagram(68, 67, &request), found);
}

#[test]
fn dns_over_tcp_has_its_length_in_front() {
    let segment = |seq: u8, payload: &[u8]| {
        let mut s = tcp(0x50, payload);
        (s[1], s[3], s[7]) = (200, 53, seq);
        eth(0x800, &ipv4(0x45, 6, 20 + s.len(), &s))
    };
    let message = [&[0, 21], &QUESTION[..]].concat();
    let tcp_length = |captured: usize| [20, captured, 20].map(|n| format!("tcp {n}/{captured}"));
    let want = |before: &str, captured: usize, dns: &str| {
        tcp_length(captured).map(|tcp| format!("{before} {tcp}{dns}"))
    };
    let two = [&message[..], &message].concat();
    let found = want("eth 14/102 ip 20/86", 66, " dns 23/23 dns 23/23");
    check(&segment(1, &two), found.each_ref().map(String::as_str));
    // The frame that completes a message has all of it.
    let parts = [segment(1, &message[..9]), segment(10, &message[9..])];
    let found = want("eth 14/70 ip 20/54", 34, " dns 23/23");
    check_all(&parts, 1, found.each_ref().map(String::as_str));
    let found = want("eth 14/65 ip 20/49", 29, "");
    check_all(&parts[..1], 1, found.each_ref().map(String::as_str));
}

#[test]
fn a_relayed_dhcpv6_message_counts_by_itself() {
    let option = |code: u8, data: &[u8]| [&[0, code], &size(data.len())[..], data].concat();
    let relay = |options: &[u8]| [&[12; 34], options].concat();
    let solicit = [1, 0xaa, 0xbb, 0xcc, 0, 6, 0, 2, 0, 23];
    let dhcpv6 = |payload: &[u8], captured: usize| {
        let sent = datagram(547, 547, payload);
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(sent.len()).expect("small"),
            linktype: 1,
            data: &sent[..42 + captured],
        };
        let mut f = Fields::default();
        FieldPlan::new(["dhcpv6.@"].into_iter()).extract(&frame, Compat::V46, &mut f, false);
        let found = f.get_all("dhcpv6.@").filter_map(read);
        let found = found.map(|(length, bytes)| format!("{length}/{}", bytes.len()));
        found.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(dhcpv6(&solicit, 10), "10/10");
    let once = relay(&option(9, &solicit));
    assert_eq!(dhcpv6(&once, 48), "48/48 10/10");
    let twice = relay(&[option(18, b"eth0"), option(9, &once), option(9, &solicit)].concat());
    let found = "108/108 48/48 10/10 10/10";
    assert_eq!(dhcpv6(&twice, 108), found);
    // A cut one is as long as it says, and what it relays is there only as a whole.
    assert_eq!(dhcpv6(&once, 47), "48/47");
    assert_eq!(dhcpv6(&once, 1), "48/1");
    // Relays without end (tshark goes on, for some 250 of them).
    let deep = (0..100).fold(solicit.to_vec(), |message, _| relay(&option(9, &message)));
    assert_eq!(dhcpv6(&deep, deep.len()).split(' ').count(), 33);
}

/// In the browser a filter comes when the conversations were read already. It gets the same bytes as
/// one that was there before.
#[test]
fn bytes_for_a_filter_that_comes_later() {
    let asks = FieldPlan::new(LAYERS.iter().map(|(_, note)| *note));
    let corpus = concat!(env!("CARGO_MANIFEST_DIR"), "/../../corpus/synthetic");
    let (mut noted, mut joined) = (0, 0);
    for entry in std::fs::read_dir(corpus).expect("the corpus") {
        let path = entry.expect("an entry").path();
        let data = std::fs::read(&path).expect("a file");
        let Ok(capture) = oxishark_core::read_capture(&data) else {
            continue;
        };
        let [mut before, mut after] = [asks.clone(), FieldPlan::certificates_later()].map(|plan| {
            let mut flows = Flows::new(Prefs::default(), Limits::default());
            flows.set_ip_defrag(true);
            flows.set_plan(plan);
            flows
        });
        for frame in &capture.frames {
            let extract = |plan: &FieldPlan| {
                let mut f = Fields::default();
                plan.extract(frame, Compat::V46, &mut f, false);
                f
            };
            let all = extract(&FieldPlan::default());
            let known = before.annotate(frame, &all);
            let later = after.annotate(frame, &all);
            let [want, got] = [&known, &later].map(|note| {
                let mut f = extract(&asks);
                let alone = f.0.len();
                if let Some(note) = note {
                    note.apply(&mut f);
                }
                joined += usize::from(f.0.len() > alone);
                f.0
            });
            assert_eq!(got, want, "{} {}", path.display(), frame.number);
            noted += got.len();
            // Who asks for the fields does not get them.
            let mut f = all;
            if let Some(note) = &later {
                note.apply(&mut f);
            }
            let bytes = f.0.iter().find(|(name, _)| name.ends_with(".@"));
            assert_eq!(bytes, None, "{} {}", path.display(), frame.number);
        }
    }
    assert!(noted > 5_000 && joined > 20, "{noted} {joined}");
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
