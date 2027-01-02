//! Rules learned from disagreements with tshark (see docs/tshark-behaviour.md). Each test pins
//! one rule on a hand-built packet; the oracle checks the same rules against real tshark.

use oxishark_core::{Compat, Frame, dissect_as};

fn eth(ethertype: [u8; 2], rest: &[u8]) -> Vec<u8> {
    let mut p = vec![
        2,
        0,
        0,
        0,
        0,
        2,
        2,
        0,
        0,
        0,
        0,
        1,
        ethertype[0],
        ethertype[1],
    ];
    p.extend(rest);
    p
}

fn ipv4(proto: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let hl = 20 + options.len();
    let total = ((hl + payload.len()) as u16).to_be_bytes();
    let mut p = vec![
        0x40 | (hl / 4) as u8,
        0,
        total[0],
        total[1],
        0,
        1,
        0,
        0,
        64,
        proto,
    ];
    p.extend([0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    p.extend(options);
    p.extend(payload);
    p
}

fn ipv6(nh: u8, payload: &[u8]) -> Vec<u8> {
    let plen = (payload.len() as u16).to_be_bytes();
    let mut p = vec![0x60, 0, 0, 0, plen[0], plen[1], nh, 64];
    p.extend([0; 15]);
    p.push(1);
    p.extend([0; 15]);
    p.push(2);
    p.extend(payload);
    p
}

fn udp(sport: u16, dport: u16, length: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    for v in [sport, dport, length, 0x1234] {
        p.extend(v.to_be_bytes());
    }
    p.extend(payload);
    p
}

fn tcp(header_nibble: u8, len: usize) -> Vec<u8> {
    let mut p = vec![
        0x04,
        0xd2,
        0,
        80,
        0,
        0,
        0,
        5,
        0,
        0,
        0,
        6,
        header_nibble << 4,
        0x18,
        0,
        100,
        0xbe,
        0xef,
        0,
        0,
    ];
    p.resize(len.max(20), 0);
    p.truncate(len);
    p
}

fn run(data: &[u8], compat: Compat) -> oxishark_core::Fields {
    let orig = data.len() as u32;
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: orig,
        linktype: 1,
        data,
    };
    dissect_as(&frame, compat)
}

fn all<'a>(f: &'a oxishark_core::Fields, name: &'a str) -> Vec<&'a str> {
    f.get_all(name).collect()
}

#[test]
fn source_route_gives_the_last_address_as_destination() {
    // LSRR, pointer 4, one address: tshark takes ip.dst from the option, not from the header.
    let opts = [131, 7, 4, 192, 0, 2, 9, 0];
    let d = eth([8, 0], &ipv4(17, &opts, &udp(1, 2, 8, &[])));
    for c in [Compat::V42, Compat::V46] {
        assert_eq!(all(&run(&d, c), "ip.dst"), ["192.0.2.9"]);
    }
    // The header ends beyond the captured bytes: 4.0 and 4.2 give up on the destination, 4.4 and
    // 4.6 still read it.
    let mut cut = eth([8, 0], &ipv4(17, &opts, &[]));
    cut.pop();
    assert_eq!(all(&run(&cut, Compat::V42), "ip.dst"), Vec::<&str>::new());
    for c in [Compat::V44, Compat::V46Early, Compat::V46] {
        assert_eq!(all(&run(&cut, c), "ip.dst"), ["192.0.2.9"], "{c:?}");
    }
    // A pointer that is not a multiple of four is no route: the header address stays.
    let opts = [131, 7, 5, 192, 0, 2, 9, 0];
    let d = eth([8, 0], &ipv4(17, &opts, &udp(1, 2, 8, &[])));
    assert_eq!(all(&run(&d, Compat::V46), "ip.dst"), ["10.0.0.2"]);
}

#[test]
fn a_cut_ip_option_stops_the_dissection_above_ip() {
    // Record Route of length 2 (the minimum is 3): the walk throws, UDP is not reached.
    let opts = [7, 2, 4, 0];
    let d = eth([8, 0], &ipv4(17, &opts, &udp(1, 2, 8, &[])));
    let f = run(&d, Compat::V46);
    assert_eq!(f.get("ip.proto"), Some("17"));
    assert_eq!(f.get("udp.srcport"), None);
}

#[test]
fn udp_length_below_eight_ends_the_dissection() {
    for len in [0u16, 7] {
        let d = eth([8, 0], &ipv4(17, &[], &udp(5, 6, len, &[1, 2, 3, 4])));
        let f = run(&d, Compat::V46);
        assert_eq!(f.get("udp.length"), Some(len.to_string().as_str()));
        assert_eq!(f.get("udp.checksum"), None);
    }
    // IPv6 reads length 0 as a jumbogram: the checksum is there.
    let d = eth([0x86, 0xdd], &ipv6(17, &udp(5, 6, 0, &[1, 2, 3, 4])));
    assert_eq!(run(&d, Compat::V46).get("udp.checksum"), Some("0x1234"));
}

#[test]
fn udp_length_uses_the_reported_ip_payload_not_the_snapshot() {
    // Both IP and UDP headers declare 40 UDP bytes. Compare identical captured
    // bytes with different original lengths, as in the #726 edge cases.
    let datagram = udp(40000, 40001, 40, &[0; 32]);
    let packets = [
        eth([8, 0], &ipv4(17, &[], &datagram)),
        eth([0x86, 0xdd], &ipv6(17, &datagram)),
    ];
    for full in &packets {
        let cut = &full[..full.len() - 8];
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: full.len() as u32,
            linktype: 1,
            data: cut,
        };
        let snapshot = dissect_as(&frame, Compat::V46Early);
        assert_eq!(snapshot.get("udp.length"), Some("40"));
        assert!(!snapshot.fieldless_protocol("_ws.malformed"));

        let wire_cut = run(cut, Compat::V46Early);
        assert_eq!(wire_cut.get("udp.length"), Some("40"));
        assert!(wire_cut.fieldless_protocol("_ws.malformed"));

        let complete = run(full, Compat::V46Early);
        assert!(!complete.fieldless_protocol("_ws.malformed"));
    }
}

#[test]
fn openvpn_session_id_boundary_distinguishes_wire_and_snapshot() {
    for compat in [Compat::V46Early, Compat::V46] {
        for first in [0x3f, 0x83] {
            let mut payload = [0; 30];
            payload[0] = first;
            let packet = |size: usize| {
                eth(
                    [0x86, 0xdd],
                    &ipv6(17, &udp(30000, 1194, (8 + size) as u16, &payload[..size])),
                )
            };
            let full = packet(payload.len());
            for cap in 0..9 {
                let wire = packet(cap);
                let fields = run(&wire, compat);
                assert_eq!(fields.chain().contains(&"openvpn"), cap > 0);
                assert_eq!(fields.fieldless_protocol("_ws.malformed"), cap > 0);
                assert!(!fields.fieldless_protocol("_ws.short"));

                let snapshot = Frame {
                    number: 1,
                    ts_sec: 1,
                    ts_nsec: 0,
                    orig_len: full.len() as u32,
                    linktype: 1,
                    data: &full[..62 + cap],
                };
                let fields = dissect_as(&snapshot, compat);
                assert_eq!(fields.chain().contains(&"openvpn"), cap > 0);
                assert_eq!(fields.chain().last(), Some(&"_ws.short"));
                assert!(fields.fieldless_protocol("_ws.short"));
                assert!(!fields.fieldless_protocol("_ws.malformed"));
            }
            // A snapshot of an already undersized wire payload is malformed:
            // even the uncaptured bytes cannot complete the required header.
            for reported in 2..9 {
                let wire = packet(reported);
                for cap in 1..reported {
                    let snapshot = Frame {
                        number: 1,
                        ts_sec: 1,
                        ts_nsec: 0,
                        orig_len: wire.len() as u32,
                        linktype: 1,
                        data: &wire[..62 + cap],
                    };
                    let fields = dissect_as(&snapshot, compat);
                    assert!(fields.chain().contains(&"openvpn"));
                    assert_eq!(fields.chain().last(), Some(&"_ws.malformed"));
                    assert!(fields.fieldless_protocol("_ws.malformed"));
                    assert!(!fields.fieldless_protocol("_ws.short"));
                }
            }
        }
        // A complete unknown-opcode payload past the measured boundary is
        // not rejected; other opcodes retain their existing recognition.
        let unknown = [0x83, 0x71, 0x85, 0x83, 0, 1, 0, 0, 0, 0];
        for payload in [&unknown[..], &[0x30][..]] {
            let wire = eth(
                [0x86, 0xdd],
                &ipv6(17, &udp(30000, 1194, (8 + payload.len()) as u16, payload)),
            );
            let fields = run(&wire, compat);
            assert_eq!(fields.chain().last(), Some(&"openvpn"));
            assert!(!fields.fieldless_protocol("_ws.malformed"));
            assert!(!fields.fieldless_protocol("_ws.short"));
        }
    }
}

#[test]
fn udp_payload_is_limited_to_udp_length() {
    // The DNS message is cut by udp.length (8 + 12): no question is read from the rest.
    let mut dns = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    dns.extend(b"\x03www\x00\x00\x01\x00\x01");
    let d = eth([8, 0], &ipv4(17, &[], &udp(4000, 53, 20, &dns)));
    let f = run(&d, Compat::V46);
    assert_eq!(f.get("dns.id"), Some("0x1234"));
    assert_eq!(f.get("dns.qry.name"), None);
}

#[test]
fn ipv6_fragment_header_hides_the_upper_layer_unless_it_is_the_whole_datagram() {
    let frag = |word: u16| {
        let mut p = vec![17, 0];
        p.extend(word.to_be_bytes());
        p.extend([0, 0, 0, 7]);
        p.extend(udp(1, 2, 8, &[]));
        eth([0x86, 0xdd], &ipv6(44, &p))
    };
    assert_eq!(run(&frag(0), Compat::V46).get("udp.srcport"), Some("1"));
    assert_eq!(run(&frag(1), Compat::V46).get("udp.srcport"), None); // first fragment, more follow
    assert_eq!(run(&frag(8), Compat::V46).get("udp.srcport"), None); // not the first
}

#[test]
fn short_tcp_headers_depend_on_the_tshark_release() {
    let d = eth([8, 0], &ipv4(6, &[], &tcp(5, 14)));
    assert_eq!(run(&d, Compat::V42).get("tcp.seq_raw"), None);
    assert_eq!(run(&d, Compat::V44).get("tcp.seq_raw"), None);
    assert_eq!(run(&d, Compat::V46).get("tcp.seq_raw"), Some("5"));
    // 16 bytes: both get as far as the window.
    let d = eth([8, 0], &ipv4(6, &[], &tcp(5, 16)));
    assert_eq!(
        run(&d, Compat::V42).get("tcp.window_size_value"),
        Some("100")
    );
}

#[test]
fn tcp_header_longer_than_the_wire_is_a_malformed_expert_item() {
    // Edge frame 120: data offset 28, 26 TCP bytes on the wire, MSS with a
    // wrong length and a SACK length beyond the option area. The option walk
    // stops without a hierarchy exception.
    let mut segment = tcp(7, 20);
    segment.extend([1, 2, 3, 4, 5, 6, 0, 0]);
    let mut packet = ipv4(6, &[], &segment);
    packet[2..4].copy_from_slice(&60u16.to_be_bytes());
    let full = eth([8, 0], &packet);
    let cut = &full[..full.len() - 2];
    let wire = run(cut, Compat::V46Early);
    assert_eq!(wire.get("tcp.hdr_len"), Some("28"));
    assert!(wire.fieldless_protocol("_ws.malformed"));
    assert!(wire.chain().contains(&"tcp"));
    assert!(!wire.chain().contains(&"_ws.malformed"));

    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: full.len() as u32,
        linktype: 1,
        data: cut,
    };
    let snapshot = dissect_as(&frame, Compat::V46Early);
    assert!(!snapshot.fieldless_protocol("_ws.malformed"));
    assert!(!run(&full, Compat::V46Early).fieldless_protocol("_ws.malformed"));

    // An incomplete first fragment is not the complete TCP segment.
    packet[6] = 0x20;
    let fragment = eth([8, 0], &packet);
    let fragment = run(&fragment[..fragment.len() - 2], Compat::V46Early);
    assert!(!fragment.fieldless_protocol("_ws.malformed"));
}

#[test]
fn bogus_tcp_header_length_stops_after_the_field() {
    let d = eth([8, 0], &ipv4(6, &[], &tcp(4, 24)));
    let f = run(&d, Compat::V46);
    assert_eq!(f.get("tcp.hdr_len"), Some("16"));
    assert_eq!(f.get("tcp.len"), Some("8"));
    assert_eq!(f.get("tcp.flags"), None);
    assert_eq!(f.get("tcp.ack_raw"), None);
}

#[test]
fn an_error_quoted_inside_an_error_is_followed_only_by_older_releases() {
    // Four packets, each an ICMP error quoting the next.
    let mut body = vec![3, 1, 0, 0, 0, 0, 0, 0];
    for _ in 0..3 {
        let mut next = vec![3, 1, 0, 0, 0, 0, 0, 0];
        next.extend(ipv4(1, &[], &body));
        body = next;
    }
    let d = eth([8, 0], &ipv4(1, &[], &body));
    assert_eq!(all(&run(&d, Compat::V42), "ip.proto").len(), 4);
    assert_eq!(all(&run(&d, Compat::V44), "ip.proto").len(), 4);
    assert_eq!(all(&run(&d, Compat::V46Early), "ip.proto").len(), 4);
    assert_eq!(all(&run(&d, Compat::V46), "ip.proto").len(), 2);
}

/// 4.6.10 and later stop at an ICMP error inside an error, but not at an `ICMPv6` one, whichever
/// of the two it is in (#1273).
#[test]
fn an_icmpv6_error_quoted_inside_an_error_is_always_followed() {
    let error = |version: u8, quote: &[u8]| {
        let message = |kind: u8| [&[kind, 0, 0, 0, 0, 0, 0, 0], quote].concat();
        if version == 4 {
            ipv4(1, &[], &message(3))
        } else {
            ipv6(58, &message(1))
        }
    };
    let datagram = ipv6(17, &udp(1, 2, 8, &[]));
    for (inner, outer, last) in [(6, 6, true), (6, 4, true), (4, 4, false)] {
        let ethertype = if outer == 4 { [8, 0] } else { [0x86, 0xdd] };
        let frame = eth(ethertype, &error(outer, &error(inner, &datagram)));
        for (compat, follows) in [
            (Compat::V42, true),
            (Compat::V44, true),
            (Compat::V46Early, true),
            (Compat::V46, last),
        ] {
            let f = run(&frame, compat);
            assert_eq!(
                f.get("udp.dstport").is_some(),
                follows,
                "{inner} in {outer}"
            );
        }
    }
}

/// tshark reads either ICMP behind either version of IP; the checksum of `ICMPv6` then covers the
/// addresses of the IPv4 header (#1265).
#[test]
fn icmp_behind_the_other_version_of_ip_is_read() {
    let old = eth([0x86, 0xdd], &ipv6(1, &[8, 0, 0xf7, 0xff, 0, 0, 0, 0]));
    let new = eth([8, 0], &ipv4(58, &[], &[128, 0, 0x6b, 0xba, 0, 0, 0, 0]));
    for (frame, chain, kind, status) in [
        (old, ["eth", "ipv6", "icmp"], ("icmp.type", "8"), "icmp"),
        (
            new,
            ["eth", "ip", "icmpv6"],
            ("icmpv6.type", "128"),
            "icmpv6",
        ),
    ] {
        for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
            let f = run(&frame, compat);
            assert_eq!(f.chain(), chain);
            assert_eq!(f.get(kind.0), Some(kind.1));
            let status = f
                .get(&format!("{status}.checksum.status"))
                .map(str::to_owned);
            assert_eq!(status.as_deref(), Some("1"));
        }
    }
}

fn dns_datagram(sport: u16, dport: u16, flags: u16, qd: u16, tail: &[u8]) -> Vec<u8> {
    let mut m = vec![0x12, 0x34];
    for v in [flags, qd, 0, 0, 0] {
        m.extend(v.to_be_bytes());
    }
    m.extend(tail);
    eth(
        [8, 0],
        &ipv4(17, &[], &udp(sport, dport, 8 + m.len() as u16, &m)),
    )
}

#[test]
fn dns_on_unknown_ports_needs_the_heuristic_to_match() {
    let q = b"\x03www\x00\x00\x01\x00\x01";
    let f = run(&dns_datagram(40000, 40001, 0x0100, 1, q), Compat::V46);
    assert_eq!(f.get("dns.qry.name"), Some("www"));
    // Opcode set, no room for the question, or no question at all: not DNS.
    assert_eq!(
        run(&dns_datagram(40000, 40001, 0x2800, 1, q), Compat::V46).get("dns.id"),
        None
    );
    assert_eq!(
        run(&dns_datagram(40000, 40001, 0x0100, 1, &q[..3]), Compat::V46).get("dns.id"),
        None
    );
    assert_eq!(
        run(&dns_datagram(40000, 40001, 0x0100, 0, q), Compat::V46).get("dns.id"),
        None
    );
}

#[test]
fn the_lower_port_picks_the_dissector_first() {
    let q = b"\x03www\x00\x00\x01\x00\x01";
    // 1194 (OpenVPN) is lower than 5355 (LLMNR) and owns the datagram.
    assert_eq!(
        run(&dns_datagram(1194, 5355, 0x0100, 1, q), Compat::V46).get("dns.id"),
        None
    );
    assert_eq!(
        run(&dns_datagram(1500, 5355, 0x0100, 1, q), Compat::V46).get("dns.id"),
        Some("0x1234")
    );
    // 4.4.19 differs from both: 853 and 5678 (4.2) stay claimed, 3702, 8472 and 30511 (4.6) are
    // claimed, while 21105/21106 (4.2 only) and 502, 2002 and the other 4.6 ports are DNS.
    for (port, dns) in [
        (853, false),
        (5678, false),
        (3702, false),
        (8472, false),
        (30511, false),
        (21105, true),
        (502, true),
        (4059, true),
    ] {
        assert_eq!(
            run(&dns_datagram(40000, port, 0x0100, 1, q), Compat::V44)
                .get("dns.id")
                .is_some(),
            dns,
            "port {port}"
        );
    }
    // 853 belongs to a dissector on 4.2 and 4.4 only.
    assert_eq!(
        run(&dns_datagram(40000, 853, 0x0100, 1, q), Compat::V42).get("dns.id"),
        None
    );
    assert_eq!(
        run(&dns_datagram(40000, 853, 0x0100, 1, q), Compat::V46).get("dns.id"),
        Some("0x1234")
    );
}

/// SNMP on its ports comes before VXLAN on the higher port 4789, but only when the datagram looks like
/// SNMP (#1416). tshark reads any flags of a VXLAN header.
#[test]
fn an_snmp_message_from_the_vxlan_port_is_not_vxlan() {
    let request = [
        0x30, 0x29, 2, 1, 1, 4, 6, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x1c, 2, 4, 4, 0x91,
        0xc4, 0xc5, 2, 1, 0, 2, 1, 0, 0x30, 0x0e, 0x30, 0x0c, 6, 8, 0x2b, 6, 1, 2, 1, 1, 1, 0, 5,
        0,
    ];
    let with = |changes: &[(usize, u8)]| {
        let mut m = request;
        for &(at, value) in changes {
            m[at] = value;
        }
        m.to_vec()
    };
    let seen = |sport, dport, m: &[u8], compat| {
        let datagram = udp(sport, dport, 8 + m.len() as u16, m);
        let f = run(&eth([8, 0], &ipv4(17, &[], &datagram)), compat);
        (all(&f, "eth.src").len(), f.chain().to_vec())
    };
    for compat in [Compat::V42, Compat::V44, Compat::V46] {
        for (sport, dport) in [
            (4789, 161),
            (162, 4789),
            (40000, 161),
            (162, 40000),
            (40000, 8161),
        ] {
            let (sources, chain) = seen(sport, dport, &request, compat);
            assert_eq!(sources, 1, "{sport} to {dport}");
            assert_eq!(chain.last(), Some(&"snmp"), "{sport} to {dport}");
        }
        // 8472 is VXLAN from 4.4 on, and the higher port too.
        for (sport, dport) in [
            (8472, 161),
            (161, 8472),
            (8472, 162),
            (162, 8472),
            (8161, 8472),
        ] {
            let (sources, chain) = seen(sport, dport, &request, compat);
            assert_eq!(sources, 1, "{sport} to {dport}");
            assert_eq!(chain.last(), Some(&"snmp"), "{sport} to {dport}");
            // (a VXLAN header before the same bytes)
            let wrapped = [&[8, 0, 0, 0, 0, 0, 5, 0][..], &request].concat();
            let vxlan = if compat == Compat::V42 { 1 } else { 2 };
            let (sources, _) = seen(sport, dport, &wrapped, compat);
            assert_eq!(sources, vxlan, "{sport} to {dport}");
        }
        // The lower port comes first.
        assert_eq!(seen(4789, 8161, &request, compat).0, 2);
        for (m, snmp) in [
            (with(&[(0, 0x10)]), true),      // the bit "constructed" does not matter
            (with(&[(2, 0x22)]), true),      // nor for the version
            (with(&[(1, 0x28)]), true),      // a byte behind the message
            (with(&[(1, 0x2a)]), false),     // longer than the datagram
            (with(&[(0, 0x31)]), false),     // no SEQUENCE
            (with(&[(0, 0xb0)]), false),     // context class
            (with(&[(2, 4)]), false),        // no INTEGER first
            (with(&[(0, 8)]), false),        // a VXLAN header
            (with(&[(0, 0)]), false),        // one without the flag I
            (request[..1].to_vec(), true),   // ends before the length
            (request[..30].to_vec(), false), // the length does not fit
        ] {
            let (sources, _) = seen(4789, 161, &m, compat);
            assert_eq!(
                sources,
                if snmp { 1 } else { 2 },
                "{:02x?}",
                &m[..m.len().min(4)]
            );
        }
        // One that ends in a first tag of several bytes counts by the number so far, and is malformed.
        for (m, snmp) in [
            (&[0x3f][..], false),
            (&[0x3f, 0x81], false),
            (&[0x3f, 0x90], true),
        ] {
            let (_, chain) = seen(40000, 161, m, compat);
            assert_eq!(chain.contains(&"_ws.malformed"), snmp, "{m:02x?}");
        }
        assert_eq!(seen(40000, 4789, &request, compat).0, 2);
    }
}

#[test]
fn dns_extended_labels_and_bitstrings() {
    // 0x42 is an extended label of unknown kind: the name is replaced, type/class follow the byte.
    let f = run(
        &dns_datagram(4000, 53, 0x0100, 1, b"\x03www\x42\x00\x01\x00\x01"),
        Compat::V46,
    );
    assert_eq!(f.get("dns.qry.name"), Some("<Unknown extended label>"));
    assert_eq!(f.get("dns.qry.type"), Some("1"));
    // As the very first label it leaves too little to be a name: the exception ends the dissection.
    let f = run(
        &dns_datagram(4000, 53, 0x0100, 1, b"\x42\x00\x01\x00\x01"),
        Compat::V46,
    );
    assert_eq!(f.get("dns.qry.name"), None);
    // Reached through a compression pointer, the same label ends the dissection too (tshark 4.6.4
    // shows neither name nor type for such a question), though type and class follow the pointer.
    let f = run(
        &dns_datagram(4000, 53, 0x0100, 1, b"\xc0\x12\x00\x01\x00\x01\x42\x00"),
        Compat::V46,
    );
    assert_eq!(f.get("dns.qry.name"), None);
    assert_eq!(f.get("dns.qry.type"), None);
    // A bitstring counts for no length: tshark prints only the characters of the real labels.
    let f = run(
        &dns_datagram(
            4000,
            53,
            0x0100,
            1,
            b"\x03www\x41\x09\xff\x80\x03com\x00\x00\x01\x00\x01",
        ),
        Compat::V46,
    );
    assert_eq!(f.get("dns.qry.name"), Some("www\\[xf"));
    // Label type 0x80 throws.
    let f = run(
        &dns_datagram(4000, 53, 0x0100, 1, b"\x80\x00\x00\x01\x00\x01"),
        Compat::V46,
    );
    assert_eq!(f.get("dns.qry.name"), None);
}

#[test]
fn dns_txt_strings_must_add_up_to_the_data_length() {
    let record = |rdata: &[u8], rdlen: u8| {
        let mut t =
            b"\x03www\x00\x00\x01\x00\x01\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00".to_vec();
        t.push(rdlen);
        t.extend(rdata);
        t.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04");
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        m.extend(t);
        eth(
            [8, 0],
            &ipv4(17, &[], &udp(53, 4000, 8 + m.len() as u16, &m)),
        )
    };
    // 1 + 3 = 4 bytes of strings in a 4 byte record: fine, the next record is read.
    assert_eq!(
        run(&record(b"\x03abc", 4), Compat::V46).get("dns.a"),
        Some("1.2.3.4")
    );
    // The string claims one byte more than the record has: tshark reads on and fails.
    assert_eq!(run(&record(b"\x04abc", 4), Compat::V46).get("dns.a"), None);
}

#[test]
fn dns_record_without_data_reads_nothing() {
    let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
    m.extend(b"\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x00");
    let d = eth(
        [8, 0],
        &ipv4(17, &[], &udp(53, 4000, 8 + m.len() as u16, &m)),
    );
    assert_eq!(run(&d, Compat::V46).get("dns.a"), None);
}

#[test]
fn dns_record_longer_than_the_capture_is_read_from_4_4() {
    // An A record claims 1379 data bytes and has four: 4.0 and 4.2 throw and drop the record,
    // 4.4 and later read the address.
    let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
    m.extend(b"\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x05\x63\x01\x02\x03\x04");
    let d = eth(
        [8, 0],
        &ipv4(17, &[], &udp(53, 4000, 8 + m.len() as u16, &m)),
    );
    assert_eq!(run(&d, Compat::V42).get("dns.a"), None);
    for c in [Compat::V44, Compat::V46Early, Compat::V46] {
        assert_eq!(run(&d, c).get("dns.a"), Some("1.2.3.4"), "{c:?}");
    }
}

fn tcp_with_options(options: &[u8]) -> Vec<u8> {
    let hl = 20 + options.len();
    let mut seg = tcp((hl / 4) as u8, hl);
    seg.truncate(20);
    seg.extend(options);
    seg.extend(b"GET / HTTP/1.1\r\n\r\n");
    eth([8, 0], &ipv4(6, &[], &seg))
}

#[test]
fn a_short_sack_option_throws_but_only_inside_the_header() {
    // SACK of length 6 holds no whole block: tshark reads the "D-SACK" bytes past it and throws,
    // so the HTTP request after the header is never reached.
    let short = [5, 6, 0, 0, 0, 0, 1, 1];
    assert_eq!(
        run(&tcp_with_options(&short), Compat::V46).get("http.request.method"),
        None
    );
    // The same option claiming more bytes than the header has is only noted: no exception.
    let past_end = [1, 1, 5, 6];
    let f = run(&tcp_with_options(&past_end), Compat::V46);
    assert_eq!(f.get("http.request.method"), Some("GET"));
    // A whole block does not throw.
    let whole = [5, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 1, 1, 1, 1, 1, 1, 1];
    let f = run(&tcp_with_options(&whole[..12]), Compat::V46);
    assert_eq!(f.get("http.request.method"), Some("GET"));
}

#[test]
fn some_tcp_options_throw_only_on_some_releases() {
    let opt21 = [21, 6, 0, 0, 0, 0, 1, 1];
    assert_eq!(
        run(&tcp_with_options(&opt21), Compat::V42).get("http.request.method"),
        None
    );
    assert_eq!(
        run(&tcp_with_options(&opt21), Compat::V46Early).get("http.request.method"),
        None
    );
    assert_eq!(
        run(&tcp_with_options(&opt21), Compat::V46).get("http.request.method"),
        Some("GET")
    );
}

#[test]
fn an_option_with_a_wrong_length_is_not_read() {
    // (the bytes of the option there are, and whether the request behind it is reached)
    for (option, reached) in [
        // An echo has six bytes; Quick-Start of eight is read up to the fourth.
        (&[6, 8, 0, 0, 0, 0, 0, 0][..], true),
        (&[27, 8, 0, 0, 0, 0, 0, 0], true),
        // Multipath TCP: a data sequence signal is as long as its flags say, a fallback has 12.
        (&[30, 8, 0x20, 1, 0, 0, 0, 0], true),
        (&[30, 8, 0x20, 4, 0, 0, 0, 0], false),
        (&[30, 8, 0x60, 0, 0, 0, 0, 0], false),
        (&[30, 8, 0x40, 0, 0, 0, 0, 0], true),
        // Riverbed's probe: by its version and type.
        (&[76, 8, 0x10, 0, 0, 0, 0, 0], true),
        (&[76, 8, 0x11, 0, 0, 0, 0, 0], false),
        (&[76, 4, 0x01, 0], false),
        (&[76, 4, 0x02, 0], true),
    ] {
        for compat in [Compat::V42, Compat::V46] {
            let f = run(&tcp_with_options(option), compat);
            let method = f.get("http.request.method");
            assert_eq!(method.is_some(), reached, "{option:?} {compat:?}");
        }
    }
    // Missing bytes matter only where tshark reads them.
    for (option, there, malformed) in [
        (&[6, 8, 0, 0, 0, 0, 0, 0][..], 2, Some(false)),
        (&[6, 6, 0, 0, 0, 0, 1, 1], 5, None),
        (&[27, 8, 0, 0, 0, 0, 0, 0], 4, Some(false)),
        (&[27, 8, 0, 0, 0, 0, 0, 0], 3, None),
        // The first field that is not there decides: it ends behind the option, or it is cut.
        (&[30, 8, 0x60, 0, 0, 0, 0, 0], 4, Some(true)),
        (&[30, 8, 0x60, 0, 0, 0, 0, 0], 3, None),
    ] {
        let whole = tcp_with_options(option);
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: whole.len() as u32,
            linktype: 1,
            data: &whole[..14 + 20 + 20 + there],
        };
        let f = dissect_as(&frame, Compat::V46);
        let last = f.chain().last().copied();
        let want = match malformed {
            Some(false) => "tcp",
            Some(true) => "_ws.malformed",
            None => "_ws.short",
        };
        assert_eq!(last, Some(want), "{option:?} {there}");
    }
}

#[test]
fn versions_map_to_profiles() {
    assert_eq!(Compat::parse("4.2.2"), Some(Compat::V42));
    assert_eq!(Compat::parse("4.0.17"), Some(Compat::V40));
    assert_eq!(Compat::parse("4.2"), Some(Compat::V42));
    assert_eq!(Compat::parse("4.4"), Some(Compat::V44));
    assert_eq!(Compat::parse("4.4.19"), Some(Compat::V44));
    assert_eq!(Compat::parse("4.6.4"), Some(Compat::V46Early));
    assert_eq!(Compat::parse("4.6.10"), Some(Compat::V46));
    assert_eq!(Compat::parse("4.6"), Some(Compat::V46));
    assert_eq!(Compat::parse("abc"), None);
}

#[test]
fn the_4_4_profile_has_the_4_6_command_line_and_the_4_2_dissection() {
    assert!(Compat::V42.legacy_cli());
    assert!(!Compat::V44.legacy_cli());
    assert!(!Compat::V46.legacy_cli());
    assert_eq!(Compat::V42.truncated_exit_code(), 2);
    assert_eq!(Compat::V44.truncated_exit_code(), 2);
    assert_eq!(Compat::V46Early.truncated_exit_code(), 14);
    assert_eq!(Compat::V46.truncated_exit_code(), 14);
}

#[test]
fn a_request_ending_before_the_uri_has_no_version() {
    let mut segment = tcp(5, 20);
    segment.extend(b"GET");
    let data = eth([8, 0], &ipv4(6, &[], &segment));
    for compat in [Compat::V42, Compat::V44, Compat::V46] {
        let fields = run(&data, compat);
        assert_eq!(fields.get("http.request.uri"), Some(""));
        assert_eq!(fields.get("http.request.version"), None);
    }
}

#[test]
fn cooked_v2_cut_before_address_length() {
    let frame = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: 48,
        linktype: 276,
        data: &[8, 0, 0, 0, 0, 0, 0, 61, 0, 1, 4],
    };
    for compat in [Compat::V42, Compat::V44, Compat::V46Early] {
        assert_eq!(dissect_as(&frame, compat).get("sll.pkttype"), None);
    }
    let fields = dissect_as(&frame, Compat::V46);
    assert_eq!(fields.get("sll.pkttype"), Some("4"));
    assert_eq!(fields.get("sll.ifindex"), Some("61"));
    assert_eq!(fields.get("sll.etype"), Some("0x0800"));
    assert_eq!(fields.get("sll.halen"), None);
}

/// The two flags of the message kind, `request|response`, for one HTTP payload.
fn http_kind(payload: &[u8], compat: Compat) -> String {
    let mut segment = tcp(5, 20);
    segment.extend(payload);
    let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), compat);
    let kind = |name| all(&fields, name).join(",");
    format!("{}|{}", kind("http.request"), kind("http.response"))
}

#[test]
fn every_http_message_has_one_kind() {
    let cases: &[(&[u8], &str)] = &[
        (b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n", "True|"),
        (
            b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n",
            "True,True|",
        ),
        (b"HTTP/1.1 200 OK\r\n\r\n", "|True"),
        // Any status line, also one with no code or with no line end.
        (b"HTTP/1.1 200 OK", "|True"),
        (b"HTTP/1.1 2\r\n\r\n", "|True"),
        (b"HTTP/\r\n\r\n", "|True"),
        (b"ICY 200\r\n\r\n", "|True"),
        // Neither a request nor a response.
        (b"NOTIFY / HTTP/1.1\r\n\r\n", "|"),
        (b"SUBSCRIBE / HTTP/1.1\r\n\r\n", "|"),
        (b"UNSUBSCRIBE / HTTP/1.1\r\n\r\n", "|"),
        (b"M-SEARCH * HTTP/1.1\r\n\r\n", "True|"),
        (b"Host: h\r\n\r\n", "|"),
        // A start line among the headers belongs to the same message: its last kind counts.
        (
            b"GET /a HTTP/1.1\r\nHost: h\r\nGET /b HTTP/1.1\r\n\r\n",
            "True|",
        ),
        (
            b"GET /a HTTP/1.1\r\nHost: h\r\nHTTP/1.1 200 OK\r\n\r\n",
            "|True",
        ),
        (b"HTTP/1.1 200 OK\r\nGET /a HTTP/1.1\r\n\r\n", "True|"),
        (b"GET /a HTTP/1.1\r\nNOTIFY / HTTP/1.1\r\n\r\n", "|"),
        (b"Host: h\r\nGET /a HTTP/1.1\r\n\r\n", "True|"),
        // The end of the data: not in the method, nor in a header line before its colon.
        (b"GET", "|"),
        (b"GET ", "|"),
        (b"GET /", "True|"),
        (b"GET\r\n", "True|"),
        (b"GET /a HTTP/1.1\r\n", "True|"),
        (b"GET /a HTTP/1.1\r\nHo", "|"),
        (b"GET /a HTTP/1.1\r\nbad line", "|"),
        (b"GET /a HTTP/1.1\r\nbad line\r\n", "True|"),
        (b"GET /a HTTP/1.1\r\nHost:", "True|"),
        (b"HTTP/1.1 200 OK\r\nHo", "|"),
        (b"GET /a HTTP/1.1\r\n\r\nGET", "True|"),
    ];
    for (payload, want) in cases {
        let text = String::from_utf8_lossy(payload);
        for compat in [Compat::V42, Compat::V44, Compat::V46] {
            assert_eq!(http_kind(payload, compat), *want, "{text:?} {compat:?}");
        }
        // 4.0 prints a boolean as a number.
        assert_eq!(
            http_kind(payload, Compat::V40),
            want.replace("True", "1"),
            "{text:?}"
        );
    }
}

#[test]
fn a_line_feed_in_front_of_a_message_is_not_http() {
    let get = "GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    let post = "POST /b HTTP/1.1\r\nContent-Length: 2\r\n\r\nxx";
    for (front, hosts) in [("", 1), ("\r\n", 1), ("\n", 0), ("\r", 0), ("\r\n\n", 0)] {
        // At the start of the segment, and after another message.
        for (before, methods) in [("", vec![]), (post, vec!["POST"])] {
            let mut segment = tcp(5, 20);
            segment.extend(format!("{before}{front}{get}").bytes());
            let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), Compat::V42);
            let mut want = methods;
            want.extend(["GET"].iter().take(hosts));
            assert_eq!(all(&fields, "http.request.method"), want, "{front:?}");
            assert_eq!(all(&fields, "http.host").len(), hosts, "{front:?}");
        }
    }
    let mut segment = tcp(5, 20);
    segment.extend(b"\nContent-Length: 2\r\n\r\nxx");
    let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), Compat::V42);
    assert_eq!(fields.get("http.content_length"), None);
}

/// The headers whose value is shown as text, and their fields.
const HEADER_FIELDS: [(&str, &str); 29] = [
    ("User-Agent", "http.user_agent"),
    ("Content-Type", "http.content_type"),
    ("Content-Encoding", "http.content_encoding"),
    ("Server", "http.server"),
    ("Referer", "http.referer"),
    ("Cookie", "http.cookie"),
    ("Set-Cookie", "http.set_cookie"),
    ("Location", "http.location"),
    ("Date", "http.date"),
    ("Authorization", "http.authorization"),
    ("X-Forwarded-For", "http.x_forwarded_for"),
    ("Accept", "http.accept"),
    ("Accept-Encoding", "http.accept_encoding"),
    ("Accept-Language", "http.accept_language"),
    ("Connection", "http.connection"),
    ("Transfer-Encoding", "http.transfer_encoding"),
    ("Cache-Control", "http.cache_control"),
    ("Last-Modified", "http.last_modified"),
    ("Upgrade", "http.upgrade"),
    ("Range", "http.range"),
    ("Content-Range", "http.content_range"),
    ("Proxy-Authenticate", "http.proxy_authenticate"),
    ("Proxy-Authorization", "http.proxy_authorization"),
    ("WWW-Authenticate", "http.www_authenticate"),
    ("Sec-WebSocket-Accept", "http.sec_websocket_accept"),
    ("Sec-WebSocket-Extensions", "http.sec_websocket_extensions"),
    ("Sec-WebSocket-Key", "http.sec_websocket_key"),
    ("Sec-WebSocket-Protocol", "http.sec_websocket_protocol"),
    ("Sec-WebSocket-Version", "http.sec_websocket_version"),
];

/// Observed on 4.2.2, 4.4.19 and 4.6.10, in requests and in responses (#1241).
#[test]
fn header_fields_show_the_value_as_text() {
    // (what is behind the name, the values)
    let cases: &[(&[u8], &[&str])] = &[
        (b": v\r\n", &["v"]),
        (b":v\r\n", &["v"]),
        // Blanks and tabs go in front of the value, not behind it.
        (b":\t \tv \t \r\n", &["v \t "]),
        // An empty value is there.
        (b":\r\n", &[""]),
        (b": \t \r\n", &[""]),
        // Control characters stay, a NUL ends the value, a byte above 0x7f is one U+FFFD.
        (b": a\tb\x01\x07\x1b\x7f\r\n", &["a\tb\x01\x07\x1b\x7f"]),
        (b": ab\0cd\r\n", &["ab"]),
        (b": \xc3\xa9\r\n", &["\u{fffd}\u{fffd}"]),
        (b": a\"b\\t; c, d|e\r\n", &["a\"b\\t; c, d|e"]),
        // A lone LF or CR ends the line.
        (b": v\n", &["v"]),
        (b": v\r", &["v"]),
        // With a blank in front of the colon it is another header.
        (b" : v\r\n", &[]),
        (b"2: v\r\n", &[]),
        // A continuation line is no part of the value.
        (b": v\r\n\tw: x\r\n", &["v"]),
    ];
    for start in ["GET /a HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\n"] {
        for (header, field) in HEADER_FIELDS {
            for (rest, want) in cases {
                for name in [header.to_owned(), header.to_uppercase()] {
                    let mut segment = tcp(5, 20);
                    segment.extend(start.bytes().chain(name.bytes()));
                    segment.extend(*rest);
                    segment.extend(b"Host: h\r\n\r\n");
                    let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), Compat::V46);
                    let at = format!("{name}{}", rest.escape_ascii());
                    assert_eq!(all(&fields, field), *want, "{at}");
                    assert_eq!(all(&fields, "http.host"), ["h"], "{at}");
                }
            }
        }
    }
}

/// The parts of a request URI, observed on 4.0.17, 4.2.6, 4.4.19 and 4.6.10 (#1241).
#[test]
fn request_uri_parts_follow_tshark() {
    const NAMES: [&str; 4] = [
        "http.request.uri.path",
        "http.request.uri.path.segment",
        "http.request.uri.query",
        "http.request.uri.query.parameter",
    ];
    type Parts<'a> = [&'a [&'a str]; 4];
    // (URI, 4.2 and later, 4.0)
    let cases: &[(&str, Parts<'_>, Parts<'_>)] = &[
        ("/", [&[], &[], &[], &[]], [&[], &[], &[], &[]]),
        ("/a/b", [&[], &[], &[], &[]], [&[], &[], &[], &[]]),
        // A path shows only with a query, or with segments.
        (
            "/a;b",
            [&["/a;b"], &["/a", "b"], &[], &[]],
            [&[], &[], &[], &[]],
        ),
        ("/a;", [&["/a;"], &["/a"], &[], &[]], [&[], &[], &[], &[]]),
        ("/;", [&["/;"], &["/"], &[], &[]], [&[], &[], &[], &[]]),
        (";a", [&[], &[], &[], &[]], [&[], &[], &[], &[]]),
        ("/a?", [&["/a"], &[], &[""], &[]], [&[], &[], &[], &[]]),
        (
            "?x=1",
            [&[""], &[], &["x=1"], &["x=1"]],
            [&[""], &[], &["x=1"], &["x=1"]],
        ),
        (
            "/a?x=1&y=2",
            [&["/a"], &[], &["x=1&y=2"], &["x=1", "y=2"]],
            [&["/a"], &[], &["x=1&y=2"], &["x=1", "y=2"]],
        ),
        // `!` separates, like the other sub-delimiters.
        (
            "/a!b?p!q",
            [&["/a!b"], &["/a", "b"], &["p!q"], &["p", "q"]],
            [&["/a!b"], &[], &["p!q"], &["p!q"]],
        ),
        // A part ends at the first separator behind its first byte.
        (
            "/p?x=&=y&&z=1=2",
            [&["/p"], &[], &["x=&=y&&z=1=2"], &["x=", "=y", "&z=1=2"]],
            [&["/p"], &[], &["x=&=y&&z=1=2"], &["x=", "=y", "z=1=2"]],
        ),
        (
            "/p?&",
            [&["/p"], &[], &["&"], &["&"]],
            [&["/p"], &[], &["&"], &[]],
        ),
        (
            "/p?a&",
            [&["/p"], &[], &["a&"], &["a"]],
            [&["/p"], &[], &["a&"], &["a"]],
        ),
        // The separators are the sub-delimiters of RFC 3986 but `=`; the first `?` splits.
        (
            "/a+b,c;d?p+q=r,s?t",
            [
                &["/a+b,c;d"],
                &["/a", "b", "c", "d"],
                &["p+q=r,s?t"],
                &["p", "q=r", "s?t"],
            ],
            [&["/a+b,c;d"], &[], &["p+q=r,s?t"], &["p+q=r,s?t"]],
        ),
        (
            "/a#f?x",
            [&["/a#f"], &[], &["x"], &["x"]],
            [&["/a#f"], &[], &["x"], &["x"]],
        ),
    ];
    for (uri, new, old) in cases {
        let mut segment = tcp(5, 20);
        segment.extend(format!("GET {uri} HTTP/1.1\r\nHost: h\r\n\r\n").bytes());
        for (compat, want) in [(Compat::V42, new), (Compat::V40, old)] {
            let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), compat);
            for (name, want) in NAMES.iter().zip(want) {
                assert_eq!(all(&fields, name), *want, "{uri} {name} {compat:?}");
            }
        }
    }
    // A response shows none of them.
    let mut segment = tcp(5, 20);
    segment.extend(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), Compat::V46);
    assert!(NAMES.iter().all(|name| all(&fields, name).is_empty()));
}

#[test]
fn header_fields_are_in_the_order_of_the_headers() {
    let mut segment = tcp(5, 20);
    segment.extend(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nServer: s\r\nSet-Cookie: b=2; c\r\n");
    segment.extend(b"Content-Length: 0\r\nContent-Type: t/p\r\n\r\n");
    segment.extend(b"HTTP/1.1 302 Found\r\nLocation: /x\r\nServer: r\r\n\r\n");
    let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), Compat::V42);
    let names = HEADER_FIELDS.map(|(_, name)| name);
    let found: Vec<_> = fields
        .0
        .iter()
        .filter(|(name, _)| names.contains(name))
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("http.set_cookie", "a=1"),
            ("http.server", "s"),
            ("http.set_cookie", "b=2; c"),
            ("http.content_type", "t/p"),
            ("http.location", "/x"),
            ("http.server", "r"),
        ]
    );
}

#[test]
fn a_header_cut_by_the_end_of_the_segment_shows_what_is_there() {
    for (header, field) in HEADER_FIELDS {
        for (rest, want) in [
            ("", None),
            (":", Some("")),
            (": ", Some("")),
            (": \r", Some("")),
            (": ab", Some("ab")),
            (": ab\r", Some("ab")),
        ] {
            let mut segment = tcp(5, 20);
            segment.extend(format!("GET /a HTTP/1.1\r\n{header}{rest}").bytes());
            let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), Compat::V42);
            assert_eq!(fields.get(field), want, "{header}{rest:?}");
        }
    }
}

#[test]
fn headers_after_a_continuation_line_are_read() {
    let post = "POST /b HTTP/1.1\r\n\r\n";
    // (header lines and body, hosts, length, whether the message after it is found)
    let cases: &[(&str, &[&str], Option<&str>, bool)] = &[
        ("\tfoo: 1\r\nHost: h\r\n\r\n", &["h"], None, true),
        (" foo: 1\r\n\tbar: 2\r\nHost: h\r\n\r\n", &["h"], None, true),
        (
            "Host: h\r\n a: b\r\nHost: j\r\n\r\n",
            &["h", "j"],
            None,
            true,
        ),
        // The continuation line itself is no header.
        (" Host: q\r\n\r\n", &[], None, true),
        ("Host: h\r\n Content-Length: 2\r\n\r\n", &["h"], None, true),
        (
            "\tx: 1\r\nContent-Length: 2\r\n\r\nxx",
            &[],
            Some("2"),
            true,
        ),
        (
            "\tx: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            &[],
            None,
            true,
        ),
        // With no colon it ends the headers, as any line does.
        ("\tfoo\r\nHost: h\r\n\r\n", &[], None, false),
    ];
    for &(rest, hosts, length, next) in cases {
        let mut segment = tcp(5, 20);
        segment.extend(format!("GET /a HTTP/1.1\r\n{rest}{post}").bytes());
        let fields = run(&eth([8, 0], &ipv4(6, &[], &segment)), Compat::V42);
        assert_eq!(all(&fields, "http.host"), hosts, "{rest:?}");
        assert_eq!(fields.get("http.content_length"), length, "{rest:?}");
        let methods = all(&fields, "http.request.method");
        assert_eq!(methods.contains(&"POST"), next, "{rest:?}");
    }
}

/// An ICMP error: the byte with the length of the original datagram, the third and fourth byte of
/// the quoted packet, and the size of all that is behind the header.
fn icmp_error(kind: u8, length: u8, quoted: u16, size: usize) -> Vec<u8> {
    let mut quote = ipv4(17, &[], &udp(40000, 33434, 72, &[0; 64]));
    quote.splice(2..4, quoted.to_be_bytes());
    quote.resize(size, 0);
    let mut message = vec![kind, 0, 0, 0, 0, length, 0, 0];
    message.extend(quote);
    eth([8, 0], &ipv4(1, &[], &message))
}

fn thrown(f: &oxishark_core::Fields) -> Option<&str> {
    f.chain().last().copied().filter(|n| n.starts_with("_ws."))
}

#[test]
fn an_icmp_length_past_the_end_of_the_message_is_malformed() {
    let malformed = |d: &[u8]| thrown(&run(d, Compat::V46)) == Some("_ws.malformed");
    for (kind, length, quoted, size, want) in [
        (11, 35, 92, 140, false),
        (11, 36, 92, 140, true),
        (3, 36, 92, 140, true),
        (4, 36, 92, 140, true),
        (5, 36, 92, 140, true),
        (12, 36, 92, 140, true),
        // Any other message has no such length.
        (8, 255, 92, 140, false),
        (13, 255, 92, 140, false),
        (11, 0, 92, 140, false),
        // tshark looks at it from 129 bytes on, and for a quoted length of at most 128.
        (11, 255, 92, 128, false),
        (11, 33, 92, 129, true),
        (11, 255, 128, 140, true),
        (11, 255, 129, 140, false),
    ] {
        let d = icmp_error(kind, length, quoted, size);
        assert_eq!(malformed(&d), want, "{kind} {length} {quoted} {size}");
    }
    let d = icmp_error(11, 36, 92, 140);
    let f = run(&d, Compat::V46);
    assert_eq!(f.get("icmp.length"), Some("36"));
    assert_eq!(f.get("icmp.length.original_datagram"), Some("144"));
    assert_eq!(all(&f, "udp.dstport"), ["33434"]);
    assert_eq!(f.get("icmp.ext"), None);
    // An error inside an error has no such exception.
    let mut outer = vec![3, 1, 0, 0, 0, 0, 0, 0];
    outer.extend(&d[14..]);
    assert!(!malformed(&eth([8, 0], &ipv4(1, &[], &outer))));
}

#[test]
fn a_short_icmp_length_hides_the_rest_of_the_quoted_packet() {
    // Behind the quoted header 4 bytes for each unit are shown, if the packet states more.
    for (kind, length, quoted, ports, sizes) in [
        (3, 0, 92, 1, 1),
        (3, 1, 92, 1, 0),
        (4, 1, 92, 1, 0),
        (11, 1, 25, 1, 0),
        (12, 2, 92, 1, 1),
        (11, 1, 24, 1, 0),
        (11, 1, 23, 0, 0),
        // No total length, as in most IPv6 packets: nothing is hidden.
        (11, 1, 0, 1, 1),
        // The byte is a part of the gateway in a redirect.
        (5, 1, 92, 1, 1),
    ] {
        let f = run(&icmp_error(kind, length, quoted, 92), Compat::V46);
        let what = format!("{kind} {length} {quoted}");
        assert_eq!(all(&f, "udp.dstport").len(), ports, "{what}");
        assert_eq!(all(&f, "udp.length").len(), sizes, "{what}");
        assert_eq!(thrown(&f), None, "{what}");
    }
}

#[test]
fn a_cut_icmp_message_is_short_until_all_that_is_read_of_it_is_there() {
    // How many bytes tshark reads of a message of 24, and whether it reads more than there are.
    for (kind, word, needed, more) in [
        (8, [0, 0, 0, 0], 8, false),
        (10, [0, 0, 0, 0], 6, false),
        (200, [0, 0, 0, 0], 6, false),
        (13, [0, 0, 0, 0], 20, false),
        // Router advertisements: a list with entries of two words, and one of unknown entries.
        (9, [2, 2, 0, 0], 24, false),
        (9, [2, 3, 0, 0], 8, false),
        (9, [3, 2, 0, 0], 24, true),
    ] {
        let mut message = vec![kind, 0, 0, 0];
        message.extend(word);
        message.extend([1; 16]);
        let whole = eth([8, 0], &ipv4(1, &[], &message));
        for cut in 1..=message.len() {
            let what = format!("{kind} {word:?} {cut}");
            let on_wire = eth([8, 0], &ipv4(1, &[], &message[..cut]));
            let malformed = thrown(&run(&on_wire, Compat::V46)) == Some("_ws.malformed");
            assert_eq!(malformed, cut < needed || more, "{what}");
            let frame = Frame {
                number: 1,
                ts_sec: 1,
                ts_nsec: 0,
                orig_len: whole.len() as u32,
                linktype: 1,
                data: &whole[..34 + cut],
            };
            let short = thrown(&dissect_as(&frame, Compat::V46)) == Some("_ws.short");
            assert_eq!(short, cut < needed, "{what}");
        }
    }
    // A redirect has to quote something.
    for (kind, malformed) in [(3, false), (4, false), (5, true), (11, false), (12, false)] {
        let f = run(
            &eth([8, 0], &ipv4(1, &[], &[kind, 0, 0, 0, 0, 0, 0, 0])),
            Compat::V46,
        );
        assert_eq!(thrown(&f).is_some(), malformed, "{kind}");
    }
}

#[test]
fn an_icmp_length_is_read_in_a_cut_frame_too() {
    let d = icmp_error(11, 36, 92, 140);
    for cut in 0..d.len() {
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: d.len() as u32,
            linktype: 1,
            data: &d[..cut],
        };
        let f = dissect_as(&frame, Compat::V46);
        // From the end of the quoted datagram on.
        let malformed = thrown(&f) == Some("_ws.malformed");
        assert_eq!(malformed, cut >= 14 + 20 + 8 + 92, "{cut}");
    }
}

#[test]
fn a_cut_icmp_extension_is_short_until_its_last_field_is_there() {
    let label = [0, 8, 1, 1, 0x12, 0x34, 0x5b, 1];
    // An address, a name of 7 bytes, and four bytes of the object that nothing is read from.
    let mut interface = vec![0, 24, 2, 6, 0, 1, 0, 0, 10, 0, 0, 9, 8];
    interface.extend(b"eth0\0\0\0\0\0\0\0");
    for (sum, compat, needed) in [
        // Up to 4.2 an object is read as a whole, and a checksum covers the structure.
        ([0, 0], Compat::V42, 36),
        ([0, 0], Compat::V44, 32),
        ([0, 0], Compat::V46, 32),
        ([0x12, 0x34], Compat::V46, 36),
    ] {
        let mut d = icmp_error(11, 0, 92, 128 + 36);
        let start = 14 + 20 + 8 + 128;
        let structure = [&[0x20, 0], &sum[..], &label, &interface].concat();
        d[start..].copy_from_slice(&structure);
        for cut in 0..=structure.len() {
            let frame = Frame {
                number: 1,
                ts_sec: 1,
                ts_nsec: 0,
                orig_len: d.len() as u32,
                linktype: 1,
                data: &d[..start + cut],
            };
            let f = dissect_as(&frame, compat);
            let short = thrown(&f) == Some("_ws.short");
            assert_eq!(short, cut < needed, "{sum:?} {compat:?} {cut}");
            // The quoted packet stays, whatever is behind it.
            assert_eq!(all(&f, "udp.dstport"), ["33434"]);
        }
        let f = run(&d, compat);
        assert_eq!(f.get("icmp.mpls.label"), Some("74565"));
        assert_eq!(f.get("icmp.int_info.ipv4"), Some("10.0.0.9"));
        assert_eq!(f.get("icmp.int_info.name"), Some("eth0"));
    }
}

#[test]
fn the_fields_of_an_icmp_extension_may_go_on_behind_their_object() {
    let error = |objects: &[u8]| {
        let mut d = icmp_error(3, 0, 92, 128 + 4 + objects.len());
        let start = 14 + 20 + 8 + 128;
        d[start] = 0x20;
        d[start + 4..].copy_from_slice(objects);
        d
    };
    // An index in an object of six bytes, with and without two more bytes in the message.
    let f = run(&error(&[0, 6, 3, 2, 0, 0, 1, 5]), Compat::V46);
    assert_eq!(f.get("icmp.int_ident.index"), Some("261"));
    assert_eq!(thrown(&f), None);
    let f = run(&error(&[0, 6, 3, 2, 0, 0]), Compat::V46);
    assert_eq!(f.get("icmp.int_ident.index"), None);
    assert_eq!(thrown(&f), Some("_ws.malformed"));
    // As many addresses as the length holds.
    let two = [0, 16, 3, 3, 0, 1, 8, 0, 10, 0, 0, 1, 10, 0, 0, 2];
    let f = run(&error(&two), Compat::V46);
    assert_eq!(all(&f, "icmp.int_ident.ipv4"), ["10.0.0.1", "10.0.0.2"]);
    // An interface name without a length is all the rest, and malformed for 4.6.10.
    let name = [0, 6, 2, 2, 0, b'a', b'b', b'c'];
    let f = run(&error(&name), Compat::V46Early);
    assert_eq!(f.get("icmp.int_info.name"), Some("abc"));
    let f = run(&error(&name), Compat::V46);
    assert_eq!(f.get("icmp.int_info.name_length"), None);
    assert!(f.fieldless_protocol("_ws.malformed"));
}

#[test]
fn an_icmp_extension_starts_at_128_bytes_or_later_from_4_4_on() {
    let mut d = icmp_error(11, 5, 92, 140);
    // Version 2 at 20 bytes, where the length points, and version 1 at 128.
    d[14 + 20 + 8 + 20] = 0x20;
    d[14 + 20 + 8 + 128] = 0x10;
    for (compat, version) in [
        (Compat::V42, "2"),
        (Compat::V44, "1"),
        (Compat::V46Early, "1"),
        (Compat::V46, "1"),
    ] {
        assert_eq!(run(&d, compat).get("icmp.ext.version"), Some(version));
    }
    // Of an unknown version no object is read.
    d[14 + 20 + 8 + 128..][..8].copy_from_slice(&[0x30, 0, 0, 0, 0, 8, 4, 1]);
    let f = run(&d, Compat::V46);
    assert_eq!(f.get("icmp.ext.version"), Some("3"));
    assert_eq!(f.get("icmp.ext.length"), None);
}

#[test]
fn an_icmpv6_length_counts_signed_units_of_eight_bytes() {
    let error = |kind: u8, units: u8, size: usize| {
        let mut message = vec![kind, 0, 0, 0, units, 1, 2, 3];
        let mut quote = ipv6(17, &udp(40000, 33434, 12, &[0; 4]));
        quote.resize(size, 0);
        message.extend(quote);
        eth([0x86, 0xdd], &ipv6(58, &message))
    };
    for (kind, units, size, want) in [
        (1, 0, 100, false),
        (1, 12, 100, false),
        (1, 13, 100, true),
        (3, 13, 100, true),
        // The path MTU and the pointer have their own word there.
        (2, 13, 100, false),
        (4, 13, 100, false),
        // -128 * 8 to -1 * 8: counted back from the end of the header.
        (3, 127, 228, true),
        (3, 128, 228, true),
        (3, 225, 228, true),
        (3, 226, 228, false),
        (3, 255, 228, false),
    ] {
        let f = run(&error(kind, units, size), Compat::V46);
        let got = thrown(&f) == Some("_ws.malformed");
        assert_eq!(got, want, "{kind} {units} {size}");
    }
    let f = run(&error(1, 13, 100), Compat::V46);
    assert_eq!(f.get("icmpv6.reserved"), Some("010203"));
    let f = run(&error(1, 0, 100), Compat::V46);
    assert_eq!(f.get("icmpv6.reserved"), Some("00010203"));
}
