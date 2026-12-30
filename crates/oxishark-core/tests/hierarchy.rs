//! The protocol chain of single frames (`-z io,phs`): quoted, cut, tagged and repeated packets.
//! The expected chains are what tshark 4.2.2, 4.4.7 and 4.6.4 print; `tools/oracle/hierarchy.py`
//! compares many more of these cases (#650, #658, #659).

#![allow(clippy::expect_used)]

use oxishark_core::dissect::{FieldPlan, Fields};
use oxishark_core::hierarchy::Hierarchy;
use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";

fn ip(src: u8, dst: u8, protocol: u8, more: bool, content: &[u8]) -> Vec<u8> {
    let total = u16::try_from(content.len() + 20)
        .expect("small")
        .to_be_bytes();
    let flags = if more { 0x20 } else { 0 };
    let mut p = vec![0x45, 0, total[0], total[1], 0, 1, flags, 0, 64, protocol];
    p.extend([0, 0, 192, 0, 2, src, 192, 0, 2, dst]);
    p.extend(content);
    p
}

fn udp(dport: u16, length: u16, payload: &[u8]) -> Vec<u8> {
    let mut d = vec![0x9c, 0xa4];
    d.extend(dport.to_be_bytes());
    d.extend(length.to_be_bytes());
    d.extend([0, 0]);
    d.extend(payload);
    d
}

fn tcp(ports: (u16, u16), seq: u32, ack: u32, window: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend(ports.0.to_be_bytes());
    s.extend(ports.1.to_be_bytes());
    s.extend(seq.to_be_bytes());
    s.extend(ack.to_be_bytes());
    s.extend([0x50, if payload.is_empty() { 0x10 } else { 0x18 }]);
    s.extend(window.to_be_bytes());
    s.extend([0; 4]);
    s.extend(payload);
    s
}

fn time_exceeded(quote: &[u8]) -> Vec<u8> {
    let mut icmp = vec![11, 0, 0, 0, 0, 0, 0, 0];
    icmp.extend(quote);
    ip(3, 1, 1, false, &icmp)
}

/// The table's path of every raw IP packet, the same on all releases but for `tcp.segments`, which
/// 4.6 does not have.
fn chains(packets: &[(Vec<u8>, usize)]) -> Vec<String> {
    let old = chains_as(Compat::V42, packets);
    assert_eq!(chains_as(Compat::V44, packets), old);
    let new: Vec<String> = old.iter().map(|c| c.replace(":tcp.segments", "")).collect();
    assert_eq!(chains_as(Compat::V46Early, packets), new);
    old
}

fn chains_as(compat: Compat, packets: &[(Vec<u8>, usize)]) -> Vec<String> {
    chains_with(compat, true, packets)
}

/// The table's path of every raw IP packet; `cut`: the bytes captured of it. The same whether every
/// field is kept or, as for `io,phs` alone, none.
fn chains_with(compat: Compat, desegment: bool, packets: &[(Vec<u8>, usize)]) -> Vec<String> {
    let all = chains_planned(&FieldPlan::default(), compat, desegment, packets);
    let none = FieldPlan::new(std::iter::empty()).with_narrow_stats();
    assert_eq!(chains_planned(&none, compat, desegment, packets), all);
    all
}

fn chains_planned(
    plan: &FieldPlan,
    compat: Compat,
    desegment: bool,
    packets: &[(Vec<u8>, usize)],
) -> Vec<String> {
    let mut flows = Flows::new(
        Prefs {
            desegment,
            ..Prefs::default()
        },
        Limits::default(),
    );
    flows.set_plan(plan.clone());
    let mut out = Vec::new();
    for (i, (packet, cut)) in packets.iter().enumerate() {
        let frame = Frame {
            number: u64::try_from(i).expect("small") + 1,
            ts_sec: u64::try_from(i).expect("small"),
            ts_nsec: 0,
            linktype: 228,
            orig_len: u32::try_from(packet.len()).expect("small"),
            data: packet.get(..*cut).expect("cut"),
        };
        let mut fields = Fields::default();
        plan.extract_record(&frame, compat, &mut fields, true, None, None);
        if let Some(note) = flows.annotate(&frame, &fields) {
            note.apply(&mut fields);
        }
        let mut table = Hierarchy::new(None).first_fragments(true);
        table.add_frame(&fields, frame.orig_len, compat);
        let mut path = Vec::new();
        table.visit(compat, false, |_, name, _, _| {
            // (4.6 has a node for the link layer here)
            if name != "raw" {
                path.push(name.to_owned());
            }
        });
        out.push(path.join(":"));
    }
    out
}

fn whole(packet: Vec<u8>) -> (Vec<u8>, usize) {
    let len = packet.len();
    (packet, len)
}

/// The chain of one uncut packet.
fn one(packet: Vec<u8>) -> String {
    chains(&[whole(packet)]).remove(0)
}

#[test]
fn a_quote_that_ends_early_is_not_malformed() {
    // The header and eight bytes, as routers send them: the datagram says 40 bytes.
    let short = ip(1, 2, 17, false, &udp(33434, 40, &[]));
    assert_eq!(one(time_exceeded(&short)), "ip:icmp");
    let dns = ip(1, 2, 17, false, &udp(53, 40, &[0, 1, 1, 0]));
    // The protocol in the quoted datagram has a node up to 4.4, not on 4.6.
    for (compat, want) in [
        (Compat::V42, "ip:icmp:dns"),
        (Compat::V44, "ip:icmp:dns"),
        (Compat::V46Early, "ip:icmp"),
    ] {
        assert_eq!(chains_as(compat, &[whole(time_exceeded(&dns))]), [want]);
    }
    // The payload of a quoted segment has no node, the fields stay.
    let request = ip(1, 2, 6, false, &tcp((40100, 80), 1, 1, 100, GET));
    assert_eq!(one(time_exceeded(&request)), "ip:icmp");
    // Outside of a quote the same datagram is malformed.
    assert_eq!(one(short), "ip:udp:_ws.malformed");
}

#[test]
fn a_length_past_the_end_of_an_error_is_malformed_behind_the_quote() {
    let error = |mut quote: Vec<u8>| {
        quote.resize(140, 0);
        let mut icmp = vec![11, 0, 0, 0, 0, 36, 0, 0];
        icmp.extend(quote);
        ip(3, 1, 1, false, &icmp)
    };
    let datagram = ip(1, 2, 17, false, &udp(33434, 12, &[1, 2, 3, 4]));
    // The segment comes twice: the second one repeats data the conversation has.
    let segment = ip(1, 2, 6, false, &tcp((40100, 80), 1, 1, 100, GET));
    let fragment = ip(1, 2, 17, true, &udp(33434, 12, &[1, 2, 3, 4]));
    let packets = [&datagram, &fragment, &segment, &segment].map(|q| whole(error(q.clone())));
    for (compat, first) in [
        (Compat::V42, "ip:icmp:data:_ws.malformed"),
        (Compat::V44, "ip:icmp:data:_ws.malformed"),
        (Compat::V46, "ip:icmp:_ws.malformed"),
    ] {
        for desegment in [true, false] {
            let got = chains_with(compat, desegment, &packets);
            let tcp = "ip:icmp:_ws.malformed";
            assert_eq!(got, [first, first, tcp, tcp], "{compat:?} {desegment}");
        }
    }
    // With defragmentation nothing of a whole first fragment stays, though its DNS is malformed.
    let datagram = ip(1, 2, 17, true, &udp(53, 13, b"hello"));
    let segment = ip(1, 2, 6, true, &tcp((40101, 53), 1, 1, 100, &[0; 7]));
    for packet in [error(datagram), error(segment)] {
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            linktype: 228,
            orig_len: u32::try_from(packet.len()).expect("small"),
            data: &packet,
        };
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        flows.set_ip_defrag(true);
        let fields = flows.dissect(&frame, Compat::V46);
        assert!(fields.chain().ends_with(&["icmp", "_ws.malformed"]));
    }
}

#[test]
fn a_first_fragment_lacks_what_the_others_hold() {
    let cut = udp(53, 20, &[0, 1, 1, 0, 0, 1]);
    assert_eq!(one(ip(1, 2, 17, false, &cut)), "ip:udp:dns:_ws.malformed");
    assert_eq!(
        one(ip(1, 2, 17, true, &cut)),
        "ip:udp:dns:_ws.unreassembled"
    );
}

/// Some protocols that only the port names read their whole payload (#1286).
#[test]
fn a_cut_payload_is_short_when_its_protocol_reads_all_of_it() {
    let payload = b"SSH-2.0-x a line of text\r\n";
    for compat in [Compat::V42, Compat::V44, Compat::V46] {
        let new = compat != Compat::V42;
        for (port, name, cut_short) in [
            (22, "ip:tcp:ssh", true),
            (554, "ip:tcp:rtsp", true),
            (110, "ip:tcp:pop", false),
            (514, "ip:udp:syslog", new),
            (9, "ip:udp:discard", true),
            (7, "ip:udp:echo", false),
        ] {
            let packet = if name.contains("tcp") {
                ip(1, 2, 6, false, &tcp((40100, port), 1, 1, 100, payload))
            } else {
                ip(1, 2, 17, false, &udp(port, 8 + 26, payload))
            };
            let start = packet.len() - payload.len();
            let short = format!("{name}:_ws.short");
            let empty = if name.contains("tcp") {
                "ip:tcp"
            } else {
                "ip:udp:_ws.short"
            };
            for (cut, want) in [
                (0, empty),
                (1, if cut_short { &short } else { name }),
                (25, if cut_short { &short } else { name }),
                (26, name),
            ] {
                let got = chains_with(compat, true, &[(packet.clone(), start + cut)]);
                assert_eq!(got, [want], "{compat:?} {name} {cut}");
            }
        }
    }
}

/// (#1349; `cut_messages()` in `tools/oracle/dhcp.py`)
#[test]
fn a_dhcp_message_is_short_where_the_capture_ends() {
    let message = |op: u8, cookie: &[u8], tail: &[u8]| {
        let mut message = vec![op, 1, 6, 0, 1, 2, 3, 4];
        message.resize(236, 0);
        [&message, cookie, tail].concat()
    };
    let chain = |message: &[u8], cut: usize| {
        let length = u16::try_from(message.len() + 8).unwrap();
        let packet = ip(1, 2, 17, false, &udp(67, length, message));
        let end = packet.len() - message.len() + cut;
        chains(&[(packet, end)]).remove(0)
    };
    let cookie = [99, 130, 83, 99];
    let options = [53, 1, 1, 12, 2, b'a', b'b', 255, 0, 0];
    let (short, malformed) = ("ip:udp:dhcp:_ws.short", "ip:udp:dhcp:_ws.malformed");
    let reply = message(2, &cookie, &options);
    for (cut, want) in [
        (0, "ip:udp:_ws.short"),
        (2, "ip:udp:_ws.short"),
        (3, short),
        (150, short),
        (235, short),
        // The vendor area has 64 bytes, unless the cookie is there.
        (236, malformed),
        (239, malformed),
        (240, short),
        (249, short),
        (250, "ip:udp:dhcp"),
    ] {
        assert_eq!(chain(&reply, cut), want, "{cut}");
    }
    // A request is named once its hardware address is there.
    let request = message(1, &cookie, &options);
    assert_eq!(chain(&request, 33), "ip:udp:_ws.short");
    assert_eq!(chain(&request, 34), short);
    // Shorter on the wire.
    for (length, want) in [
        (33, "ip:udp:_ws.malformed"),
        (34, malformed),
        (239, malformed),
        (240, "ip:udp:dhcp"),
        (241, malformed),
        (243, "ip:udp:dhcp"),
        (246, malformed),
        (247, "ip:udp:dhcp"),
    ] {
        assert_eq!(chain(&request[..length], length), want, "{length}");
    }
    // Without the cookie the options start at byte 300.
    let bootp = message(2, &[0; 64], &options);
    for (cut, want) in [
        (238, short),
        (299, short),
        (309, short),
        (310, "ip:udp:dhcp"),
    ] {
        assert_eq!(chain(&bootp, cut), want, "{cut}");
    }
    assert_eq!(chain(&bootp[..299], 299), malformed);
    assert_eq!(chain(&bootp[..300], 300), "ip:udp:dhcp");
    assert_eq!(chain(&bootp[..301], 301), malformed);
}

#[test]
fn a_header_is_short_or_malformed_where_the_read_that_fails_ends() {
    let segment = tcp((40100, 5001), 1, 0, 100, &[]);
    for (size, cut, want) in [
        (7, 5, "ip:tcp:_ws.malformed"),
        (10, 5, "ip:tcp:_ws.short"),
        (10, 9, "ip:tcp:_ws.malformed"),
        (19, 17, "ip:tcp:_ws.short"),
        (19, 18, "ip:tcp:_ws.malformed"),
        (20, 19, "ip:tcp:_ws.short"),
        (20, 20, "ip:tcp"),
    ] {
        let packet = ip(1, 2, 6, false, segment.get(..size).expect("size"));
        assert_eq!(chains(&[(packet, 20 + cut)]), [want], "{size} {cut}");
    }
    // A bogus header length ends the dissection without an exception.
    let mut bogus = segment;
    if let Some(words) = bogus.get_mut(12) {
        *words = 0x20;
    }
    assert_eq!(one(ip(1, 2, 6, false, &bogus)), "ip:tcp");
    // Up to 4.4 the window is read before that, 4.6 stops at the flags.
    for (compat, want) in [
        (Compat::V42, "ip:tcp:_ws.short"),
        (Compat::V44, "ip:tcp:_ws.short"),
        (Compat::V46Early, "ip:tcp"),
    ] {
        let cut = (ip(1, 2, 6, false, &bogus), 20 + 15);
        assert_eq!(chains_as(compat, &[cut]), [want]);
    }
}

#[test]
fn a_small_payload_is_data_when_a_part_of_it_was_captured() {
    for (size, cut, want) in [
        (2, 1, "ip:tcp:data"),
        (3, 2, "ip:tcp:data"),
        (4, 3, "ip:tcp:_ws.short"),
        (5, 4, "ip:tcp:data"),
    ] {
        let payload = [0; 5];
        let content = tcp((40100, 5001), 1, 1, 100, payload.get(..size).expect("size"));
        let packet = ip(1, 2, 6, false, &content);
        assert_eq!(chains(&[(packet, 40 + cut)]), [want], "{size} {cut}");
    }
}

#[test]
fn a_cut_http_segment_is_short() {
    let packet = ip(1, 2, 6, false, &tcp((40100, 80), 1, 1, 100, GET));
    for (cut, want) in [
        (0, "ip:tcp"),
        (2, "ip:tcp:_ws.short"),
        (3, "ip:tcp:http:_ws.short"),
        (20, "ip:tcp:http:_ws.short"),
        (GET.len(), "ip:tcp:http"),
    ] {
        assert_eq!(chains(&[(packet.clone(), 40 + cut)]), [want], "{cut}");
    }
}

#[test]
fn a_cut_http_segment_that_starts_with_blank_lines() {
    for (payload, cut, want) in [
        (&b"\r\nabc"[..], 4, "ip:tcp:_ws.short"),
        (b"\r\nabc", 2, "ip:tcp:_ws.short"),
        (b"\r\nabc", 1, "ip:tcp:_ws.short"),
        (b"\r\n\0bc", 4, "ip:tcp"),
        (b"\r\n\r\nHost: a\r\n", 12, "ip:tcp"),
        (b"\nGET / HTTP/1.1\r\n", 9, "ip:tcp"),
        (b"\tabc", 3, "ip:tcp"),
        // Below four bytes nothing looks for a blank line.
        (b"\r\na", 2, "ip:tcp"),
        (b"\0bc", 1, "ip:tcp"),
    ] {
        let packet = ip(1, 2, 6, false, &tcp((40100, 80), 1, 1, 100, payload));
        assert_eq!(chains(&[(packet, 40 + cut)]), [want], "{payload:?} {cut}");
    }
}

/// Segments of one conversation, `true` for the client's: sequence number and payload.
fn talk(port: u16, window: u16, segments: &[(bool, u32, &[u8])]) -> Vec<String> {
    chains(&conversation(port, window, segments))
}

fn conversation(port: u16, window: u16, segments: &[(bool, u32, &[u8])]) -> Vec<(Vec<u8>, usize)> {
    let (mut client, mut server) = (1, 1);
    segments
        .iter()
        .map(|&(from_client, seq, payload)| {
            let end = seq + u32::try_from(payload.len()).expect("small");
            whole(if from_client {
                client = client.max(end);
                ip(
                    1,
                    2,
                    6,
                    false,
                    &tcp((40100, port), seq, server, 9000, payload),
                )
            } else {
                server = server.max(end);
                ip(
                    2,
                    1,
                    6,
                    false,
                    &tcp((port, 40100), seq, client, window, payload),
                )
            })
        })
        .collect()
}

#[test]
fn probes_carry_data() {
    let data: &[u8] = &[0; 40];
    // A zero window probe is new data and goes to the protocol of the port.
    let probe = [(true, 1, data), (false, 1, &[]), (true, 41, &[0u8])];
    assert_eq!(
        talk(5001, 0, &probe),
        ["ip:tcp:data", "ip:tcp", "ip:tcp:data"]
    );
    // A keep-alive repeats the last byte: `data` on every port.
    let last = u32::try_from(GET.len()).expect("small");
    let alive = [(true, 1, GET), (false, 1, &[][..]), (true, last, b"\n")];
    assert_eq!(
        talk(80, 9000, &alive),
        ["ip:tcp:http", "ip:tcp", "ip:tcp:data"]
    );
    // Unless the byte belongs to a message of several segments.
    let (head, tail) = GET.split_at(10);
    let split = [
        (true, 1, head),
        (true, 11, tail),
        (false, 1, &[][..]),
        (true, last, b"\n"),
    ];
    assert_eq!(
        talk(80, 9000, &split),
        ["ip:tcp", "ip:tcp:http:tcp.segments", "ip:tcp", "ip:tcp"]
    );
}

#[test]
fn http_reads_every_segment_after_its_first_message() {
    let binary: &[u8] = &[0, 1, 2];
    for port in [80, 5001] {
        let end = u32::try_from(GET.len()).expect("small") + 1;
        let got = talk(
            port,
            9000,
            &[(true, 1, GET), (false, 1, binary), (true, end, binary)],
        );
        assert_eq!(got, ["ip:tcp:http", "ip:tcp:http", "ip:tcp:http"], "{port}");
    }
    assert_eq!(talk(80, 9000, &[(true, 1, binary)]), ["ip:tcp"]);
    assert_eq!(talk(5001, 9000, &[(true, 1, binary)]), ["ip:tcp:data"]);
}

/// The segment that completes an HTTP message in a CONNECT tunnel is `data` before 4.6.
#[test]
fn a_message_that_ends_in_a_tunnel_is_data() {
    let ask = b"CONNECT h.example:443 HTTP/1.1\r\nHost: h\r\n\r\n";
    let grant = b"HTTP/1.1 200 OK\r\n\r\n";
    // (the first part holds the whole request line)
    let (head, tail) = GET.split_at(18);
    let inside = u32::try_from(ask.len()).expect("small") + 1;
    let packets = conversation(
        80,
        9000,
        &[
            (true, 1, &ask[..]),
            (false, 1, &grant[..]),
            (true, inside, head),
            (true, inside + 18, tail),
        ],
    );
    for compat in [Compat::V42, Compat::V44] {
        let got = chains_as(compat, &packets);
        assert_eq!(
            got.get(2..),
            Some(&["ip:tcp:http".into(), "ip:tcp:http:data:tcp.segments".into()][..])
        );
    }
    let got = chains_as(Compat::V46Early, &packets);
    assert_eq!(got.last().map(String::as_str), Some("ip:tcp:http:http"));
}

#[test]
fn a_response_that_waits_for_its_body_does_not_count_yet() {
    let binary: &[u8] = &[0, 1, 2];
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
    let next = u32::try_from(head.len()).expect("small") + 1;
    for port in [80, 5001] {
        let got = talk(
            port,
            9000,
            &[
                (false, 1, head),
                (true, 1, binary),
                (false, next, b"cd"),
                (true, 4, binary),
            ],
        );
        let want = [
            "ip:tcp",
            "ip:tcp",
            "ip:tcp:http:tcp.segments",
            "ip:tcp:http",
        ];
        assert_eq!(got, want, "{port}");
    }
}

#[test]
fn a_header_section_is_one_layer_and_an_error_ends_it() {
    let request = |rest: &[u8]| {
        let payload = [b"POST /a HTTP/1.1\r\n", rest].concat();
        whole(ip(1, 2, 6, false, &tcp((40100, 80), 1, 1, 100, &payload)))
    };
    assert_eq!(chains(&[request(GET)]), ["ip:tcp:http"]);
    // A lone CR behind the last chunk: nothing of the message is shown.
    let bad = request(b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r");
    assert_eq!(chains(&[bad]), ["ip:tcp:_ws.malformed"]);
    // A negative length hides the message too, without an exception.
    let negative = request(b"Content-Length: 2\r\nContent-Length: -1\r\n\r\n");
    assert_eq!(chains(&[negative]), ["ip:tcp"]);
    // Without reassembly what is missing is in other segments. A last chunk with nothing behind it
    // is an error up to 4.2 only.
    let cut = request(b"Transfer-Encoding: chunked\r\n\r\n5\r\nab");
    let last = request(b"Transfer-Encoding: chunked\r\n\r\n0\r\n");
    for (compat, want) in [
        (Compat::V42, "ip:tcp:http:_ws.unreassembled"),
        (Compat::V44, "ip:tcp:http"),
        (Compat::V46Early, "ip:tcp:http"),
    ] {
        assert_eq!(
            chains_with(compat, false, std::slice::from_ref(&cut)),
            ["ip:tcp:http:_ws.unreassembled"]
        );
        assert_eq!(
            chains_with(compat, false, std::slice::from_ref(&last)),
            [want]
        );
    }
}

#[test]
fn dns_over_tcp_waits_for_its_flags() {
    let message = [0u8, 40, 0, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let packet = |more| ip(1, 2, 6, more, &tcp((40100, 53), 1, 1, 100, &message));
    // Cut by the capture before and after the four bytes that name the protocol.
    for (cut, want) in [
        (1, "ip:tcp:_ws.short"),
        (5, "ip:tcp:_ws.short"),
        (6, "ip:tcp:dns:_ws.short"),
    ] {
        assert_eq!(chains(&[(packet(false), 40 + cut)]), [want], "{cut}");
    }
    // An IP fragment is no part of a reassembled stream: the message ends with it.
    assert_eq!(one(packet(true)), "ip:tcp:dns:_ws.unreassembled");
}

#[test]
fn two_802_1ad_tags_are_one_layer() {
    let mut packet = vec![0; 12];
    packet.extend([0x88, 0xa8, 0, 5, 0x88, 0xa8, 0, 6, 0x12, 0x34, 1, 2, 3, 4]);
    let frame = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        linktype: 1,
        orig_len: 26,
        data: &packet,
    };
    let fields = oxishark_core::dissect::dissect_as(&frame, Compat::V42);
    assert_eq!(fields.chain(), ["eth", "ieee8021ad", "data"]);
}

/// Runs `f` with a stack that a recursion over a deep chain would not fit in.
fn on_a_small_stack(f: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new().stack_size(512 << 10).spawn(f);
    thread
        .expect("spawn")
        .join()
        .expect("no overflow, no panic");
}

#[test]
fn deep_chains_need_no_stack() {
    on_a_small_stack(|| {
        let mut table = Hierarchy::new(None);
        table.add(&vec!["vlan"; 300_000], 60);
        table.add(&["vlan", "ip"], 40);
        let mut rows = Vec::new();
        table.visit(Compat::V42, false, |level, name, frames, bytes| {
            rows.push((level, name.to_owned(), frames, bytes));
        });
        assert_eq!(rows.len(), 300_001);
        assert_eq!(rows.first(), Some(&(0, "vlan".to_owned(), 2, 100)));
        assert_eq!(
            rows.get(299_999),
            Some(&(299_999, "vlan".to_owned(), 1, 60))
        );
        assert_eq!(rows.last(), Some(&(1, "ip".to_owned(), 1, 40)));
        assert_eq!(
            table.render(Compat::V42, false).lines().count(),
            300_001 + 6
        );
        drop(table.clone());
    });
    // A segment full of empty DNS messages has a layer for each.
    on_a_small_stack(|| {
        let segment = tcp((40100, 53), 1, 1, 100, &vec![0; 34_000]);
        let packet = whole(ip(1, 2, 6, false, &segment));
        for (desegment, layer) in [(true, "_ws.malformed"), (false, "_ws.unreassembled")] {
            let chain =
                chains_with(Compat::V42, desegment, std::slice::from_ref(&packet)).remove(0);
            let layers: Vec<&str> = chain.split(':').collect();
            assert_eq!(layers.get(..2), Some(&["ip", "tcp"][..]));
            assert_eq!(layers.len(), 17_002);
            assert!(layers.iter().skip(2).all(|name| *name == layer));
        }
    });
    // 802.1ad tags have no limit like the one of VLAN tags.
    on_a_small_stack(|| {
        let mut packet = vec![0; 12];
        packet.extend([0x88, 0xa8, 0, 5].repeat(40_000));
        packet.extend([0x12, 0x34]);
        assert_eq!(ethernet_chain(&packet).len(), 1 + 20_000);
    });
}

fn ethernet_chain(packet: &[u8]) -> Vec<&'static str> {
    let frame = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        linktype: 1,
        orig_len: u32::try_from(packet.len()).expect("small"),
        data: packet,
    };
    oxishark_core::dissect::dissect_as(&frame, Compat::V42)
        .chain()
        .to_vec()
}

#[test]
fn the_21st_vlan_tag_ends_the_frame() {
    for (tags, want) in [
        (19, (19, Some(&"udp"))),
        (20, (20, Some(&"udp"))),
        (21, (21, Some(&"vlan"))),
        (40_000, (21, Some(&"vlan"))),
    ] {
        let mut packet = vec![0; 12];
        packet.extend([0x81, 0, 0, 5].repeat(tags));
        packet.extend([8, 0]);
        packet.extend(ip(1, 2, 17, false, &udp(5001, 8, &[])));
        let chain = ethernet_chain(&packet);
        let count = chain.iter().filter(|name| **name == "vlan").count();
        assert_eq!((count, chain.last()), want, "{tags}");
    }
}

/// The least number of bytes of the quoted `content` that brings the error into the table, for
/// each release.
fn quote_needs(protocol: u8, content: &[u8]) -> [usize; 3] {
    let packet = time_exceeded(&ip(1, 2, protocol, false, content));
    let start = packet.len() - content.len();
    let packets: Vec<(Vec<u8>, usize)> = (start..=packet.len())
        .map(|cut| (packet.clone(), cut))
        .collect();
    [Compat::V42, Compat::V44, Compat::V46Early].map(|compat| {
        let chains = chains_as(compat, &packets);
        let counted = chains.iter().position(|chain| !chain.is_empty());
        let counted = counted.expect("a whole quote counts");
        assert!(chains.iter().skip(counted).all(|chain| !chain.is_empty()));
        counted
    })
}

/// (#1345; `cut_transports()` in `tools/oracle/quoted.py`)
#[test]
fn a_quoted_segment_counts_unless_a_read_misses_bytes() {
    let segment = |options: &[u8], data: &[u8]| {
        let mut header = vec![
            0xb7, 0x99, 0xea, 0x60, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0x10, 0,
        ];
        header.extend([0; 4]);
        header[12] = u8::try_from((20 + options.len()) / 4).unwrap() << 4;
        [&header, options, data].concat()
    };
    let syn = [
        2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ];
    let misses = |content: &[u8]| -> Vec<usize> {
        let packet = time_exceeded(&ip(1, 2, 6, false, content));
        let start = packet.len() - content.len();
        let packets: Vec<_> = (start..=packet.len())
            .map(|cut| (packet.clone(), cut))
            .collect();
        [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46]
            .map(|compat| {
                let chains = chains_as(compat, &packets);
                (0..chains.len())
                    .filter(|&n| chains[n].is_empty())
                    .collect::<Vec<_>>()
            })
            .into_iter()
            .reduce(|a, b| {
                assert_eq!(a, b);
                a
            })
            .unwrap()
    };
    assert_eq!(misses(&segment(&[], &[])), Vec::from_iter(0..20));
    assert_eq!(misses(&segment(&syn, &[])), Vec::from_iter(0..40));
    // Of the data nothing or four bytes.
    let data = misses(&segment(&syn, b"abcdefgh"));
    assert_eq!(data, Vec::from_iter((0..40).chain(41..44)));
    // tshark leaves the options at a length of 0, whatever is missing behind it.
    let zero = [1, 5, 0, 0, 0, 0, 1, 1];
    assert_eq!(misses(&segment(&zero, &[])), Vec::from_iter(0..23));
}

#[test]
fn a_cut_quote_counts_once_its_header_is_there() {
    let zeros = |size: usize| vec![0; size];
    let ports = [0x13, 0x88, 0x13, 0x89];
    let dccp = |words: u8| [&ports[..], &[words, 0, 0, 0, 1], &[0; 15]].concat();
    let ospf = [&[2, 1, 0, 44][..], &[0; 40]].concat();
    let sctp = [&ports[..], &[0; 8], &[11, 0, 0, 4], &[11, 0, 0, 4]].concat();
    let vrrp = |count: u8| [&[0x21, 1, 100, count][..], &[0; 28]].concat();
    for (protocol, content, needs) in [
        (17, zeros(24), 8),
        (50, zeros(24), 8),
        // DCCP: the data offset.
        (33, zeros(24), 9),
        (33, dccp(5), 20),
        (33, dccp(3), 12),
        // OSPF, PIM: all of a version that is known.
        (89, zeros(24), 14),
        (89, ospf, 44),
        (103, zeros(12), 4),
        (103, [&[0x20][..], &[0; 11]].concat(), 12),
        (108, zeros(12), 4),
        // VRRP: the addresses, not what follows them.
        (112, zeros(24), 8),
        (112, vrrp(1), 12),
        (112, vrrp(3), 20),
        // L2TPv3: data and control messages.
        (115, zeros(24), 18),
        (115, [&[0, 0, 0, 5][..], &[0; 12]].concat(), 4),
        (132, zeros(24), 16),
        (132, sctp, 20),
        // No dissector at all.
        (3, zeros(24), 0),
        (99, zeros(24), 0),
        (144, zeros(24), 0),
        (200, zeros(24), 0),
        (255, zeros(24), 0),
    ] {
        assert_eq!(quote_needs(protocol, &content), [needs; 3], "{protocol}");
    }
    assert_eq!(quote_needs(145, &zeros(8)), [0, 0, 8]);
}

const QUERY: &[u8] = &[0, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];

fn dns(message: &[u8]) -> Vec<u8> {
    let size = u16::try_from(message.len()).expect("small").to_be_bytes();
    [&size, message].concat()
}

#[test]
fn a_bad_name_is_an_error_whatever_was_captured() {
    let header = QUERY.get(..12).expect("header");
    // A label of a reserved kind, a pointer past the end; the question goes on behind both.
    for name in [&[0x80, 0, 0, 0, 0][..], &[0xc0, 0xf0], &[0x7f, 0]] {
        let message = [header, name, &[0, 1, 0, 1]].concat();
        let at = 12 + name.len();
        let size = u16::try_from(message.len() + 8).expect("small");
        let datagram = whole(ip(1, 2, 17, false, &udp(53, size, &message)));
        let whole_packet = datagram.0.len();
        assert_eq!(
            chains(std::slice::from_ref(&datagram)),
            ["ip:udp:dns:_ws.malformed"]
        );
        // Cut behind the name, over UDP and TCP.
        let cut = (datagram.0, whole_packet - message.len() + at);
        assert_eq!(chains(&[cut]), ["ip:udp:dns:_ws.malformed"]);
        let segment = ip(1, 2, 6, false, &tcp((40100, 53), 1, 1, 100, &dns(&message)));
        assert_eq!(one(segment.clone()), "ip:tcp:dns:_ws.malformed");
        // In a cut segment no reassembly could have brought more, and tshark says so.
        assert_eq!(
            chains(&[(segment.clone(), 42 + at)]),
            ["ip:tcp:dns:_ws.unreassembled"]
        );
        assert_eq!(
            chains_with(Compat::V46Early, false, &[whole(segment)]),
            ["ip:tcp:dns:_ws.unreassembled"]
        );
    }
    // The same cut in a good name only shows that the capture ended.
    let segment = ip(1, 2, 6, false, &tcp((40100, 53), 1, 1, 100, &dns(QUERY)));
    assert_eq!(chains(&[(segment, 42 + 13)]), ["ip:tcp:dns:_ws.short"]);
}

#[test]
fn dns_messages_in_one_segment() {
    let (query, empty, three) = (dns(QUERY), dns(&[]), dns(&[1, 2, 3]));
    let segment = |parts: &[&[u8]]| {
        whole(ip(
            1,
            2,
            6,
            false,
            &tcp((40100, 53), 1, 1, 100, &parts.concat()),
        ))
    };
    for (parts, want) in [
        // Too short for the identifier and the flags: no `dns` node.
        (&[&empty[..]][..], "E"),
        (&[&three], "E"),
        (&[&dns(&[1, 2, 3, 4])], "dns:E"),
        (&[&empty, &empty, &query], "E:E:dns"),
        (&[&query, &three, &query], "dns:E:dns"),
    ] {
        let packet = segment(parts);
        for (desegment, error) in [(true, "_ws.malformed"), (false, "_ws.unreassembled")] {
            let got = chains_with(Compat::V42, desegment, std::slice::from_ref(&packet));
            assert_eq!(got, [format!("ip:tcp:{}", want.replace('E', error))]);
        }
    }
    // Without reassembly the first byte of a length has no second one, and the capture may have
    // cut a length in two.
    let lone = segment(&[&query, &[0]]);
    let size = lone.0.len();
    for (packet, want) in [
        (lone.clone(), "ip:tcp:dns:_ws.unreassembled"),
        ((lone.0, size - 1), "ip:tcp:dns:_ws.short"),
    ] {
        assert_eq!(chains_with(Compat::V42, false, &[packet]), [want]);
    }
    let two = segment(&[&query, &query]);
    let cut = (two.0, 40 + query.len() + 1);
    assert_eq!(chains(&[cut]), ["ip:tcp:dns:_ws.short"]);
    // `tcp.segments` comes behind the message that was put together.
    let (head, tail) = query.split_at(9);
    let next = u32::try_from(head.len()).expect("small") + 1;
    let rest = [tail, &three, &query].concat();
    assert_eq!(
        talk(53, 9000, &[(true, 1, head), (true, next, &rest)]),
        ["ip:tcp", "ip:tcp:dns:tcp.segments:_ws.malformed:dns"]
    );
    // Unless not even its length was known.
    let (head, tail) = query.split_at(1);
    let rest = [tail, &query].concat();
    assert_eq!(
        talk(53, 9000, &[(true, 1, head), (true, 2, &rest)]),
        ["ip:tcp", "ip:tcp:dns:dns:tcp.segments"]
    );
}

#[test]
fn an_ntp_header_ends_in_a_field() {
    for (first, size, cut, over_udp, over_tcp) in [
        (0, 47, 47, "malformed", "malformed"),
        (0, 47, 39, "short", "short"),
        (0, 47, 40, "malformed", "unreassembled"),
        (0, 48, 47, "short", "short"),
        (0x1e, 11, 9, "short", "short"),
        (0x1e, 11, 10, "malformed", "unreassembled"),
        (0x1f, 3, 2, "short", "short"),
    ] {
        let mut payload = vec![0; size];
        if let Some(byte) = payload.first_mut() {
            *byte = first;
        }
        let length = u16::try_from(size + 8).expect("small");
        let datagram = ip(1, 2, 17, false, &udp(123, length, &payload));
        let segment = ip(1, 2, 6, false, &tcp((40100, 123), 1, 1, 100, &payload));
        assert_eq!(
            chains(&[(datagram, 28 + cut)]),
            [format!("ip:udp:ntp:_ws.{over_udp}")]
        );
        assert_eq!(
            chains(&[(segment.clone(), 40 + cut)]),
            [format!("ip:tcp:ntp:_ws.{over_tcp}")]
        );
        // Without reassembly nothing brings the rest.
        let want = over_tcp.replace("malformed", "unreassembled");
        assert_eq!(
            chains_with(Compat::V44, false, &[(segment, 40 + cut)]),
            [format!("ip:tcp:ntp:_ws.{want}")]
        );
    }
}

#[test]
fn sap_hana_ports_take_some_payloads() {
    let mut marked = [0; 40];
    marked[23] = 1;
    for (payload, want) in [
        (&[0; 14][..], "saphdb"),
        (&[0; 13], "data"),
        (&[0; 31], "data"),
        (&[0; 32], "saphdb"),
        (&marked, "data"),
        (&[1; 14], "saphdb"),
    ] {
        for port in [30013, 30015] {
            let segment = tcp((40100, port), 1, 1, 100, payload);
            assert_eq!(
                one(ip(1, 2, 6, false, &segment)),
                format!("ip:tcp:{want}"),
                "{port} {}",
                payload.len()
            );
        }
    }
}

#[test]
fn the_payload_behind_option_78_is_data() {
    for (kind, want) in [(78, "ip:tcp:data"), (77, "ip:tcp:http")] {
        let mut segment = tcp((40100, 80), 1, 1, 100, &[]);
        if let Some(words) = segment.get_mut(12) {
            *words = 0x90;
        }
        segment.extend([kind, 16]);
        segment.extend([0; 14]);
        segment.extend(GET);
        assert_eq!(one(ip(1, 2, 6, false, &segment)), want);
    }
}

/// The chains of a keep-alive after the client's `sent` and of a window probe in its place.
fn probe_chains(port: u16, sent: &[&[u8]]) -> [String; 2] {
    let mut next = 1;
    let mut steps: Vec<(bool, u32, &[u8])> = Vec::new();
    for payload in sent {
        steps.push((true, next, payload));
        next += u32::try_from(payload.len()).expect("small");
    }
    let last = sent.last().and_then(|payload| payload.last_chunk::<1>());
    let last: &[u8] = last.expect("a byte");
    [(9000, next - 1, last), (0, next, &[1])].map(|(window, seq, byte)| {
        let mut steps = steps.clone();
        steps.extend([(false, 1, &[][..]), (true, seq, byte)]);
        talk(port, window, &steps).pop().expect("a chain")
    })
}

#[test]
fn a_probe_belongs_to_a_protocol_that_waits() {
    // Protocols with messages of their own: the byte is part of one.
    for (port, sent) in [
        (25, &[&b"EHLO"[..], b" a\r\n"][..]),
        (1883, &[b"\x30\x0c\0\x03a/", b"bhello12"]),
        (
            3389,
            &[b"\x03\0\0\x13\x0e\xe0\0\0\0", b"\0\0\x01\0\x08\0\x03\0\0\0"],
        ),
        (445, &[b"\0\0\0\x3c\xffSMB", b"r"]),
        (9955, &[&[0; 8]]),
        (389, &[b"\x30\x20"]),
    ] {
        assert_eq!(probe_chains(port, sent), ["ip:tcp", "ip:tcp"], "{port}");
    }
    // Protocols that read every segment on its own.
    for (port, name) in [(21, "ftp"), (23, "telnet")] {
        assert_eq!(
            probe_chains(port, &[b"abc"]),
            ["ip:tcp:data".to_owned(), format!("ip:tcp:{name}")]
        );
    }
}

#[test]
fn ssh_waits_for_packets_in_clear() {
    let hello: &[u8] = b"SSH-2.0-abc\r\n";
    let mut exchange = [0; 100];
    exchange[3] = 96;
    exchange[4] = 4;
    exchange[5] = 20;
    let mut keys = [0; 16];
    keys[3] = 12;
    keys[4] = 10;
    keys[5] = 21;
    let (head, tail) = exchange.split_at(60);
    let (middle, end) = tail.split_at(20);
    let more = [tail, &exchange].concat();
    let both = [hello, head].concat();
    for (sent, waits) in [
        (&[hello][..], false),
        (&[hello, &exchange], false),
        (&[hello, head], true),
        (&[hello, head, tail], true),
        (&[hello, head, middle, end], true),
        (&[hello, head, tail, &exchange], false),
        (&[hello, head, &more], false),
        (&[&both, tail], true),
        (&[hello, &exchange, &keys, head], false),
        (&[head], false),
    ] {
        let want = if waits { "ip:tcp" } else { "ip:tcp:data" };
        assert_eq!(probe_chains(22, sent)[0], want);
    }
    assert_eq!(probe_chains(22, &[hello, head])[1], "ip:tcp");
}

#[test]
fn nothing_is_known_of_probes_behind_an_upgrade() {
    let upgrade = "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    let request = format!("GET /c HTTP/1.1\r\nHost: a\r\n{upgrade}");
    let switch = format!("HTTP/1.1 101 Switching Protocols\r\n{upgrade}");
    let next = u32::try_from(request.len()).expect("small") + 1;
    let steps = [
        (true, 1, request.as_bytes()),
        (false, 1, switch.as_bytes()),
        (true, next, b"\x81\x05he"),
        (true, next + 4, b"llo"),
        (false, u32::try_from(switch.len()).expect("small") + 1, b""),
        (true, next + 6, b"o"),
    ];
    let got = talk(80, 9000, &steps);
    assert_eq!(got.last().map(String::as_str), Some("ip:tcp"));
}

#[test]
fn a_spurious_retransmission_is_dissected_without_reassembly() {
    let packets = [
        whole(ip(1, 2, 6, false, &tcp((40100, 80), 1, 1, 9000, GET))),
        whole(ip(2, 1, 6, false, &tcp((80, 40100), 1, 28, 9000, &[]))),
        whole(ip(1, 2, 6, false, &tcp((40100, 80), 1, 1, 9000, GET))),
    ];
    for (compat, desegment, want) in [
        (Compat::V42, true, "ip:tcp"),
        (Compat::V42, false, "ip:tcp:http"),
        (Compat::V44, false, "ip:tcp:http"),
        (Compat::V46Early, false, "ip:tcp"),
    ] {
        let got = chains_with(compat, desegment, &packets);
        assert_eq!(got, ["ip:tcp:http", "ip:tcp", want], "{compat:?}");
    }
}

#[test]
fn dns_without_reassembly_goes_on_where_the_message_ends() {
    let message = dns(&[QUERY, &[0; 41]].concat());
    let (head, rest) = message.split_at(20);
    let (middle, end) = rest.split_at(20);
    let query = dns(QUERY);
    let sent: Vec<(Vec<u8>, usize)> = [
        (1, head),
        // The middle is lost: the end belongs to the message, and what follows does not.
        (41, end),
        (63, &query),
        (21, middle),
        (84, &query),
    ]
    .iter()
    .map(|&(seq, payload)| whole(ip(1, 2, 6, false, &tcp((40100, 53), seq, 1, 9000, payload))))
    .collect();
    assert_eq!(message.len(), 62);
    let got = chains_with(Compat::V42, false, &sent);
    let first = "ip:tcp:dns:_ws.unreassembled";
    assert_eq!(got, [first, "ip:tcp", "ip:tcp:dns", "ip:tcp", "ip:tcp:dns"]);
}

/// What the first fragment lacks is in the others: without defragmentation the same error in it is
/// no malformed packet (4.2.2, 4.4.19 and 4.6.10).
#[test]
fn a_length_past_the_end_of_an_error_in_a_first_fragment_is_unreassembled() {
    let mut quote = ip(1, 2, 17, false, &udp(33434, 12, &[1, 2, 3, 4]));
    quote.resize(144, 0);
    let mut icmp = vec![11, 0, 0, 0, 0, 40, 0, 0];
    icmp.extend(&quote);
    let v4 = ip(3, 1, 1, true, &icmp);
    for (compat, want) in [
        (Compat::V42, "ip:icmp:data:_ws.unreassembled"),
        (Compat::V44, "ip:icmp:data:_ws.unreassembled"),
        (Compat::V46, "ip:icmp:_ws.unreassembled"),
    ] {
        assert_eq!(chains_with(compat, true, &[whole(v4.clone())]), [want]);
    }
    let mut v6 = vec![0x60, 0, 0, 0, 0, 160, 44, 64];
    v6.extend([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v6.extend([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    v6.extend([58, 0, 0, 1, 0, 0, 0, 9, 1, 0, 0, 0, 40, 0, 0, 0]);
    v6.extend(&quote);
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        linktype: 229,
        orig_len: u32::try_from(v6.len()).expect("small"),
        data: &v6,
    };
    // Statistics count such a fragment as data; without them it is dissected.
    let mut fields = oxishark_core::Fields::default();
    oxishark_core::dissect::dissect_into(&frame, Compat::V46, &mut fields, false);
    assert_eq!(fields.chain().last(), Some(&"_ws.unreassembled"));
}

/// Without defragmentation, a header behind the fragment header can go on in the next fragment
/// (4.2.2, 4.4.19 and 4.6.10): the packet is malformed only when the length of the header is wrong,
/// and short when the capture lost bytes that the fragment has.
#[test]
fn an_ipv6_header_that_a_first_fragment_cuts_is_not_malformed() {
    let mut ah = vec![17, 4, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9];
    ah.extend([0xab; 12]);
    let mut options = vec![17, 4, 1, 36];
    options.extend([0; 36]);
    // (type 2 has 24 bytes, but the length says 8)
    let routing = [17, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (next, header, captured, want) in [
        (51, &ah[..8], 8, "_ws.unreassembled"),
        (51, &ah[..8], 7, "_ws.short"),
        (51, &ah[..16], 16, "_ws.unreassembled"),
        (51, &ah[..16], 7, "_ws.short"),
        (51, &ah[..], 24, "_ws.unreassembled"),
        (60, &options[..8], 8, "_ws.unreassembled"),
        (43, &routing[..], 16, "_ws.unreassembled"),
    ] {
        let size = u8::try_from(header.len() + 8).expect("small");
        let mut packet = vec![0x60, 0, 0, 0, 0, size, 44, 64];
        packet.extend([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet.extend([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet.extend([next, 0, 0, 1, 0, 0, 0, 9]);
        packet.extend(header);
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            linktype: 229,
            orig_len: u32::try_from(packet.len()).expect("small"),
            data: packet.get(..48 + captured).expect("a capture"),
        };
        for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
            let mut fields = oxishark_core::Fields::default();
            oxishark_core::dissect::dissect_into(&frame, compat, &mut fields, false);
            let last = fields.chain().last().copied();
            assert_eq!(last, Some(want), "{next} {} {captured}", header.len());
            assert_eq!(fields.fieldless_protocol("_ws.malformed"), next == 43);
        }
    }
}
