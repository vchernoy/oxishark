//! The protocol chain of single frames (`-z io,phs`): quoted, cut, tagged and repeated packets.
//! The expected chains are what tshark 4.2.2, 4.4.7 and 4.6.4 print; `tools/oracle/hierarchy.py`
//! compares many more of these cases (#650, #658, #659).

#![allow(clippy::expect_used)]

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

/// The table's path of every raw IP packet; `cut`: the bytes captured of it.
fn chains_with(compat: Compat, desegment: bool, packets: &[(Vec<u8>, usize)]) -> Vec<String> {
    let mut flows = Flows::new(
        Prefs {
            desegment,
            ..Prefs::default()
        },
        Limits::default(),
    );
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
        let fields = flows.dissect(&frame, compat);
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
fn a_first_fragment_lacks_what_the_others_hold() {
    let cut = udp(53, 20, &[0, 1, 1, 0, 0, 1]);
    assert_eq!(one(ip(1, 2, 17, false, &cut)), "ip:udp:dns:_ws.malformed");
    assert_eq!(
        one(ip(1, 2, 17, true, &cut)),
        "ip:udp:dns:_ws.unreassembled"
    );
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

/// Segments of one conversation, `true` for the client's: sequence number and payload.
fn talk(port: u16, window: u16, segments: &[(bool, u32, &[u8])]) -> Vec<String> {
    let (mut client, mut server) = (1, 1);
    let packets: Vec<(Vec<u8>, usize)> = segments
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
        .collect();
    chains(&packets)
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
