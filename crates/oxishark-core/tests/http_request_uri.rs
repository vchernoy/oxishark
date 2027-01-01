//! The `http.request.uri` that tshark 4.4 and later show on the response (#64): the request a
//! response answers is the last one of the conversation that no final response has taken. The
//! rules were observed on tshark 4.4.19, 4.6.4 and 4.6.10 (`docs/tshark-behaviour.md`, "The URI on
//! a response"); the oracle compares many more shapes (`corpus/tcp_cases`).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs, dissect::FieldPlan};

const CLIENT: bool = true;
const SERVER: bool = false;
const GET_A: &[u8] = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
const GET_B: &[u8] = b"GET /b HTTP/1.1\r\nHost: h\r\n\r\n";
const GET_C: &[u8] = b"GET /c HTTP/1.1\r\nHost: h\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// The `http.request.uri` values of each segment of a conversation, `|` between them. With
/// `narrow` the field plan keeps nothing but that field.
fn uris(compat: Compat, desegment: bool, narrow: bool, segments: &[(bool, &[u8])]) -> Vec<String> {
    values("http.request.uri", compat, desegment, narrow, segments)
}

/// The same for any field.
fn values(
    field: &'static str,
    compat: Compat,
    desegment: bool,
    narrow: bool,
    segments: &[(bool, &[u8])],
) -> Vec<String> {
    let prefs = Prefs {
        desegment,
        ..Prefs::default()
    };
    let mut flows = Flows::new(prefs, Limits::default());
    if narrow {
        flows.set_plan(FieldPlan::new([field].into_iter()));
    }
    let mut seq = [1u32, 1];
    let mut out = Vec::new();
    for (i, &(from_client, payload)) in segments.iter().enumerate() {
        let d = usize::from(!from_client);
        let (src, dst) = if from_client {
            (50123, 80)
        } else {
            (80, 50123)
        };
        let mut tcp = Vec::new();
        tcp.extend(u16::to_be_bytes(src));
        tcp.extend(u16::to_be_bytes(dst));
        tcp.extend(seq[d].to_be_bytes());
        tcp.extend(seq[1 - d].to_be_bytes());
        tcp.extend([0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
        tcp.extend(payload);
        seq[d] += u32::try_from(payload.len()).unwrap();
        let total = u16::try_from(20 + tcp.len()).unwrap().to_be_bytes();
        let (from, to) = if from_client { (1, 2) } else { (2, 1) };
        let mut packet = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
        packet.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0]);
        packet.extend([10, 0, 0, from, 10, 0, 0, to]);
        packet.extend(tcp);
        let fr = Frame {
            number: i as u64 + 1,
            ts_sec: 1000,
            ts_nsec: u32::try_from(i).unwrap() * 1000,
            orig_len: u32::try_from(packet.len()).unwrap(),
            linktype: 1,
            data: &packet,
        };
        let f = flows.dissect(&fr, compat);
        out.push(f.get_all(field).collect::<Vec<_>>().join("|"));
    }
    out
}

/// What 4.4 and 4.6 show, and what 4.2 shows (no URI on a response).
fn check(segments: &[(bool, &[u8])], desegment: bool, expected: &[&str], old: &[&str]) {
    for compat in [Compat::V44, Compat::V46Early, Compat::V46] {
        for narrow in [false, true] {
            assert_eq!(
                uris(compat, desegment, narrow, segments),
                expected,
                "{compat:?}, narrow plan {narrow}"
            );
        }
    }
    for compat in [Compat::V40, Compat::V42] {
        assert_eq!(uris(compat, desegment, false, segments), old, "{compat:?}");
    }
}

#[test]
fn a_response_shows_the_uri_of_the_request_and_uses_it_up() {
    let all = [(CLIENT, GET_A), (SERVER, OK), (SERVER, OK)];
    for desegment in [false, true] {
        check(&all, desegment, &["/a", "/a", ""], &["/a", "", ""]);
    }
    let two = [(CLIENT, GET_A), (CLIENT, GET_B), (SERVER, OK), (SERVER, OK)];
    check(&two, false, &["/a", "/b", "/b", ""], &["/a", "/b", "", ""]);
}

#[test]
fn an_interim_response_leaves_the_request_for_the_final_one() {
    let segments = [
        (CLIENT, GET_A),
        (SERVER, CONTINUE),
        (SERVER, OK),
        (SERVER, OK),
    ];
    check(
        &segments,
        false,
        &["/a", "/a", "/a", ""],
        &["/a", "", "", ""],
    );
}

#[test]
fn the_messages_of_a_segment_are_taken_in_order() {
    let after = [OK, GET_C].concat();
    let segments = [(CLIENT, GET_A), (SERVER, &after), (SERVER, OK)];
    // (the response comes before the request behind it, which the next response takes)
    check(&segments, false, &["/a", "/a|/c", "/c"], &["/a", "/c", ""]);
    let before = [GET_B, OK].concat();
    let segments = [(CLIENT, GET_A), (CLIENT, &before)];
    check(&segments, false, &["/a", "/b|/b"], &["/a", "/b"]);
    // (one request, three responses: only the first takes it)
    let three = [OK, OK, OK].concat();
    let segments = [(CLIENT, GET_A), (SERVER, &three)];
    check(&segments, false, &["/a", "/a"], &["/a", ""]);
}

#[test]
fn a_response_in_pieces_shows_it_where_it_ends() {
    let (head, tail) = OK.split_at(30);
    let segments = [(CLIENT, GET_A), (SERVER, head), (SERVER, tail)];
    check(&segments, true, &["/a", "", "/a"], &["/a", "", ""]);
    // (without reassembly the headers are cut inside a line: the request is taken, not shown)
    let segments = [(CLIENT, GET_A), (SERVER, &OK[..30]), (SERVER, OK)];
    check(&segments, false, &["/a", "", ""], &["/a", "", ""]);
}

#[test]
fn a_response_with_no_request_shows_nothing() {
    let segments = [(SERVER, OK), (CLIENT, GET_A), (SERVER, OK)];
    check(&segments, false, &["", "/a", "/a"], &["", "/a", ""]);
}

/// Sends one TCP segment of the conversation on `port` (client side or server side).
fn send(flows: &mut Flows, n: u64, port: u16, seq: u32, from_client: bool, payload: &[u8]) {
    let (src, dst) = if from_client { (port, 80) } else { (80, port) };
    let mut tcp = Vec::new();
    tcp.extend(u16::to_be_bytes(src));
    tcp.extend(u16::to_be_bytes(dst));
    tcp.extend(seq.to_be_bytes());
    tcp.extend(1u32.to_be_bytes());
    tcp.extend([0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
    tcp.extend(payload);
    let total = u16::try_from(20 + tcp.len()).unwrap().to_be_bytes();
    let (from, to) = if from_client { (1, 2) } else { (2, 1) };
    let mut packet = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    packet.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0]);
    packet.extend([10, 0, 0, from, 10, 0, 0, to]);
    packet.extend(tcp);
    let fr = Frame {
        number: n,
        ts_sec: 1000,
        ts_nsec: 0,
        orig_len: u32::try_from(packet.len()).unwrap(),
        linktype: 1,
        data: &packet,
    };
    let _ = flows.dissect(&fr, Compat::V46Early);
}

fn get(path_len: usize) -> Vec<u8> {
    let mut v = b"GET /".to_vec();
    v.extend(std::iter::repeat_n(b'x', path_len));
    v.extend(b" HTTP/1.1\r\nHost: h\r\n\r\n");
    v
}

/// The URI held for a response counts against the limit of held bytes (#64): it is not cut, the
/// oldest conversations are dropped instead, and the count returns to nothing with the slots.
#[test]
fn the_held_uri_counts_against_the_limit() {
    let limits = Limits {
        max_reasm_bytes: 100_000,
        ..Limits::default()
    };
    let mut flows = Flows::new(Prefs::default(), limits);
    let big = get(30_000);
    for i in 0..50u16 {
        send(&mut flows, u64::from(i) + 1, 40_000 + i, 1, CLIENT, &big);
        assert!(
            flows.reasm_bytes() <= 100_000,
            "{} held",
            flows.reasm_bytes()
        );
    }
    assert!(flows.evicted() > 0);
    assert!(
        flows.reasm_bytes() >= 30_000,
        "{} held",
        flows.reasm_bytes()
    );

    // a response takes the slot; the count goes back to nothing (a fresh table, no eviction)
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut n = 0;
    for i in 0..20u16 {
        n += 1;
        send(&mut flows, n, 40_000 + i, 1, CLIENT, &big);
    }
    assert!(flows.reasm_bytes() >= 20 * 30_000);
    // a longer, then a shorter request replace the slot without drift
    let (long, short) = (get(50_000), get(10));
    n += 1;
    send(&mut flows, n, 40_000, 1 + big.len() as u32, CLIENT, &long);
    let after_long = flows.reasm_bytes();
    assert!(after_long >= 19 * 30_000 + 50_000);
    n += 1;
    send(
        &mut flows,
        n,
        40_000,
        1 + (big.len() + long.len()) as u32,
        CLIENT,
        &short,
    );
    assert!(flows.reasm_bytes() < after_long - 49_000);
    for i in 0..20u16 {
        n += 1;
        send(&mut flows, n, 40_000 + i, 1, SERVER, OK);
    }
    assert_eq!(flows.reasm_bytes(), 0);
}

fn post(path_len: usize, body: usize) -> Vec<u8> {
    let mut v = b"POST /".to_vec();
    v.extend(std::iter::repeat_n(b'y', path_len));
    v.extend(format!(" HTTP/1.1\r\nHost: h\r\nContent-Length: {body}\r\n\r\n").bytes());
    v
}

/// Sends `data` in segments of at most one MSS, from `seq`; the frames are numbered from `n`.
/// Returns the next frame number.
fn send_pieces(flows: &mut Flows, mut n: u64, port: u16, seq: u32, data: &[u8]) -> u64 {
    let mut at = seq;
    for piece in data.chunks(1460) {
        send(flows, n, port, at, CLIENT, piece);
        at += u32::try_from(piece.len()).unwrap();
        n += 1;
    }
    n
}

/// A request that waits for its body, sent in segments, holds its URI in two places: its field and
/// the event of its message (which will show the URI on the response). Both count, the table stays within the limit, and the count returns to nothing
/// when the messages end (#1066). On main (events not counted) the first check fails.
#[test]
fn the_events_of_a_waiting_message_count_too() {
    let uri = 20_000;
    let head = post(uri, 1000);
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    send_pieces(&mut flows, 1, 40_000, 1, &head);
    let one = flows.reasm_bytes();
    // (the event and the field of the message hold the URI once each)
    assert!(one >= 2 * uri, "{one} held for a {} byte head", head.len());

    let limit = 200_000;
    let limits = Limits {
        max_reasm_bytes: limit,
        ..Limits::default()
    };
    let mut flows = Flows::new(Prefs::default(), limits);
    let mut n = 1;
    for i in 0..30u16 {
        n = send_pieces(&mut flows, n, 40_000 + i, 1, &head);
        assert!(flows.reasm_bytes() <= limit, "{} held", flows.reasm_bytes());
    }
    assert!(flows.evicted() > 0);
    assert!(flows.reasm_bytes() >= 2 * one);

    // the bodies end the messages: the slots still hold the URIs, the responses take them
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut n = 1;
    for i in 0..10u16 {
        n = send_pieces(&mut flows, n, 40_000 + i, 1, &head);
    }
    let body = vec![b'b'; 1000];
    let seq = 1 + u32::try_from(head.len()).unwrap();
    for i in 0..10u16 {
        n = send_pieces(&mut flows, n, 40_000 + i, seq, &body);
    }
    assert!(
        flows.reasm_bytes() >= 10 * uri,
        "the slots still hold the URIs: {}",
        flows.reasm_bytes()
    );
    for i in 0..10u16 {
        send(&mut flows, n, 40_000 + i, 1, SERVER, OK);
        n += 1;
    }
    assert_eq!(flows.reasm_bytes(), 0);
}

/// `http.request.full_uri` of each segment, the same with a narrow plan and with a full one.
fn full(compat: Compat, desegment: bool, segments: &[(bool, &[u8])]) -> Vec<String> {
    let name = "http.request.full_uri";
    let wide = values(name, compat, desegment, false, segments);
    assert_eq!(values(name, compat, desegment, true, segments), wide);
    wide
}

/// Observed on 4.0.17, 4.2.2, 4.4.19 and 4.6.10 (#1241), `tools/oracle/full_uri.py`.
#[test]
fn the_full_uri_is_the_host_and_the_uri() {
    for (message, want) in [
        ("GET /a?b HTTP/1.1\r\nHost: h:81\r\n\r\n", "http://h:81/a?b"),
        // Nothing goes between the two.
        ("GET x HTTP/1.1\r\nHost: h\r\n\r\n", "http://hx"),
        ("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", "http://h*"),
        ("GET\r\nHost: h\r\n\r\n", "http://h"),
        // A URI that names its host is the value, as is that of CONNECT.
        ("GET HTTPS://q/ HTTP/1.1\r\nHost: h\r\n\r\n", "HTTPS://q/"),
        ("GET http:/q HTTP/1.1\r\nHost: h\r\n\r\n", "http://hhttp:/q"),
        ("CONNECT q:443 HTTP/1.1\r\nHost: h\r\n\r\n", "q:443"),
        // The last host counts, without the blanks around it.
        (
            "GET / HTTP/1.1\r\nHost: x\r\nHOST: \t y \t\r\n\r\n",
            "http://y/",
        ),
        ("GET / HTTP/1.1\r\nHost:\r\n\r\n", "http:///"),
        // The data may end in a header that has its colon, not in front of it.
        ("GET / HTTP/1.1\r\nHost: h", "http://h/"),
        ("GET / HTTP/1.1\r\nHost: h\r\nCont", ""),
        // Without a host there is none.
        ("GET / HTTP/1.1\r\nX: h\r\n\r\n", ""),
        ("GET http://q/ HTTP/1.1\r\n\r\n", ""),
        // One for each message.
        (
            "GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\n\r\nGET /c HTTP/1.1\r\nHost: i\r\n\r\n",
            "http://h/a|http://i/c",
        ),
    ] {
        for compat in [Compat::V40, Compat::V42, Compat::V44, Compat::V46] {
            let shown = full(compat, false, &[(CLIENT, message.as_bytes())]);
            assert_eq!(shown, [want], "{compat:?} {message:?}");
        }
    }
}

#[test]
fn the_response_shows_the_full_uri_from_4_4_on() {
    let notify = b"NOTIFY /n HTTP/1.1\r\nHost: i\r\n\r\n";
    let both = [GET_C, notify].concat();
    let segments: [(bool, &[u8]); 4] = [
        (CLIENT, &GET_C[..9]),
        (CLIENT, &GET_C[9..]),
        (SERVER, OK),
        (SERVER, OK),
    ];
    for (compat, on_response, of_notify) in [
        (Compat::V40, "", "http://i/n"),
        (Compat::V42, "", "http://i/n"),
        (Compat::V44, "http://h/c", ""),
        (Compat::V46, "http://h/c", ""),
    ] {
        assert_eq!(
            full(compat, true, &segments),
            ["", "http://h/c", on_response, ""]
        );
        // NOTIFY has none of its own; behind a request it takes its place for the response.
        assert_eq!(full(compat, true, &[(CLIENT, notify)]), [of_notify]);
        let shown = full(compat, true, &[(CLIENT, &both), (SERVER, OK)]);
        if on_response.is_empty() {
            assert_eq!(shown, ["http://h/c|http://i/n", ""]);
        } else {
            assert_eq!(shown, ["http://h/c", "http://i/n"]);
        }
    }
}
