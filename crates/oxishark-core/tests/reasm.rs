//! HTTP over several TCP segments on hand-built captures: the frame that completes a message
//! carries its fields and the `tcp.reassembled.*` / `tcp.segment*` ones, earlier frames carry none.
//! The oracle (`make oracle`, `--mode reasm`) checks the same rules against tshark.

#![allow(clippy::unwrap_used)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const FIN: u8 = 0x01;
const C: u16 = 40000;
const S: u16 = 80;

/// One TCP segment with a payload, client (`true`) to server or back, inside Ethernet and IPv4.
fn segment(from_client: bool, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    segment_on((C, S), from_client, seq, flags, payload)
}

/// The same on the ports `(client, server)`.
fn segment_on(
    ports: (u16, u16),
    from_client: bool,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    segment_ack(ports, from_client, (seq, 1), flags, payload)
}

/// The same with the acknowledgment number: `(seq, ack)`.
fn segment_ack(
    ports: (u16, u16),
    from_client: bool,
    (seq, ack): (u32, u32),
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let (sp, dp, a, b) = if from_client {
        (ports.0, ports.1, 1, 2)
    } else {
        (ports.1, ports.0, 2, 1)
    };
    let mut tcp = Vec::new();
    tcp.extend(sp.to_be_bytes());
    tcp.extend(dp.to_be_bytes());
    tcp.extend(seq.to_be_bytes());
    tcp.extend(ack.to_be_bytes());
    tcp.extend([5 << 4, flags]);
    tcp.extend(1000u16.to_be_bytes());
    tcp.extend([0, 0, 0, 0]);
    tcp.extend(payload);
    let total = u16::try_from(20 + tcp.len()).unwrap().to_be_bytes();
    let mut p = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    p.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0]);
    p.extend([10, 0, 0, a, 10, 0, 0, b]);
    p.extend(tcp);
    p
}

/// (client?, relative-to-1000 sequence number, flags, payload) -> the values of `names` per frame.
fn run(prefs: Prefs, segs: &[(bool, u32, u8, &[u8])], names: &[&str]) -> Vec<Vec<String>> {
    run_as(Compat::V46, prefs, segs, names)
}

fn run_as(
    compat: Compat,
    prefs: Prefs,
    segs: &[(bool, u32, u8, &[u8])],
    names: &[&str],
) -> Vec<Vec<String>> {
    let mut flows = Flows::new(prefs, Limits::default());
    segs.iter()
        .enumerate()
        .map(|(i, &(c, seq, flags, payload))| {
            let data = segment(c, 1000 + seq, flags, payload);
            let fr = Frame {
                number: i as u64 + 1,
                ts_sec: 1000 + i as u64 / 1000,
                ts_nsec: u32::try_from(i % 1000).unwrap() * 1_000_000,
                orig_len: u32::try_from(data.len()).unwrap(),
                linktype: 1,
                data: &data,
            };
            let f = flows.dissect(&fr, compat);
            names
                .iter()
                .map(|n| f.get_all(n).collect::<Vec<_>>().join("|"))
                .collect()
        })
        .collect()
}

/// Consecutive segments of one direction: sequence numbers follow from the payload lengths.
fn stream(from_client: bool, parts: &[&'static [u8]]) -> Vec<(bool, u32, u8, &'static [u8])> {
    let mut seq = 0;
    parts
        .iter()
        .map(|p| {
            let seg = (from_client, seq, ACK | PSH, *p);
            seq += u32::try_from(p.len()).unwrap();
            seg
        })
        .collect()
}

const NAMES: &[&str] = &[
    "http.request.method",
    "http.response.code",
    "tcp.reassembled.length",
    "tcp.segment.count",
    "tcp.segment",
    "tcp.segments",
];

fn row(v: &[String]) -> String {
    v.join(",")
}

#[test]
fn a_request_split_over_two_segments_shows_up_on_the_second() {
    let segs = stream(true, &[b"GET /a HTTP/1.1\r\nHost: x", b"\r\n\r\n"]);
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[0]), ",,,,,");
    assert_eq!(row(&r[1]), "GET,,28,2,1|2,1");
}

#[test]
fn the_kind_of_a_message_is_on_the_segment_that_completes_it() {
    let names = &["http.request", "http.response"];
    let get = stream(true, &[b"GET /a HTTP/1.1\r\nHo", b"st: x\r\n\r\nGET /b HT"]);
    let r = run(Prefs::default(), &get, names);
    assert_eq!([row(&r[0]), row(&r[1])], [",", "True,"]);
    let ok = stream(
        false,
        &[
            b"HTTP/1.1 20",
            b"0 OK\r\nContent-Length: 4\r\n\r\nab",
            b"cd",
        ],
    );
    let r = run(Prefs::default(), &ok, names);
    assert_eq!([row(&r[0]), row(&r[1]), row(&r[2])], [",", ",", ",True"]);
    // Without reassembly the pieces are read one by one; the header name cut short hides the kind.
    let off = Prefs {
        desegment: false,
        ..Prefs::default()
    };
    assert_eq!(row(&run(off, &get, names)[0]), ",");
    assert_eq!(row(&run(off, &ok, names)[0]), ",True");
}

#[test]
fn a_segment_that_starts_with_a_line_feed_starts_no_message() {
    let names = &["http.request.method"];
    let get = b"GET /b HTTP/1.1\r\n\r\n";
    // Its missing body is not waited for: the next segment is read as a message of its own.
    let after_lf = b"\nPOST /a HTTP/1.1\r\nContent-Length: 2\r\n\r\nx";
    let r = run(Prefs::default(), &stream(true, &[after_lf, get]), names);
    assert_eq!([row(&r[0]), row(&r[1])], ["", "GET"]);
    // A CRLF is skipped.
    let segs = stream(
        true,
        &[b"\r\nPOST /a HTTP/1.1\r\nHo", b"st: x\r\n\r\n", get],
    );
    let r = run(Prefs::default(), &segs, names);
    assert_eq!([row(&r[0]), row(&r[1]), row(&r[2])], ["", "POST", "GET"]);
}

#[test]
fn a_body_with_content_length_is_waited_for() {
    let segs = stream(
        false,
        &[
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n",
            b"01234",
            b"56789",
        ],
    );
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[0]), ",,,,,");
    assert_eq!(row(&r[1]), ",,,,,");
    assert_eq!(row(&r[2]), ",200,49,3,1|2|3,1");
}

#[test]
fn a_body_that_runs_to_the_fin_completes_on_it() {
    let mut segs = stream(false, &[b"HTTP/1.1 200 OK\r\n\r\npart one ", b"part two"]);
    segs.push((false, 36, ACK | FIN, b""));
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[0]), ",,,,,");
    assert_eq!(row(&r[1]), ",,,,,");
    assert_eq!(row(&r[2]), ",200,36,3,1|2|3,1");
}

#[test]
fn a_chunked_body_ends_with_the_last_chunk() {
    let segs = stream(
        false,
        &[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
            b"0\r\n\r\n",
        ],
    );
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[0]), ",,,,,");
    assert_eq!(row(&r[1]), ",200,60,2,1|2,1");
}

#[test]
fn a_whole_message_in_one_segment_needs_no_reassembly() {
    let r = run(
        Prefs::default(),
        &[(true, 0, ACK | PSH, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")],
        NAMES,
    );
    assert_eq!(row(&r[0]), "GET,,,,,");
}

#[test]
fn desegmentation_can_be_switched_off() {
    let prefs = Prefs {
        desegment: false,
        ..Prefs::default()
    };
    let segs = stream(
        true,
        &[
            b"GET /a HTTP/1.1
Host: x",
            b"

",
        ],
    );
    let r = run(prefs, &segs, NAMES);
    assert_eq!(row(&r[1]), ",,,,,");
}

#[test]
fn held_bytes_are_bounded() {
    let limits = Limits {
        max_reasm_bytes: 1000,
        ..Limits::default()
    };
    let mut flows = Flows::new(Prefs::default(), limits);
    let head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut seq = 0u32;
    let mut send = |flows: &mut Flows, payload: &[u8], n: u64| {
        let data = segment(true, 1000 + seq, ACK | PSH, payload);
        seq += u32::try_from(payload.len()).unwrap();
        let fr = Frame {
            number: n,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).unwrap(),
            linktype: 1,
            data: &data,
        };
        let _ = flows.dissect(&fr, Compat::V46);
    };
    send(&mut flows, head, 1);
    for n in 2..200 {
        send(&mut flows, &[b'a'; 100], n);
    }
    assert!(
        flows.reasm_bytes() <= 1000,
        "{} bytes held",
        flows.reasm_bytes()
    );
}

/// Data that starts no message is known to be none when its first line ends, not later (#893).
#[test]
fn text_with_no_start_line_is_waited_for_until_its_line_ends() {
    let parts: &[&[u8]] = &[b"some te", b"xt, and", b" more\r\nand", b" then"];
    let r = run(Prefs::default(), &stream(true, parts), NAMES);
    let rows: Vec<_> = r.iter().map(|v| row(v)).collect();
    assert_eq!(rows, [",,,,,", ",,,,,", ",,24,3,1|2|3,1", ",,,,,"]);
}

/// Each line used to have all lines before it read again (#893): this took minutes.
#[test]
fn headers_sent_one_line_per_segment_take_linear_time() {
    let begun = std::time::Instant::now();
    for first in [
        b"GET /a HTTP/1.1\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nodd\r\n",
    ] {
        let mut parts = vec![first];
        parts.extend(std::iter::repeat_n(b"X: y\r\n".as_slice(), 40_000));
        parts.push(b"Content-Length: 0\r\n\r\n");
        let rows = run(Prefs::default(), &stream(true, &parts), NAMES);
        let length = first.len() + 40_000 * 6 + 21;
        let last = rows.last().unwrap();
        assert_eq!(last[2..4], [length.to_string(), "40002".to_string()]);
        assert!(rows[..40_001].iter().all(|r| row(r) == ",,,,,"));
    }
    assert!(begun.elapsed().as_secs() < 40, "{:?}", begun.elapsed());
}

/// The bytes after the end of a HART-IP message that start no other one are HTTP's, as a segment of
/// their own (#209); the segment that ends the message shows the message's reassembly.
#[test]
fn what_follows_a_hart_ip_message_goes_to_http() {
    let mut msg = vec![0, 1, 0, 0, 0, 0, 0, 20];
    msg.extend([0; 6]); // 14 of 20 bytes
    let mut rest = vec![0; 6];
    rest.extend(b"cde");
    let get: &[u8] = b"GET /p HTTP/1.1\r\n\r\n";
    let host: &[u8] = b"Host: a\r\n\r\n";
    let names = ["http.host", "tcp.segment", "tcp.reassembled.length"];
    // HART-IP's port is the client's, HTTP's the server's (8080).
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut seq = 0u32;
    let mut out = Vec::new();
    for (i, p) in [get, &msg, &rest, host].iter().enumerate() {
        let data = segment_on((5094, 8080), true, 1000 + seq, ACK | PSH, p);
        seq += u32::try_from(p.len()).unwrap();
        let fr = Frame {
            number: i as u64 + 1,
            ts_sec: 1000,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).unwrap(),
            linktype: 1,
            data: &data,
        };
        let f = flows.dissect(&fr, Compat::V46);
        out.push(
            names
                .iter()
                .map(|n| f.get_all(n).collect::<Vec<_>>().join("|"))
                .collect::<Vec<_>>(),
        );
    }
    // `cde` has no line end: HTTP holds it and the next segment joins it, headers and all.
    assert_eq!(out[2], ["", "2|3", "20"]);
    assert_eq!(out[3], ["", "3|4", "14"]);
    assert_eq!(out[1], ["", "", ""]);
}

/// A segment that starts at the last byte of a message put together from several segments (a
/// one-byte overlap, not flagged by the analysis) is one more segment of it: its first byte is
/// not read again, the bytes after it start the next message (#202).
#[test]
fn one_byte_overlap_after_a_reassembled_message() {
    let full: &[u8] = b"POST /a HTTP/1.1\r\nHost: abc\r\nContent-Length: 0\r\n\r\n";
    let (a, b) = full.split_at(22);
    let end = u32::try_from(full.len()).unwrap();
    let post: &[u8] = b"POST /b HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    // The overlapping byte is part of the new request: what follows it is `OST /b ...`, no message.
    let mut cut = vec![(true, 0, ACK | PSH, a), (true, 22, ACK | PSH, b)];
    cut.push((true, end - 1, ACK | PSH, post));
    let got = run(Prefs::default(), &cut, &["http.request.method"]);
    assert_eq!(got[2], [""]);
    // With a byte in front the rest is a request, read from its second byte on.
    let x: &[u8] = b"XPOST /b HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    let mut cut = vec![(true, 0, ACK | PSH, a), (true, 22, ACK | PSH, b)];
    cut.push((true, end - 1, ACK | PSH, x));
    let got = run(
        Prefs::default(),
        &cut,
        &["http.request.method", "http.request.uri", "tcp.segment"],
    );
    assert_eq!(got[2][..2], ["POST", "/b"]);
    assert_eq!(got[1][2], "1|2", "the overlap is not listed in the message");
    // A message in one segment is no reassembly: the overlap is read from its first byte.
    let get: &[u8] = b"GET /g HTTP/1.1\r\nHost: a\r\n\r\n";
    let one = [
        (true, 0, ACK | PSH, get),
        (true, u32::try_from(get.len()).unwrap() - 1, ACK | PSH, post),
    ];
    let got = run(Prefs::default(), &one, &["http.request.method"]);
    assert_eq!(got[1], ["POST"]);
}

/// Packets `(from_client, seq, ack, flags, payload)` -> the values of `names` per frame.
fn run_acked(packets: &[(bool, u32, u32, u8, &[u8])], names: &[&str]) -> Vec<Vec<String>> {
    run_acked_as(Compat::V46, packets, names)
}

fn run_acked_as(
    compat: Compat,
    packets: &[(bool, u32, u32, u8, &[u8])],
    names: &[&str],
) -> Vec<Vec<String>> {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    packets
        .iter()
        .enumerate()
        .map(|(i, &(c, seq, ack, flags, payload))| {
            let data = segment_ack((C, S), c, (1000 + seq, 1000 + ack), flags, payload);
            let fr = Frame {
                number: i as u64 + 1,
                ts_sec: 1000,
                ts_nsec: u32::try_from(i).unwrap() * 1_000_000,
                orig_len: u32::try_from(data.len()).unwrap(),
                linktype: 1,
                data: &data,
            };
            let f = flows.dissect(&fr, compat);
            names
                .iter()
                .map(|n| f.get_all(n).collect::<Vec<_>>().join("|"))
                .collect()
        })
        .collect()
}

#[test]
fn a_fin_in_the_segment_that_completes_the_headers_ends_the_message() {
    // Headers whose later lines end in a bare LF, no length: the body runs to the FIN.
    let a: &[u8] = b"HTTP/1.1 200 OK\r\nServer: x\r\nConnection: close\r\n";
    let b: &[u8] = b"Content-type: text/html\nSet-Cookie: a=b\n\n \r\n<!-- hi -->";
    let segs = [(false, 0, ACK | PSH, a), (false, 47, ACK | PSH | FIN, b)];
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[0]), ",,,,,");
    assert_eq!(row(&r[1]), ",200,102,2,1|2,1");
    // The FIN comes with the last bytes of a message of three segments.
    let (b1, b2) = b.split_at(41);
    let segs = [
        (false, 0, ACK | PSH, a),
        (false, 47, ACK | PSH, b1),
        (false, 88, ACK | PSH | FIN, b2),
    ];
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[2]), ",200,102,3,1|2|3,1");
    // The whole message and the FIN in one segment: the fields, but no reassembly.
    let whole = [a, b].concat();
    let segs = [(false, 0, ACK | PSH | FIN, whole.as_slice())];
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[0]), ",200,,,,");
}

#[test]
fn a_fin_alone_after_the_headers_do_not_end_the_message() {
    let a: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n";
    let b: &[u8] = b"\r\nbody";
    let segs = [
        (false, 0, ACK | PSH, a),
        (false, 36, ACK | PSH, b),
        (false, 42, ACK | FIN, b""),
    ];
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[2]), ",,,,,");
}

#[test]
fn a_chunked_body_bigger_than_what_is_held_is_still_one_message() {
    let head: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding:  chunked\r\n\
                        Connection: keep-alive\r\nConnection: Transfer-Encoding\r\n\r\n";
    let chunk = [b"4000\r\n".as_slice(), &[b'x'; 0x4000], b"\r\n"].concat();
    let mut data = head.to_vec();
    for _ in 0..30 {
        data.extend(&chunk);
    }
    data.extend(b"0\r\n\r\n");
    let mut segs = Vec::new();
    for (i, piece) in data.chunks(1380).enumerate() {
        segs.push((false, u32::try_from(i * 1380).unwrap(), ACK | PSH, piece));
    }
    let n = segs.len();
    let r = run(Prefs::default(), &segs, NAMES);
    for row in &r[..n - 1] {
        assert_eq!(row.join(","), ",,,,,");
    }
    let last = r[n - 1].clone();
    assert_eq!(last[1], "200");
    assert_eq!(last[2], data.len().to_string());
    assert_eq!(last[3], n.to_string());
}

#[test]
fn a_chunked_body_walked_in_pieces_keeps_what_follows_it() {
    let head: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let body: &[u8] = b"3\r\nabc\r\n4\r\nabcd\r\n0\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n";
    let data = [head, body].concat();
    // Cut at every offset: the second segment completes the first message and holds the next.
    // (a cut at the CR of the last blank line or later leaves the first message whole)
    for cut in head.len()..head.len() + 21 {
        let (a, b) = data.split_at(cut);
        let segs = [
            (false, 0, ACK | PSH, a),
            (false, u32::try_from(cut).unwrap(), ACK | PSH, b),
        ];
        let r = run(
            Prefs::default(),
            &segs,
            &["http.response.code", "tcp.reassembled.length"],
        );
        let end = data.len();
        let first = r[1][0].split('|').next().unwrap();
        assert_eq!(first, "200", "cut at {cut}");
        assert_eq!(r[1][1], end.to_string(), "cut at {cut}");
    }
}

/// A header cut by the end of a segment is whole in the frame that ends the message, with its control
/// characters, and the message behind it shows its own (#1241).
#[test]
fn header_fields_come_with_the_last_segment_of_the_message() {
    let names = &["http.user_agent", "http.cookie", "http.content_type"];
    let head: &[u8] = b"POST /a HTTP/1.1\r\nUser-Agent: a\tb\r\nContent-Length: 2\r\n\
        Cookie: c=d\r\nContent-Type: t/p\r\n\r\n";
    let rest = b"xxGET /b HTTP/1.1\r\nUser-Agent: e\r\nCookie: \r\nCookie: f\tg\r\n\r\n";
    let data = [head, rest].concat();
    for cut in 1..=head.len() + 1 {
        let (a, b) = data.split_at(cut);
        let segs = [
            (true, 0, ACK | PSH, a),
            (true, u32::try_from(cut).unwrap(), ACK | PSH, b),
        ];
        let r = run(Prefs::default(), &segs, names);
        assert_eq!(row(&r[0]), ",,", "cut at {cut}");
        assert_eq!(row(&r[1]), "a\tb|e,c=d||f\tg,t/p", "cut at {cut}");
    }
}

#[test]
fn a_spurious_retransmission_shows_no_http_fields() {
    let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
    let names = &[
        "tcp.analysis.spurious_retransmission",
        "http.response.code",
        "http.content_length",
    ];
    let end = u32::try_from(resp.len()).unwrap();
    let pk = [
        (false, 0, 0, ACK | PSH, resp),
        (true, 0, end, ACK, b"" as &[u8]),
        (false, 0, 0, ACK | PSH, resp),
    ];
    let r = run_acked(&pk, names);
    assert_eq!(row(&r[0]), ",200,4");
    assert_eq!(row(&r[2]), "1,,");
}

#[test]
fn a_line_with_no_colon_does_not_end_the_wait_for_the_blank_line() {
    let segs = stream(true, &[b"POST / HTTP/1.1\r\nbogus\r\n", b"\r\n"]);
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[0]), ",,,,,");
    assert_eq!(row(&r[1]), "POST,,26,2,1|2,1");
}

#[test]
fn the_segment_after_a_retransmission_is_listed_twice() {
    let data: &[u8] = b"GET /a HTTP/1.1\r\nHost: x\r\nX-A: aaaaaaaa\r\nX-B: bbbbbbbb\r\n\r\n";
    let at = |i: usize| (i * 10).min(data.len());
    let piece = |i: usize| data.get(at(i)..at(i + 1)).unwrap();
    let segs = [
        (true, 0, ACK | PSH, piece(0)),
        (true, 10, ACK | PSH, piece(1)),
        (true, 10, ACK | PSH, piece(1)),
        (true, 20, ACK | PSH, piece(2)),
        (true, 30, ACK | PSH, piece(3)),
        (true, 40, ACK | PSH, data.get(40..).unwrap()),
    ];
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!(row(&r[4]), ",,,,,");
    assert_eq!(row(&r[5]), format!("GET,,{},7,1|2|3|4|4|5|6,1", data.len()));
}

#[test]
fn a_message_behind_a_blank_line_or_another_start_line_has_the_right_length() {
    // #853: the second segment completes the message, the third is one of its own.
    let get = b"GET /a HTTP/1.1\r\n\r\n";
    let post = b"\r\nPOST /b HTTP/1.1\r\nContent-Length: 4\r\n\r\nxx";
    let r = run(Prefs::default(), &stream(true, &[post, b"xx", get]), NAMES);
    assert_eq!(row(&r[0]), ",,,,,");
    assert_eq!(row(&r[1]), "POST,,43,2,1|2,1");
    assert_eq!(row(&r[2]), "GET,,,,,");
    // The message starts at the first of several start lines.
    let two = b"GET /x HTTP/1.1\r\nPOST /b HTTP/1.1\r\nContent-Length: 4\r\n\r\nxx";
    let r = run(Prefs::default(), &stream(true, &[two, b"xx", get]), NAMES);
    assert_eq!(row(&r[1]), "GET|POST,,60,2,1|2,1");
    assert_eq!(row(&r[2]), "GET,,,,,");
}

#[test]
fn a_start_line_cut_behind_a_blank_line_is_waited_for() {
    // #854
    let r = run(
        Prefs::default(),
        &stream(true, &[b"\r\nGET /a HT", b"TP/1.1\r\n\r\n"]),
        NAMES,
    );
    assert_eq!([row(&r[0]), row(&r[1])], [",,,,,", "GET,,19,2,1|2,1"]);
    let names = &["http.response", "http.response.code"];
    let parts: &[&[u8]] = &[b"\r\nHTTP/1.1", b" 200 OK\r\nContent-Length: 0\r\n\r\n"];
    let r = run(Prefs::default(), &stream(false, parts), names);
    assert_eq!([row(&r[0]), row(&r[1])], [",", "True,200"]);
    // Not a single byte.
    let segs = stream(true, &[b"\r\nG", b"ET /a HTTP/1.1\r\n\r\n"]);
    let r = run(Prefs::default(), &segs, NAMES);
    assert_eq!([row(&r[0]), row(&r[1])], [",,,,,", ",,,,,"]);
}

#[test]
fn the_first_line_says_what_is_waited_for() {
    // A 304 has no body, whatever start line follows; a 200 runs to the FIN.
    let next = b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n";
    let first = b"HTTP/1.1 304 N\r\nHTTP/1.1 200 OK\r\n\r\n";
    let r = run(Prefs::default(), &stream(false, &[first, next]), NAMES);
    assert_eq!([row(&r[0]), row(&r[1])], [",304|200,,,,", ",201,,,,"]);
    let first = b"HTTP/1.1 200 OK\r\nHTTP/1.1 304 N\r\n\r\n";
    let r = run(Prefs::default(), &stream(false, &[first, next]), NAMES);
    assert_eq!([row(&r[0]), row(&r[1])], [",,,,,", ",,,,,"]);
}

#[test]
fn lengths_that_are_no_plain_number() {
    // #88: behind a good length a value that is no number is 0, a huge one never ends (and a
    // negative one is malformed); alone neither is a length. A plus sign is fine.
    let after = |head: &'static [u8]| {
        let r = run(Prefs::default(), &stream(true, &[head, b"yyyyy"]), NAMES);
        [row(&r[0]), row(&r[1])]
    };
    let now = ["POST,,,,,", ",,,,,"];
    let never = [",,,,,", ",,,,,"];
    assert_eq!(
        after(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: abc\r\n\r\n"),
        now
    );
    assert_eq!(
        after(b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4294967301\r\n\r\n"),
        never
    );
    assert_eq!(
        after(b"POST / HTTP/1.1\r\nContent-Length: 2147483648\r\n\r\n"),
        now
    );
    assert_eq!(
        after(b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n"),
        [",,,,,", "POST,,44,2,1|2,1"]
    );
    // Negative behind a good one: the message is not shown, and the next segment is read.
    let parts: &[&[u8]] = &[
        b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: -1\r\n\r\n",
        b"GET /a HTTP/1.1\r\n\r\n",
    ];
    let r = run(Prefs::default(), &stream(true, parts), NAMES);
    assert_eq!([row(&r[0]), row(&r[1])], [",,,,,", "GET,,,,,"]);
    // Just above -2^31 it never ends if the bytes behind the headers make up for it (#870).
    let never = b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: -2147483646\r\n\r\nab";
    let odd = b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: -2147483645\r\n\r\nab";
    for (head, next) in [(never, ",,,,,"), (odd, "GET,,,,,")] {
        let r = run(Prefs::default(), &stream(true, &[head, parts[1]]), NAMES);
        assert_eq!([row(&r[0]), row(&r[1])], [",,,,,", next]);
    }
}

#[test]
fn a_malformed_message_shows_no_reassembly_and_waits_for_nothing() {
    let get = b"GET /a HTTP/1.1\r\n\r\n";
    let post = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r";
    let r = run(Prefs::default(), &stream(true, &[post, b"\n", get]), NAMES);
    assert_eq!(
        [row(&r[0]), row(&r[1]), row(&r[2])],
        [",,,,,", ",,,,,", "GET,,,,,"]
    );
    let parts: &[&[u8]] = &[b"GET /a HT", b"TP/1.1\r\n\r\nabc: d\r\nHEA", get];
    let r = run(Prefs::default(), &stream(true, parts), NAMES);
    assert_eq!([row(&r[1]), row(&r[2])], ["GET,,,,,", "GET,,,,,"]);
}

/// One direction of a chunked response with the given chunk sizes, in segments of `mss` bytes.
fn chunked(sizes: &[usize], mss: usize, tail: &[u8]) -> Vec<Vec<u8>> {
    let mut data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for &n in sizes {
        data.extend(format!("{n:x}\r\n").as_bytes());
        data.resize(data.len() + n, b'z');
        data.extend(b"\r\n");
    }
    data.extend(b"0\r\n\r\n");
    data.extend(tail);
    data.chunks(mss).map(<[u8]>::to_vec).collect()
}

#[test]
fn chunks_of_any_size_are_read_and_little_is_held() {
    // #810: more than 256 KiB in one chunk, with the end of the chunk cut in all places.
    for (sizes, mss) in [
        (&[300_000usize][..], 1400),
        (&[270_000, 270_001, 5, 400_000], 1399),
        (&[262_144], 1021),
        (&[2_000_000], 60_000),
    ] {
        let parts = chunked(sizes, mss, b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n");
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        let (mut seq, mut held, mut last) = (0, 0, String::new());
        for (i, p) in parts.iter().enumerate() {
            let data = segment(false, 1000 + seq, ACK | PSH, p);
            seq += u32::try_from(p.len()).unwrap();
            let fr = Frame {
                number: i as u64 + 1,
                ts_sec: 1000 + i as u64,
                ts_nsec: 0,
                orig_len: u32::try_from(data.len()).unwrap(),
                linktype: 1,
                data: &data,
            };
            let f = flows.dissect(&fr, Compat::V42);
            last = f
                .get_all("http.response.code")
                .collect::<Vec<_>>()
                .join("|");
            assert_eq!(
                last.is_empty(),
                i + 1 < parts.len(),
                "{sizes:?} segment {i}"
            );
            held = held.max(flows.reasm_bytes());
        }
        assert_eq!(last, "200|404", "{sizes:?}");
        // The limit, plus what growing a vector may reserve and the list of frames.
        assert!(held < 1 << 20, "{sizes:?}: {held}");
    }
}

#[test]
fn a_spurious_retransmission_that_completes_a_body_shows_the_message() {
    // #87: the body's middle comes last, after the client acknowledged it.
    let head: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n";
    let at = u32::try_from(head.len()).unwrap();
    let names = &[
        "tcp.analysis.spurious_retransmission",
        "http.response.code",
        "tcp.segment.count",
    ];
    let pk = [
        (false, 0, 0, ACK | PSH, head),
        (false, at + 3, 0, ACK | PSH, b"defghi" as &[u8]),
        (true, 0, at + 9, ACK, b""),
        (false, at, 0, ACK | PSH, b"abc"),
    ];
    // (4.2.2, 4.4.7 and 4.6.4)
    for compat in RELEASES {
        let r = run_acked_as(compat, &pk, names);
        assert_eq!([row(&r[1]), row(&r[3])], [",,", "1,200,3"], "{compat:?}");
    }
}

/// What a chunked response with this body, cut inside its status line, and a second response behind
/// it in the segment show: the codes, and whether the reassembly is shown.
fn chunk_body(compat: Compat, desegment: bool, body: &[u8]) -> (String, bool) {
    let mut data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    data.extend(body);
    let prefs = Prefs {
        desegment,
        ..Prefs::default()
    };
    let cut = if desegment { 9 } else { 0 };
    let (a, b) = data.split_at(cut);
    let segs = [
        (false, 0, ACK | PSH, a),
        (false, u32::try_from(cut).unwrap(), ACK | PSH, b),
    ];
    let names = &["http.response.code", "tcp.segment.count"];
    let last = run_as(compat, prefs, &segs, names).pop().unwrap();
    let [codes, count] = <[String; 2]>::try_from(last).unwrap();
    (codes, !count.is_empty())
}

const RELEASES: [Compat; 4] = [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46];

#[test]
fn chunk_size_lines_are_read_as_numbers_in_c() {
    let next = b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n";
    // Six bytes of data with a blank line among them: a size read as 0 ends the body there.
    let data = b"\r\na\r\n\r\nb\r\n0\r\n\r\n";
    for (size, codes) in [
        ("6", "200|201"),
        ("0x6", "200|201"),
        (" 6", "200|201"),
        ("\t+6", "200|201"),
        ("6;a=b", "200|201"),
        ("6g", "200|201"),
        ("100000006", "200|201"), // 32 bits of it
        ("-fffffffa", "200|201"),
        ("0x", "200"),
        ("_6", "200"),
        ("- 6", "200"),
        // An empty line in front of all chunks, and sizes that are too big.
        ("", "200"),
        ("-1", "200"),
        ("80000001", "200"),
        ("ffffffffffffffffff", "200"),
        // A number beyond 64 bits with a sign counts as the last one that fits.
        ("ffffffff00000006", "200"),
        ("8000000000000006", "200"),
        ("7fffffff00000006", "200|201"),
        ("-7ffffffffffffffa", "200|201"),
        ("-8000000000000006", "200"),
        ("-10000000000000006", "200"),
    ] {
        for ahead in ["", "1\r\na\r\n"] {
            let body = [ahead.as_bytes(), size.as_bytes(), data, next].concat();
            for compat in RELEASES {
                for desegment in [true, false] {
                    let (got, _) = chunk_body(compat, desegment, &body);
                    assert_eq!(got, codes, "{ahead:?} {size:?} {compat:?} {desegment}");
                }
            }
        }
    }
    // Read as 0, the least number that fits ends the body at the blank line behind it.
    for size in ["-8000000000000005", "-10000000000000005"] {
        let body = [size.as_bytes(), b"\r\n\r\n", &next[..]].concat();
        let (got, _) = chunk_body(Compat::V46, true, &body);
        assert_eq!(got, "200|201", "{size}");
    }
    // 0x80000000 is the biggest size that is waited for.
    for (size, codes) in [("80000000", ""), ("80000001", "200"), ("fffffffe", "200")] {
        let body = format!("{size}\r\nab\r\n");
        let got = chunk_body(Compat::V42, true, body.as_bytes());
        assert_eq!(got, (codes.to_owned(), false), "{size}");
    }
}

#[test]
fn two_bytes_follow_the_data_of_a_chunk() {
    let next = "HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n";
    for (body, codes) in [
        ("5\r\nhelloXX0\r\n\r\n", "200|201"),
        ("5\r\nhello\n\n0\r\n\r\n", "200|201"),
        ("5\nhello\n\n0\n\n", "200|201"),
        ("5\r\nhello\n0\r\n\r\n", "200"), // the second one is the 0
        // An empty line behind a chunk ends the body: a message may follow it.
        ("5\r\nhello\r\n\r\n", "200|201"),
        ("5\r\nhello\r\n\n", "200"),
    ] {
        for compat in RELEASES {
            for desegment in [true, false] {
                let all = [body.as_bytes(), next.as_bytes()].concat();
                let (got, _) = chunk_body(compat, desegment, &all);
                assert_eq!(got, codes, "{body:?} {compat:?} {desegment}");
            }
        }
    }
    // Both are waited for.
    for (body, codes) in [
        ("1\r\nab", ""),
        ("1\r\nabc", ""),
        ("1\r\nabc0\r\n\r\n", "200"),
    ] {
        let (got, _) = chunk_body(Compat::V46, true, body.as_bytes());
        assert_eq!(got, codes, "{body:?}");
    }
}

#[test]
fn a_last_chunk_with_nothing_behind_it_is_malformed_up_to_4_2() {
    // A finished size line that is no plain number is not waited behind.
    for (body, old, new) in [
        ("2\r\nab\r\nzz\r\n", false, true),
        ("zz\r\nx", false, true),
        ("0\r\n\n", false, true),
        ("0\r\n\r\n", true, true),
        ("zz\r\nxy", true, true),
        // Too big, or cut short: malformed on every release.
        ("80000001\r\n", false, false),
        ("+5\r\nab", false, false),
    ] {
        for compat in RELEASES {
            let shown = if compat == Compat::V42 { old } else { new };
            let got = chunk_body(compat, true, body.as_bytes());
            assert_eq!(got, ("200".to_owned(), shown), "{body:?} {compat:?}");
        }
    }
    // The same behind a reply to HEAD, whose chunks nobody waits for.
    let segs: &[(bool, u32, u8, &[u8])] = &[
        (true, 0, ACK | PSH, b"HEAD / HTTP/1.1\r\n\r\n"),
        (false, 0, ACK | PSH, b"HTTP/1.1 "),
        (
            false,
            9,
            ACK | PSH,
            b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r",
        ),
    ];
    for compat in RELEASES {
        let r = run_as(compat, Prefs::default(), segs, NAMES);
        let count = if compat == Compat::V42 {
            ",200,,,,"
        } else {
            ",200,51,2,2|3,1"
        };
        assert_eq!(row(&r[2]), count, "{compat:?}");
    }
}

#[test]
fn a_negative_zero_is_a_length() {
    let parts: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: -0\r\n\r\n",
        b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n",
    ];
    let r = run(Prefs::default(), &stream(false, parts), NAMES);
    assert_eq!([row(&r[0]), row(&r[1])], [",200,,,,", ",201,,,,"]);
}

#[test]
fn a_code_with_no_body_takes_a_length_only_when_it_is_not_chunked() {
    let next = "HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n";
    for code in ["100", "204", "304"] {
        for (headers, body, codes) in [
            ("Content-Length: 5\r\nTransfer-Encoding: chunked", "", 2),
            ("Transfer-Encoding: chunked\r\nContent-Length: 5", "", 2),
            (
                "Transfer-Encoding: chunked\r\nContent-Length: 5",
                "hello",
                1,
            ),
            ("Content-Length: 5", "hello", 2),
            ("Content-Length: 5", "", 1),
        ] {
            let data = format!("HTTP/1.1 {code} X\r\n{headers}\r\n\r\n{body}{next}");
            let segs = [(false, 0, ACK | PSH, data.as_bytes())];
            let want = [code, "201"][..codes].join("|");
            for compat in RELEASES {
                for desegment in [true, false] {
                    let prefs = Prefs {
                        desegment,
                        ..Prefs::default()
                    };
                    let got = run_as(compat, prefs, &segs, &["http.response.code"]);
                    assert_eq!(got[0][0], want, "{code} {headers:?} {body:?} {compat:?}");
                }
            }
        }
    }
}

#[test]
fn a_transfer_encoding_is_shown_and_waited_for_by_different_rules() {
    // The codes the two responses show, and the segments of the first: with `chunked` at the start
    // of the value, in any case, the reassembly waits for the last chunk; the length counts only
    // without it, or without any (4.2.2, 4.4.7 and 4.6.4).
    let next: &[u8] = b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n";
    let names = &["http.response.code", "tcp.segment"];
    for (value, length, want) in [
        ("chunked", "", ["|", "200|1|2", "201|"]),
        ("Chunked", "", ["|", "200|1|2", "201|"]),
        (
            "chunkedx",
            "Content-Length: 40\r\n",
            ["|", "200|1|2", "201|"],
        ),
        (
            "identity",
            "Content-Length: 15\r\n",
            ["|", "200|1|2", "201|"],
        ),
        ("gzip", "Content-Length: 40\r\n", ["|", "|", "200|1|2|3"]),
    ] {
        let head =
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {value}\r\n{length}\r\n5\r\nhello");
        let head: &'static [u8] = Box::leak(head.into_bytes().into_boxed_slice());
        let segs = stream(false, &[head, b"\r\n0\r\n\r\n", next]);
        for compat in RELEASES {
            let r = run_as(compat, Prefs::default(), &segs, names);
            let got: Vec<String> = r.iter().map(|v| v.join("|")).collect();
            assert_eq!(got, want, "{value} {length:?} {compat:?}");
        }
    }
}

#[test]
fn the_first_fragment_of_a_datagram_is_left_out_of_the_reassembly() {
    // 4.2.2, 4.4.7 and 4.6.4 with ip.defragment:FALSE.
    let names = &["http.request.method", "tcp.segment.count"];
    let ask = b"POST /b HTTP/1.1\r\nContent-Length: 40\r\n\r\nxxxxxxxx";
    for compat in RELEASES {
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        let mut show = |n: u32, fragment: bool, seq: u32, payload: &[u8]| {
            let mut data = segment(true, seq, ACK | PSH, payload);
            data[14 + 6] = if fragment { 0x20 } else { 0 };
            let fr = Frame {
                number: u64::from(n),
                ts_sec: 1000,
                ts_nsec: n * 1_000_000,
                orig_len: u32::try_from(data.len()).unwrap(),
                linktype: 1,
                data: &data,
            };
            let f = flows.dissect(&fr, compat);
            names.map(|n| f.get_all(n).collect::<Vec<_>>().join("|"))
        };
        assert_eq!(show(1, true, 1, ask), ["POST", ""]);
        let next = b"GET /a HTTP/1.1\r\n\r\n";
        let at = 1 + u32::try_from(ask.len()).unwrap();
        assert_eq!(show(2, false, at, next), ["GET", ""]);
    }
}

/// The objects exported from server and client segments `(from_client, seq, ack, payload)`.
fn exported(compat: Compat, packets: &[(bool, u32, u32, &[u8])]) -> Vec<String> {
    let mut objects = oxishark_core::objects::HttpObjects::new(compat);
    let mut out = Vec::new();
    for (i, &(c, seq, ack, payload)) in packets.iter().enumerate() {
        let data = segment_ack((C, S), c, (1000 + seq, 1000 + ack), ACK | PSH, payload);
        objects.frame(&Frame {
            number: i as u64 + 1,
            ts_sec: 1000 + i as u64,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).unwrap(),
            linktype: 1,
            data: &data,
        });
        while let Some(o) = objects.pop() {
            let (name, data) = (o.name, o.data);
            out.push(format!(
                "{} {}={}",
                o.frame,
                String::from_utf8_lossy(&name),
                String::from_utf8_lossy(&data)
            ));
        }
    }
    out
}

#[test]
fn the_export_puts_messages_together_like_the_fields() {
    let get: &[u8] = b"GET /a HTTP/1.1\r\n\r\n";
    let g = u32::try_from(get.len()).unwrap();
    let head: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
    let h = u32::try_from(head.len()).unwrap();
    for compat in RELEASES {
        // The ACK for the whole reply is captured in front of it.
        let r = exported(
            compat,
            &[
                (true, 0, 0, get),
                (true, g, h + 10, b""),
                (false, 0, g, head),
                (false, h, g, b"01234"),
                (false, h + 5, g, b"56789"),
            ],
        );
        assert_eq!(r, ["5 a=0123456789"], "{compat:?}");
        // A request of its own kind in the same segment names what answers the first one.
        let two: &[u8] = b"GET /a HTTP/1.1\r\n\r\nNOTIFY /b HTTP/1.1\r\n\r\n";
        let whole: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let r = exported(compat, &[(true, 0, 0, two), (false, 0, 40, whole)]);
        assert_eq!(r, ["2 b=hi"], "{compat:?}");
        // A body that is compressed for the transfer is no object, nor is a header cut short.
        let packed: &[u8] =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: x, gzip\r\nContent-Length: 2\r\n\r\nhi";
        let r = exported(compat, &[(true, 0, 0, get), (false, 0, g, packed)]);
        assert_eq!(r, [""; 0], "{compat:?}");
        let r = exported(compat, &[(true, 0, 0, b"Host: h\r\nConten")]);
        assert_eq!(r, [""; 0], "{compat:?}");
    }
}

#[test]
fn the_long_body_of_an_rpc_channel_is_not_waited_for() {
    // 4.2.2 and 4.6.4 (#856): from 128 KiB on.
    for (method, length, want) in [
        ("RPC_IN_DATA", 131_072, "RPC_IN_DATA"),
        ("RPC_OUT_DATA", 1_073_741_824, "RPC_OUT_DATA"),
        ("RPC_IN_DATA", 131_071, ""),
        ("POST", 1_073_741_824, ""),
    ] {
        let head = format!("{method} /rpc HTTP/1.1\r\nContent-Length: {length}\r\n\r\nabcdef");
        let segs = [(true, 0, ACK | PSH, head.as_bytes())];
        for compat in RELEASES {
            let r = run_as(compat, Prefs::default(), &segs, &["http.request.method"]);
            assert_eq!(r[0][0], want, "{method} {length} {compat:?}");
        }
    }
}

/// Data behind a TCP header that is cut or wrong was not read, so the same data sent again is new
/// and 4.6 reads it (#728).
#[test]
fn data_behind_a_broken_header_was_not_read() {
    let get = b"GET /a HTTP/1.1\r\n\r\n";
    // (length of the header, bytes captured of the 59, whether its data counts as read)
    for (header, kept, read) in [(28u8, 46, false), (12, 59, false), (28, 59, true)] {
        for compat in [Compat::V42, Compat::V46] {
            let mut flows = Flows::new(Prefs::default(), Limits::default());
            let mut broken = segment(true, 1000, ACK | PSH, get);
            broken[14 + 20 + 12] = (header / 4) << 4;
            broken.truncate(14 + kept);
            let good = segment(true, 1000, ACK | PSH, get);
            let mut method = String::new();
            for (n, data) in (1..).zip([&broken, &good]) {
                let fr = Frame {
                    number: n,
                    ts_sec: 1000 + n,
                    ts_nsec: 0,
                    orig_len: u32::try_from(good.len()).unwrap(),
                    linktype: 1,
                    data,
                };
                let f = flows.dissect(&fr, compat);
                method = f.get_all("http.request.method").collect();
            }
            let shown = compat == Compat::V46 && !read;
            let want = if shown { "GET" } else { "" };
            assert_eq!(method, want, "{compat:?}, {header} bytes, {kept} captured");
        }
    }
}

/// A body whose dissector takes the packet for malformed ends the reading of the segment (#719).
#[test]
fn nothing_is_read_behind_a_broken_png() {
    let mut png =
        b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\x02\0\0\0\0\0\0\0".to_vec();
    png.extend(b"\0\0\0\x04IDATdata\0\0\0\0\0\0\0\0IEND\0\0\0\0");
    let gamma = [&png[..33], b"\0\0\0\x03gAMAabc\0\0\0\0"].concat();
    let cases: [(&[u8], &str, bool); 11] = [
        (&png, "", true),
        (&png[..40], "", false),
        (&png[..40], "Content-Type: image/jpeg; a=b\r\n", false),
        (&png[..40], "Content-Type: text/plain\r\n", true),
        (&png[..40], "Content-Encoding: gzip\r\n", true),
        (&png[..33], "", true),
        (&png[..19], "", true),
        (&gamma, "", false),
        (b"x", "Content-Type: text/xml\r\n", false),
        (b"xy", "Content-Type: text/xml\r\n", true),
        (b"x", "Content-Type: text/html\r\n", true),
    ];
    for (body, head, goes_on) in cases {
        for chunked in [false, true] {
            let mut d = format!("POST /a HTTP/1.1\r\n{head}").into_bytes();
            if chunked {
                let size = format!("Transfer-Encoding: chunked\r\n\r\n{:x}\r\n", body.len());
                d.extend(size.as_bytes());
                d.extend(body);
                d.extend(b"\r\n0\r\n\r\n");
            } else {
                d.extend(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
                d.extend(body);
            }
            d.extend(b"GET /b HTTP/1.1\r\n\r\n");
            let want = if goes_on { "POST|GET" } else { "POST" };
            let next = u32::try_from(d.len()).unwrap();
            for desegment in [false, true] {
                let prefs = Prefs {
                    desegment,
                    ..Prefs::default()
                };
                let segments: [(bool, u32, u8, &[u8]); 2] = [
                    (true, 0, ACK | PSH, &d),
                    (true, next, ACK | PSH, b"GET /c HTTP/1.1\r\n\r\n"),
                ];
                let r = run(prefs, &segments, &["http.request.method"]);
                let what = format!("{head:?} {} bytes, {chunked} {desegment}", body.len());
                assert_eq!([&r[0][0], &r[1][0]], [want, "GET"], "{what}");
            }
        }
    }
}
