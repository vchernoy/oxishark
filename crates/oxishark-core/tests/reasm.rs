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
    let (sp, dp, a, b) = if from_client {
        (ports.0, ports.1, 1, 2)
    } else {
        (ports.1, ports.0, 2, 1)
    };
    let mut tcp = Vec::new();
    tcp.extend(sp.to_be_bytes());
    tcp.extend(dp.to_be_bytes());
    tcp.extend(seq.to_be_bytes());
    tcp.extend(1u32.to_be_bytes());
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
    let mut flows = Flows::new(prefs, Limits::default());
    segs.iter()
        .enumerate()
        .map(|(i, &(c, seq, flags, payload))| {
            let data = segment(c, 1000 + seq, flags, payload);
            let fr = Frame {
                number: i as u64 + 1,
                ts_sec: 1000,
                ts_nsec: u32::try_from(i).unwrap() * 1_000_000,
                orig_len: u32::try_from(data.len()).unwrap(),
                linktype: 1,
                data: &data,
            };
            let f = flows.dissect(&fr, Compat::V46);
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
