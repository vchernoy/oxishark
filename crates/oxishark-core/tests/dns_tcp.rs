//! DNS over TCP when a message does not fit one segment. The expectations are what tshark 4.2.2,
//! 4.4.19, 4.6.4 and 4.6.10 print for the same segments (`-T fields -e frame.number -e dns.id
//! -e tcp.reassembled.length -e tcp.segment`); see the DNS section of `docs/tshark-behaviour.md`.

#![allow(clippy::expect_used)]

use oxishark_core::{Compat, Fields, Flows, Frame, Limits, Prefs};

/// A DNS query for `www.example.com` with the given id (33 bytes).
fn msg(id: u16) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    m.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    m
}

/// The message with its two byte length.
fn pdu(id: u16) -> Vec<u8> {
    let m = msg(id);
    let mut p = (m.len() as u16).to_be_bytes().to_vec();
    p.extend(m);
    p
}

/// A raw IPv4 frame with a TCP segment from port 40001 to port 53.
fn segment(seq: u32, payload: &[u8]) -> Vec<u8> {
    let total = 40 + payload.len();
    let mut d = vec![
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        1,
        0,
        0,
        64,
        6,
        0,
        0,
    ];
    d.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    d.extend_from_slice(&[0x9c, 0x41, 0, 53]);
    d.extend_from_slice(&seq.to_be_bytes());
    d.extend_from_slice(&[0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    d.extend_from_slice(payload);
    d
}

/// For each segment: `dns.id` values, `tcp.reassembled.length` and the `tcp.segment` frames.
fn run(segments: &[Vec<u8>], desegment: bool) -> Vec<String> {
    run_with(segments, desegment, true)
}

fn run_with(segments: &[Vec<u8>], desegment: bool, analyze: bool) -> Vec<String> {
    let names = ["dns.id", "tcp.reassembled.length", "tcp.segment"];
    let show = |f: &Fields| {
        let join = |n: &&str| f.get_all(n).collect::<Vec<_>>().join(",");
        names.iter().map(join).collect::<Vec<_>>().join("|")
    };
    dissect(segments, desegment, analyze, show)
}

/// What `show` says of each segment.
fn dissect(
    segments: &[Vec<u8>],
    desegment: bool,
    analyze: bool,
    show: impl Fn(&Fields) -> String,
) -> Vec<String> {
    let mut flows = Flows::new(
        Prefs {
            desegment,
            analyze,
            ..Prefs::default()
        },
        Limits::default(),
    );
    let mut seq = 1;
    let mut out = Vec::new();
    for (i, s) in segments.iter().enumerate() {
        let data = segment(seq, s);
        seq += s.len() as u32;
        let fr = Frame {
            number: i as u64 + 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: data.len() as u32,
            linktype: 101,
            data: &data,
        };
        out.push(show(&flows.dissect(&fr, Compat::V46)));
    }
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

#[test]
fn a_long_length_takes_the_next_segments_with_reassembly_off() {
    let mut long = 500u16.to_be_bytes().to_vec();
    long.extend(msg(0x1234));
    let get = b"GET /y HTTP/1.1\r\n\r\n".to_vec();
    assert_eq!(
        run(&[long, get, pdu(0x2222)], false),
        ["0x1234||", "||", "||"]
    );
    let p = pdu(0x1111);
    assert_eq!(
        run(&[p[..20].to_vec(), p[20..].to_vec(), pdu(0x2222)], false),
        ["0x1111||", "||", "0x2222||"]
    );
    // One message and the start of another, whose rest comes next.
    let q = pdu(0x2222);
    assert_eq!(
        run(
            &[cat(&[&p, &q[..12]]), q[12..].to_vec(), pdu(0x3333)],
            false
        ),
        ["0x1111,0x2222||", "||", "0x3333||"]
    );
    // Without the sequence analysis every segment is read from its own first byte.
    let got = run_with(&[p[..20].to_vec(), p[20..].to_vec()], false, false);
    assert_eq!(got[0], "0x1111||");
    assert!(!got[1].is_empty() && got[1] != "||", "{got:?}");
    // A lone last byte is dropped: the next segment starts with a length (here a wrong one).
    let r = pdu(0x3333);
    let got = run(&[cat(&[&p, &[0]]), cat(&[&q[1..], &r])], false);
    assert_eq!(got[0], "0x1111||");
    assert!(got[1].starts_with("0x2201|"), "{got:?}");
}

#[test]
fn reassembly_shows_a_message_in_the_frame_that_completes_it() {
    let p = pdu(0x1111);
    assert_eq!(
        run(&[p[..20].to_vec(), p[20..].to_vec(), pdu(0x2222)], true),
        ["||", "0x1111|35|1,2", "0x2222||"]
    );
    let mut long = 100u16.to_be_bytes().to_vec();
    long.extend(msg(0x1234));
    assert_eq!(
        run(&[long, pdu(0x2222), pdu(0x3333), pdu(0x4444)], true),
        ["||", "||", "0x1234|102|1,2,3", "||"]
    );
    // An unfinished message at the end of a segment is not shown; the next frame completes it.
    let q = pdu(0x2222);
    assert_eq!(
        run(&[cat(&[&p, &q[..12]]), q[12..].to_vec(), pdu(0x3333)], true),
        ["0x1111||", "0x2222|35|1,2", "0x3333||"]
    );
    // Half a length waits for the whole next segment.
    let r = pdu(0x3333);
    assert_eq!(
        run(&[cat(&[&p, &[0]]), cat(&[&q[1..], &r])], true),
        ["0x1111||", "0x2222,0x3333|70|1,2"]
    );
}

/// The configurations of Encrypted Client Hello in a record and the mark of a wrong length among
/// them move with the message to the frame that completes it.
#[test]
fn what_a_record_holds_of_tls_is_shown_once() {
    let config = b"\x07\x00\x20\x00\x01\x09\x00\x04\x00\x01\x00\x01\x40\x01a\x00\x00";
    let message = |list: u8| {
        let size = config.len() as u8 + 4;
        let mut m = vec![0, 7, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0];
        m.extend([0, 65, 0, 1, 0, 0, 0, 60, 0, size + 9]);
        m.extend([0, 1, 0, 0, 5, 0, size + 2, 0, list]);
        m.extend([0xfe, 0x0d, 0, size - 4]);
        m.extend(config);
        cat(&[&(m.len() as u16).to_be_bytes(), &m])
    };
    let show = |f: &Fields| {
        let names = f.get_all("tls.ech.echconfigcontents.public_name");
        let names = names.collect::<Vec<_>>().join(",");
        format!("{names}|{}", f.fieldless_protocol("_ws.malformed"))
    };
    let run = |segments: &[Vec<u8>]| dissect(segments, true, true, show);
    let (good, bad) = (message(21), message(40));
    let (first, second) = good.split_at(50);
    assert_eq!(run(std::slice::from_ref(&good)), ["a|false"]);
    assert_eq!(run(std::slice::from_ref(&bad)), ["|true"]);
    assert_eq!(
        run(&[first.to_vec(), second.to_vec()]),
        ["|false", "a|false"]
    );
    assert_eq!(
        run(&[cat(&[&good, first]), cat(&[second, &bad])]),
        ["a|false", "a|true"]
    );
}
