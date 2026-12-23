//! The protocols a frame shows while a TLS record is put together. The expectations are what
//! tshark 4.2.2, 4.4.7 and 4.6.4 show for the same segments (`-Y tls` and `-z io,phs`); see "TLS
//! records and hello messages" in `docs/tshark-behaviour.md`.

#![allow(clippy::expect_used)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

/// A raw IPv4 frame with a TCP segment from port 40001 to port 443.
fn segment(seq: u32, payload: &[u8]) -> Vec<u8> {
    let [hi, lo] = u16::try_from(40 + payload.len())
        .expect("a small segment")
        .to_be_bytes();
    let mut d = vec![0x45, 0, hi, lo, 0, 1, 0, 0, 64, 6, 0, 0];
    d.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    d.extend_from_slice(&[0x9c, 0x41, 1, 187]);
    d.extend_from_slice(&seq.to_be_bytes());
    d.extend_from_slice(&[0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    d.extend_from_slice(payload);
    d
}

/// An application data record with `len` bytes.
fn record(len: u8) -> Vec<u8> {
    let mut r = vec![23, 3, 3, 0, len];
    r.resize(5 + usize::from(len), 0xaa);
    r
}

/// The protocols above TCP, for `stream` cut into segments that end at `ends`.
fn above_tcp(stream: &[u8], ends: &[usize], desegment: bool) -> Vec<String> {
    let prefs = Prefs {
        desegment,
        ..Prefs::default()
    };
    let mut flows = Flows::new(prefs, Limits::default());
    let mut from = 0;
    let mut out = Vec::new();
    for (number, &end) in (1..).zip(ends) {
        let part = stream.get(from..end).expect("ends in order");
        let data = segment(1 + u32::try_from(from).expect("small"), part);
        let fr = Frame {
            number,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).expect("small"),
            linktype: 101,
            data: &data,
        };
        let f = flows.dissect(&fr, Compat::V46);
        let chain = f.chain().iter().skip_while(|p| **p != "tcp").skip(1);
        out.push(chain.copied().collect::<Vec<_>>().join(":"));
        from = end;
    }
    out
}

#[test]
fn a_segment_in_the_middle_of_a_record_shows_only_tcp() {
    let stream = [record(100), record(10)].concat();
    assert_eq!(
        above_tcp(&stream, &[40, 60, 80, 105, 120], true),
        ["tls", "", "", "tls:tcp.segments", "tls"]
    );
    // Without reassembly the port alone decides.
    assert_eq!(
        above_tcp(&stream, &[40, 60, 80, 105, 120], false),
        ["tls"; 5]
    );
}

#[test]
fn a_segment_shows_tls_while_the_record_header_is_not_complete() {
    assert_eq!(
        above_tcp(&record(100), &[2, 4, 40, 60, 105], true),
        ["tls", "tls", "tls", "", "tls:tcp.segments"]
    );
}
