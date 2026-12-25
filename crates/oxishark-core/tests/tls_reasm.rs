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

/// One row per segment `(from, to)` of `stream`, 0.1 s apart: the protocols above TCP, then
/// `tls.record.length` and `tcp.segment`.
fn rows(stream: &[u8], port: u16, compat: Compat, segments: &[(usize, usize)]) -> Vec<String> {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut out = Vec::new();
    for (number, &(from, to)) in (1u32..).zip(segments) {
        let payload = stream.get(from..to).expect("a range of the stream");
        let mut data = segment(1 + u32::try_from(from).expect("small"), payload);
        data.get_mut(22..24)
            .expect("the destination port")
            .copy_from_slice(&port.to_be_bytes());
        let fr = Frame {
            number: u64::from(number),
            ts_sec: 1,
            ts_nsec: number * 100_000_000,
            orig_len: u32::try_from(data.len()).expect("small"),
            linktype: 101,
            data: &data,
        };
        let f = flows.dissect(&fr, compat);
        let chain = f.chain().iter().skip_while(|p| **p != "tcp").skip(1);
        let all = |n: &str| f.get_all(n).collect::<Vec<_>>().join(",");
        out.push(format!(
            "{} {} {}",
            chain.copied().collect::<Vec<_>>().join(":"),
            all("tls.record.length"),
            all("tcp.segment")
        ));
    }
    out
}

/// Records of 100, 10, 100 and 20 bytes: they end at 105, 120, 225 and 250.
fn four_records() -> Vec<u8> {
    [record(100), record(10), record(100), record(20)].concat()
}

#[test]
fn a_lost_segment_leaves_its_record_waiting_and_the_next_ones_are_read() {
    let segments = [(0, 40), (80, 110), (110, 150), (150, 200), (200, 250)];
    for port in [443, 9443] {
        for compat in [Compat::V42, Compat::V44, Compat::V46Early] {
            assert_eq!(
                rows(&four_records(), port, compat, &segments),
                [
                    "tls  ",
                    "tls  ", // the end of the first record, and the header of the second one
                    "tls:tcp.segments:tls 10 2,3",
                    "  ",
                    "tls:tcp.segments:tls 100,20 3,4,5",
                ]
            );
        }
    }
}

#[test]
fn a_late_segment_completes_the_record_it_belongs_to() {
    let segments = [(0, 40), (80, 110), (40, 80), (110, 150)];
    // The older releases do not read the late segment (only the reassembly shows), 4.6 does.
    for (compat, late) in [
        (Compat::V42, "tcp.segments  1,3,2"),
        (Compat::V46Early, "tls:tcp.segments 100 1,3,2"),
    ] {
        assert_eq!(
            rows(&four_records(), 443, compat, &segments),
            ["tls  ", "tls  ", late, "tls:tcp.segments:tls 10 2,4"]
        );
    }
}

#[test]
fn a_repeated_segment_is_listed_and_adds_nothing() {
    let segments = [
        (0, 40),
        (40, 80),
        (40, 80),
        (80, 120),
        (80, 120),
        (120, 225),
    ];
    assert_eq!(
        rows(&four_records(), 443, Compat::V42, &segments),
        [
            "tls  ",
            "  ",
            "  ",
            "tls:tcp.segments:tls 100,10 1,2,3,4",
            "  ",
            "tls 100 ",
        ]
    );
}

#[test]
fn a_record_that_starts_with_one_byte_is_read_on_a_port_of_the_heuristic() {
    assert_eq!(
        rows(
            &four_records(),
            9443,
            Compat::V42,
            &[(0, 105), (105, 106), (106, 225)]
        ),
        ["tls 100 ", "tls  ", "tls:tcp.segments 10,100 2,3"]
    );
}

#[test]
fn text_on_a_tls_port_is_data() {
    let text = [record(10), b"text \x01 bytes".to_vec(), record(10)].concat();
    let end = text.len();
    assert_eq!(
        rows(
            &text,
            443,
            Compat::V42,
            &[(0, 15), (15, end - 15), (end - 15, end)]
        ),
        ["tls 10 ", "data  ", "tls 10 "]
    );
    // Four bytes are waited with, whatever they are.
    assert_eq!(
        rows(&text, 443, Compat::V42, &[(0, 15), (15, 19)]),
        ["tls 10 ", "tls  "]
    );
}

#[test]
fn waiting_records_count_for_the_memory_limit() {
    let limits = Limits {
        max_reasm_bytes: 100_000,
        ..Limits::default()
    };
    let mut flows = Flows::new(Prefs::default(), limits);
    let mut payload = vec![23, 3, 3, 0x40, 0];
    payload.resize(1000, 0xaa);
    for number in 1..=1000u16 {
        let mut data = segment(1, &payload);
        data.get_mut(20..22)
            .expect("the source port")
            .copy_from_slice(&(10_000 + number).to_be_bytes());
        let fr = Frame {
            number: u64::from(number),
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).expect("small"),
            linktype: 101,
            data: &data,
        };
        let _ = flows.dissect(&fr, Compat::V46);
    }
    assert!(flows.evicted() > 800, "{} evicted", flows.evicted());
}

#[test]
fn http_on_a_tls_port_is_not_waited_with_by_tls() {
    let get = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut out = Vec::new();
    // The last line of the header in pieces, one of them shorter than a TLS record header.
    let end = get.len();
    for (number, (from, to)) in (1..).zip([(0, 20), (20, 23), (23, end)]) {
        let data = segment(1 + from as u32, get.get(from..to).expect("bytes"));
        let fr = Frame {
            number,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).expect("small"),
            linktype: 101,
            data: &data,
        };
        let f = flows.dissect(&fr, Compat::V42);
        out.push(f.get_all("tcp.segment").collect::<Vec<_>>().join(","));
    }
    assert_eq!(out, ["", "", "1,2,3"]);
}

#[test]
fn the_middle_of_a_record_is_not_http_whatever_it_spells() {
    let mut stream = [record(100), record(10)].concat();
    let text = b"GET / HTTP/1.1\r\n\r\n";
    stream
        .get_mut(40..40 + text.len())
        .expect("inside the first record")
        .copy_from_slice(text);
    assert_eq!(
        rows(&stream, 443, Compat::V42, &[(0, 40), (40, 80), (80, 120)]),
        ["tls  ", "  ", "tls:tcp.segments:tls 100,10 1,2,3"]
    );
}

/// A conversation on a port of the heuristic whose `ClientHello` is not in the capture: both
/// directions count as the client's, also for a segment that starts with a `ChangeCipherSpec`,
/// which the heuristic alone does not take.
#[test]
fn a_change_cipher_spec_counts_for_its_side_on_a_port_of_the_heuristic() {
    let mut finished = vec![22, 3, 3, 0, 16, 20, 0, 0, 12];
    finished.resize(21, 5);
    let segments = [
        (false, record(10)),
        (true, vec![20, 3, 3, 0, 1, 1]),
        (true, finished),
    ];
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut next = [1, 1];
    let mut out = Vec::new();
    for (number, (back, payload)) in (1..).zip(&segments) {
        let seq = next.get_mut(usize::from(*back)).expect("two sides");
        let mut data = segment(*seq, payload);
        *seq += u32::try_from(payload.len()).expect("small");
        let ends = data.get_mut(12..24).expect("addresses and ports");
        ends.copy_from_slice(if *back {
            &[10, 0, 0, 2, 10, 0, 0, 1, 0x24, 0xe3, 0x9c, 0x41]
        } else {
            &[10, 0, 0, 1, 10, 0, 0, 2, 0x9c, 0x41, 0x24, 0xe3]
        });
        let fr = Frame {
            number,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).expect("small"),
            linktype: 101,
            data: &data,
        };
        let f = flows.dissect(&fr, Compat::V46);
        let all = |n: &str| f.get_all(n).collect::<Vec<_>>().join(",");
        out.push([all("tls.record.content_type"), all("tls.handshake.type")]);
    }
    assert_eq!(out, [["23", ""], ["20", ""], ["22", ""]]);
}
