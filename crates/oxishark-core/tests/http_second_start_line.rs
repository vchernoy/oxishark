//! The length and the coding in front of a later start line of one header section belong to the
//! last message too (#1035). Observed on tshark 4.2.2, 4.4.19 and 4.6.4 (`docs/tshark-behaviour.md`);
//! `tools/oracle/export_objects.py` compares the same shapes (`CARRY_CASES`) on `corpus/tcp_cases`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_core::objects::HttpObjects;
use oxishark_core::{Compat, Frame};

const OK: &[u8] = b"HTTP/1.1 200 OK\r\n";
const NM: &[u8] = b"HTTP/1.1 304 NM\r\n";
const NEXT: &[u8] = b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n";
const CL4: &[u8] = b"Content-Length: 4\r\n";
const CHUNKED: &[u8] = b"Transfer-Encoding: chunked\r\n";

/// The bodies of the objects of a conversation in which the server sends `segments`.
fn bodies(compat: Compat, segments: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut objects = HttpObjects::with_limit(compat, 1 << 20);
    let mut seq = 1u32;
    let mut out = Vec::new();
    for (i, payload) in segments.iter().enumerate() {
        let mut tcp = Vec::new();
        tcp.extend(80u16.to_be_bytes());
        tcp.extend(50123u16.to_be_bytes());
        tcp.extend(seq.to_be_bytes());
        tcp.extend(1u32.to_be_bytes());
        tcp.extend([0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
        tcp.extend(*payload);
        seq += u32::try_from(payload.len()).unwrap();
        let total = u16::try_from(20 + tcp.len()).unwrap().to_be_bytes();
        let mut packet = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
        packet.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0]);
        packet.extend([10, 0, 0, 2, 10, 0, 0, 1]);
        packet.extend(tcp);
        let fr = Frame {
            number: i as u64 + 1,
            ts_sec: 1000,
            ts_nsec: 0,
            orig_len: u32::try_from(packet.len()).unwrap(),
            linktype: 1,
            data: &packet,
        };
        objects.frame(&fr);
        while let Some(o) = objects.pop() {
            out.push(o.data);
        }
    }
    out
}

fn check(first: &[&[u8]], body: &[u8], expected: &[&[u8]]) {
    let head = [first.concat(), b"\r\n".to_vec(), body.to_vec()].concat();
    for compat in [Compat::V42, Compat::V46Early, Compat::V46] {
        assert_eq!(bodies(compat, &[&head, NEXT]), expected, "{compat:?}");
    }
}

#[test]
fn the_length_in_front_of_the_last_start_line_ends_the_body() {
    check(&[OK, CL4, OK], b"abcd", &[b"abcd"]);
    // (whatever the code of the last line says)
    check(&[OK, CL4, NM], b"abcd", &[b"abcd"]);
    // (the length of the last message itself counts)
    check(&[OK, CL4, OK, b"Content-Length: 2\r\n"], b"ab", &[b"ab"]);
}

#[test]
fn the_coding_in_front_of_the_last_start_line_makes_the_body_chunked() {
    check(&[OK, CHUNKED, OK], b"2\r\nab\r\n0\r\n\r\n", &[b"ab"]);
    // (a chunk that is cut: the packet is malformed, no object)
    check(&[NM, CHUNKED, OK], b"3\r\nab", &[]);
    // (a last line with no body has none)
    check(&[OK, CHUNKED, NM], b"", &[]);
}

/// A headers-only segment whose first start line has no body: the reassembly does not wait for
/// chunks, so there is no (empty) chunked body to export; what comes in later segments is read on
/// its own (observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10).
#[test]
fn headers_alone_after_a_start_line_with_no_body_give_no_empty_object() {
    let head = [NM, CHUNKED, OK, b"\r\n"].concat();
    for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
        assert_eq!(
            bodies(compat, &[&head]),
            Vec::<Vec<u8>>::new(),
            "{compat:?}"
        );
        assert_eq!(
            bodies(compat, &[&head, b"3\r\nab", NEXT]),
            [b"3\r\nab".to_vec()],
            "{compat:?}"
        );
        assert_eq!(
            bodies(compat, &[&head, b"2\r\nab\r\n0\r\n\r\n", NEXT]),
            [b"2\r\nab\r\n0\r\n\r\n".to_vec()],
            "{compat:?}"
        );
    }
}

/// The first segment ends one or two bytes into the chunk size line: not a chunk yet, so no empty
/// chunked body either (observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10).
#[test]
fn a_chunk_size_line_that_is_not_there_yet_is_no_chunked_body() {
    let rest = [b"ab".as_slice(), NEXT].concat();
    for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
        let one = [NM, CHUNKED, OK, b"\r\n3"].concat();
        assert_eq!(
            bodies(compat, &[&one, b"\r\nab", NEXT]),
            std::slice::from_ref(&rest),
            "{compat:?}"
        );
        let two = [NM, CHUNKED, OK, b"\r\n3\r"].concat();
        assert_eq!(
            bodies(compat, &[&two, b"\nab", NEXT]),
            Vec::<Vec<u8>>::new(),
            "{compat:?}"
        );
    }
}

/// A `304` first start line followed by a `200` with its own `Transfer-Encoding: chunked`: the
/// reassembly still did not wait for chunks, so cuts before the first newline give no empty
/// object (#1151, observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10).
#[test]
fn own_chunked_coding_after_304_without_chunk_size_line_gives_no_empty_object() {
    let head = [NM, CL4, OK, CHUNKED, b"\r\n"].concat();
    let one = [head.as_slice(), b"2"].concat();
    let two = [head.as_slice(), b"2\r"].concat();
    let whole = [head.as_slice(), b"2\r\nab\r\n0\r\n\r\n"].concat();
    for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
        assert_eq!(
            bodies(compat, &[&head, b"2\r\nab\r\n0\r\n\r\n", NEXT]),
            [b"2\r\nab\r\n0\r\n\r\n".to_vec()],
            "{compat:?}"
        );
        assert_eq!(
            bodies(compat, &[&one, b"\r\nab\r\n0\r\n\r\n", NEXT]),
            [b"ab\r\n0\r\n\r\n".to_vec()],
            "{compat:?}"
        );
        assert_eq!(
            bodies(compat, &[&two, b"\nab\r\n0\r\n\r\n", NEXT]),
            Vec::<Vec<u8>>::new(),
            "{compat:?}"
        );
        assert_eq!(
            bodies(compat, &[&whole, NEXT]),
            [b"ab".to_vec()],
            "{compat:?}"
        );
    }
}
