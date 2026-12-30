//! Chunked bodies that end in odd places, and the objects tshark exports for them (#957). The
//! rules were observed on tshark 4.2.2 and 4.6.4 (`docs/tshark-behaviour.md`, "Export objects");
//! `tools/oracle/export_objects.py` compares more shapes on `corpus/tcp_cases`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_core::objects::HttpObjects;
use oxishark_core::{Compat, Frame};

const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
const NEXT: &[u8] = b"HTTP/1.1 201 C\r\nContent-Length: 0\r\n\r\n";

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

fn check(segments: &[&[u8]], expected: &[&[u8]]) {
    for compat in [Compat::V42, Compat::V46Early, Compat::V46] {
        assert_eq!(bodies(compat, segments), expected, "{compat:?}");
    }
}

#[test]
fn chunks_whose_data_is_all_there_are_the_body_even_without_their_line_end() {
    // (a size that the reassembly does not wait for, so the data is read as it is)
    let cases: [(&[u8], &[u8]); 5] = [
        (b"+1\r\na", b"a"),
        (b"+1\r\na\r", b"a"),
        (b"+3\r\nab\r\n", b"ab\r"),
        (b"+2\r\nabc", b"ab"),
        (b"1\r\na\r\n+1\r\nb", b"ab"),
    ];
    for (body, expected) in cases {
        check(&[&[HEAD, body].concat(), NEXT], &[expected]);
    }
    // (data that is not all there is no body)
    check(&[&[HEAD, b"+3\r\nab"].concat(), NEXT], &[]);
}

#[test]
fn a_body_whose_first_size_line_is_empty_is_no_object() {
    for body in [
        &b"\r\n"[..],
        b"\r\n0\r\n\r\n",
        b"\r\na\r\n\r\nb\r\n0\r\n\r\n",
    ] {
        check(&[&[HEAD, body].concat(), NEXT], &[]);
    }
    // (the last chunk makes an empty object)
    check(&[&[HEAD, b"0\r\n\r\n"].concat(), NEXT], &[b""]);
}

/// Form feed (`\x0c`) before `chunked` is not optional HTTP whitespace: the body is not read as
/// chunked and exports no object (#1110, observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10).
#[test]
fn form_feed_before_chunked_is_not_chunked() {
    let ff = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \x0cchunked\r\n\r\n2\r\nab\r\n0\r\n\r\n";
    let ff_list =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, \x0cchunked\r\n\r\n2\r\nab\r\n0\r\n\r\n";
    let tab = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \tchunked\r\n\r\n2\r\nab\r\n0\r\n\r\n";
    let sp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding:  chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n";
    for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
        assert_eq!(bodies(compat, &[ff]), Vec::<Vec<u8>>::new(), "{compat:?}");
        assert_eq!(
            bodies(compat, &[ff, NEXT]),
            Vec::<Vec<u8>>::new(),
            "{compat:?}"
        );
        assert_eq!(
            bodies(compat, &[ff_list]),
            Vec::<Vec<u8>>::new(),
            "{compat:?}"
        );
        assert_eq!(bodies(compat, &[tab, NEXT]), [b"ab".to_vec()], "{compat:?}");
        assert_eq!(bodies(compat, &[sp, NEXT]), [b"ab".to_vec()], "{compat:?}");
    }
}
