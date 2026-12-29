//! The names of the objects on tshark 4.6 follow the request state of the response URI (#64): a
//! response whose headers end inside a line, here because the capture cut the segment short,
//! takes the request without showing it, so the response that follows is named after its frame
//! (#1036). Observed on tshark 4.2.2, 4.4.19, 4.6.4 (CI package) and 4.6.10; the same shapes are in
//! `corpus/tcp_cases` (`tools/oracle/export_objects.py`).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_core::objects::HttpObjects;
use oxishark_core::{Compat, Frame};

const CLIENT: bool = true;
const SERVER: bool = false;
const GET: &[u8] = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";

/// The names of the objects of a conversation: each segment is (from the client, payload, bytes of
/// the payload the capture has).
fn names(compat: Compat, segments: &[(bool, &[u8], usize)]) -> Vec<String> {
    let mut objects = HttpObjects::with_limit(compat, 1 << 20);
    let mut seq = [1u32, 1];
    let mut out = Vec::new();
    for (i, &(from_client, payload, kept)) in segments.iter().enumerate() {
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
        if kept == payload.len() {
            seq[d] += u32::try_from(payload.len()).unwrap();
        }
        let total = u16::try_from(20 + tcp.len()).unwrap().to_be_bytes();
        let (from, to) = if from_client { (1, 2) } else { (2, 1) };
        let mut packet = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
        packet.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0]);
        packet.extend([10, 0, 0, from, 10, 0, 0, to]);
        packet.extend(tcp);
        let cut = packet.len() - (payload.len() - kept);
        let fr = Frame {
            number: i as u64 + 1,
            ts_sec: 1000,
            ts_nsec: 0,
            orig_len: u32::try_from(packet.len()).unwrap(),
            linktype: 1,
            data: &packet[..cut],
        };
        objects.frame(&fr);
        while let Some(o) = objects.pop() {
            out.push(String::from_utf8(o.name).unwrap());
        }
    }
    out
}

#[test]
fn a_response_cut_inside_a_line_takes_the_request_on_4_4_and_later() {
    // The capture has 20 bytes of the response, then the whole of it is sent again: the first
    // piece is a response that ends inside a header line.
    let segments: [(bool, &[u8], usize); 3] = [
        (CLIENT, GET, GET.len()),
        (SERVER, OK, 20),
        (SERVER, OK, OK.len()),
    ];
    assert_eq!(names(Compat::V46Early, &segments), ["object3"]);
    assert_eq!(names(Compat::V46, &segments), ["object3"]);
    // (before 4.6 the whole response in the same shape is no object at all)
    assert_eq!(names(Compat::V42, &segments), Vec::<String>::new());
    assert_eq!(names(Compat::V44, &segments), Vec::<String>::new());
}

#[test]
fn a_whole_response_still_takes_the_request_name() {
    let segments: [(bool, &[u8], usize); 2] = [(CLIENT, GET, GET.len()), (SERVER, OK, OK.len())];
    for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
        assert_eq!(names(compat, &segments), ["a"], "{compat:?}");
    }
}

#[test]
fn a_whole_response_in_front_of_a_cut_one_keeps_the_request_name() {
    // One frame holds a whole response and the start of a second one, which the capture cut inside
    // a header line (20 and 25 bytes into it): the first has the request, as on every version.
    let next: &[u8] = b"HTTP/1.1 202 C\r\nContent-Length: 0\r\n\r\n";
    let data = [OK, next].concat();
    for kept in [OK.len() + 20, OK.len() + 25] {
        let segments: [(bool, &[u8], usize); 2] = [(CLIENT, GET, GET.len()), (SERVER, &data, kept)];
        for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
            assert_eq!(names(compat, &segments), ["a"], "{compat:?}, {kept}");
        }
    }
}
