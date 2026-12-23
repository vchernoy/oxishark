//! CONNECT (#304): the reply to it, and what tshark makes of the segments in the tunnel a 200 opens.
//! The rules were observed on tshark 4.2.2 (`docs/tshark-behaviour.md`, "CONNECT tunnels"); the oracle
//! compares many more shapes (`corpus/http_cuts`, `corpus/tcp_cases`).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

const CLIENT: bool = true;
const SERVER: bool = false;
const OK: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const GET: &[u8] = b"GET /in HTTP/1.1\r\nHost: i\r\n\r\n";
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const TLS: &[u8] = b"\x17\x03\x03\x00\x04abcd";

/// For each segment of a conversation with a proxy on `port`: request method, response code, TLS
/// record type and the number of segments reassembled.
fn run(port: u16, desegment: bool, segments: &[(bool, &[u8])]) -> Vec<String> {
    let prefs = Prefs {
        desegment,
        ..Prefs::default()
    };
    let mut flows = Flows::new(prefs, Limits::default());
    let mut seq = [1u32, 1];
    let mut out = Vec::new();
    for (i, &(from_client, payload)) in segments.iter().enumerate() {
        let d = usize::from(!from_client);
        let (src, dst) = if from_client {
            (50123, port)
        } else {
            (port, 50123)
        };
        let mut tcp = Vec::new();
        tcp.extend(src.to_be_bytes());
        tcp.extend(dst.to_be_bytes());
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
            ts_nsec: u32::try_from(i).unwrap() * 1_000_000,
            orig_len: u32::try_from(packet.len()).unwrap(),
            linktype: 1,
            data: &packet,
        };
        let f = flows.dissect(&fr, Compat::V42);
        out.push(
            [
                "http.request.method",
                "http.response.code",
                "tls.record.content_type",
                "tcp.segment.count",
            ]
            .map(|n| f.get_all(n).collect::<Vec<_>>().join("|"))
            .join(","),
        );
    }
    out
}

/// The same after `CONNECT h:<to>` and its 200, whose rows are checked and left out.
fn inside(port: u16, to: &str, desegment: bool, segments: &[(bool, &[u8])]) -> Vec<String> {
    let connect = format!("CONNECT h{to} HTTP/1.1\r\nHost: h\r\n\r\n");
    let mut all = vec![(CLIENT, connect.as_bytes()), (SERVER, OK)];
    all.extend(segments);
    let mut rows = run(port, desegment, &all);
    assert_eq!(rows[..2], ["CONNECT,,,", ",200,,"]);
    rows.split_off(2)
}

#[test]
fn a_2xx_reply_to_connect_is_complete_at_its_headers() {
    let connect: &[u8] = b"CONNECT h:443 HTTP/1.1\r\n\r\n";
    for (reply, code) in [
        (&b"HTTP/1.1 200 X\r\n\r\n"[..], ",200,,"),
        (b"HTTP/1.1 200 X\r\nContent-Length: 5\r\n\r\n", ",200,,"),
        (b"HTTP/1.1 201 X\r\n\r\n", ",201,,"),
        // Any other code has a body to wait for.
        (b"HTTP/1.1 403 X\r\n\r\n", ",,,"),
    ] {
        let r = run(8080, true, &[(CLIENT, connect), (SERVER, reply)]);
        assert_eq!(r, ["CONNECT,,,", code]);
    }
    // Cut in two.
    let r = run(
        80,
        true,
        &[
            (CLIENT, connect),
            (SERVER, &OK[..9]),
            (SERVER, &OK[9..]),
            (CLIENT, TLS),
        ],
    );
    assert_eq!(r, ["CONNECT,,,", ",,,", ",200,,2", ",,23,"]);
}

#[test]
fn tls_in_a_tunnel() {
    for port in [80, 8080, 3128, 31000] {
        for desegment in [true, false] {
            for to in [":443", ":31001"] {
                let r = inside(
                    port,
                    to,
                    desegment,
                    &[(CLIENT, TLS), (SERVER, TLS), (CLIENT, TLS)],
                );
                assert_eq!(r, [",,23,", ",,23,", ",,23,"], "{port} {desegment} {to}");
            }
        }
    }
    // A record cut in two is put together.
    let r = inside(
        80,
        ":443",
        true,
        &[(CLIENT, &TLS[..6]), (CLIENT, &TLS[6..])],
    );
    assert_eq!(r, [",,,", ",,23,2"]);
}

#[test]
fn http_in_a_tunnel() {
    let talk = &[(CLIENT, GET), (SERVER, REPLY), (CLIENT, GET)];
    // To a port of HTTP or with no port nothing is read.
    for to in [":80", ":8080", ""] {
        assert_eq!(inside(3128, to, true, talk), [",,,", ",,,", ",,,"], "{to}");
    }
    // Elsewhere the heuristic shows the message it finds first, and no other one.
    for desegment in [true, false] {
        let r = inside(80, ":9999", desegment, talk);
        assert_eq!(r, ["GET,,,", ",,,", ",,,"]);
    }
    // Cut in two it shows the reassembly alone.
    let r = inside(
        80,
        ":9999",
        true,
        &[(CLIENT, &GET[..20]), (CLIENT, &GET[20..])],
    );
    assert_eq!(r, [",,,", ",,,2"]);
}

#[test]
fn the_side_that_speaks_first_matters() {
    // The ports of the first segment are the ones looked at: here the proxy's own port 80, which
    // is HTTP's, comes before 443.
    let r = inside(
        80,
        ":443",
        true,
        &[(SERVER, TLS), (CLIENT, TLS), (CLIENT, GET)],
    );
    assert_eq!(r, [",,,", ",,,", "GET,,,"]);
    // 443 comes before 8080.
    let r = inside(8080, ":443", true, &[(SERVER, TLS), (CLIENT, TLS)]);
    assert_eq!(r, [",,23,", ",,23,"]);
}

#[test]
fn no_tunnel_without_a_200_to_the_newest_request() {
    let connect: &[u8] = b"CONNECT h:443 HTTP/1.1\r\n\r\n";
    let refused: &[u8] = b"HTTP/1.1 403 X\r\nContent-Length: 0\r\n\r\n";
    let created: &[u8] = b"HTTP/1.1 201 X\r\n\r\n";
    // A request line behind the 200 in the same segment.
    let and_request: &[u8] = b"HTTP/1.1 200 X\r\nContent-Length: 0\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
    let r = run(
        80,
        true,
        &[(CLIENT, connect), (SERVER, and_request), (CLIENT, TLS)],
    );
    assert_eq!(r[1..], ["GET,200,,", ",,,"]);
    for reply in [refused, created] {
        let r = run(
            80,
            true,
            &[
                (CLIENT, connect),
                (SERVER, reply),
                (CLIENT, TLS),
                (CLIENT, GET),
            ],
        );
        assert_eq!(r[2..], [",,,", "GET,,,"]);
    }
    let r = run(
        80,
        true,
        &[
            (CLIENT, connect),
            (CLIENT, GET),
            (SERVER, REPLY),
            (CLIENT, GET),
            (SERVER, REPLY),
        ],
    );
    assert_eq!(r, ["CONNECT,,,", "GET,,,", ",200,,", "GET,,,", ",200,,"]);
    // A refusal and a second try; a 1xx in front of the 200.
    let r = run(
        80,
        true,
        &[
            (CLIENT, connect),
            (SERVER, refused),
            (CLIENT, connect),
            (SERVER, OK),
            (CLIENT, TLS),
        ],
    );
    assert_eq!(r[3..], [",200,,", ",,23,"]);
    let interim: &[u8] = b"HTTP/1.1 100 X\r\n\r\n";
    let r = run(
        80,
        true,
        &[
            (CLIENT, connect),
            (SERVER, interim),
            (SERVER, OK),
            (CLIENT, TLS),
        ],
    );
    assert_eq!(r[1..], [",100,,", ",200,,", ",,23,"]);
}
