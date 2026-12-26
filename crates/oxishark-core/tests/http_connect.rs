//! CONNECT (#304): the reply to it, and what tshark makes of the segments in the tunnel a 200 opens.
//! The rules were observed on tshark 4.2.2, 4.4.7 and 4.6.4 (`docs/tshark-behaviour.md`, "CONNECT tunnels"); the oracle
//! compares many more shapes (`corpus/http_cuts`, `corpus/tcp_cases`).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_core::{Compat, Fields, Flows, Frame, Limits, Prefs};

const CLIENT: bool = true;
const SERVER: bool = false;
const OK: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const GET: &[u8] = b"GET /in HTTP/1.1\r\nHost: i\r\n\r\n";
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const TLS: &[u8] = b"\x17\x03\x03\x00\x04abcd";

/// For each segment of a conversation with a proxy on `port`: request method, response code, TLS
/// record type and the number of segments reassembled.
fn run(port: u16, desegment: bool, segments: &[(bool, &[u8])]) -> Vec<String> {
    let rows = run_as(Compat::V42, port, desegment, segments);
    assert_eq!(rows, run_as(Compat::V44, port, desegment, segments));
    rows
}

fn run_as(compat: Compat, port: u16, desegment: bool, segments: &[(bool, &[u8])]) -> Vec<String> {
    run_at(compat, port, desegment, &placed(segments))
}

/// The segments with their sequence numbers.
fn placed<'a>(segments: &[(bool, &'a [u8])]) -> Vec<(bool, u32, &'a [u8])> {
    let mut seq = [1u32, 1];
    segments
        .iter()
        .map(|&(from_client, payload)| {
            let d = usize::from(!from_client);
            let at = seq[d];
            seq[d] += u32::try_from(payload.len()).unwrap();
            (from_client, at, payload)
        })
        .collect()
}

/// The same with the sequence number of each segment.
fn run_at(
    compat: Compat,
    port: u16,
    desegment: bool,
    segments: &[(bool, u32, &[u8])],
) -> Vec<String> {
    let mut out = Vec::new();
    observe(compat, port, desegment, segments, &mut |f| {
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
    });
    out
}

/// Hands the fields of each segment to `see`.
fn observe(
    compat: Compat,
    port: u16,
    desegment: bool,
    segments: &[(bool, u32, &[u8])],
    see: &mut dyn FnMut(&Fields),
) {
    let prefs = Prefs {
        desegment,
        ..Prefs::default()
    };
    let mut flows = Flows::new(prefs, Limits::default());
    let mut seq = [1u32, 1];
    for (i, &(from_client, at, payload)) in segments.iter().enumerate() {
        let d = usize::from(!from_client);
        let (src, dst) = if from_client {
            (50123, port)
        } else {
            (port, 50123)
        };
        let mut tcp = Vec::new();
        tcp.extend(src.to_be_bytes());
        tcp.extend(dst.to_be_bytes());
        tcp.extend(at.to_be_bytes());
        tcp.extend(seq[1 - d].to_be_bytes());
        tcp.extend([0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
        tcp.extend(payload);
        seq[d] = seq[d].max(at + u32::try_from(payload.len()).unwrap());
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
        see(&flows.dissect(&fr, compat));
    }
}

/// The same after `CONNECT h:<to>` and its 200, whose rows are checked and left out.
fn inside(port: u16, to: &str, desegment: bool, segments: &[(bool, &[u8])]) -> Vec<String> {
    let rows = inside_as(Compat::V42, port, to, desegment, segments);
    assert_eq!(rows, inside_as(Compat::V44, port, to, desegment, segments));
    rows
}

fn inside_as(
    compat: Compat,
    port: u16,
    to: &str,
    desegment: bool,
    segments: &[(bool, &[u8])],
) -> Vec<String> {
    let connect = format!("CONNECT h{to} HTTP/1.1\r\nHost: h\r\n\r\n");
    let mut all = vec![(CLIENT, connect.as_bytes()), (SERVER, OK)];
    all.extend(segments);
    let mut rows = run_as(compat, port, desegment, &all);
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

const V46: [Compat; 2] = [Compat::V46Early, Compat::V46];

#[test]
fn from_4_6_on_any_2xx_opens_a_tunnel() {
    let connect: &[u8] = b"CONNECT h:443 HTTP/1.1\r\n\r\n";
    for (reply, code, opens) in [
        (&b"HTTP/1.1 201 X\r\n\r\n"[..], "201", true),
        (b"HTTP/1.1 204 X\r\n\r\n", "204", true),
        (b"HTTP/1.1 299 X\r\nContent-Length: 3\r\n\r\n", "299", true),
        (b"HTTP/1.1 304 X\r\n\r\n", "304", false),
        (b"HTTP/1.1 199 X\r\n\r\n", "199", false),
    ] {
        let talk = [(CLIENT, connect), (SERVER, reply), (CLIENT, TLS)];
        let first = ["CONNECT,,,".to_owned(), format!(",{code},,")];
        let old = run(8080, true, &talk);
        assert_eq!(old[..2], first);
        assert_eq!(old[2], ",,,", "{code}");
        for compat in V46 {
            let new = run_as(compat, 8080, true, &talk);
            assert_eq!(new[..2], first);
            assert_eq!(new[2], if opens { ",,23," } else { ",,," }, "{code}");
        }
    }
}

#[test]
fn from_4_6_on_http_in_a_tunnel_is_read() {
    let talk = &[(CLIENT, GET), (SERVER, REPLY), (CLIENT, GET)];
    let all = ["GET,,,", ",200,,", "GET,,,"];
    for compat in V46 {
        for port in [80, 8080, 31000] {
            // The port of the proxy itself too.
            for to in [":80", ":8080", ":443", ":31000", ":9999"] {
                for desegment in [true, false] {
                    let r = inside_as(compat, port, to, desegment, talk);
                    assert_eq!(r, all, "{port} {to} {desegment}");
                }
            }
        }
        assert_eq!(inside_as(compat, 80, "", true, talk), [",,,"; 3]);
        // Cut in two.
        let r = inside_as(
            compat,
            80,
            ":9999",
            true,
            &[
                (CLIENT, &GET[..20]),
                (CLIENT, &GET[20..]),
                (SERVER, &REPLY[..30]),
                (SERVER, &REPLY[30..]),
            ],
        );
        assert_eq!(r, [",,,", "GET,,,2", ",,,", ",200,,2"]);
        let r = inside_as(compat, 31000, ":31000", true, &[(CLIENT, TLS)]);
        assert_eq!(r, [",,23,"]);
    }
}

#[test]
fn a_tunnel_in_a_tunnel() {
    let inner: &[u8] = b"CONNECT i:443 HTTP/1.1\r\n\r\n";
    let talk = &[(CLIENT, inner), (SERVER, OK), (CLIENT, TLS), (SERVER, TLS)];
    for compat in V46 {
        for to in [":8080", ":9999"] {
            let r = inside_as(compat, 8080, to, true, talk);
            assert_eq!(r, ["CONNECT,,,", ",200,,", ",,23,", ",,23,"], "{to}");
        }
    }
    // Up to 4.4 only the CONNECT itself is found, by the heuristic.
    assert_eq!(
        inside(8080, ":9999", true, talk),
        ["CONNECT,,,", ",,,", ",,,", ",,,"]
    );
}

#[test]
fn a_tunnel_to_a_host_and_port_it_came_through_already_shows_nothing() {
    // The outer one goes to `h`. tshark 4.6.4 gives the inner one up, and so does this without going
    // round for ever.
    for (outer, uri, shown) in [
        (":9999", "h:9999", false),
        (":9999", "h:09999/x", false),
        (":9999", "H:9999", true), // the name is compared as text
        (":9999", "i:9999", true),
        (":9999", "h:9998", true),
        (":x", "h:0", false),
        (":x", "i:0", true),
        (":65536", "h:0", true),
    ] {
        let connect = format!("CONNECT {uri} HTTP/1.1\r\n\r\n");
        let talk = [(CLIENT, connect.as_bytes()), (SERVER, OK), (CLIENT, TLS)];
        for compat in V46 {
            let r = inside_as(compat, 8080, outer, true, &talk);
            assert_eq!(r[..2], ["CONNECT,,,", ",200,,"]);
            let last = if shown { ",,23," } else { ",,," };
            assert_eq!(r[2], last, "{outer} {uri}");
        }
    }
    // Three proxies on one port.
    let talk = &[
        (CLIENT, &b"CONNECT i:8080 HTTP/1.1\r\n\r\n"[..]),
        (SERVER, OK),
        (CLIENT, b"CONNECT j:443 HTTP/1.1\r\n\r\n"),
        (SERVER, OK),
        (CLIENT, TLS),
        (SERVER, TLS),
    ];
    let r = inside_as(Compat::V46, 8080, ":8080", true, talk);
    let grant = ["CONNECT,,,", ",200,,"];
    assert_eq!([&r[..2], &r[2..4]], [grant, grant]);
    assert_eq!(r[4..], [",,23,", ",,23,"]);
    // The other end counts too: the first segment in the outer tunnel is the server's here, so the
    // inner one comes from another port. Up to 4.4 this is how a tunnel in a tunnel is read at all.
    let same: &[u8] = b"CONNECT h:9999 HTTP/1.1\r\n\r\n";
    let talk = &[(SERVER, TLS), (CLIENT, same), (SERVER, OK), (CLIENT, TLS)];
    for compat in RELEASES {
        let r = inside_as(compat, 80, ":9999", true, talk);
        assert_eq!(r, [",,,", "CONNECT,,,", ",200,,", ",,23,"], "{compat:?}");
    }
}

const RELEASES: [Compat; 4] = [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46];

#[test]
fn a_message_that_arrives_late_leaves_no_trace() {
    // Out of order, and with reassembly off: the segment is not dissected.
    let connect: &[u8] = b"CONNECT h:443 HTTP/1.1\r\n\r\n";
    let upgrade: &[u8] = b"HTTP/1.1 101 S\r\nUpgrade: websocket\r\n\r\n";
    let len = |b: &[u8]| u32::try_from(b.len()).unwrap();
    for compat in RELEASES {
        for port in [80, 31000] {
            let (c, g, u) = (len(connect), len(GET), len(upgrade));
            // The heuristic does not take the conversation, so TLS can.
            let talk = &[
                (CLIENT, 1 + g, &b"abcdefgh"[..]),
                (CLIENT, 1, GET),
                (CLIENT, 9 + g, TLS),
            ];
            let r = run_at(compat, port, false, talk);
            let tls = if port == 80 { ",,," } else { ",,23," };
            assert_eq!(r, [",,,", ",,,", tls], "{compat:?} {port}");
            // No tunnel.
            let talk = &[
                (CLIENT, 1 + c, &b"abcdefgh"[..]),
                (CLIENT, 1, connect),
                (SERVER, 1, OK),
                (CLIENT, 9 + c, GET),
            ];
            let r = run_at(compat, port, false, talk);
            assert_eq!(r, [",,,", ",,,", ",200,,", "GET,,,"], "{compat:?} {port}");
            // No upgrade either.
            for desegment in [true, false] {
                let talk = &[
                    (CLIENT, 1, GET),
                    (SERVER, 1 + u, REPLY),
                    (SERVER, 1, upgrade),
                    (SERVER, 1 + u + len(REPLY), REPLY),
                ];
                let r = run_at(compat, port, desegment, talk);
                // With reassembly 4.6 reads a segment that is out of order like any other
                // (4.6.4): the upgrade is granted, and what follows is no longer HTTP.
                let rest = if desegment && matches!(compat, Compat::V46 | Compat::V46Early) {
                    [",101,,", ",,,"]
                } else {
                    [",,,", ",200,,"]
                };
                assert_eq!(r[..2], ["GET,,,", ",200,,"], "{compat:?}");
                assert_eq!(r[2..], rest, "{compat:?} {desegment}");
            }
        }
    }
}

#[test]
fn tunnels_nested_without_end_do_little_harm() {
    let mut all: Vec<(bool, Vec<u8>)> = Vec::new();
    for port in 10_000..13_000 {
        all.push((CLIENT, format!("CONNECT h:{port} HTTP/1.1\r\n\r\n").into()));
        all.push((SERVER, OK.to_vec()));
    }
    let talk: Vec<_> = all.iter().map(|(d, p)| (*d, p.as_slice())).collect();
    let r = run_as(Compat::V46, 8080, true, &talk);
    assert_eq!(r[8..10], ["CONNECT,,,", ",200,,"]);
    assert_eq!(r.last().unwrap(), ",,,");
}

#[test]
fn the_200_sent_again_leaves_the_tunnel_alone() {
    // Its bytes look like HTTP to the heuristic, which must not see a retransmission.
    let connect: &[u8] = b"CONNECT h:443 HTTP/1.1\r\n\r\n";
    let (c, s) = (
        1 + u32::try_from(connect.len()).unwrap(),
        1 + u32::try_from(OK.len()).unwrap(),
    );
    let talk: &[(bool, u32, &[u8])] = &[
        (CLIENT, 1, connect),
        (SERVER, 1, OK),
        (CLIENT, c, TLS),
        (SERVER, 1, OK),
        (SERVER, s, TLS),
        (CLIENT, c + 9, TLS),
    ];
    for compat in [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46] {
        for port in [8080, 31000] {
            let r = run_at(compat, port, true, talk);
            assert_eq!(r[2..], [",,23,", ",,,", ",,23,", ",,23,"], "{port}");
        }
    }
}

#[test]
fn from_4_6_on_http_takes_the_tunnel_from_tls() {
    let talk = &[(CLIENT, TLS), (CLIENT, GET), (CLIENT, TLS), (SERVER, REPLY)];
    for compat in V46 {
        let r = inside_as(compat, 8080, ":31001", true, talk);
        assert_eq!(r, [",,23,", "GET,,,", ",,,", ",200,,"]);
    }
}

/// HTTP ends at the HTTP/2 preface and behind a 101 with `Upgrade`, not at the same bytes in the
/// middle of a body (#890).
#[test]
fn http_ends_by_the_messages_not_by_the_segments() {
    const UPGRADE: &[u8] = b"HTTP/1.1 101 S\r\nUpgrade: websocket\r\n\r\n";
    let get = (CLIENT, GET);
    let reply = (SERVER, REPLY);
    let body = [
        b"POST / HTTP/1.1\r\nContent-Length: 27\r\n\r\nab",
        PREFACE,
        b"c",
    ]
    .concat();
    let (first, second) = body.split_at(body.len() - 25);
    let two = [UPGRADE, REPLY].concat();
    let bare = [b"Host: h\r\n\r\n", PREFACE].concat();
    for port in [80, 5001] {
        let rows = |segments: &[(bool, &[u8])]| {
            let mut all = vec![get, reply];
            all.extend(segments);
            all.extend([get, reply]);
            let mut rows = run(port, true, &all);
            assert_eq!(rows[..2], ["GET,,,", ",200,,"]);
            rows.split_off(2)
        };
        assert_eq!(rows(&[(CLIENT, PREFACE)]), [",,,"; 3]);
        assert_eq!(rows(&[(CLIENT, &bare)]), [",,,"; 3]);
        assert_eq!(rows(&[(SERVER, &two)]), [",101,,", ",,,", ",,,"]);
        for at in [20, 30] {
            let r = rows(&[(SERVER, &UPGRADE[..at]), (SERVER, &UPGRADE[at..])]);
            assert_eq!(r, [",,,", ",101,,2", ",,,", ",,,"]);
        }
        let r = rows(&[(CLIENT, first), (CLIENT, second)]);
        assert_eq!(r, [",,,", "POST,,,2", "GET,,,", ",200,,"]);
    }
}

/// Which of the segments behind a `GET` and its 200 show `http`, on all releases: `.` for none.
/// (The first two are checked and left out.)
fn shown(port: u16, desegment: bool, ahead: bool, segments: &[(bool, &[u8])]) -> String {
    let mut all = Vec::new();
    if ahead {
        all.extend([(CLIENT, GET), (SERVER, REPLY)]);
    }
    all.extend(segments);
    all.extend([(CLIENT, GET), (SERVER, REPLY)]);
    let rows = [Compat::V42, Compat::V44, Compat::V46].map(|compat| {
        let mut row = String::new();
        observe(compat, port, desegment, &placed(&all), &mut |f| {
            row.push(if f.chain().contains(&"http") {
                'h'
            } else {
                '.'
            });
        });
        row
    });
    assert!(rows.iter().all(|r| *r == rows[0]), "{rows:?}");
    let skip = if ahead { 2 } else { 0 };
    assert!(rows[0][..skip].bytes().all(|b| b == b'h'));
    rows[0][skip..].to_string()
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The HTTP/2 preface is no HTTP when no message was read before it (#890).
#[test]
fn a_preface_in_front_of_all_messages_is_not_http() {
    let notify = b"NOTIFY /n HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    for desegment in [false, true] {
        let shown = |ahead, s: &[(bool, &[u8])]| shown(80, desegment, ahead, s);
        assert_eq!(shown(false, &[(CLIENT, PREFACE)]), "...");
        let r = shown(false, &[(CLIENT, notify), (CLIENT, PREFACE)]);
        assert_eq!(r, "h...");
        let r = shown(false, &[(CLIENT, b"Host: h\r\n\r\n"), (CLIENT, PREFACE)]);
        assert_eq!(r, "h...");
        assert_eq!(shown(true, &[(CLIENT, PREFACE)]), "h..");
    }
}

/// A body that is the HTTP/2 preface ends HTTP unless a dissector takes it by its type (#890).
#[test]
fn a_body_that_is_the_preface_ends_http_by_its_type() {
    let message = |first: &str, head: &str, body: &[u8]| {
        [format!("{first}\r\n{head}\r\n").as_bytes(), body].concat()
    };
    let ends = [
        "",
        "Content-Type: image/png\r\n",
        "Content-Type: foo/bar\r\n",
        "Content-Type: application/json, foo/bar\r\n",
        "Content-Type: application/json\r\nContent-Type: application/pdf\r\n",
        "Content-Encoding: identity\r\n",
    ];
    let goes_on = [
        "Content-Type: application/json\r\n",
        "Content-Type: text/plain\r\n",
        "Content-Type:Application/Octet-Stream; a=b\r\n",
        "Content-Type: application/3gpp-ims+xml\r\n",
        "Content-Type: x-obex/rui\r\n",
        "Content-Type: text/xml\r\n",
        "Content-Type: multipart/any x\r\n",
        "Content-Encoding: gzip\r\n",
    ];
    let chunks = [b"8\r\n", &PREFACE[..8], b"\r\n10\r\n", &PREFACE[8..]].concat();
    let last = b"\r\n0\r\n\r\n";
    let heads = ends.iter().map(|h| (h, ".."));
    for (head, then) in heads.chain(goes_on.iter().map(|h| (h, "hh"))) {
        for port in [80, 5001] {
            let known = format!("{head}Content-Length: 24\r\n");
            let chunked = format!("{head}Transfer-Encoding: chunked\r\n");
            let post = message("POST /p HTTP/1.1", &known, PREFACE);
            let reply = message("HTTP/1.1 200 OK", &known, PREFACE);
            let notify = message("NOTIFY /n HTTP/1.1", head, PREFACE);
            let put = message("PUT /p HTTP/1.1", &chunked, &chunks);
            let whole = [&put[..], last].concat();
            // The first segment of a message put together from several shows nothing.
            let cut = |d: &[u8], at: usize, from: bool| {
                let (a, b) = d.split_at(at);
                shown(port, true, true, &[(from, a), (from, b)])
            };
            let what = format!("{head:?} {port}");
            for desegment in [false, true] {
                for d in [&post, &notify, &whole] {
                    let r = shown(port, desegment, true, &[(CLIENT, d)]);
                    assert_eq!(r, format!("h{then}"), "{what} {desegment}");
                }
            }
            for at in [24, 17, 8, 1] {
                let r = cut(&post, post.len() - at, CLIENT);
                assert_eq!(r, format!(".h{then}"), "{what} {at}");
                let r = cut(&reply, reply.len() - at, SERVER);
                assert_eq!(r, format!(".h{then}"), "{what} {at}");
                let r = cut(&whole, whole.len() - last.len() - at, CLIENT);
                assert_eq!(r, format!(".h{then}"), "{what} {at}");
            }
            // The headers in two pieces, and a body whose chunks come one by one.
            assert_eq!(cut(&post, 20, CLIENT), format!(".h{then}"), "{what}");
            let at = put.len() - chunks.len();
            let four = [&put[..at], &put[at..at + 13], &put[at + 13..], last];
            let r = shown(port, true, true, &four.map(|d| (CLIENT, d)));
            assert_eq!(r, format!("...h{then}"), "{what}");
        }
    }
}

/// The segments of a body whose length is known come in any order (up to 4.4 a late one is not read,
/// so the conversation stays HTTP).
#[test]
fn a_preface_in_segments_out_of_order_ends_http() {
    let head = b"POST /p HTTP/1.1\r\nContent-Length: 24\r\n\r\n";
    let at = 1 + u32::try_from(head.len()).unwrap();
    let other = b"PRI * HTTP/2.0xx\r\nSM\r\n\r\n";
    for (compat, body, last, next) in [
        (Compat::V46, PREFACE, "POST,,,3", ",,,"),
        (Compat::V46, other, "POST,,,3", "GET,,,"),
        (Compat::V44, PREFACE, ",,,3", "GET,,,"),
        (Compat::V42, PREFACE, ",,,3", "GET,,,"),
    ] {
        for cut in [8, 14] {
            let behind = at + u32::try_from(cut).unwrap();
            let segments = [
                (CLIENT, 1, &head[..]),
                (CLIENT, behind, &body[cut..]),
                (CLIENT, at, &body[..cut]),
                (CLIENT, at + 24, GET),
            ];
            let rows = run_at(compat, 80, true, &segments);
            assert_eq!(rows[2..], [last, next], "{compat:?} {cut}");
        }
    }
}

/// With reassembly a 101 behind a chunked message in the same data changes nothing (#890).
#[test]
fn a_101_behind_a_chunked_message_changes_nothing() {
    const UPGRADE: &[u8] = b"HTTP/1.1 101 S\r\nUpgrade: websocket\r\n\r\n";
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let known = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    for port in [80, 5001] {
        let end = [b"0\r\n\r\n", UPGRADE, REPLY].concat();
        let one = [&chunked[..], &end].concat();
        let rows = |desegment, s: &[(bool, &[u8])]| {
            let mut all = vec![(CLIENT, GET)];
            all.extend(s);
            all.push((CLIENT, GET));
            run(port, desegment, &all)[1..].to_vec()
        };
        let r = rows(true, &[(SERVER, &one)]);
        assert_eq!(r, [",200|101|200,,", "GET,,,"]);
        assert_eq!(rows(false, &[(SERVER, &one)]), [",200|101,,", ",,,"]);
        let r = rows(true, &[(SERVER, chunked), (SERVER, &end)]);
        assert_eq!(r, [",,,", ",200|101|200,,2", "GET,,,"]);
        let r = rows(true, &[(SERVER, known), (SERVER, &end)]);
        assert_eq!(r, [",,,", ",200|101,,2", ",,,"]);
    }
}

/// TLS waits for five bytes on its ports; text it held is HTTP's from its first byte on (#870).
#[test]
fn a_request_with_a_tiny_first_segment_on_a_tls_port_is_read() {
    let ask: &[u8] = b"POST /b HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody";
    for at in 1..5 {
        let r = run(
            443,
            true,
            &[
                (CLIENT, &ask[..at]),
                (CLIENT, &ask[at..]),
                (SERVER, &REPLY[..at]),
                (SERVER, &REPLY[at..]),
            ],
        );
        assert_eq!(r, [",,,", "POST,,,2", ",,,", ",200,,2"]);
    }
    // The message goes on: its segments are all listed at its end.
    let r = run(
        443,
        true,
        &[
            (CLIENT, &ask[..2]),
            (CLIENT, &ask[2..42]),
            (CLIENT, &ask[42..]),
            (SERVER, REPLY),
        ],
    );
    assert_eq!(r, [",,,", ",,,", "POST,,,3", ",200,,"]);
    // Text that is no HTTP stays data.
    let r = run(443, true, &[(CLIENT, b"ab"), (CLIENT, b"cdefgh\r\n")]);
    assert_eq!(r, [",,,", ",,,2"]);
}
