//! Which application protocol tshark picks for a TCP segment when the port does not say: the
//! heuristic, the conversation it binds, the port order, and the protocols HTTP hands a conversation
//! to. Every rule here was found with the oracle (`make oracle`, corpus `detect`, and the probes
//! described in `docs/tshark-behaviour.md`); these tests keep them without tshark.

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

/// An Ethernet + IPv4 + TCP segment from 10.0.0.1:`sport` to 10.0.0.2:`dport`.
fn segment(sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend(sport.to_be_bytes());
    tcp.extend(dport.to_be_bytes());
    tcp.extend(seq.to_be_bytes());
    tcp.extend([0, 0, 0, 1, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
    tcp.extend(payload);
    let total = ((20 + tcp.len()) as u16).to_be_bytes();
    let mut p = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    p.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0]);
    p.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    p.extend(tcp);
    p
}

/// `http.request.method`, `http.host` and `dns.id` of each payload sent on one conversation from
/// `sport` to `dport`, one segment per payload, with TCP reassembly as `desegment` says.
fn run(sport: u16, dport: u16, desegment: bool, payloads: &[&[u8]]) -> Vec<Vec<String>> {
    run_as_release(Compat::V46, sport, dport, desegment, payloads)
}

fn run_as_release(
    compat: Compat,
    sport: u16,
    dport: u16,
    desegment: bool,
    payloads: &[&[u8]],
) -> Vec<Vec<String>> {
    let prefs = Prefs {
        desegment,
        ..Prefs::default()
    };
    let mut flows = Flows::new(prefs, Limits::default());
    let mut seq = 1;
    let mut out = Vec::new();
    for (i, payload) in payloads.iter().enumerate() {
        let data = segment(sport, dport, seq, payload);
        seq += payload.len() as u32;
        let fr = Frame {
            number: i as u64 + 1,
            ts_sec: 1000,
            ts_nsec: i as u32 * 1_000_000,
            orig_len: data.len() as u32,
            linktype: 1,
            data: &data,
        };
        let f = flows.dissect(&fr, compat);
        out.push(
            ["http.request.method", "http.host", "dns.id"]
                .iter()
                .map(|n| f.get_all(n).collect::<Vec<_>>().join("|"))
                .collect(),
        );
    }
    out
}

fn column(rows: &[Vec<String>], i: usize) -> Vec<&str> {
    rows.iter()
        .map(|r| r.get(i).map_or("", String::as_str))
        .collect()
}

fn methods(rows: &[Vec<String>]) -> Vec<&str> {
    column(rows, 0)
}

fn hosts(rows: &[Vec<String>]) -> Vec<&str> {
    column(rows, 1)
}

const GET: &[u8] = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n";
const HOST_ONLY: &[u8] = b"Host: b\r\n\r\n";

#[test]
fn the_heuristic_needs_no_method_but_a_terminated_line_ending_in_http_1() {
    // Whether it bound the conversation shows in a later segment that is only headers.
    let bound = |first: &[u8]| hosts(&run(40001, 9100, false, &[first, HOST_ONLY]))[1] == "b";
    assert!(bound(b"GET /p HTTP/1.1\r\n"));
    assert!(bound(b"FETCH /p HTTP/1.1\r\n")); // an unknown method
    assert!(bound(b"get /p HTTP/1.1\r\n")); // any case
    assert!(bound(b"X HTTP/1.0\n"));
    assert!(bound(b"AHTTP/1.9\r\n")); // no space needed
    assert!(bound(b"HTTP/1.\r\n")); // a status line: HTTP/1. at the start
    assert!(bound(b"http/1.1 200 OK\r\n"));
    assert!(bound(b"HTTP/2 x HTTP/1.1\r\n"));
    assert!(!bound(b"HTTP/1.1\r\n")); // a bare version is neither
    // Behind an empty first line the last eight bytes of the segment are looked at, behind one of
    // a single byte the last seven.
    assert!(bound(b"\r\nPOST /b HTTP/1.1"));
    assert!(bound(b"\nabc HTTP/1.1"));
    assert!(bound(b"a\r\nabc HTTP/1."));
    assert!(!bound(b"\r\nPOST /b HTTP/1.1\r\n"));
    assert!(!bound(b"ab\r\nabc HTTP/1.1"));
    assert!(!bound(b"GET /p HTTP/1.1")); // not terminated
    assert!(!bound(b"GET /p HTTP/1.1\r")); // a lone CR may be half of CRLF
    assert!(!bound(b"GET / HTTP/2.0\r\n"));
    assert!(!bound(b"GET / HTTP/1.11\r\n")); // exactly one character after HTTP/1.
    assert!(!bound(b"\r\nGET / HTTP/1.1\r\n")); // the first line is empty
    assert!(!bound(b"ICY 200 OK\r\n"));
}

#[test]
fn a_bound_conversation_dissects_every_later_segment_as_http() {
    for desegment in [false, true] {
        let rows = run(40001, 9100, desegment, &[b"junk", GET, HOST_ONLY]);
        assert_eq!(methods(&rows), ["", "GET", ""], "{desegment}");
        assert_eq!(hosts(&rows), ["", "a", "b"], "{desegment}");
        // Without the first match nothing binds.
        let rows = run(40001, 9100, desegment, &[b"junk", HOST_ONLY]);
        assert_eq!(hosts(&rows), ["", ""], "{desegment}");
    }
}

#[test]
fn the_lower_port_picks_the_dissector_first() {
    // 6034 is X11's, 8080 is HTTP's: the lower wins in both roles.
    assert_eq!(methods(&run(6034, 8080, false, &[GET])), [""]);
    assert_eq!(methods(&run(8080, 6034, false, &[GET])), [""]);
    assert_eq!(methods(&run(6034, 9100, false, &[GET])), [""]); // no heuristic on an owned port
    assert_eq!(methods(&run(3000, 8080, false, &[GET])), ["GET"]);
    assert_eq!(methods(&run(80, 6034, false, &[GET])), ["GET"]); // HTTP is the lower
    assert_eq!(methods(&run(6034, 80, false, &[GET])), ["GET"]);
    assert_eq!(methods(&run(22, 80, false, &[GET])), [""]); // SSH is the lower
}

fn run_as(compat: Compat, sport: u16, dport: u16) -> String {
    let data = segment(sport, dport, 1, GET);
    let fr = Frame {
        number: 1,
        ts_sec: 1000,
        ts_nsec: 0,
        orig_len: data.len() as u32,
        linktype: 1,
        data: &data,
    };
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let f = flows.dissect(&fr, compat);
    f.get("http.request.method").unwrap_or("").to_string()
}

#[test]
fn some_ports_belong_to_other_dissectors_only_in_some_releases() {
    // Modbus (502) is a TCP port of 4.6 only; 4420 (NVMe) is not one in 4.6; 1755 only as source.
    assert_eq!(run_as(Compat::V42, 40001, 502), "GET");
    assert_eq!(run_as(Compat::V44, 40001, 502), "GET");
    assert_eq!(run_as(Compat::V46, 40001, 502), "");
    assert_eq!(run_as(Compat::V42, 40001, 4420), "");
    assert_eq!(run_as(Compat::V46, 40001, 4420), "GET");
    assert_eq!(run_as(Compat::V42, 40001, 3300), "GET");
    assert_eq!(run_as(Compat::V44, 40001, 3300), "");
    assert_eq!(run_as(Compat::V46, 40001, 1755), "GET");
    assert_eq!(run_as(Compat::V46, 1755, 40001), "");
}

#[test]
fn unprintable_data_is_not_waited_for_when_reassembling() {
    // A bound conversation, then a segment that starts with a byte that is not printable ASCII and
    // has no line end: not held back for the next segment (printable text is).
    let tail: &[u8] = b"x HTTP/1.1\r\nHost: c\r\n\r\n";
    let rows = run(40001, 9100, true, &[GET, b"\x00\x01\x02", b"GET /p", tail]);
    assert_eq!(hosts(&rows), ["a", "", "", "c"]);
    assert_eq!(methods(&rows), ["GET", "", "", "GET"]);
    let rows = run(40001, 9100, true, &[GET, b"GET /p", tail]);
    assert_eq!(methods(&rows), ["GET", "", "GET"]); // joined: shown where the message ends
}

const H2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[test]
fn the_http2_preface_and_a_101_upgrade_end_http_in_the_conversation() {
    for desegment in [false, true] {
        // The preface on a port HTTP owns, then a request: HTTP/2 now.
        let rows = run(40001, 8080, desegment, &[H2, GET]);
        assert_eq!(methods(&rows), ["", ""], "{desegment}");
        // After a request, in the same segment.
        let both = [GET, H2].concat();
        let rows = run(40001, 9100, desegment, &[&both, GET]);
        assert_eq!(methods(&rows), ["GET", ""], "{desegment}");
        // 4.2 wants all 24 bytes of the preface; 4.4 and later its first line, and take the whole
        // preface on a free port too, where 4.2 does not.
        let short = &H2[..23];
        let rows = run_as_release(Compat::V42, 40001, 8080, desegment, &[short, GET]);
        assert_eq!(methods(&rows), ["", "GET"], "{desegment}");
        let rows = run_as_release(Compat::V46, 40001, 8080, desegment, &[short, GET]);
        assert_eq!(methods(&rows), ["", ""], "{desegment}");
        let rows = run_as_release(Compat::V42, 40001, 9100, desegment, &[H2, GET]);
        assert_eq!(methods(&rows), ["", "GET"], "{desegment}");
        let rows = run_as_release(Compat::V44, 40001, 9100, desegment, &[H2, GET]);
        assert_eq!(methods(&rows), ["", ""], "{desegment}");
        let rows = run_as_release(Compat::V46, 40001, 9100, desegment, &[&H2[..23], GET]);
        assert_eq!(methods(&rows), ["", "GET"], "{desegment}");
        // 101 with an Upgrade header, whatever its value (h2c, websocket, anything).
        for value in ["h2c", "H2C", "websocket", "foo", "h2c, foo"] {
            let r101 = format!("HTTP/1.1 101 Switching\r\nUpgrade: {value}\r\n\r\n");
            let rows = run(40001, 9100, desegment, &[r101.as_bytes(), GET]);
            assert_eq!(methods(&rows), ["", ""], "{value} {desegment}");
        }
        // 101 without it, 200 with it, a name with a space before the colon: still HTTP.
        for text in [
            "HTTP/1.1 101 Switching\r\n\r\n",
            "HTTP/1.1 200 OK\r\nUpgrade: h2c\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 101 Switching\r\nUpgrade : h2c\r\n\r\n",
        ] {
            let rows = run(40001, 9100, desegment, &[text.as_bytes(), GET]);
            assert_eq!(methods(&rows), ["", "GET"], "{text:?} {desegment}");
        }
    }
}

#[test]
fn dns_over_tcp_and_http_do_not_share_a_segment() {
    // Port 53 is DNS's: HTTP on it is read as a length-prefixed message, never as HTTP.
    let rows = run(40001, 53, false, &[GET]);
    assert_eq!(methods(&rows), [""]);
    assert_eq!(column(&rows, 2), ["0x5420"]);
    // And 53 below 8080: DNS wins over HTTP's port.
    let rows = run(53, 8080, false, &[GET]);
    assert_eq!(methods(&rows), [""]);
}

#[test]
fn hart_ip_on_port_5094_takes_binary_segments_and_what_its_length_covers() {
    let bin3: &[u8] = &[0, 1, 2];
    let mut header = vec![0, 1, 0, 0, 0, 0, 0, 20]; // a 20-byte message
    header.extend([0; 4]);
    // The case of #98: after a request, three bytes, then only headers (HTTP port 8080).
    let rows = run(5094, 8080, true, &[GET, bin3, HOST_ONLY]);
    assert_eq!(hosts(&rows), ["a", "", ""]);
    // Without reassembly three bytes are not a message (a header needs 8), so HTTP goes on.
    let rows = run(5094, 8080, false, &[GET, bin3, HOST_ONLY]);
    assert_eq!(hosts(&rows)[2], "b");
    // The message takes the segments up to its length (12 + 8 bytes), then HTTP is back.
    for desegment in [false, true] {
        let rows = run(
            5094,
            8080,
            desegment,
            &[GET, &header, &[b'x'; 8], HOST_ONLY],
        );
        assert_eq!(hosts(&rows), ["a", "", "", "b"], "{desegment}");
        let rows = run(5094, 8080, desegment, &[GET, &header, HOST_ONLY, HOST_ONLY]);
        assert_eq!(hosts(&rows), ["a", "", "", "b"], "{desegment}");
    }
    // A lower port that is HTTP's is tried first, and HART-IP never sees the segment.
    let rows = run(5094, 80, true, &[GET, bin3, HOST_ONLY]);
    assert_eq!(hosts(&rows)[2], "b");
}

#[test]
fn port_9955_takes_a_segment_with_an_even_first_byte_and_a_second_byte_of_17_or_more() {
    let post: &[u8] = b"POST /a HTTP/1.1\r\nHost: a\r\n\r\n";
    for desegment in [false, true] {
        // Taken: an even, nonzero first byte, the second byte (without its top bit) at least 17.
        for (a, b) in [(40001, 9955), (9955, 40001)] {
            let rows = run(a, b, desegment, &[post]);
            assert_eq!(methods(&rows), [""], "{a} {b} {desegment}");
        }
        // Not taken: an odd first byte (GET, OPTIONS, M-SEARCH), or HTTP's own port next to it.
        for first in [
            GET,
            b"OPTIONS /a HTTP/1.1\r\nHost: a\r\n\r\n",
            b"M-SEARCH * HTTP/1.1\r\n\r\n",
        ] {
            let rows = run(40001, 9955, desegment, &[first]);
            assert_eq!(methods(&rows).len(), 1);
            assert_ne!(methods(&rows), [""], "{desegment}");
        }
        let rows = run(8080, 9955, desegment, &[post]);
        assert_eq!(methods(&rows), ["POST"], "{desegment}");
    }
}

#[test]
fn port_9955_keeps_taking_what_follows_in_that_direction_with_reassembly_on() {
    let post: &[u8] = b"POST /a HTTP/1.1\r\nHost: a\r\n\r\n";
    // Off: each segment on its own, so the GET after the POST is still HTTP.
    let rows = run(40001, 9955, false, &[post, GET]);
    assert_eq!(methods(&rows), ["", "GET"]);
    // On: the direction stays taken (a request is a long header for it).
    let rows = run(40001, 9955, true, &[post, GET, GET]);
    assert_eq!(methods(&rows), ["", "", ""]);
    // A conversation HTTP bound first is not taken.
    let rows = run(40001, 9955, true, &[GET, post]);
    assert_eq!(methods(&rows), ["GET", "POST"]);
}

/// Port 4556 is TCPCL's: no TLS is read there (#870).
#[test]
fn tls_records_on_the_port_of_tcpcl_are_not_tls() {
    for (compat, port, found) in [
        (Compat::V42, 4556, ""),
        (Compat::V46, 4556, ""),
        (Compat::V42, 4557, "23"),
    ] {
        let data = segment(40001, port, 1, b"\x17\x03\x03\x00\x04abcd");
        let fr = Frame {
            number: 1,
            ts_sec: 1000,
            ts_nsec: 0,
            orig_len: data.len() as u32,
            linktype: 1,
            data: &data,
        };
        let f = Flows::new(Prefs::default(), Limits::default()).dissect(&fr, compat);
        let types: Vec<_> = f.get_all("tls.record.content_type").collect();
        assert_eq!(types.join("|"), found, "{compat:?} {port}");
    }
}
