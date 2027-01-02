//! The parts of a request URI (`http.request.uri.path` and the like), through the command line:
//! what `-T fields` cannot tell from an empty value (presence in `-Y`), a plan that asks for one
//! part only, a NUL in the URI, the separator `!`, and the 4.0 rules (#1241). Every expectation
//! was observed on tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;
use common::{run, run_as};

/// A classic pcap with one frame per payload: Ethernet, IPv4, TCP, the payload.
fn pcap(payloads: &[&[u8]]) -> Vec<u8> {
    let mut p = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    p.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for (i, payload) in payloads.iter().enumerate() {
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
        let total = u16::try_from(40 + payload.len()).unwrap().to_be_bytes();
        frame.extend([
            0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        let sport = u16::try_from(1000 + i).unwrap().to_be_bytes();
        frame.extend([
            sport[0], sport[1], 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0x20, 0,
        ]);
        frame.extend([0, 0, 0, 0]);
        frame.extend(*payload);
        p.extend([u8::try_from(i + 1).unwrap(), 0, 0, 0, 0, 0, 0, 0]);
        let len = u32::try_from(frame.len()).unwrap().to_le_bytes();
        p.extend(len);
        p.extend(len);
        p.extend(&frame);
    }
    p
}

fn request(uri: &[u8], more: &[u8]) -> Vec<u8> {
    [b"GET ", uri, b" HTTP/1.1\r\nHost: h\r\n", more, b"\r\n"].concat()
}

fn fields(compat: &str, input: &[u8], args: &[&str]) -> String {
    let mut all = vec![
        "-r",
        "-",
        "-T",
        "fields",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=|",
    ];
    all.extend(args);
    let (code, out, err) = run_as(compat, &all, input);
    assert_eq!(code, Some(0), "{err}");
    out
}

fn selected(compat: &str, input: &[u8], filter: &str) -> String {
    let (code, out, err) = run_as(
        compat,
        &[
            "-r",
            "-",
            "-Y",
            filter,
            "-T",
            "fields",
            "-e",
            "frame.number",
        ],
        input,
    );
    assert_eq!(code, Some(0), "{err}");
    out.replace('\n', " ")
}

#[test]
fn an_empty_uri_has_a_path_when_a_separator_follows_anywhere() {
    let requests = [
        request(b"", b""),
        request(b"", b"Accept: */*\r\n"),
        request(b"", b"X: a!b\r\n"),
        request(b"", b"X: a=b\r\n"),
        request(b"/", b"Accept: */*\r\n"),
    ];
    let refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let input = pcap(&refs);
    // tshark: the path of frames 2 and 3 is there, and empty; `-e` shows nothing either way.
    assert_eq!(selected("4.2", &input, "http.request.uri.path"), "2 3 ");
    assert_eq!(selected("4.6.10", &input, "http.request.uri.path"), "2 3 ");
    // 4.0 has none of this.
    assert_eq!(selected("4.0", &input, "http.request.uri.path"), "");
}

#[test]
fn one_part_asked_for_alone_is_shown() {
    let requests = [request(b"/a;b?c=1&d", b"")];
    let refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let input = pcap(&refs);
    for (field, want) in [
        ("http.request.uri.path", "/a;b\n"),
        ("http.request.uri.path.segment", "/a|b\n"),
        ("http.request.uri.query", "c=1&d\n"),
        ("http.request.uri.query.parameter", "c=1|d\n"),
    ] {
        assert_eq!(fields("4.2", &input, &["-e", field]), want, "{field}");
    }
    let (code, out, err) = run(
        &["-r", "-", "-Y", "http.request.uri.query.parameter == \"d\""],
        &input,
    );
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("GET"), "{out}");
}

#[test]
fn the_uri_is_cut_before_a_nul_ends_a_part() {
    let requests = [
        request(b"/a\0b?c\0d", b""),
        request(b"?\0", b""),
        request(b"/a?b\0&c", b""),
    ];
    let refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let input = pcap(&refs);
    let columns = [
        "-e",
        "http.request.uri.path",
        "-e",
        "http.request.uri.query",
        "-e",
        "http.request.uri.query.parameter",
    ];
    assert_eq!(
        fields("4.2", &input, &columns),
        "/a\tc\tc\n\t\t\n/a\tb\tb|c\n"
    );
    // the second frame has an empty parameter: the filter sees it
    assert_eq!(
        selected("4.2", &input, "http.request.uri.query.parameter"),
        "1 2 3 "
    );
}

#[test]
fn an_exclamation_mark_separates_and_4_0_cuts_at_ampersands_only() {
    let requests = [request(b"/a!b?p!q&r", b""), request(b"/a?&&x&", b"")];
    let refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let input = pcap(&refs);
    let columns = [
        "-e",
        "http.request.uri.path.segment",
        "-e",
        "http.request.uri.query.parameter",
    ];
    assert_eq!(fields("4.2", &input, &columns), "/a|b\tp|q|r\n\t&|x\n");
    assert_eq!(
        fields("4.0", &input, &["-e", "http.request.uri.query.parameter"]),
        "p!q|r\nx\n"
    );
}

/// The newer header fields (`http.connection` and the like), each asked for alone: what a run
/// keeps decides which header lines are read, so a wrong bit would lose one field and keep another.
const HEADER_FIELDS: [(&str, &str); 18] = [
    ("http.accept", "Accept"),
    ("http.accept_encoding", "Accept-Encoding"),
    ("http.accept_language", "Accept-Language"),
    ("http.cache_control", "Cache-Control"),
    ("http.connection", "Connection"),
    ("http.content_range", "Content-Range"),
    ("http.last_modified", "Last-Modified"),
    ("http.proxy_authenticate", "Proxy-Authenticate"),
    ("http.proxy_authorization", "Proxy-Authorization"),
    ("http.range", "Range"),
    ("http.sec_websocket_accept", "Sec-WebSocket-Accept"),
    ("http.sec_websocket_extensions", "Sec-WebSocket-Extensions"),
    ("http.sec_websocket_key", "Sec-WebSocket-Key"),
    ("http.sec_websocket_protocol", "Sec-WebSocket-Protocol"),
    ("http.sec_websocket_version", "Sec-WebSocket-Version"),
    ("http.transfer_encoding", "Transfer-Encoding"),
    ("http.upgrade", "Upgrade"),
    ("http.www_authenticate", "WWW-Authenticate"),
];

#[test]
fn each_new_header_field_asked_for_alone_is_shown() {
    let mut more = Vec::new();
    for (i, (_, header)) in HEADER_FIELDS.iter().enumerate() {
        more.extend(format!("{header}: value{i}\r\n").bytes());
    }
    // (an older header in front, one behind: the new ones are found in between)
    let body = [b"User-Agent: ua\r\n".as_slice(), &more, b"Cookie: c\r\n"].concat();
    let input = pcap(&[&request(b"/x", &body)]);
    for (i, (field, _)) in HEADER_FIELDS.iter().enumerate() {
        let shown = fields("4.2", &input, &["-e", field]);
        assert_eq!(shown, format!("value{i}\n"), "{field}");
        assert_eq!(selected("4.2", &input, field), "1 ", "{field}");
        let (code, out, err) = run(
            &[
                "-r",
                "-",
                "-Y",
                &format!("{field} == \"value{i}\""),
                "-T",
                "fields",
                "-e",
                "frame.number",
            ],
            &input,
        );
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, "1\n", "{field}");
        // and nothing else is shown by the run: the other fields are not kept
        let other = HEADER_FIELDS[(i + 1) % HEADER_FIELDS.len()].0;
        let both = fields("4.2", &input, &["-e", field, "-e", other]);
        assert_eq!(
            both,
            format!("value{i}\tvalue{}\n", (i + 1) % HEADER_FIELDS.len())
        );
    }
}

#[test]
fn a_nul_in_the_uri_under_4_0_gives_no_parts() {
    // (observed on tshark 4.0.17: the URI ends at the NUL before it is split, and nothing follows)
    let input = pcap(&[&request(b"/a\0b?c\0d", b"")]);
    let columns = [
        "-e",
        "http.request.uri.path",
        "-e",
        "http.request.uri.query",
        "-e",
        "http.request.uri.query.parameter",
    ];
    assert_eq!(fields("4.0", &input, &columns), "\t\t\n");
}
