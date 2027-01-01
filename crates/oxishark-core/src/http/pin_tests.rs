//! Pins what the HTTP dissector emits and decides (messages, headers, bodies, chunks, the extent of
//! a message, the owner of a TCP segment) so that the code can move between modules without
//! changing a field. Hand-built payloads are dissected cut at every length, in every mode, on
//! three compat levels; the small helpers are swept over every short string of a small alphabet;
//! the port tables over every port. The output is compared with `pin_golden.txt`, which was
//! recorded from the code before it moved.
//!
//! To record it again (only when the output is meant to change, never in a move): write `got` of
//! `http_output_is_unchanged` to the file for one run, run it twice to see that the bytes are
//! the same, and take the write out. `touch` this file before the next run, as `include_str!`
//! may not see a file that was written in the same second.

use super::{
    Awaited, Compat, Fields, Preface, Reply, WalkFrom, ascii, by_heuristic, chunk_checkpoint,
    chunk_data_end, chunked_end, claimed, dechunk, dissect, ends_in_first_line, extent,
    first_chunk_is_empty, gif_throws, hart_reached, heuristic, line, media_name, method, no_body,
    owns, png_throws, segment_owner, size_line, starts_no_body, status_line, tcp_owner,
    trim_ows_start,
};
use std::fmt::Write as _;

const GOLDEN: &str = include_str!("pin_golden.txt");
pub(super) const COMPATS: [Compat; 5] = [
    Compat::V40,
    Compat::V42,
    Compat::V44,
    Compat::V46,
    Compat::V46Early,
];
pub(super) const SEED: u64 = 0xcbf2_9ce4_8422_2325;

pub(super) fn fnv(hash: &mut u64, text: &str) {
    for byte in text.bytes().chain([0xff]) {
        *hash = (*hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
}

pub(super) fn hashed(text: &str) -> u64 {
    let mut hash = SEED;
    fnv(&mut hash, text);
    hash
}

/// A deterministic stream of numbers.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

fn render(f: &Fields) -> String {
    let mut out = f.chain().join(",");
    let _ = write!(out, ";state={:?};msgs={:?}", f.7, f.5.http);
    for (name, value) in &f.0 {
        let _ = write!(out, ";{name}={value}");
    }
    out
}

fn dissected(d: &[u8], single: bool, cut: bool, compat: Compat) -> String {
    let mut f = Fields::scratch(compat);
    dissect(d, single, cut, &mut f);
    render(&f)
}

fn extended(d: &[u8], reply: Reply, compat: Compat) -> String {
    let mut f = Fields::scratch(compat);
    let got = extent(d, reply, &mut f);
    format!("{got:?};{}", render(&f))
}

pub(super) fn gif() -> Vec<u8> {
    let mut gif = b"GIF89a\x01\0\x01\0\x81\0\0".to_vec();
    gif.extend_from_slice(&[0, 0x11, 0x22].repeat(4));
    gif.extend_from_slice(b"\x21\xf9\x04\0\0\0\0\0");
    gif.extend_from_slice(b"\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b");
    gif
}

pub(super) fn png() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], data: &[u8]| {
        png.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
        png.extend_from_slice(kind);
        png.extend_from_slice(data);
        png.extend_from_slice(&[1, 2, 3, 4]);
    };
    chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
    chunk(b"tIME", &[7, 230, 1, 1, 0, 0, 0]);
    chunk(b"IDAT", &[8, 29, 1, 0, 0]);
    chunk(b"IEND", &[]);
    png
}

/// The hand-built payloads: each name, and the bytes.
pub(super) fn payloads() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let add = |out: &mut Vec<(String, Vec<u8>)>, name: &str, data: &[u8]| {
        out.push((name.to_string(), data.to_vec()));
    };
    for method in [
        "GET",
        "POST",
        "HEAD",
        "PUT",
        "DELETE",
        "OPTIONS",
        "CONNECT",
        "TRACE",
        "PATCH",
        "NOTIFY",
        "SUBSCRIBE",
        "UNSUBSCRIBE",
        "M-SEARCH",
        "PROPFIND",
        "REPORT",
        "get",
        "BREW",
        "X",
        "",
    ] {
        add(
            &mut out,
            &format!("req_{method}"),
            format!("{method} /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes(),
        );
    }
    for (name, head) in [
        ("uri_empty", "GET  HTTP/1.1\r\n\r\n"),
        ("uri_star", "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n"),
        (
            "uri_abs",
            "GET http://a.b/c?d=e HTTP/1.1\r\nHost: x\r\n\r\n",
        ),
        (
            "uri_authority",
            "CONNECT a.b:443 HTTP/1.1\r\nHost: a.b:443\r\n\r\n",
        ),
        ("uri_tab", "GET /a\tb HTTP/1.1\r\n\r\n"),
        (
            "uri_long",
            &format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(300)),
        ),
        ("v10", "GET / HTTP/1.0\r\n\r\n"),
        ("v11_lf", "GET / HTTP/1.1\n\n"),
        ("v_none", "GET /\r\n\r\n"),
        ("v_2", "GET / HTTP/2.0\r\n\r\n"),
        ("v_junk", "GET / HTTP/x\r\n\r\n"),
        ("lowercase_http", "GET / http/1.1\r\n\r\n"),
        ("no_blank", "GET / HTTP/1.1\r\nHost: a\r\n"),
        ("no_crlf", "GET / HTTP/1.1"),
        ("cr_only", "GET / HTTP/1.1\r"),
        ("leading_blank", "\r\nGET / HTTP/1.1\r\n\r\n"),
        ("leading_blanks", "\r\n\r\n\r\nGET / HTTP/1.1\r\n\r\n"),
        ("leading_lf", "\nGET / HTTP/1.1\r\n\r\n"),
        ("host_port", "GET /p HTTP/1.1\r\nHost: a.b:8080\r\n\r\n"),
        (
            "host_twice",
            "GET /p HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        ),
        ("host_empty", "GET /p HTTP/1.1\r\nHost:\r\n\r\n"),
        ("host_space", "GET /p HTTP/1.1\r\nHost : a\r\n\r\n"),
        ("fold", "GET / HTTP/1.1\r\nX-A: b\r\n c\r\n\td\r\n\r\n"),
        ("fold_first", "GET / HTTP/1.1\r\n x\r\nHost: a\r\n\r\n"),
        ("nocolon", "GET / HTTP/1.1\r\nHost a\r\nX: y\r\n\r\n"),
        ("colon_first", "GET / HTTP/1.1\r\n: a\r\n\r\n"),
        ("ctrl", "GET / HTTP/1.1\r\nX: a\x01b\x7f\r\n\r\n"),
        ("high", "GET / HTTP/1.1\r\nX: \u{e9}\u{4e2d}\r\n\r\n"),
        ("nul", "GET / HTTP/1.1\r\nX: a\0b\r\n\r\n"),
        (
            "cookie",
            "GET / HTTP/1.1\r\nCookie: a=b; c=d\r\nSet-Cookie: e=f\r\n\r\n",
        ),
        (
            "auth",
            "GET / HTTP/1.1\r\nAuthorization: Basic dTpw\r\nProxy-Authorization: Bearer x\r\n\r\n",
        ),
        (
            "auth_digest",
            "GET / HTTP/1.1\r\nAuthorization: Digest username=\"u\"\r\n\r\n",
        ),
        (
            "auth_www",
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\n\r\n",
        ),
        (
            "user_agent",
            "GET / HTTP/1.1\r\nUser-Agent: curl/8\r\nAccept: */*\r\nReferer: http://x\r\n\r\n",
        ),
        (
            "connection",
            "GET / HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n",
        ),
        ("cl_0", "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n"),
        (
            "cl_5_short",
            "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab",
        ),
        ("cl_5", "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde"),
        (
            "cl_5_more",
            "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcdeGET / HTTP/1.1\r\n\r\n",
        ),
        (
            "cl_space",
            "POST / HTTP/1.1\r\nContent-Length:  7 \r\n\r\nabcdefg",
        ),
        (
            "cl_plus",
            "POST / HTTP/1.1\r\nContent-Length: +3\r\n\r\nabc",
        ),
        ("cl_neg", "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\nabc"),
        (
            "cl_hex",
            "POST / HTTP/1.1\r\nContent-Length: 0x10\r\n\r\nabc",
        ),
        (
            "cl_junk",
            "POST / HTTP/1.1\r\nContent-Length: 5x\r\n\r\nabcde",
        ),
        (
            "cl_empty",
            "POST / HTTP/1.1\r\nContent-Length:\r\n\r\nabcde",
        ),
        (
            "cl_huge",
            "POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\nabc",
        ),
        (
            "cl_2_64",
            "POST / HTTP/1.1\r\nContent-Length: 18446744073709551616\r\n\r\nabc",
        ),
        (
            "cl_max",
            "POST / HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\nabc",
        ),
        (
            "cl_twice",
            "POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabcd",
        ),
        (
            "cl_and_chunked",
            "POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "te_chunked",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "te_chunked_caps",
            "POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "te_gzip_chunked",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "te_chunked_gzip",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "te_identity",
            "POST / HTTP/1.1\r\nTransfer-Encoding: identity\r\n\r\nabc",
        ),
        (
            "te_twice",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "chunk_ext",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n0;z\r\n\r\n",
        ),
        (
            "chunk_trailer",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: v\r\nY: w\r\n\r\n",
        ),
        (
            "chunk_upper",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n",
        ),
        (
            "chunk_bad_size",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "chunk_neg",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "chunk_plus",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\na\r\n0\r\n\r\n",
        ),
        (
            "chunk_plus_cut",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\na",
        ),
        (
            "chunk_no_crlf",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
        ),
        (
            "chunk_short",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nabc",
        ),
        (
            "chunk_h2",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n18\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\r\n0\r\n\r\n",
        ),
        (
            "ce_gzip",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc",
        ),
        (
            "ce_deflate",
            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: 3\r\n\r\nabc",
        ),
        (
            "ce_identity",
            "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 3\r\n\r\nabc",
        ),
        (
            "ct_text",
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 3\r\n\r\nabc",
        ),
        (
            "ct_xml_1",
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_xml_3",
            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: 3\r\n\r\n<a>",
        ),
        (
            "ct_svg_1",
            "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_json",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        ),
        (
            "ct_multipart",
            "HTTP/1.1 200 OK\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: 3\r\n\r\nabc",
        ),
        (
            "ct_caps",
            "HTTP/1.1 200 OK\r\nContent-Type: TEXT/XML\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_cbor",
            "HTTP/1.1 200 OK\r\nContent-Type: application/senml+cbor\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_proto",
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_bhttp",
            "HTTP/1.1 200 OK\r\nContent-Type: message/bhttp\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_empty",
            "HTTP/1.1 200 OK\r\nContent-Type:\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_twice",
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Type: a/b\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "upgrade_h2c",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n\0\0\0\x04\x01",
        ),
        (
            "upgrade_ws",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x01\x02ab",
        ),
        (
            "upgrade_none",
            "HTTP/1.1 101 Switching Protocols\r\n\r\nabc",
        ),
        (
            "upgrade_empty",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade:\r\n\r\nabc",
        ),
        ("h2_magic", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        ("h2_half", "PRI * HTTP/2.0\r\n\r\nSM"),
        (
            "h2_behind",
            "GET / HTTP/1.1\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ),
        (
            "h2_body",
            "POST / HTTP/1.1\r\nContent-Length: 24\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ),
        (
            "h2_body_json",
            "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ),
        (
            "status_200",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        ),
        ("status_204", "HTTP/1.1 204 No Content\r\n\r\n"),
        (
            "status_304",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n",
        ),
        (
            "status_100",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
        ("status_101_bare", "HTTP/1.1 101\r\n\r\n"),
        (
            "status_404",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        ),
        ("status_999", "HTTP/1.1 999 Odd\r\n\r\n"),
        ("status_1000", "HTTP/1.1 1000 Odd\r\n\r\n"),
        ("status_nocode", "HTTP/1.1 OK\r\n\r\n"),
        ("status_nonum", "HTTP/1.1 2x0 OK\r\n\r\n"),
        (
            "status_noreason",
            "HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n",
        ),
        ("status_nospace", "HTTP/1.1\r\n\r\n"),
        ("status_10", "HTTP/1.0 200 OK\r\n\r\nbody to the end"),
        ("status_v2", "HTTP/2 200 OK\r\n\r\n"),
        ("status_v1x", "HTTP/1.7 200 OK\r\n\r\n"),
        (
            "status_nobody_len",
            "HTTP/1.1 200 OK\r\n\r\nno length at all",
        ),
        (
            "status_301",
            "HTTP/1.1 301 Moved\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "status_server",
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: Mon\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "two_req",
            "GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n",
        ),
        (
            "two_resp",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 404 NF\r\nContent-Length: 1\r\n\r\nb",
        ),
        (
            "req_resp",
            "GET / HTTP/1.1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "three",
            "GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\nGET /3 HTTP/1.1\r\n\r\n",
        ),
        (
            "msg_in_headers",
            "GET /1 HTTP/1.1\r\nHost: a\r\nGET /2 HTTP/1.1\r\nHost: b\r\n\r\n",
        ),
        (
            "status_in_headers",
            "GET /1 HTTP/1.1\r\nHost: a\r\nHTTP/1.1 200 OK\r\n\r\n",
        ),
        (
            "cl_then_msg_in_headers",
            "POST /1 HTTP/1.1\r\nContent-Length: 3\r\nGET /2 HTTP/1.1\r\n\r\nabc",
        ),
        (
            "junk_after",
            "GET / HTTP/1.1\r\n\r\n\x16\x03\x01\0\x05hello",
        ),
        ("junk_blank_after", "GET / HTTP/1.1\r\n\r\n\r\n\x16\x03"),
        ("junk_1byte_after", "GET / HTTP/1.1\r\n\r\n\r\nx"),
        ("just_data", "hello world, this is not http"),
        ("just_blank", "\r\n"),
        ("blank_byte", "\r\nx"),
        ("empty", ""),
        (
            "soap",
            "POST /s HTTP/1.1\r\nContent-Type: text/xml\r\nContent-Length: 5\r\nSOAPAction: x\r\n\r\n<a/>\n",
        ),
        (
            "ssdp_notify",
            "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n\r\n",
        ),
        (
            "ssdp_msearch",
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
        ),
        (
            "ssdp_resp",
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: upnp:rootdevice\r\n\r\n",
        ),
    ] {
        add(&mut out, name, head.as_bytes());
    }
    for (name, data) in [
        (
            "ct_xml_0",
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "ct_xml_2",
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 2\r\n\r\n<a",
        ),
        (
            "chunks_two",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        ),
        (
            "chunks_three_ext",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;a=b\r\nx\r\n1\r\ny\r\n1\r\nz\r\n0\r\nT: 1\r\n\r\n",
        ),
        (
            "chunks_two_h2",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nPRI * HTT\r\nF\r\nP/2.0\r\n\r\nSM\r\n\r\n\r\n0\r\n\r\n",
        ),
        (
            "chunks_head_reply",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
    ] {
        add(&mut out, name, data.as_bytes());
    }
    for len in [30, 31, 32, 33, 34] {
        let name = "M".repeat(len);
        out.push((
            format!("method_len_{len}"),
            format!("{name} / HTTP/1.1\r\n\r\n").into_bytes(),
        ));
    }
    for code in [199, 200, 204, 299, 300, 0, 1, 99, 1000] {
        out.push((
            format!("connect_reply_{code}"),
            format!("HTTP/1.1 {code} X\r\nContent-Length: 2\r\n\r\nab").into_bytes(),
        ));
    }
    for (name, data) in [
        ("m_get", "M-GET / HTTP/1.1\r\n\r\n"),
        ("m_m_search", "M-M-SEARCH * HTTP/1.1\r\n\r\n"),
        ("icy", "ICY 200 OK\r\nicy-name: x\r\n\r\n"),
        ("icy_only", "ICY"),
        (
            "icy_among_headers",
            "GET / HTTP/1.1\r\nHost: a\r\nICY 200 OK\r\n\r\n",
        ),
        (
            "icy_after_headers_cl",
            "POST / HTTP/1.1\r\nContent-Length: 2\r\nICY 200 OK\r\n\r\nab",
        ),
        (
            "ct_tab_term",
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\t;x\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_cwt",
            "HTTP/1.1 200 OK\r\nContent-Type: application/cwt\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_multipart_bare",
            "HTTP/1.1 200 OK\r\nContent-Type: multipart\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_multipart_slash",
            "HTTP/1.1 200 OK\r\nContent-Type: multipart/\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "ct_multipart_caps",
            "HTTP/1.1 200 OK\r\nContent-Type: MultiPart/x\r\nContent-Length: 1\r\n\r\n<",
        ),
        (
            "value_tab",
            "GET / HTTP/1.1\r\nX:\tv\r\nContent-Length:\t3\r\n\r\nabc",
        ),
        (
            "value_tab_te",
            "POST / HTTP/1.1\r\nTransfer-Encoding:\tchunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "te_chunked_then_te",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n",
        ),
        (
            "te_chunked_then_gzip",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n",
        ),
        (
            "te_chunkex",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunkex\r\n\r\n0\r\n\r\n",
        ),
        (
            "te_chunke",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunke\r\n\r\n0\r\n\r\n",
        ),
        (
            "te_xchunked",
            "POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "te_chunked_semi",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked;q=1\r\n\r\n0\r\n\r\n",
        ),
        (
            "chunk_size_2_31",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n80000000\r\nabc",
        ),
        (
            "chunk_size_2_31_1",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n80000001\r\nabc",
        ),
        (
            "chunk_size_2_31_m1",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n7fffffff\r\nabc",
        ),
        (
            "chunk_size_0X",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0X3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "chunk_size_0x",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0x3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "chunk_size_0x_bare",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0x\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "chunk_size_max",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\nabc",
        ),
        (
            "chunk_size_2_63",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n8000000000000000\r\nabc",
        ),
        (
            "chunk_size_2_64",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\nabc",
        ),
        (
            "chunk_size_minmax",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-8000000000000000\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "chunk_size_minover",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-10000000000000000\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "chunk_size_wrap",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n100000002\r\nab\r\n0\r\n\r\n",
        ),
        (
            "chunk_size_ws",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n \t3 \r\nabc\r\n0\r\n\r\n",
        ),
    ] {
        add(&mut out, name, data.as_bytes());
    }
    for value in [
        "0",
        "-0",
        "-1",
        "+5",
        "1073741823",
        "1073741824",
        "1073741825",
        "2147483647",
        "2147483648",
        "2147483649",
        "-2147483647",
        "-2147483648",
        "-2147483649",
        "4294967295",
        "4294967296",
        "-4294967296",
        "  9  ",
        "9 9",
        "",
        "-",
        "+",
        "0x1",
    ] {
        out.push((
            format!("cl_value_{value}"),
            format!("POST / HTTP/1.1\r\nContent-Length: {value}\r\n\r\nabcdef").into_bytes(),
        ));
    }
    let (gif, png) = (gif(), png());
    let mut gif87 = gif.clone();
    gif87[4] = b'7';
    let mut msg =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", gif87.len()).into_bytes();
    msg.extend_from_slice(&gif87);
    out.push(("pic_gif87".to_string(), msg));
    for (kind, ctype, body) in [
        ("gif", "image/gif", gif.clone()),
        ("png", "image/png", png.clone()),
        ("png_none", "", png.clone()),
        ("gif_none", "", gif),
    ] {
        let mut msg = format!(
            "HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\n\r\n",
            if ctype.is_empty() {
                String::new()
            } else {
                format!("Content-Type: {ctype}\r\n")
            },
            body.len()
        )
        .into_bytes();
        msg.extend_from_slice(&body);
        msg.extend_from_slice(b"GET /next HTTP/1.1\r\n\r\n");
        out.push((format!("pic_{kind}"), msg));
    }
    let mut chunked =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: image/png\r\n\r\n"
            .to_vec();
    chunked.extend_from_slice(format!("{:x}\r\n", png.len()).as_bytes());
    chunked.extend_from_slice(&png);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    out.push(("pic_png_chunked".to_string(), chunked));
    out
}

fn report() -> String {
    let mut out = String::new();
    for (name, data) in payloads() {
        for compat in COMPATS {
            let mut plain = SEED;
            let mut cut = SEED;
            let mut ext = SEED;
            for n in 0..=data.len() {
                let part = &data[..n];
                for single in [false, true] {
                    fnv(&mut plain, &dissected(part, single, false, compat));
                    fnv(&mut cut, &dissected(part, single, true, compat));
                }
                for reply in [Reply::Plain, Reply::Head, Reply::Connect] {
                    fnv(&mut ext, &extended(part, reply, compat));
                }
            }
            // Behind a captured prefix: the request and the response of the same message.
            let full = dissected(&data, false, false, compat);
            let chain = full.split(';').next().unwrap_or_default();
            let _ = writeln!(
                out,
                "{name} {compat:?} {chain} full={:016x} plain={plain:016x} cut={cut:016x} extent={ext:016x} owner={:?}",
                hashed(&full),
                tcp_owner(50000, 80, &data, compat),
            );
        }
    }
    out
}

/// A random mix of the pieces of HTTP, many of them bad.
fn fuzz() -> String {
    const PIECES: &[&str] = &[
        "GET / HTTP/1.1",
        "HTTP/1.1 200 OK",
        "HTTP/1.1 100 Continue",
        "POST /a HTTP/1.1",
        "\r\n",
        "\n",
        "\r",
        "Host: a",
        "Content-Length: 3",
        "Content-Length: 0",
        "Transfer-Encoding: chunked",
        "Content-Type: text/xml",
        "Content-Type: image/png",
        "Upgrade: h2c",
        "X: y",
        " folded",
        "3\r\nabc\r\n",
        "0\r\n\r\n",
        "abc",
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ": ",
        "Connection: close",
        "HEAD / HTTP/1.1",
        "CONNECT a:1 HTTP/1.1",
    ];
    let mut rng = Lcg(7);
    let mut out = String::new();
    for compat in COMPATS {
        let (mut plain, mut ext) = (SEED, SEED);
        for _ in 0..3000 {
            let mut d = Vec::new();
            for _ in 0..=(rng.next() % 9) {
                d.extend_from_slice(
                    PIECES[usize::try_from(rng.next()).unwrap_or(0) % PIECES.len()].as_bytes(),
                );
                if rng.next() % 3 != 0 {
                    d.extend_from_slice(b"\r\n");
                }
            }
            let cut = rng.next() % 2 == 0;
            fnv(&mut plain, &dissected(&d, rng.next() % 2 == 0, cut, compat));
            let reply = [Reply::Plain, Reply::Head, Reply::Connect]
                [usize::try_from(rng.next() % 3).unwrap_or(0)];
            fnv(&mut ext, &extended(&d, reply, compat));
        }
        let _ = writeln!(out, "fuzz {compat:?} plain={plain:016x} extent={ext:016x}");
    }
    out
}

/// Every short string over a small alphabet through the chunk and line helpers.
fn helpers() -> String {
    let mut out = String::new();
    for (name, alphabet, max) in [
        ("chunks", &b"01a\r\n; x"[..], 6usize),
        ("chunks_long", &b"05\r\n"[..], 9),
        ("lines", &b"a :\r\n\t"[..], 6),
    ] {
        let mut hash = SEED;
        let mut total = 0u64;
        let mut text = Vec::new();
        let mut digits = vec![0usize; max];
        for len in 0..=max {
            let mut count = alphabet.len().pow(u32::try_from(len).unwrap_or(0));
            digits.fill(0);
            while count > 0 {
                text.clear();
                text.extend(digits[..len].iter().map(|&i| alphabet[i]));
                let d = &text[..];
                let mut line_out = String::new();
                for from in [WalkFrom::Start, WalkFrom::Size, WalkFrom::DataEnd] {
                    let _ = write!(line_out, "{:?}|", chunked_end(d, 0, from));
                    let _ = write!(line_out, "{:?}|", chunked_end(d, d.len().min(1), from));
                }
                let _ = write!(
                    line_out,
                    "{:?}|{}|{:?}|{:?}|{:?}|{:?}|{:?}",
                    chunk_data_end(d),
                    chunk_checkpoint(d, 0),
                    first_chunk_is_empty(d),
                    dechunk(d),
                    line(d, 0),
                    trim_ows_start(d),
                    method(d),
                );
                for compat in [Compat::V40, Compat::V46] {
                    let _ = write!(
                        line_out,
                        "|{}|{:?}|{:?}",
                        ends_in_first_line(d, compat),
                        Preface::of_chunks(d, compat),
                        Preface::goes_on(d, 3, compat),
                    );
                }
                fnv(&mut hash, &line_out);
                total += 1;
                // Next string of this length.
                let mut at = len;
                count -= 1;
                while at > 0 {
                    at -= 1;
                    digits[at] += 1;
                    if digits[at] < alphabet.len() {
                        break;
                    }
                    digits[at] = 0;
                }
            }
        }
        let _ = writeln!(out, "helpers {name} {total} {hash:016x}");
    }
    let mut hash = SEED;
    for whole in [
        &b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"[..],
        b"1;a=b\r\nx\r\n1\r\ny\r\n0\r\nT: 1\r\n\r\n",
        b"A\r\n0123456789\r\nF\r\n012345678901234\r\n0\r\n\r\n",
        b"9\r\nPRI * HTT\r\nF\r\nP/2.0\r\n\r\nSM\r\n\r\n\r\n0\r\n\r\n",
        b"2\r\nab\r\n+1\r\nc\r\n0\r\n\r\n",
        b"2\r\nabXX1\r\nc\r\n",
    ] {
        for n in 0..=whole.len() {
            for from in 0..=n.min(8) {
                let d = &whole[..n];
                let mut text = String::new();
                for walk in [WalkFrom::Start, WalkFrom::Size, WalkFrom::DataEnd] {
                    let _ = write!(text, "{:?}|", chunked_end(d, from, walk));
                }
                let _ = write!(
                    text,
                    "{:?}|{}|{:?}|{:?}",
                    chunk_data_end(d),
                    chunk_checkpoint(d, from),
                    first_chunk_is_empty(d),
                    dechunk(d)
                );
                for compat in [Compat::V42, Compat::V46] {
                    let _ = write!(text, "|{:?}", Preface::of_chunks(d, compat));
                }
                fnv(&mut hash, &text);
            }
        }
    }
    let _ = writeln!(out, "helpers samples {hash:016x}");
    out
}

/// The pictures cut at every length and with every byte changed.
fn pictures() -> String {
    let mut out = String::new();
    for (name, base) in [("gif", gif()), ("png", png())] {
        let (mut cuts, mut changed) = (SEED, SEED);
        for n in 0..=base.len() {
            fnv(
                &mut cuts,
                &format!("{}{}", gif_throws(&base[..n]), png_throws(&base[..n])),
            );
        }
        for at in 0..base.len() {
            for value in [0u8, 1, 0x21, 0x2c, 0x3b, 0x7f, 0x80, 0xff] {
                let mut d = base.clone();
                d[at] = value;
                for n in [d.len(), d.len() - 1, 20.min(d.len())] {
                    fnv(
                        &mut changed,
                        &format!("{}{}", gif_throws(&d[..n]), png_throws(&d[..n])),
                    );
                }
            }
        }
        let _ = writeln!(out, "pictures {name} {cuts:016x} {changed:016x}");
    }
    let mut sizes = SEED;
    for kind in [
        &b"IHDR"[..],
        b"tIME",
        b"pHYs",
        b"sRGB",
        b"gAMA",
        b"cHRM",
        b"IDAT",
        b"IEND",
        b"zzzz",
    ] {
        for length in 0..40usize {
            let mut d = b"\x89PNG\r\n\x1a\n".to_vec();
            d.extend_from_slice(&u32::try_from(length).unwrap_or(0).to_be_bytes());
            d.extend_from_slice(kind);
            d.extend_from_slice(&vec![0; length + 4]);
            fnv(&mut sizes, &format!("{}", png_throws(&d)));
            d.pop();
            fnv(&mut sizes, &format!("{}", png_throws(&d)));
            d.truncate(d.len().saturating_sub(5));
            fnv(&mut sizes, &format!("{}", png_throws(&d)));
        }
    }
    let _ = writeln!(out, "pictures sizes {sizes:016x}");
    out
}

/// The tables of ports, for every port.
fn ports() -> String {
    let mut out = String::new();
    let payloads: [&[u8]; 37] = [
        b"",
        b"GET / HTTP/1.1\r\n\r\n",
        b"POST / HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1",
        b"\x16\x03\x01\0\x05",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"\x10\x30abc",
        b"\x01\xffabc",
        b"\x10\x10abc",
        b"\x10\x11abc",
        b"\x10\x12abc",
        b"\x10\x91abc",
        b"\x02\x11",
        b"\x00\x20abc",
        b"\x40abc",
        b"\x41abc",
        b"\x44abc",
        b"\x45abc",
        b"\r",
        b"x\r",
        b"\r\n?",
        b"\nHTTP/1.1 200",
        b"a\nxHTTP/1.1",
        b"\nxxxHTTP/1.1",
        b"12345678901234567890123456\r\n",
        b"123456789012345678901234567\r\n",
        b"1234567890123456789012345678",
        b"GET / HTTP/1.1\r",
        b"a\nxxHTTP/1.",
        b"a\nHTTP/1.",
        b"\nHTTP/1.1",
        b"\nxHTTP/1.",
        b"HTTP/1.1\r\n",
        b"HTTP/1.1\n",
        b"xHTTP/1.1\r\n",
        b"ICY 200 OK\r\n",
    ];
    for compat in COMPATS {
        let (mut table, mut hart) = (SEED, SEED);
        for port in 0..=u16::MAX {
            fnv(
                &mut table,
                &format!(
                    "{}{}{}{}{}",
                    claimed(port, false, compat),
                    claimed(port, true, compat),
                    owns(port),
                    by_heuristic(port, 1234),
                    by_heuristic(1234, port)
                ),
            );
            for other in [80u16, 1234, 5094, 53, 123, 9955, 443, 0, 65535, port] {
                fnv(
                    &mut hart,
                    &format!(
                        "{:?}{:?}",
                        hart_reached(port, other, compat),
                        hart_reached(other, port, compat)
                    ),
                );
            }
        }
        let _ = writeln!(out, "ports {compat:?} table={table:016x} hart={hart:016x}");
        for (index, d) in payloads.iter().enumerate() {
            for ntp in [false, true] {
                let mut hash = SEED;
                for src in (0..=u16::MAX).step_by(7).chain([
                    80, 5094, 9955, 53, 123, 3128, 1900, 8080, 443, 65535, 500, 199,
                ]) {
                    for dst in [
                        80u16, 1234, 5094, 53, 5353, 123, 9955, 443, 3128, 1900, 8080, 0, 65535,
                        500, 199, src,
                    ] {
                        fnv(
                            &mut hash,
                            &format!("{:?}", segment_owner(src, dst, d, compat, ntp)),
                        );
                    }
                }
                let _ = writeln!(
                    out,
                    "owner {compat:?} payload={index} ntp={ntp} {hash:016x}"
                );
            }
        }
    }
    out
}

/// What the small pure functions say for every line of a status, a method and a code.
#[allow(clippy::too_many_lines)]
fn lines() -> String {
    let mut out = String::new();
    let mut hash = SEED;
    let texts = [
        "HTTP/1.1 200 OK",
        "HTTP/1.1 200",
        "HTTP/1.0 404 x",
        "HTTP/2 200",
        "HTTP/1.1  200 OK",
        "HTTP/1.1 2000 OK",
        "HTTP/1.1 -1 OK",
        "HTTP/1.1 099 OK",
        "HTTP/1.1 100",
        "HTTP/1.1 101 S",
        "HTTP/1.1",
        "HTTP/1.",
        "HTTP/",
        "HTTP/1.1 ",
        "HTTP/1.1 20",
        "http/1.1 200 OK",
    ];
    for text in texts {
        for compat in COMPATS {
            let mut f = Fields::scratch(compat);
            let got = status_line(text.as_bytes(), &mut f);
            fnv(&mut hash, &format!("{got:?};{}", render(&f)));
        }
    }
    for code in (0..1100u32).chain([u32::MAX, 65535, 65536]) {
        fnv(&mut hash, &format!("{}", no_body(code)));
    }
    for reply in [Reply::Plain, Reply::Head, Reply::Connect] {
        for text in texts.iter().chain(&["GET / HTTP/1.1", "HEAD / HTTP/1.1"]) {
            fnv(
                &mut hash,
                &format!("{}", starts_no_body(text.as_bytes(), reply)),
            );
        }
    }
    for text in [
        "0",
        "1",
        "a",
        "A",
        "0x5",
        "0X5",
        "0x",
        "0X",
        "0xg",
        " 5",
        "\t5",
        "+5",
        "-5",
        "5 ",
        "5;x",
        "5x",
        "5\0",
        "",
        "80000000",
        "80000001",
        "7fffffff",
        "ffffffff",
        "100000000",
        "100000002",
        "-1",
        "-80000000",
        "7fffffffffffffff",
        "8000000000000000",
        "8000000000000001",
        "ffffffffffffffff",
        "10000000000000000",
        "-7fffffffffffffff",
        "-8000000000000000",
        "-8000000000000005",
        "-ffffffffffffffff",
        "-10000000000000000",
        "0x7fffffffffffffff",
        "-0x8000000000000000",
    ] {
        let got = size_line(text.as_bytes());
        fnv(
            &mut hash,
            &format!("{text:?}:{:?}:{}", got.size, got.awaited),
        );
    }
    for value in [
        "0",
        "-0",
        "+0",
        "5",
        "-5",
        "+5",
        " 7 ",
        "1073741823",
        "1073741824",
        "2147483647",
        "2147483648",
        "-1",
        "-2147483647",
        "-2147483648",
        "-2147483649",
        "18446744073709551615",
        "18446744073709551616",
        "x",
        "",
        "-",
        "5x",
        "0x5",
        "1 2",
    ] {
        let mut awaited = Awaited::default();
        awaited.header(value.as_bytes());
        fnv(
            &mut hash,
            &format!("{value:?}:{awaited:?}:{:?}", awaited.get()),
        );
        awaited.header(b"3");
        fnv(&mut hash, &format!("{awaited:?}"));
    }
    let mut f = Fields::scratch(Compat::V46);
    ascii(&mut f, "http.test", b"a\x01b\xffc");
    fnv(&mut hash, &render(&f));
    let _ = writeln!(out, "lines {hash:016x}");
    out
}

/// Cases that the first recording left out, one line each so that a change shows which: the end
/// of a media type, a GIF whose palette ends with the data, the tail of a start line.
fn extras() -> String {
    let mut out = String::new();
    for value in [
        "text/xml foo",
        "text/xml\tfoo",
        "text/xml;foo",
        " text/xml ",
        "text/xml ",
        "\ttext/xml\t",
        "text/x ml",
        "text/xml;",
        "",
        " ",
    ] {
        let _ = writeln!(
            out,
            "media_name {value:?} {:?}",
            media_name(value.as_bytes())
        );
        for compat in COMPATS {
            let data =
                format!("HTTP/1.1 200 OK\r\nContent-Type: {value}\r\nContent-Length: 1\r\n\r\n<");
            let _ = writeln!(
                out,
                "media_type {value:?} {compat:?} {}",
                hashed(&dissected(data.as_bytes(), false, false, compat))
            );
        }
    }
    // A GIF whose screen palette ends exactly where the data does, and one byte before and after.
    let mut head = b"GIF89a\x01\0\x01\0\x81\0\0".to_vec();
    head.extend_from_slice(&[0; 12]);
    for extra in 0..3usize {
        let mut gif = head.clone();
        gif.extend_from_slice(&b"\x3b\0"[..extra.min(2)]);
        for n in head.len().saturating_sub(2)..=gif.len() {
            let _ = writeln!(out, "gif_palette {extra} {n} {}", gif_throws(&gif[..n]));
        }
    }
    for text in [
        "GET / http/1.1\r\n",
        "GET / HTTP/1.1\r\n",
        "GET / Http/1.0\r\n",
        "GET / http/1.\r\n",
        "GET / http/1.x\r\n",
        "GET / http/1\r\n",
        "GET http/1.1\r\n",
        "x http/1.1\r\n",
        "http/1.1\r\n",
        "http/1.1 200\r\n",
        "hTTp/1.0 200 OK\r\n",
        "GET / http/1.1\n",
        "GET / http/1.1\r",
        "GET / http/1.1",
        "GET / http/2.0\r\n",
    ] {
        let _ = writeln!(out, "heuristic {text:?} {}", heuristic(text.as_bytes()));
    }
    out
}

#[test]
fn http_output_is_unchanged() {
    let got = format!(
        "{}{}{}{}{}{}{}",
        report(),
        fuzz(),
        helpers(),
        pictures(),
        ports(),
        lines(),
        extras()
    );
    for (got, want) in got.lines().zip(GOLDEN.lines()) {
        assert_eq!(got, want);
    }
    assert_eq!(got.lines().count(), GOLDEN.lines().count());
}
