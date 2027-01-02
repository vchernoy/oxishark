//! Pins what the conversation table says of HTTP (`Conv::http` and what it calls: the tunnels a
//! CONNECT opens, the upgrades, the reassembly of messages of several segments, the URIs shown on
//! the responses, the late links) so that the code can move between modules without changing an
//! answer. Conversations of requests and responses (plain, pipelined, answered by 1xx, HEAD, 204,
//! chunked, until the close, upgraded, tunnelled one inside another, denied, cut in the middle of
//! a line, garbage) are cut into segments in several ways, disturbed (repeated, swapped, lost,
//! cut by the snaplen), sent to ports HTTP owns and ports it does not, and fed through whole frames
//! to a table on every compat level with the preferences, the field plan, the object tap and the
//! limits varied. What every frame returns (the note, the fields, the state of every
//! conversation, the counters, what the tap copied) is hashed; the hashes are compared with
//! `web_pin_golden.txt`, which was recorded from the code before it moved.
//!
//! To record it again (only when the output is meant to change, never in a move): write `got` of
//! `flow_web_is_unchanged` to a file for one run, run it twice to see that the bytes are the same,
//! and take the write out; `touch` this file before the next run, as `include_str!` may not see a
//! file that was written in the same second.

use super::*;
use std::fmt::Write as _;

const GOLDEN: &str = include_str!("web_pin_golden.txt");
pub(super) const SEED: u64 = 0xcbf2_9ce4_8422_2325;
pub(super) const COMPATS: [Compat; 5] = [
    Compat::V40,
    Compat::V42,
    Compat::V44,
    Compat::V46,
    Compat::V46Early,
];

pub(super) fn fnv(hash: &mut u64, text: &str) {
    for byte in text.bytes().chain([0xff]) {
        *hash = (*hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
}

pub(super) struct Lcg(pub(super) u64);

impl Lcg {
    pub(super) fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    pub(super) fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next()).unwrap_or(0) % n.max(1)
    }
}

/// One message of a script: who sends it and what it is.
pub(super) type Item = (bool, Vec<u8>);

pub(super) fn req(text: &str) -> Item {
    (true, text.as_bytes().to_vec())
}

pub(super) fn rsp(text: &str) -> Item {
    (false, text.as_bytes().to_vec())
}

pub(super) fn raw(from_client: bool, bytes: &[u8]) -> Item {
    (from_client, bytes.to_vec())
}

const GET_A: &str = "GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
const GET_B: &str = "GET /b?x=1 HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\n\r\n";
const HEAD_C: &str = "HEAD /c HTTP/1.1\r\nHost: h\r\n\r\n";
const OK_0: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
const OK_5: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
const OK_HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n";
const CHUNKED: &str =
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n";
const CHUNKED_TRAILER: &str =
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwxyz\r\n0\r\nX-T: 1\r\n\r\n";
const POST_CHUNKED: &str =
    "POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
const POST_5: &str = "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nabcde";
const POST_EXPECT: &str =
    "POST /q HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n";
const CONTINUE: &str = "HTTP/1.1 100 Continue\r\n\r\n";
const NO_CONTENT: &str = "HTTP/1.1 204 No Content\r\n\r\n";
const NOT_MODIFIED: &str = "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n";
const TO_CLOSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>all of it</html>";
const HTTP10: &str = "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc";
const CONNECT_TLS: &str = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
const CONNECT_PLAIN: &str =
    "CONNECT inner.example:8080 HTTP/1.1\r\nHost: inner.example:8080\r\n\r\n";
const CONNECTED: &str = "HTTP/1.1 200 Connection established\r\n\r\n";
const DENIED: &str = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n";
const UPGRADE_WS: &str = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\n\r\n";
const SWITCHING: &str =
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
const UPGRADE_H2C: &str = "GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n";
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
const NOTIFY: &str = "NOTIFY * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\n\r\n";
const ABSOLUTE: &str = "GET http://other.example/x HTTP/1.1\r\nHost: other.example\r\n\r\n";
const STAR: &str = "OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n";
const HELLO: &[u8] = b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03abcdefghijklmnopqrstuvwxyz012345\x00\x00\x02\x00\x2f\x01\x00";
const SERVER_HELLO: &[u8] =
    b"\x16\x03\x03\x00\x2a\x02\x00\x00\x26\x03\x03abcdefghijklmnopqrstuvwxyz012345\x00\x00\x2f\x00";
const GZIPPED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 12\r\n\r\n\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00";
const MULTIPART: &str = "HTTP/1.1 206 Partial Content\r\nContent-Type: multipart/byteranges; boundary=B\r\nContent-Length: 60\r\n\r\n--B\r\nContent-Range: bytes 0-4/9\r\n\r\nhello\r\n--B--\r\n";
const BAD_STATUS: &str = "HTTP/1.1 2x0 Odd\r\nContent-Length: 2\r\n\r\nok";
const NO_VERSION: &str = "GET /nov\r\n\r\n";
const FOLDED: &str = "GET /fold HTTP/1.1\r\nX-A: one\r\n two\r\nHost: h\r\n\r\n";
const LOWER: &str = "get /lower HTTP/1.1\r\nhost: h\r\n\r\n";
const LONG_HEADER_HEAD: &str = "GET /long HTTP/1.1\r\nHost: h\r\nX-Long: ";

/// A TLS record (of the type of a handshake) that holds `body`, in two segments.
fn record_in_two(body: &[u8], at: usize, from_client: bool) -> Vec<Item> {
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend(u16::try_from(body.len()).unwrap_or(0).to_be_bytes());
    record.extend(body);
    let (first, second) = record.split_at(5 + at);
    vec![raw(from_client, first), raw(from_client, second)]
}

fn long_request() -> Item {
    let mut text = LONG_HEADER_HEAD.to_owned();
    text.push_str(&"y".repeat(300));
    text.push_str("\r\n\r\n");
    req(&text)
}

/// A script: a name and the messages of a conversation in order.
pub(super) struct Script {
    pub(super) name: &'static str,
    /// The port of the server, when the script is for one port.
    pub(super) port: Option<u16>,
    pub(super) items: Vec<Item>,
}

fn nest(depth: usize) -> Vec<Item> {
    // CONNECT inside CONNECT `depth` times, each answered, then a request in the innermost one.
    let mut items = Vec::new();
    for _ in 0..depth {
        items.push(req(CONNECT_PLAIN));
        items.push(rsp(CONNECTED));
    }
    items.push(req(GET_A));
    items.push(rsp(OK_5));
    items
}

#[allow(clippy::too_many_lines)]
fn scripts() -> Vec<Script> {
    let s = |name, items| Script {
        name,
        port: None,
        items,
    };
    let at = |name, port, items| Script {
        name,
        port: Some(port),
        items,
    };
    vec![
        s("one", vec![req(GET_A), rsp(OK_5)]),
        s(
            "keepalive",
            vec![
                req(GET_A),
                rsp(OK_5),
                req(GET_B),
                rsp(OK_0),
                req(GET_A),
                rsp(OK_5),
            ],
        ),
        s(
            "pipeline",
            vec![
                req(GET_A),
                req(GET_B),
                req(HEAD_C),
                rsp(OK_5),
                rsp(OK_0),
                rsp(OK_HEAD),
            ],
        ),
        s(
            "head",
            vec![req(HEAD_C), rsp(OK_HEAD), req(GET_A), rsp(OK_5)],
        ),
        s(
            "continue",
            vec![
                req(POST_EXPECT),
                rsp(CONTINUE),
                raw(true, b"data"),
                rsp(OK_0),
            ],
        ),
        s(
            "continue_twice",
            vec![
                req(POST_EXPECT),
                rsp(CONTINUE),
                rsp(CONTINUE),
                raw(true, b"data"),
                rsp(OK_0),
                req(GET_B),
                rsp(NO_CONTENT),
            ],
        ),
        s(
            "chunked",
            vec![req(GET_A), rsp(CHUNKED), req(GET_B), rsp(CHUNKED_TRAILER)],
        ),
        s(
            "post_chunked",
            vec![req(POST_CHUNKED), rsp(OK_0), req(POST_5), rsp(OK_5)],
        ),
        s(
            "bodiless",
            vec![req(GET_A), rsp(NO_CONTENT), req(GET_B), rsp(NOT_MODIFIED)],
        ),
        s("to_close", vec![req(GET_A), rsp(TO_CLOSE), req(GET_B)]),
        s(
            "http10",
            vec![req("GET /old HTTP/1.0\r\n\r\n"), rsp(HTTP10)],
        ),
        s(
            "connect_tls",
            vec![
                req(CONNECT_TLS),
                rsp(CONNECTED),
                raw(true, HELLO),
                raw(false, SERVER_HELLO),
            ],
        ),
        s(
            "connect_http",
            vec![
                req(CONNECT_PLAIN),
                rsp(CONNECTED),
                req(GET_A),
                rsp(OK_5),
                req(POST_5),
                rsp(CHUNKED),
            ],
        ),
        s(
            "connect_denied",
            vec![req(CONNECT_TLS), rsp(DENIED), req(GET_A), rsp(OK_5)],
        ),
        s("connect_nested_2", nest(2)),
        s("connect_nested_3", nest(3)),
        s("connect_nested_deep", nest(MAX_NESTED + 2)),
        s(
            "connect_then_more",
            vec![
                req(CONNECT_PLAIN),
                rsp(CONNECTED),
                req(GET_A),
                rsp(OK_5),
                req(CONNECT_PLAIN),
                rsp(CONNECTED),
                req(GET_B),
                rsp(OK_0),
            ],
        ),
        s(
            "connect_pipelined",
            vec![req(CONNECT_PLAIN), req(GET_A), rsp(CONNECTED), rsp(OK_5)],
        ),
        s(
            "connect_garbage",
            vec![
                req(CONNECT_PLAIN),
                rsp(CONNECTED),
                raw(true, b"\x00\x01\x02\x03 not http at all"),
                raw(false, b"\xff\xfe"),
                req(GET_A),
            ],
        ),
        s(
            "upgrade_ws",
            vec![
                req(UPGRADE_WS),
                rsp(SWITCHING),
                raw(true, b"\x81\x05hello"),
                raw(false, b"\x81\x02hi"),
            ],
        ),
        s(
            "upgrade_refused",
            vec![req(UPGRADE_WS), rsp(OK_5), req(GET_B), rsp(OK_0)],
        ),
        s(
            "upgrade_h2c",
            vec![req(UPGRADE_H2C), rsp(SWITCHING), raw(false, H2_PREFACE)],
        ),
        s(
            "h2_preface",
            vec![
                raw(true, H2_PREFACE),
                raw(false, b"\x00\x00\x00\x04\x01\x00\x00\x00\x00"),
            ],
        ),
        s(
            "h2_then_http",
            vec![raw(true, H2_PREFACE), req(GET_A), rsp(OK_5)],
        ),
        s("notify", vec![req(NOTIFY), req(NOTIFY), rsp(OK_0)]),
        s(
            "absolute",
            vec![req(ABSOLUTE), rsp(OK_5), req(STAR), rsp(OK_0)],
        ),
        s(
            "gzip_multipart",
            vec![req(GET_A), raw(false, GZIPPED), req(GET_B), rsp(MULTIPART)],
        ),
        s(
            "bad",
            vec![
                req(NO_VERSION),
                req(FOLDED),
                req(LOWER),
                rsp(BAD_STATUS),
                long_request(),
            ],
        ),
        s(
            "response_first",
            vec![rsp(OK_5), req(GET_A), rsp(OK_0), rsp(OK_5)],
        ),
        s(
            "requests_only",
            vec![req(GET_A), req(GET_B), req(POST_5), req(POST_CHUNKED)],
        ),
        s(
            "mixed_raw",
            vec![
                req(GET_A),
                raw(false, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n01234"),
                raw(false, b"56789"),
                req(GET_B),
                rsp(OK_0),
            ],
        ),
        s(
            "tls_first",
            vec![raw(true, HELLO), raw(false, SERVER_HELLO), req(GET_A)],
        ),
        at(
            "hart",
            5094,
            vec![
                raw(true, &[1, 0, 0, 0, 0, 1, 0, 13, 1, 2, 3, 4, 5]),
                raw(false, &[1, 1, 0, 0, 0, 1, 0, 13, 1, 2, 3, 4, 5]),
                raw(true, &[1, 0, 0, 0, 0, 2, 0, 13, 1, 2]),
                raw(true, &[3, 4, 5]),
                req(GET_A),
                rsp(OK_5),
            ],
        ),
        at(
            "hart_http",
            5094,
            vec![req(GET_A), rsp(OK_5), req(GET_B), rsp(OK_0)],
        ),
        at(
            "hart_bad",
            5094,
            vec![
                raw(true, &[9, 9]),
                raw(true, b"xxxxxx"),
                req(GET_A),
                rsp(OK_5),
            ],
        ),
        at(
            "alljoyn",
            9955,
            vec![
                req(POST_5),
                rsp(OK_0),
                req(POST_CHUNKED),
                raw(false, &[0x00, 0x30, 1, 2, 3]),
            ],
        ),
        at(
            "alljoyn_get",
            9955,
            vec![req(GET_A), rsp(OK_5), req(POST_5), rsp(OK_0)],
        ),
        at("tls_text", 443, record_in_two(GET_A.as_bytes(), 10, true)),
        at(
            "tls_text_server",
            443,
            record_in_two(OK_5.as_bytes(), 12, false),
        ),
        at("tls_text_h", 7000, record_in_two(GET_B.as_bytes(), 7, true)),
        at(
            "tls_text_then",
            443,
            [
                record_in_two(POST_5.as_bytes(), 20, true),
                vec![rsp(OK_0), req(GET_A), rsp(OK_5)],
            ]
            .concat(),
        ),
        s("connect_nested_16", nest(MAX_NESTED)),
        s("connect_nested_17", nest(MAX_NESTED + 1)),
        at(
            "connect_heuristic",
            3128,
            vec![
                req("CONNECT far.example:8888 HTTP/1.1\r\nHost: far.example:8888\r\n\r\n"),
                rsp(CONNECTED),
                req(GET_A),
                rsp(OK_5),
                raw(true, b"\x00\x01 no"),
                req(GET_B),
                rsp(OK_0),
            ],
        ),
        at(
            "connect_heuristic_tls",
            3128,
            vec![
                req("CONNECT far.example:8888 HTTP/1.1\r\nHost: far.example:8888\r\n\r\n"),
                rsp(CONNECTED),
                raw(true, HELLO),
                raw(false, SERVER_HELLO),
                req(GET_A),
            ],
        ),
        s(
            "connect_http_port",
            vec![
                req("CONNECT far.example:80 HTTP/1.1\r\nHost: far.example:80\r\n\r\n"),
                rsp(CONNECTED),
                req(GET_A),
                req(CONNECT_TLS),
                rsp(OK_5),
                rsp(CONNECTED),
                raw(true, HELLO),
            ],
        ),
        s(
            "after_switch",
            vec![
                req(UPGRADE_WS),
                rsp(SWITCHING),
                req(GET_A),
                rsp(OK_5),
                req(POST_5),
                raw(false, b"\x81\x02hi"),
            ],
        ),
        s(
            "after_h2c",
            vec![
                req(UPGRADE_H2C),
                rsp(SWITCHING),
                req(GET_B),
                rsp(OK_5),
                raw(true, H2_PREFACE),
            ],
        ),
        s(
            "notify_after",
            vec![
                req(&format!("{GET_A}{NOTIFY}{GET_B}")),
                rsp(OK_5),
                rsp(CONTINUE),
                req(&format!("{NOTIFY}{GET_A}")),
                rsp(&format!("{CONTINUE}{OK_0}{OK_5}")),
                rsp(OK_0),
            ],
        ),
        s(
            "notify_interim",
            vec![
                req(NOTIFY),
                rsp(CONTINUE),
                req(&format!("{NOTIFY}{NOTIFY}")),
                rsp(&format!("{CONTINUE}{CONTINUE}")),
                req(GET_A),
                rsp(OK_0),
            ],
        ),
        at(
            "ssh",
            22,
            vec![
                raw(true, b"SSH-2.0-client\r\n"),
                raw(false, b"SSH-2.0-server\r\n"),
                raw(true, b"\x00\x00\x01\x0c\x0a\x14abcdefghijklmnopqrstuvwxyz"),
                raw(true, &[0x41; 300]),
                raw(false, b"GET /x HTTP/1.1\r\n\r\n"),
            ],
        ),
        at(
            "ssh_http",
            22,
            vec![
                req(GET_A),
                rsp(OK_5),
                raw(true, b"SSH-2.0-late\r\n"),
                req(GET_B),
            ],
        ),
        s(
            "data_only",
            vec![raw(true, b"just some bytes"), raw(false, b"more of them")],
        ),
    ]
}

/// How a script is cut into segments.
#[derive(Clone, Copy)]
pub(super) enum Style {
    /// One segment for each message.
    Whole,
    /// The messages of a direction that follow each other go in one segment.
    Joined,
    /// Each message in pieces of up to that many bytes.
    Cut(usize),
    /// The same, and a segment of a direction starts wherever the last one ended.
    Stream(usize),
}

/// What is done to the segments after the cut.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Spoil {
    None,
    Repeat,
    Swap,
    Lose,
    Snap,
    Resync,
    /// The peer closes its window, and the segment is a probe of one byte, twice.
    Probe,
    /// Every segment that has data is the first fragment of a datagram.
    Fragment,
    /// The segments that have data come in the opposite order.
    Reverse,
}

#[derive(Clone)]
pub(super) struct Packet {
    conv: u8,
    pub(super) from_client: bool,
    pub(super) flags: u8,
    seq: u32,
    ack: u32,
    port: u16,
    /// The port of the client, when the script says.
    client: Option<u16>,
    window: u16,
    pub(super) payload: Vec<u8>,
    /// How many of the payload bytes the capture keeps.
    keeps: Option<usize>,
    /// The IP datagram is the first of several (the flag of more fragments).
    fragment: bool,
}

const PSH_ACK: u8 = 0x18;

#[allow(clippy::too_many_lines)]
pub(super) fn segments(
    script: &Script,
    (style, spoil): (Style, Spoil),
    port: u16,
    conv: u8,
    rng: &mut Lcg,
) -> Vec<Packet> {
    // The pieces: (from_client, bytes).
    let mut pieces: Vec<Item> = Vec::new();
    for (from_client, bytes) in &script.items {
        match style {
            Style::Whole => pieces.push((*from_client, bytes.clone())),
            Style::Joined => match pieces.last_mut() {
                Some((last, data)) if last == from_client => data.extend(bytes),
                _ => pieces.push((*from_client, bytes.clone())),
            },
            Style::Cut(max) | Style::Stream(max) => {
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    let take = (1 + rng.below(max)).min(rest.len());
                    pieces.push((*from_client, rest[..take].to_vec()));
                    rest = &rest[take..];
                }
            }
        }
    }
    let mut next = [
        1000 + u32::from(conv) * 100_000,
        5000 + u32::from(conv) * 100_000,
    ];
    let mut out = Vec::new();
    let packet = |from_client: bool, flags: u8, payload: Vec<u8>, next: &mut [u32; 2]| {
        let d = usize::from(!from_client);
        let p = Packet {
            conv,
            from_client,
            flags,
            seq: next[d],
            ack: next[1 - d],
            port,
            client: match script.name {
                "hart_always" => Some(5094),
                "owner_calls" | "owner_calls_cut" | "two_owners" => Some(443),
                _ => None,
            },
            window: 0x2000,
            payload,
            keeps: None,
            fragment: false,
        };
        next[d] = next[d].wrapping_add(u32::try_from(p.payload.len()).unwrap_or(0));
        if flags & 0x03 != 0 {
            next[d] = next[d].wrapping_add(1);
        }
        p
    };
    out.push(packet(true, 0x02, Vec::new(), &mut next));
    out.push(packet(false, 0x12, Vec::new(), &mut next));
    out.push(packet(true, 0x10, Vec::new(), &mut next));
    for (from_client, bytes) in pieces {
        out.push(packet(from_client, PSH_ACK, bytes, &mut next));
    }
    out.push(packet(true, 0x11, Vec::new(), &mut next));
    out.push(packet(false, 0x11, Vec::new(), &mut next));
    let count = out.len();
    let at = 3 + rng.below(count.saturating_sub(5));
    match spoil {
        Spoil::None => {}
        Spoil::Repeat => {
            let again = out[at].clone();
            out.insert(at + 1, again);
        }
        Spoil::Swap => out.swap(at, at + 1),
        Spoil::Lose => {
            out.remove(at);
        }
        Spoil::Snap => {
            let keep = out[at].payload.len() / 2;
            out[at].keeps = Some(keep);
        }
        Spoil::Probe => {
            let mut closed = out[at].clone();
            closed.from_client = !closed.from_client;
            closed.payload.clear();
            closed.flags = 0x10;
            closed.window = 0;
            std::mem::swap(&mut closed.seq, &mut closed.ack);
            out[at].payload.truncate(1);
            let again = out[at].clone();
            out.insert(at, closed);
            out.insert(at + 2, again);
        }
        Spoil::Reverse => {
            let at: Vec<usize> = (0..out.len())
                .filter(|&i| !out[i].payload.is_empty() && out[i].from_client)
                .collect();
            let mut data: Vec<Packet> = at.iter().map(|&i| out[i].clone()).collect();
            data.reverse();
            for (i, p) in at.into_iter().zip(data) {
                out[i] = p;
            }
        }
        Spoil::Fragment => {
            for p in &mut out {
                p.fragment = !p.payload.is_empty();
            }
        }
        Spoil::Resync => {
            // A segment that starts a few bytes before where the last one ended.
            let mut again = out[at].clone();
            again.seq = again.seq.wrapping_sub(2);
            again.payload.splice(0..0, *b"zz");
            out.insert(at + 1, again);
        }
    }
    out
}

fn frame_bytes(p: &Packet) -> (Vec<u8>, u32) {
    let (sport, dport) = if p.from_client {
        (p.client.unwrap_or(40000 + u16::from(p.conv)), p.port)
    } else {
        (p.port, p.client.unwrap_or(40000 + u16::from(p.conv)))
    };
    let mut tcp = Vec::new();
    tcp.extend(sport.to_be_bytes());
    tcp.extend(dport.to_be_bytes());
    tcp.extend(p.seq.to_be_bytes());
    tcp.extend(p.ack.to_be_bytes());
    tcp.extend([0x50, p.flags]);
    tcp.extend(p.window.to_be_bytes());
    tcp.extend([0, 0, 0, 0]);
    tcp.extend(&p.payload);
    let total = u16::try_from(20 + tcp.len()).unwrap_or(0).to_be_bytes();
    let (from, to) = if p.from_client {
        (1 + p.conv, 100 + p.conv)
    } else {
        (100 + p.conv, 1 + p.conv)
    };
    let mut data = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    data.extend([
        0x45,
        0,
        total[0],
        total[1],
        0,
        1,
        if p.fragment { 0x20 } else { 0 },
        0,
        64,
        6,
        0,
        0,
    ]);
    data.extend([10, 0, 0, from, 10, 0, 0, to]);
    data.extend(tcp);
    let whole = u32::try_from(data.len()).unwrap_or(0);
    if let Some(keeps) = p.keeps {
        data.truncate(data.len() - p.payload.len() + keeps);
    }
    (data, whole)
}

/// One way to run the table.
#[derive(Clone, Copy)]
pub(super) struct Setup {
    prefs: Prefs,
    tap: bool,
    /// 0: every field, 1: a few, 2: the plan of the packet list.
    plan: u8,
    limits: Limits,
}

pub(super) fn setups() -> [Setup; 5] {
    let default = Setup {
        prefs: Prefs::default(),
        tap: false,
        plan: 0,
        limits: Limits::default(),
    };
    [
        default,
        Setup {
            prefs: Prefs {
                desegment: false,
                ..Prefs::default()
            },
            tap: true,
            ..default
        },
        Setup {
            tap: true,
            plan: 1,
            ..default
        },
        Setup {
            prefs: Prefs {
                analyze: false,
                relative: false,
                desegment: true,
            },
            limits: Limits {
                max_flows: 2,
                max_segments: 30,
                max_reasm_bytes: 400,
            },
            ..default
        },
        Setup { plan: 2, ..default },
    ]
}

fn render(f: &Fields, out: &mut String) {
    let _ = write!(out, "{};{:?};{:?}", f.chain().join(","), f.7, f.5.http);
    for (name, value) in &f.0 {
        let _ = write!(out, ";{name}={value}");
    }
}

/// The hash of everything a run of `packets` through a table says, and how many fields it shows.
pub(super) fn run(compat: Compat, setup: Setup, packets: &[Packet]) -> (u64, usize, usize) {
    let mut flows = Flows::new(setup.prefs, setup.limits);
    if setup.tap {
        flows.tap_http();
    }
    match setup.plan {
        1 => flows.set_plan(crate::dissect::FieldPlan::new(
            ["http.request.uri", "http.response.code", "tcp.stream"].into_iter(),
        )),
        2 => flows.set_plan(crate::dissect::FieldPlan::default().with_lines()),
        _ => {}
    }
    let mut hash = SEED;
    let (mut shown, mut tunnels) = (0, 0);
    for (i, p) in packets.iter().enumerate() {
        let (data, orig) = frame_bytes(p);
        let fr = Frame {
            number: i as u64 + 1,
            ts_sec: 1000 + (i as u64) / 3,
            ts_nsec: u32::try_from(i).unwrap_or(0) * 1000,
            orig_len: orig,
            linktype: 1,
            data: &data,
        };
        let mut f = crate::dissect::dissect_as(&fr, compat);
        let note = flows.annotate(&fr, &f);
        let mut text = format!("{note:?}|");
        if let Some(note) = note {
            note.apply(&mut f);
        }
        render(&f, &mut text);
        let mut convs: Vec<String> = flows.map.values().map(|c| format!("{c:?}")).collect();
        convs.sort();
        let _ = write!(
            text,
            "|{}|{}|{}|{}|{}|{:?}",
            flows.len(),
            flows.segments(),
            flows.reasm_bytes(),
            flows.evicted(),
            convs.join("/"),
            flows.take_http_input()
        );
        shown += f.get_all("http.request.uri").count() + f.get_all("http.response.code").count();
        tunnels += usize::from(convs.iter().any(|c| c.contains("tunnel: Some(")));
        fnv(&mut hash, &text);
    }
    (hash, shown, tunnels)
}

/// One line of the golden: a script cut and disturbed one way, sent to one port, run on the compats
/// and in every setup.
fn emit(
    got: &mut String,
    script: &Script,
    (n, s, k): (usize, usize, usize),
    ((style_name, style), (spoil_name, spoil)): ((&str, Style), (&str, Spoil)),
    port: u16,
    compats: &[Compat],
) {
    let mut rng = Lcg(SEED ^ ((n as u64) << 16 | (s as u64) << 8 | k as u64));
    let packets = segments(
        script,
        (style, spoil),
        port,
        u8::try_from(n % 7).unwrap_or(0),
        &mut rng,
    );
    let mut line = format!("{}.{style_name}.{spoil_name}.{port}", script.name);
    let mut seen = (0, 0);
    for &compat in compats {
        let mut hash = SEED;
        for setup in setups() {
            let (h, shown, tunnels) = run(compat, setup, &packets);
            fnv(&mut hash, &h.to_string());
            seen = (seen.0 + shown, seen.1 + tunnels);
        }
        let _ = write!(line, " {:08x}", hash >> 32);
    }
    let _ = writeln!(
        got,
        "{line} frames={} fields={} tunnels={}",
        packets.len(),
        seen.0,
        seen.1
    );
}

fn connect_to(i: usize) -> Item {
    let host = format!("h{i}.example:{}", 20_000 + i);
    req(&format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n"))
}

/// CONNECT inside CONNECT `depth` times, each to a host and a port of its own.
fn nest_distinct(depth: usize) -> Vec<Item> {
    let mut items = Vec::new();
    for i in 0..depth {
        items.push(connect_to(i));
        items.push(rsp(CONNECTED));
    }
    items.push(req(GET_A));
    items.push(rsp(OK_5));
    items
}

const POST_10: &str = "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nabcdefg";

/// A header that never ends, of `n` bytes in all.
fn endless(n: usize) -> Item {
    let mut text = b"GET /x HTTP/1.1\r\nX: ".to_vec();
    text.resize(n, b'a');
    (true, text)
}

fn chunk_of(n: usize, head: &[u8]) -> Item {
    let mut text = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    text.extend(format!("{n:x}\r\n").bytes());
    let mut data = head.to_vec();
    data.resize(n, b'p');
    text.extend(data);
    (false, text)
}

#[allow(clippy::too_many_lines)]
fn scripts_more() -> Vec<Script> {
    let s = |name, port, items| Script { name, port, items };
    let mut out = Vec::new();
    for depth in 15..=19 {
        for port in [3128, 80] {
            let name: &'static str = Box::leak(format!("nd{depth}_{port}").into_boxed_str());
            out.push(s(name, Some(port), nest_distinct(depth)));
        }
    }
    out.push(s(
        "connect_split",
        None,
        vec![
            req(&format!("{CONNECT_PLAIN}GET /a HTT")),
            rsp(CONNECTED),
            req("P/1.1\r\nHost: h\r\n\r\n"),
            rsp(OK_5),
        ],
    ));
    out.push(s(
        "continue_notify",
        None,
        vec![
            rsp(&format!("{CONTINUE}{NOTIFY}")),
            req(GET_A),
            rsp(OK_5),
            req(GET_B),
            rsp(&format!("{CONTINUE}{NOTIFY}")),
            rsp(OK_0),
        ],
    ));
    for (name, status) in [
        ("body_099", "HTTP/1.1 099 Low"),
        ("body_100", "HTTP/1.1 100 Continue"),
        ("body_101", "HTTP/1.1 102 Processing"),
        ("body_199", "HTTP/1.1 199 Odd"),
        ("body_200", "HTTP/1.1 200 OK"),
        ("body_203", "HTTP/1.1 203 Other"),
        ("body_204", "HTTP/1.1 204 None"),
        ("body_205", "HTTP/1.1 205 Reset"),
        ("body_304", "HTTP/1.1 304 Same"),
    ] {
        out.push(s(
            name,
            Some(80),
            vec![
                req(GET_A),
                rsp(&format!("{status}\r\nContent-Length: 5\r\n\r\nhello")),
                rsp(OK_0),
                req(GET_B),
                rsp(OK_5),
            ],
        ));
    }
    let gets = GET_A.repeat(12);
    out.push(s(
        "behind_12",
        None,
        vec![req(POST_10), req(&gets), rsp(OK_0), rsp(OK_5)],
    ));
    out.push(s(
        "behind_rest",
        None,
        vec![
            req(POST_10),
            req(&format!("hij{gets}")),
            rsp(OK_0),
            rsp(OK_5),
        ],
    ));
    for (name, status) in [
        ("connect_299", "HTTP/1.1 299 Odd"),
        ("connect_300", "HTTP/1.1 300 Multiple"),
        ("connect_200_body", "HTTP/1.1 200 OK"),
        ("connect_199", "HTTP/1.1 199 Odd"),
    ] {
        out.push(s(
            name,
            Some(3128),
            vec![
                req(CONNECT_PLAIN),
                rsp(&format!("{status}\r\nContent-Length: 3\r\n\r\nabc")),
                req(GET_A),
                rsp(OK_5),
            ],
        ));
    }
    out.push(s(
        "connect_interim",
        Some(3128),
        vec![
            req(CONNECT_PLAIN),
            rsp(CONTINUE),
            rsp(CONTINUE),
            rsp(CONNECTED),
            req(GET_A),
            rsp(OK_5),
        ],
    ));
    for waiting in [6, 7, 8, 9, 10] {
        let name: &'static str = Box::leak(format!("stash_{waiting}").into_boxed_str());
        let mut items = vec![req(POST_10)];
        items.extend((0..waiting).map(|_| req(GET_A)));
        items.push(req("hij"));
        items.push(rsp(OK_0));
        out.push(s(name, None, items));
    }
    for n in [262_143usize, 262_144, 262_145] {
        let name: &'static str = Box::leak(format!("held_{n}").into_boxed_str());
        out.push(s(name, None, vec![endless(n), raw(true, b"b"), rsp(OK_0)]));
    }
    for n in [1023usize, 1024, 1025] {
        let name: &'static str = Box::leak(format!("unknown_{n}").into_boxed_str());
        out.push(s(
            name,
            None,
            vec![
                req(GET_A),
                chunk_of(n, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
                raw(false, b"\r\n0\r\n\r\n"),
            ],
        ));
    }
    out
}

/// What was added after the golden was first recorded: its lines follow the older ones.
fn report_more(got: &mut String) {
    let ports: [u16; 2] = [80, 3128];
    let (whole, cut) = (("whole", Style::Whole), ("cut40", Style::Cut(40)));
    let clean = ("clean", Spoil::None);
    let all = [COMPATS[0], COMPATS[1], COMPATS[2], COMPATS[3], COMPATS[4]];
    for (n, script) in scripts_more().iter().enumerate() {
        let big = script.name.starts_with("held_");
        let styles: &[(&str, Style)] = if big {
            &[("cut60000", Style::Cut(60_000))]
        } else {
            &[whole, cut]
        };
        let compats: &[Compat] = if big {
            &[Compat::V42, Compat::V46]
        } else {
            &all
        };
        for (s, &style) in styles.iter().enumerate() {
            let port = script.port.unwrap_or(ports[(n + s) % ports.len()]);
            emit(got, script, (100 + n, s, 0), (style, clean), port, compats);
        }
    }
    // messages that come in the opposite order wait behind each other
    for waiting in [5, 7, 8, 9, 10, 12] {
        let name: &'static str = Box::leak(format!("train_{waiting}").into_boxed_str());
        let items: Vec<Item> = (0..waiting)
            .map(|i| req(&format!("GET /t{i} HTTP/1.1\r\nHost: h\r\n\r\n")))
            .chain([rsp(OK_0)])
            .collect();
        let script = Script {
            name,
            port: None,
            items,
        };
        for (s, style) in [whole, cut].into_iter().enumerate() {
            let port = ports[s % ports.len()];
            emit(
                got,
                &script,
                (300 + waiting, s, 8),
                (style, ("reverse", Spoil::Reverse)),
                port,
                &all,
            );
        }
    }
    let writes: Vec<Item> = (0..10)
        .map(|i| {
            req(&format!(
                "POST /q{i} HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nabcdef"
            ))
        })
        .collect();
    let script = Script {
        name: "posts_10",
        port: None,
        items: writes,
    };
    for (s, style) in [whole, cut].into_iter().enumerate() {
        emit(
            got,
            &script,
            (400, s, 8),
            (style, ("reverse", Spoil::Reverse)),
            80,
            &all,
        );
    }
    // the first fragment of a datagram: data segments that are not all of theirs
    let fragment = ("fragment", Spoil::Fragment);
    let old = scripts();
    for (n, script) in old.iter().enumerate() {
        if !matches!(
            script.name,
            "one"
                | "keepalive"
                | "pipeline"
                | "chunked"
                | "post_chunked"
                | "connect_http"
                | "head"
                | "bad"
                | "continue"
                | "upgrade_ws"
                | "to_close"
                | "connect_nested_3"
        ) {
            continue;
        }
        for (s, style) in [whole, cut].into_iter().enumerate() {
            let port = script.port.unwrap_or(ports[(n + s) % ports.len()]);
            emit(got, script, (200 + n, s, 7), (style, fragment), port, &all);
        }
    }
}

fn report() -> String {
    let mut got = String::new();
    let setups = setups();
    let styles = [
        ("whole", Style::Whole),
        ("joined", Style::Joined),
        ("cut3", Style::Cut(3)),
        ("cut40", Style::Cut(40)),
        ("stream9", Style::Stream(9)),
    ];
    let spoils = [
        ("clean", Spoil::None),
        ("repeat", Spoil::Repeat),
        ("swap", Spoil::Swap),
        ("lose", Spoil::Lose),
        ("snap", Spoil::Snap),
        ("resync", Spoil::Resync),
        ("probe", Spoil::Probe),
    ];
    let ports: [u16; 3] = [80, 3128, 7000];
    for (n, script) in scripts().iter().enumerate() {
        for (s, &(style_name, style)) in styles.iter().enumerate() {
            for (k, &(spoil_name, spoil)) in spoils.iter().enumerate() {
                // Every script in every style with no disturbance and in the ports; the
                // disturbances with one port and one style each, turn by turn.
                let port = script.port.unwrap_or(ports[(n + s + k) % ports.len()]);
                let wanted = spoil == Spoil::None
                    || (matches!(style, Style::Whole | Style::Cut(40)) && (n + k) % 2 == 0)
                    || (n + s) % 5 == k % 5;
                if !wanted {
                    continue;
                }
                emit(
                    &mut got,
                    script,
                    (n, s, k),
                    ((style_name, style), (spoil_name, spoil)),
                    port,
                    &COMPATS,
                );
            }
        }
    }
    // Two conversations interleaved, the second one a proxy's.
    let pairs = [
        ("keepalive", "connect_http"),
        ("pipeline", "connect_tls"),
        ("chunked", "upgrade_ws"),
        ("head", "connect_nested_3"),
    ];
    let mut rng = Lcg(SEED);
    let all = scripts();
    let by = |name: &str| all.iter().find(|s| s.name == name);
    for (a, b) in pairs {
        let (Some(first), Some(second)) = (by(a), by(b)) else {
            continue;
        };
        for (style_name, style) in [("whole", Style::Whole), ("cut9", Style::Cut(9))] {
            let one = segments(first, (style, Spoil::None), 80, 1, &mut rng);
            let two = segments(second, (style, Spoil::None), 3128, 2, &mut rng);
            let (mut i, mut j) = (0, 0);
            let mut mixed = Vec::new();
            while i < one.len() || j < two.len() {
                if j >= two.len() || (i < one.len() && rng.below(2) == 0) {
                    mixed.push(one[i].clone());
                    i += 1;
                } else {
                    mixed.push(two[j].clone());
                    j += 1;
                }
            }
            let mut line = format!("pair.{a}+{b}.{style_name}");
            for compat in COMPATS {
                let mut hash = SEED;
                for setup in setups {
                    fnv(&mut hash, &run(compat, setup, &mixed).0.to_string());
                }
                let _ = write!(line, " {:08x}", hash >> 32);
            }
            let _ = writeln!(got, "{line} frames={}", mixed.len());
        }
    }
    // (what follows was added after the lines above were recorded)
    report_more(&mut got);
    got
}

#[test]
fn flow_web_is_unchanged() {
    let got = report();
    let (mut bad, mut seen) = (Vec::new(), 0);
    for (want, have) in GOLDEN.lines().zip(got.lines()) {
        seen += 1;
        if want != have {
            bad.push(format!("want {want}\n have {have}"));
        }
    }
    assert!(
        bad.is_empty() && GOLDEN.lines().count() == got.lines().count(),
        "{} of {seen} lines differ (golden has {}, got {}):\n{}\n(see the top of this file to record it again)",
        bad.len(),
        GOLDEN.lines().count(),
        got.lines().count(),
        bad.iter().take(5).cloned().collect::<Vec<_>>().join("\n")
    );
}
