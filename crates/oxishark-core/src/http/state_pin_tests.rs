//! Pins the state that the HTTP dissector keeps between messages and packets, and that the
//! reassembly and the flows read: `Switch` (what the headers of the message read last said, the
//! start of a body that goes on, the HTTP/2 preface of it), `OpenLine`, `Preface`, `Read`, `Msg`
//! with its `Target`, `msgs_size`, the `Media::Taken` arm of `body_throws`, and the notes that
//! `note_body` makes for the packet list. `pin_tests` pins what `dissect` and `extent` put in the
//! fields and the state; this adds the paths it does not take: the packet list's plan
//! (`with_lines`), the methods the reassembly calls on the state of a piece of a payload, and the
//! helpers on their own. The output is compared with `state_pin_golden.txt`, which was recorded
//! from the code before it moved.
//!
//! The golden is for 64-bit targets (`msgs_size` counts `size_of::<Msg>()`), so the test is only
//! built there. To record it again (only when the output is meant to change, never in a move):
//! write `got` of `http_state_is_unchanged` to a file for one run, run it twice to see that the
//! bytes are the same, and take the write out; `touch` this file before the next run, as
//! `include_str!` may not see a file that was written in the same second.
#![cfg(target_pointer_width = "64")]

use super::pin_tests::{COMPATS, SEED, fnv, gif, hashed, payloads, png};
use super::{
    Asked, Authority, Compat, Fields, Media, Msg, OpenLine, Preface, Read, Reply, Target,
    body_throws, dissect, extent, h2_magic, msgs_size,
};
use crate::dissect::FieldPlan;
use std::fmt::Write as _;

const GOLDEN: &str = include_str!("state_pin_golden.txt");

fn lined(compat: Compat) -> Fields {
    Fields::scratch_for(compat, &FieldPlan::default().with_lines())
}

/// What the methods of the state say after `dissect` of `d`, on the plan of the packet list.
fn state_of(d: &[u8], single: bool, cut: bool, compat: Compat) -> String {
    let mut f = lined(compat);
    dissect(d, single, cut, &mut f);
    let mut out = format!("{};{:?};{:?}", f.chain().join(","), f.7, f.5.http);
    for (name, value) in &f.0 {
        let _ = write!(out, ";{name}={value}");
    }
    let state = f.7;
    let _ = write!(
        out,
        ";any={};media={:?};kind={:?};pre={:?}",
        state.read.any_message(),
        state.media_of(d, compat),
        state.body_kind(d),
        state.open_preface(d, compat),
    );
    for start in [0, 1, 7, d.len() / 2, d.len(), d.len() + 3] {
        let _ = write!(out, ";start{start}={:?}", state.body_start(d, start));
    }
    let _ = write!(out, ";owned={}", msgs_size(&f.5.http));
    for msg in &f.5.http {
        if let Msg::Request { target, .. } = msg {
            let _ = write!(
                out,
                ";t={}/{:?}/{:?}/{}",
                target.uri(),
                target.full(),
                target.fields().collect::<Vec<_>>(),
                target.owned() >= target.uri().len()
            );
        }
        let _ = write!(out, ";m={:?}", msg.clone().moved_by(5));
    }
    out
}

/// What the packet list adds to the payloads of `pin_tests`: bodies that are ignored, and headers
/// that one message says and the next does not.
fn all_payloads() -> Vec<(String, Vec<u8>)> {
    let mut out = payloads();
    for (name, text) in [
        (
            "x_304_chunked",
            "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
        (
            "x_304_chunked_data",
            "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        ),
        (
            "x_304_data",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 3\r\n\r\nabc",
        ),
        (
            "x_204_data",
            "HTTP/1.1 204 No Content\r\nContent-Type: text/html\r\n\r\nabc",
        ),
        (
            "x_100_chunked",
            "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ),
        (
            "x_chunked_whole",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ),
        (
            "x_chunked_open",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhel",
        ),
        (
            "x_chunked_head",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
        (
            "x_gzip_chunked",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n\x1f\x01\x08\r\n",
        ),
        (
            "x_gz_then_plain",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nabHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\ncd",
        ),
        (
            "x_br_then_plain",
            "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nabHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\ncd",
        ),
        (
            "x_type_then_none",
            "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: 2\r\n\r\nabHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\ncd",
        ),
        (
            "x_up_then_none",
            "HTTP/1.1 101 Switching\r\nUpgrade: h2c\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "x_up_then_up",
            "GET / HTTP/1.1\r\nUpgrade: h2c\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
        ),
        (
            "x_host_then_none",
            "GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\n\r\n",
        ),
        (
            "x_ntlm",
            "GET / HTTP/1.1\r\nAuthorization: NTLM abc\r\n\r\n",
        ),
        (
            "x_negotiate",
            "GET / HTTP/1.1\r\nProxy-Authorization: Negotiate abc\r\nHost: a\r\n\r\n",
        ),
        (
            "x_kerberos",
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Kerberos\r\n\r\n",
        ),
        (
            "x_basic",
            "GET / HTTP/1.1\r\nAuthorization: Basic abc\r\n\r\n",
        ),
        (
            "x_open_then",
            "HTTP/1.1 200 OK\r\nContent-Length: 50\r\nContent-Type: text/plain\r\n\r\nabc",
        ),
    ] {
        out.push((name.to_string(), text.as_bytes().to_vec()));
    }
    out
}

/// The same after `extent`, which reads the message as the reassembly does.
fn state_after_extent(d: &[u8], reply: Reply, compat: Compat) -> String {
    let mut f = lined(compat);
    let got = extent(d, reply, &mut f);
    let mut out = format!("{got:?};{:?};{:?}", f.7, f.5.http);
    for (name, value) in &f.0 {
        let _ = write!(out, ";{name}={value}");
    }
    let _ = write!(
        out,
        ";kind={:?};pre={:?};start={:?}",
        f.7.body_kind(d),
        f.7.open_preface(d, compat),
        f.7.body_start(d, 0)
    );
    out
}

/// The hand-built payloads, dissected cut at every length on the plan of the packet list.
fn noted() -> String {
    let mut out = String::new();
    for (name, data) in all_payloads() {
        for compat in COMPATS {
            let mut hash = SEED;
            for n in 0..=data.len() {
                let part = &data[..n];
                for (single, cut) in [(false, false), (false, true), (true, false)] {
                    fnv(&mut hash, &state_of(part, single, cut, compat));
                }
                for reply in [Reply::Plain, Reply::Head, Reply::Connect] {
                    fnv(&mut hash, &state_after_extent(part, reply, compat));
                }
            }
            let _ = writeln!(out, "{name} {compat:?} {hash:016x}");
        }
    }
    out
}

/// A message behind another, in one payload and in two dissections that share the state.
fn joined() -> String {
    let mut out = String::new();
    let all = all_payloads();
    for compat in [Compat::V42, Compat::V46] {
        for (name, first) in &all {
            let mut together = SEED;
            let mut shared = SEED;
            let mut extents = SEED;
            for (_, second) in &all {
                let both = [&first[..], &second[..]].concat();
                fnv(&mut together, &state_of(&both, false, false, compat));
                let mut f = lined(compat);
                dissect(first, false, false, &mut f);
                dissect(second, false, false, &mut f);
                fnv(&mut shared, &format!("{:?};{:?};{:?}", f.7, f.5.http, f.0));
                let mut f = lined(compat);
                let one = extent(first, Reply::Plain, &mut f);
                let two = extent(second, Reply::Plain, &mut f);
                fnv(
                    &mut extents,
                    &format!("{one:?};{two:?};{:?};{:?};{:?}", f.7, f.5.http, f.0),
                );
            }
            let _ = writeln!(
                out,
                "{name} {compat:?} {together:016x} {shared:016x} {extents:016x}"
            );
        }
    }
    out
}

/// The headers of a message that is still open, as the reassembly follows them.
fn open_lines() -> String {
    let mut out = String::new();
    for (name, data) in all_payloads() {
        if data.len() > 400 {
            continue;
        }
        let mut hash = SEED;
        for from in 0..=data.len() {
            let first = OpenLine::of_headers(&data[..from]);
            fnv(&mut hash, &format!("{from}:{first:?}"));
            let mut line = first;
            for n in from..=data.len() {
                line = line.and_then(|l| l.still_open(&data[..n]));
                fnv(&mut hash, &format!("{n}:{line:?}"));
            }
        }
        let _ = writeln!(out, "{name} {hash:016x}");
    }
    // a line that comes in many pieces, and one with blank lines and bare CRs
    for text in [
        &b"GET / HTTP/1.1\r\nHost: a\r\nX-A: b"[..],
        b"GET / HTTP/1.1\r\n\r\n",
        b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r",
        b"GET / HTTP/1.1\rHost: a\rX: y",
        b"GE",
        b"GET",
        b"GET ",
        b"\n\n\nHTTP/1.1 200 OK\nA: b\nC",
        b"G\r\nA: b\r\nC",
        b"GE\r\nA: b\r\nC",
        b"GET\r\nA: b\r\n\r\n",
        b"G\nA: b\nC",
        b"\r\nG\r\nA: b\r\nC",
    ] {
        let mut hash = SEED;
        for from in 0..=text.len() {
            let first = OpenLine::of_headers(&text[..from]);
            let mut line = first;
            for n in from..=text.len() {
                line = line.and_then(|l| l.still_open(&text[..n]));
                fnv(&mut hash, &format!("{from}:{n}:{first:?}:{line:?}"));
            }
        }
        let _ = writeln!(
            out,
            "{} {hash:016x}",
            String::from_utf8_lossy(text).escape_debug()
        );
    }
    out
}

/// The HTTP/2 preface of a body, as the reassembly reads it.
fn prefaces() -> String {
    let mut out = String::new();
    for compat in COMPATS {
        let magic = h2_magic(compat);
        let mut hash = SEED;
        let _ = write!(out, "{compat:?} len={} ", Preface::len(compat));
        for n in 0..=magic.len() + 2 {
            let mut d = magic.to_vec();
            d.resize(n, b'x');
            let mut other = magic[..n.min(magic.len())].to_vec();
            if let Some(b) = other.last_mut() {
                *b ^= 1;
            }
            for data in [&d[..n.min(d.len())], &other[..]] {
                fnv(&mut hash, &format!("{:?}", Preface::of(data, compat)));
                for at in 0..=magic.len() + 2 {
                    fnv(
                        &mut hash,
                        &format!("{}", Preface::goes_on(data, at, compat)),
                    );
                }
            }
        }
        let _ = writeln!(out, "{hash:016x}");
    }
    out
}

/// The URI of a request and the messages of a frame, on their own.
#[allow(clippy::too_many_lines)]
fn targets() -> String {
    let mut out = String::new();
    let uris = [
        "",
        "/",
        "/a",
        "*",
        "h:80",
        "http",
        "http:/",
        "http://",
        "https://",
        "HTTP://h/p",
        "hTtPs://h/p?q",
        "http://h/p",
        "ftp://h/p",
        "/http://h",
    ];
    let hosts = ["", "h", "a.b:8080", "H"];
    let new = |uri: &str, capacity: usize| {
        let mut text = String::with_capacity(capacity);
        text.push_str(uri);
        Target::new(text)
    };
    let shown = |t: &Target| {
        format!(
            "{}|{:?}|{:?}|{}",
            t.uri(),
            t.full(),
            t.fields().collect::<Vec<_>>(),
            t.names_host()
        )
    };
    let mut all: Vec<Target> = Vec::new();
    for uri in uris {
        let plain = new(uri, uri.len() + 9);
        let _ = writeln!(out, "new {uri:?} {} cap={}", shown(&plain), plain.owned());
        let mut full = plain.clone();
        full.is_full();
        let _ = writeln!(out, "full {uri:?} {} cap={}", shown(&full), full.owned());
        for host in hosts {
            let mut at = plain.clone();
            at.at_host(host);
            let _ = writeln!(out, "host {uri:?} {host:?} {}", shown(&at));
            all.push(at);
        }
        all.push(plain);
        all.push(full);
    }
    for (i, a) in all.iter().enumerate() {
        let mut hash = SEED;
        for b in &all {
            fnv(&mut hash, &shown(&a.clone().in_place_of(b)));
        }
        let _ = writeln!(out, "in_place {i} {hash:016x}");
    }
    // (a URI that was added later: its lines come after the others, which do not depend on it)
    for uri in ["https:/x", "https:/", "http:/x"] {
        let plain = new(uri, uri.len() + 9);
        let _ = writeln!(
            out,
            "more new {uri:?} {} cap={}",
            shown(&plain),
            plain.owned()
        );
        let mut full = plain.clone();
        full.is_full();
        let _ = writeln!(out, "more full {uri:?} {}", shown(&full));
        for host in hosts {
            let mut at = plain.clone();
            at.at_host(host);
            let _ = writeln!(out, "more host {uri:?} {host:?} {}", shown(&at));
        }
        let mut hash = SEED;
        for b in &all {
            fnv(&mut hash, &shown(&plain.clone().in_place_of(b)));
            fnv(&mut hash, &shown(&b.clone().in_place_of(&full)));
        }
        let _ = writeln!(out, "more in_place {uri:?} {hash:016x}");
    }
    let msgs = [
        Msg::Request {
            target: new("/x", 40),
            tracked: true,
        },
        Msg::Response {
            interim: true,
            shown: false,
            at: 3,
        },
        Msg::Request {
            target: new("", 0),
            tracked: false,
        },
        Msg::Response {
            interim: false,
            shown: true,
            at: 0,
        },
    ];
    for (i, msg) in msgs.iter().enumerate() {
        for by in [0, 1, 1000] {
            let _ = writeln!(out, "moved {i} {by} {:?}", msg.clone().moved_by(by));
        }
    }
    for cap in [0, 4, 10] {
        let mut list: Vec<Msg> = Vec::with_capacity(cap);
        let mut sizes = Vec::new();
        for msg in msgs.iter().take(cap.min(4)) {
            list.push(msg.clone());
            sizes.push(msgs_size(&list));
        }
        let _ = writeln!(
            out,
            "size cap={cap} {sizes:?} {} {}",
            msgs_size(&list),
            list.capacity() * size_of::<Msg>()
        );
    }
    out
}

/// The facts `Read` keeps, and the bodies that take the packet for malformed.
fn reads_and_bodies() -> String {
    let mut out = String::new();
    let asked = [
        Asked::Nothing,
        Asked::Other,
        Asked::Head,
        Asked::Connect(None),
        Asked::Connect(Some(Authority { port: 443, id: 1 })),
    ];
    for finals in [0u8, 1, 2, 255] {
        for interim in [false, true] {
            for ask in asked {
                let read = Read {
                    finals,
                    interim,
                    asked: ask,
                    ..Read::default()
                };
                let _ = writeln!(
                    out,
                    "read {finals} {interim} {ask:?} {}",
                    read.any_message()
                );
            }
        }
    }
    for flag in 0..8u8 {
        let read = Read {
            ok: flag & 1 != 0,
            begins: flag & 2 != 0,
            rest: flag & 4 != 0,
            ..Read::default()
        };
        let _ = writeln!(out, "read flags {flag} {}", read.any_message());
    }
    let (gif, png) = (gif(), png());
    let mut bodies: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), Vec::new()),
        ("one".into(), b"<".to_vec()),
        ("two".into(), b"<a".to_vec()),
        ("text".into(), b"hello".to_vec()),
        ("magic".into(), super::H2_MAGIC.to_vec()),
    ];
    for n in 0..=gif.len() {
        bodies.push((format!("gif{n}"), gif[..n].to_vec()));
    }
    for n in 0..=png.len() {
        bodies.push((format!("png{n}"), png[..n].to_vec()));
    }
    for media in [Media::Open, Media::Xml, Media::Taken] {
        let mut hash = SEED;
        let mut trues = 0;
        for (name, body) in &bodies {
            let got = body_throws(media, body);
            trues += usize::from(got);
            fnv(&mut hash, &format!("{name}:{got}"));
        }
        let _ = writeln!(out, "throws {media:?} {trues} {hash:016x}");
    }
    let _ = writeln!(out, "hash {:016x}", hashed(&out));
    out
}

#[test]
fn http_state_is_unchanged() {
    let got = format!(
        "{}{}{}{}{}{}",
        noted(),
        joined(),
        open_lines(),
        prefaces(),
        targets(),
        reads_and_bodies()
    );
    for (got, want) in got.lines().zip(GOLDEN.lines()) {
        assert_eq!(got, want);
    }
    assert_eq!(got.lines().count(), GOLDEN.lines().count());
}
