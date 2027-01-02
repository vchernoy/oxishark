//! Pins what the conversation table says of TLS and of DNS over TCP (`Conv::tls` and its helpers,
//! `Conv::dns`, and what they share with the HTTP half through `payload`) so that the code can
//! move between modules without changing an answer. Conversations of TLS records (handshakes of
//! TLS 1.2 and 1.3, a certificate over several records and segments, records of every type, the
//! alerts, records that run past the end of a segment, bad versions and lengths, `SSLv2` hellos, data
//! without a hello) and of DNS messages (queries and answers, several to a segment, one over
//! several segments, prefixes that lie, zero lengths, garbage, mDNS) are cut into segments in
//! several ways, disturbed (repeated, swapped, lost, cut by the snaplen, sent again early, closed
//! by a zero window) and fed as whole frames to a table on every compat level with the
//! preferences, the field plan, the tap and the limits varied, on ports of TLS and of DNS and on
//! ports of neither. The harness is that of `web_pin_tests`. What every frame returns is hashed and
//! compared with `tls_pin_golden.txt`, which was recorded from the code before it moved.
//!
//! To record it again (only when the output is meant to change, never in a move): write `got` of
//! `flow_tls_is_unchanged` to a file for one run, run it twice to see that the bytes are the same,
//! and take the write out; `touch` this file before the next run, as `include_str!` may not see a
//! file that was written in the same second.

use super::web_pin_tests::{
    COMPATS, Item, Lcg, SEED, Script, Spoil, Style, fnv, raw, run, segments, setups,
};
use std::fmt::Write as _;

const GOLDEN: &str = include_str!("tls_pin_golden.txt");

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from((i * 7 + usize::from(seed)) % 251).unwrap_or(0))
        .collect()
}

fn be24(n: usize) -> [u8; 3] {
    let n = u32::try_from(n).unwrap_or(0).to_be_bytes();
    [n[1], n[2], n[3]]
}

fn record(kind: u8, version: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, version[0], version[1]];
    out.extend(u16::try_from(body.len()).unwrap_or(0).to_be_bytes());
    out.extend(body);
    out
}

fn shake(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(be24(body.len()));
    out.extend(body);
    out
}

fn client_hello(sni: &str, v13: bool, session: usize) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend(bytes(32, 1));
    body.push(u8::try_from(session).unwrap_or(0));
    body.extend(bytes(session, 9));
    body.extend([0, 6, 0x13, 0x01, 0xc0, 0x2f, 0x00, 0x9c, 1, 0]);
    let mut ext = Vec::new();
    let name = sni.as_bytes();
    ext.extend([0, 0]);
    ext.extend(u16::try_from(name.len() + 5).unwrap_or(0).to_be_bytes());
    ext.extend(u16::try_from(name.len() + 3).unwrap_or(0).to_be_bytes());
    ext.push(0);
    ext.extend(u16::try_from(name.len()).unwrap_or(0).to_be_bytes());
    ext.extend(name);
    if v13 {
        ext.extend([0, 0x2b, 0, 3, 2, 3, 4]);
    }
    body.extend(u16::try_from(ext.len()).unwrap_or(0).to_be_bytes());
    body.extend(ext);
    shake(1, &body)
}

fn server_hello(v13: bool, session: usize) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend(bytes(32, 2));
    body.push(u8::try_from(session).unwrap_or(0));
    body.extend(bytes(session, 9));
    body.extend([
        if v13 { 0x13 } else { 0xc0 },
        if v13 { 0x01 } else { 0x2f },
        0,
    ]);
    if v13 {
        body.extend([0, 6, 0, 0x2b, 0, 2, 3, 4]);
    } else {
        body.extend([0, 0]);
    }
    shake(2, &body)
}

fn certificate(size: usize) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(be24(size + 3));
    body.extend(be24(size));
    body.extend(bytes(size, 3));
    shake(11, &body)
}

const V12: [u8; 2] = [3, 3];
const V10: [u8; 2] = [3, 1];

fn c(body: Vec<u8>) -> Item {
    (true, body)
}

fn s(body: Vec<u8>) -> Item {
    (false, body)
}

#[allow(clippy::too_many_lines)]
fn tls_scripts() -> Vec<Script> {
    let script = |name, items| Script {
        name,
        port: None,
        items,
    };
    let hello = |v13, session| record(22, V10, &client_hello("example.org", v13, session));
    let mut out = vec![
        script(
            "hs12",
            vec![
                c(hello(false, 0)),
                s(record(22, V12, &server_hello(false, 0))),
                s(record(22, V12, &certificate(700))),
                s(record(22, V12, &shake(14, &[]))),
                c(record(22, V12, &shake(16, &bytes(66, 4)))),
                c(record(20, V12, &[1])),
                c(record(22, V12, &bytes(40, 5))),
                s(record(20, V12, &[1])),
                s(record(22, V12, &bytes(40, 6))),
                c(record(23, V12, &bytes(120, 7))),
                s(record(23, V12, &bytes(300, 8))),
                c(record(21, V12, &[1, 0])),
                s(record(21, V12, &[1, 0])),
            ],
        ),
        script(
            "hs13",
            vec![
                c(hello(true, 32)),
                s(record(22, V12, &server_hello(true, 32))),
                s(record(20, V12, &[1])),
                s(record(23, V12, &bytes(900, 2))),
                c(record(20, V12, &[1])),
                c(record(23, V12, &bytes(60, 3))),
                s(record(23, V12, &bytes(2000, 4))),
                c(record(23, V12, &bytes(33, 5))),
            ],
        ),
        script(
            "big_cert",
            vec![
                c(hello(false, 0)),
                s(record(22, V12, &server_hello(false, 0))),
                s({
                    let cert = certificate(6000);
                    let mut out = record(22, V12, &cert[..3000]);
                    out.extend(record(22, V12, &cert[3000..]));
                    out
                }),
                s(record(22, V12, &shake(14, &[]))),
                c(record(22, V12, &shake(16, &bytes(66, 4)))),
            ],
        ),
        script(
            "one_record_of_16k",
            vec![
                c(hello(false, 0)),
                s(record(22, V12, &server_hello(false, 0))),
                s(record(23, V12, &bytes(16384, 1))),
                c(record(23, V12, &bytes(10, 1))),
            ],
        ),
        script(
            "alerts",
            vec![
                c(hello(false, 0)),
                s(record(21, V12, &[2, 40])),
                c(record(21, V12, &[1, 0])),
                s(record(21, V12, &[2])),
                s(record(21, V12, &bytes(30, 1))),
            ],
        ),
        script(
            "bad_records",
            vec![
                c(record(0x99, V12, &bytes(20, 1))),
                s(record(22, [1, 2], &bytes(20, 1))),
                c(record(23, V12, &[])),
                s(record(22, V12, &[])),
                c(record(24, V12, &bytes(10, 1))),
                s(vec![22, 3, 3, 0x50, 0x00, 1, 2, 3]),
                c(vec![23, 3, 3]),
                c(vec![22, 3]),
                s(vec![0x16]),
            ],
        ),
        script(
            "sslv2",
            vec![
                c(vec![
                    0x80, 0x2e, 0x01, 0x03, 0x01, 0x00, 0x15, 0x00, 0x00, 0x00, 0x10,
                ]
                .into_iter()
                .chain(bytes(0x2e, 1))
                .collect()),
                s(bytes(40, 2)),
            ],
        ),
        script(
            "resume",
            vec![
                c(hello(false, 32)),
                s(record(22, V12, &server_hello(false, 32))),
                s(record(20, V12, &[1])),
                s(record(22, V12, &bytes(40, 6))),
                c(record(20, V12, &[1])),
                c(record(22, V12, &bytes(40, 5))),
                c(record(23, V12, &bytes(50, 5))),
            ],
        ),
        script(
            "no_hello",
            vec![
                c(record(23, V12, &bytes(100, 1))),
                s(record(23, V12, &bytes(100, 2))),
                c(record(23, V12, &bytes(5, 3))),
            ],
        ),
        script(
            "text_after",
            vec![
                c(hello(false, 0)),
                s(record(22, V12, &server_hello(false, 0))),
                c(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec()),
                s(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
                c(record(23, V12, &bytes(20, 1))),
            ],
        ),
        script(
            "text_before",
            vec![
                c(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec()),
                s(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
                c(hello(false, 0)),
                s(record(22, V12, &server_hello(false, 0))),
            ],
        ),
        script(
            "two_hellos",
            vec![
                c(hello(false, 0)),
                c(hello(true, 0)),
                s(record(22, V12, &server_hello(false, 0))),
                s(record(22, V12, &server_hello(true, 0))),
                c(record(23, V12, &bytes(20, 1))),
            ],
        ),
        script(
            "raw_text",
            vec![
                raw(true, b"plain text that is no tls"),
                raw(false, b"and the same back"),
            ],
        ),
    ];
    // the same handshake with the records cut in the middle of a header or a body by the script
    let mut cut = Vec::new();
    for (i, item) in out[0].items.iter().enumerate() {
        let (client, data) = item;
        let at = 1 + (i * 3) % data.len().max(2);
        cut.push((*client, data[..at.min(data.len())].to_vec()));
        cut.push((*client, data[at.min(data.len())..].to_vec()));
    }
    // a record that ends inside a segment, and what follows it in the segment
    let first = record(22, V12, &bytes(100, 1));
    let second = record(23, V12, &bytes(80, 2));
    let mut mid = first[55..].to_vec();
    mid.extend(&second[..15]);
    out.push(script(
        "tail_record",
        vec![
            c(first[..55].to_vec()),
            c(mid),
            c(second[15..].to_vec()),
            s(second.clone()),
        ],
    ));
    let mut mid = first[55..].to_vec();
    mid.extend(b"GET /tail HTTP/1.1\r\nHost: h\r\n\r\n");
    out.push(script(
        "tail_text",
        vec![
            c(first[..55].to_vec()),
            c(mid),
            s(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
        ],
    ));
    let text = record(22, V10, b"GET /in HTTP/1.1\r\nHost: h\r\n\r\n");
    out.push(script(
        "text_in_record",
        vec![
            c(text[..15].to_vec()),
            c(text[15..].to_vec()),
            s(first[..60].to_vec()),
            s(first[60..].to_vec()),
        ],
    ));
    out.push(script("hs12_cut", cut));
    out
}

fn name(labels: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in labels {
        out.push(u8::try_from(l.len()).unwrap_or(0));
        out.extend(l.as_bytes());
    }
    out.push(0);
    out
}

fn dns_message(id: u16, response: bool, qtype: u16, answers: usize, extra: usize) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend(if response { [0x81, 0x80] } else { [0x01, 0x00] });
    out.extend([0, 1]);
    out.extend(u16::try_from(answers).unwrap_or(0).to_be_bytes());
    out.extend([0, 0, 0, 0]);
    out.extend(name(&["www", "example", "org"]));
    out.extend(qtype.to_be_bytes());
    out.extend([0, 1]);
    for n in 0..answers {
        out.extend([0xc0, 0x0c]);
        out.extend(qtype.to_be_bytes());
        out.extend([0, 1, 0, 0, 1, 0x2c]);
        let data: Vec<u8> = if qtype == 1 {
            vec![10, 0, 0, u8::try_from(n).unwrap_or(0)]
        } else {
            bytes(extra.max(4), 1)
        };
        out.extend(u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
        out.extend(data);
    }
    out
}

fn framed(message: Vec<u8>) -> Vec<u8> {
    let mut out = u16::try_from(message.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    out.extend(message);
    out
}

fn dns_scripts() -> Vec<Script> {
    let script = |name, items| Script {
        name,
        port: None,
        items,
    };
    let q = |id| c(framed(dns_message(id, false, 1, 0, 0)));
    let a = |id, n| s(framed(dns_message(id, true, 1, n, 0)));
    let mut two = framed(dns_message(1, false, 1, 0, 0));
    two.extend(framed(dns_message(2, false, 28, 0, 0)));
    let mut two_back = framed(dns_message(1, true, 1, 2, 0));
    two_back.extend(framed(dns_message(2, true, 28, 1, 16)));
    let mut lie = framed(dns_message(5, false, 1, 0, 0));
    lie[1] = lie[1].wrapping_add(40);
    vec![
        script("dns_one", vec![q(1), a(1, 2)]),
        script(
            "dns_many",
            vec![q(1), q(2), q(3), a(2, 1), a(1, 3), a(3, 0), q(4), a(4, 1)],
        ),
        script("dns_together", vec![c(two), s(two_back)]),
        script(
            "dns_big",
            vec![
                q(1),
                s(framed(dns_message(1, true, 16, 30, 120))),
                q(2),
                s(framed(dns_message(2, true, 1, 200, 0))),
            ],
        ),
        script(
            "dns_lie",
            vec![c(lie), s(framed(dns_message(5, true, 1, 1, 0)))],
        ),
        script(
            "dns_zero",
            vec![
                c(vec![0, 0]),
                c(vec![0, 0, 0, 0]),
                q(1),
                s(vec![0, 1, 0]),
                s(vec![0, 2]),
            ],
        ),
        script(
            "dns_garbage",
            vec![
                c(bytes(60, 1)),
                s(bytes(5, 2)),
                c(framed(bytes(30, 3))),
                s(framed(vec![0xff; 20])),
                q(1),
            ],
        ),
        script("dns_short", vec![c(vec![0, 40, 1, 2, 3]), s(vec![0])]),
        script(
            "dns_axfr",
            vec![
                c(framed(dns_message(7, false, 252, 0, 0))),
                s(framed(dns_message(7, true, 1, 5, 0))),
                s(framed(dns_message(7, true, 1, 5, 0))),
                s(framed(dns_message(7, true, 1, 1, 0))),
            ],
        ),
        script(
            "dns_then_text",
            vec![q(1), a(1, 1), raw(true, b"GET /x HTTP/1.1\r\n\r\n")],
        ),
    ]
}

/// Scripts added after the first recording (their lines come after the old ones).
fn tls_scripts_more() -> Vec<Script> {
    let script = |name, port, items| Script { name, port, items };
    let first = record(22, V12, &bytes(100, 1));
    let second = record(23, V12, &bytes(80, 2));
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    // a record in four pieces, the last one with the start of the next record behind it: when a
    // piece goes missing, the segment that reaches past the end of the record is read from there
    let mut end = first[80..].to_vec();
    end.extend(&second[..15]);
    let pieces = |end: Vec<u8>| {
        vec![
            c(first[..30].to_vec()),
            c(first[30..55].to_vec()),
            c(first[55..80].to_vec()),
            c(end),
            c(second[15..].to_vec()),
            s(reply.clone()),
        ]
    };
    let mut end_text = first[80..].to_vec();
    end_text.extend(b"GET /tail HTTP/1.1\r\nHost: h\r\n\r\n");
    // the conversation is started from the port that TLS owns
    let hello = record(22, V10, &client_hello("example.org", false, 0));
    let hello_from = vec![
        c(hello.clone()),
        s(record(22, V12, &server_hello(false, 0))),
        s(record(22, V12, &certificate(300))),
        c(record(23, V12, &bytes(40, 1))),
        s(record(23, V12, &bytes(40, 2))),
    ];
    // a record and the first bytes of a request behind it; the rest of the request follows
    let mut head = record(23, V12, &bytes(20, 1));
    head.extend(b"GE");
    let split = vec![
        c(hello),
        s(record(22, V12, &server_hello(false, 0))),
        c(head),
        c(b"T /f HTTP/1.1\r\nHost: h\r\n\r\n".to_vec()),
        s(reply.clone()),
    ];
    let hello_from_b = hello_from.clone();
    vec![
        script("hole_tail", None, pieces(end)),
        script("hole_tail_text", None, pieces(end_text)),
        script("owner_calls", Some(12345), hello_from.clone()),
        script("owner_calls_cut", Some(12345), {
            let mut cut = Vec::new();
            for (client, data) in hello_from {
                let at = data.len() / 2;
                cut.push((client, data[..at].to_vec()));
                cut.push((client, data[at..].to_vec()));
            }
            cut
        }),
        script("two_owners", Some(993), hello_from_b),
        script("text_split", None, split.clone()),
        script("text_split_fin", None, split),
    ]
}

fn report_more(got: &mut String) {
    let spoils = [
        ("clean", Spoil::None),
        ("lose", Spoil::Lose),
        ("swap", Spoil::Swap),
        ("reverse", Spoil::Reverse),
        ("fragment", Spoil::Fragment),
        ("repeat", Spoil::Repeat),
    ];
    lines(
        got,
        ("more", &tls_scripts_more(), [443, 7000, 993, 80]),
        &spoils,
    );
}

fn lines(
    got: &mut String,
    (group, scripts, ports): (&str, &[Script], [u16; 4]),
    spoils: &[(&str, Spoil)],
) {
    let styles = [
        ("whole", Style::Whole),
        ("joined", Style::Joined),
        ("cut3", Style::Cut(3)),
        ("cut40", Style::Cut(40)),
        ("cut700", Style::Cut(700)),
        ("stream9", Style::Stream(9)),
    ];
    let setups = setups();
    for (n, script) in scripts.iter().enumerate() {
        for (s, &(style_name, style)) in styles.iter().enumerate() {
            for (k, &(spoil_name, spoil)) in spoils.iter().enumerate() {
                let port = script.port.unwrap_or(ports[(n + s + k) % ports.len()]);
                let wanted = spoil == Spoil::None
                    || (matches!(style, Style::Whole | Style::Cut(40)) && (n + k) % 2 == 0)
                    || (n + s) % 5 == k % 5;
                // (a capture cut in pieces of a few bytes is long for the big scripts)
                let size: usize = script.items.iter().map(|(_, d)| d.len()).sum();
                let tiny = matches!(style, Style::Cut(3) | Style::Stream(9));
                if !wanted || (tiny && size > 1500) {
                    continue;
                }
                let mut rng = Lcg(SEED ^ ((n as u64) << 16 | (s as u64) << 8 | k as u64));
                let mut packets = segments(
                    script,
                    (style, spoil),
                    port,
                    u8::try_from(n % 7).unwrap_or(0),
                    &mut rng,
                );
                if script.name.ends_with("_fin") {
                    // the last segment that has data from the client carries the FIN
                    if let Some(p) = packets
                        .iter_mut()
                        .rev()
                        .find(|p| p.from_client && !p.payload.is_empty())
                    {
                        p.flags |= 0x01;
                    }
                }
                let mut line = format!("{group}.{}.{style_name}.{spoil_name}.{port}", script.name);
                for compat in COMPATS {
                    let mut hash = SEED;
                    for setup in setups {
                        let (h, _, _) = run(compat, setup, &packets);
                        fnv(&mut hash, &h.to_string());
                    }
                    let _ = write!(line, " {:08x}", hash >> 32);
                }
                let _ = writeln!(got, "{line} frames={}", packets.len());
            }
        }
    }
}

fn report() -> String {
    let mut got = String::new();
    let spoils = [
        ("clean", Spoil::None),
        ("repeat", Spoil::Repeat),
        ("swap", Spoil::Swap),
        ("lose", Spoil::Lose),
        ("snap", Spoil::Snap),
        ("resync", Spoil::Resync),
        ("probe", Spoil::Probe),
    ];
    let tls_ports: [u16; 4] = [443, 7000, 993, 80];
    let dns_ports: [u16; 4] = [53, 5353, 7000, 853];
    lines(&mut got, ("tls", &tls_scripts(), tls_ports), &spoils);
    lines(&mut got, ("dns", &dns_scripts(), dns_ports), &spoils);
    report_more(&mut got);
    got
}

#[test]
fn flow_tls_is_unchanged() {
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
