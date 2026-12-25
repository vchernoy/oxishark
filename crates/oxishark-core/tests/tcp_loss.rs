//! HTTP and DNS over TCP under loss, reordering and repeats (#87, #88): what tshark shows for the
//! cases of `tools/corpus/gen_tcp_cases.py` that script what a server sends (`LOSS_SCRIPTS` there
//! says what the steps mean), as recorded from tshark 4.2.2 and 4.6.4 in `golden/tcp_loss_*.txt`.
//! 4.4.7 shows what 4.2.2 does.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};
use std::fmt::Write;

const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const SYN: u8 = 0x02;
const FIN: u8 = 0x01;

/// Where the server's data is cut into pieces.
const CUTS: [usize; 6] = [0, 30, 80, 180, 280, 330];

/// A TLS record with this much application data.
fn record(len: u8) -> Vec<u8> {
    let mut r = vec![23, 3, 3, 0, len];
    r.resize(5 + usize::from(len), 0xaa);
    r
}

fn dns(ident: u8, answer: bool, size: usize, filler: &[u8]) -> Vec<u8> {
    let flags = if answer { [0x81, 0x80] } else { [1, 0] };
    let mut m = vec![0, ident, flags[0], flags[1], 0, 1, 0, 0, 0, 0, 0, 0, 4];
    m.extend(format!("h{ident:03}").bytes());
    m.extend(b"\x04test\x00\x00\x01\x00\x01");
    m.extend(filler.iter().cycle().take(size));
    let mut out = u16::try_from(m.len()).unwrap().to_be_bytes().to_vec();
    out.extend(m);
    out
}

/// What the client asks and the server sends.
fn talk(kind: &str) -> (Vec<u8>, Vec<u8>) {
    let get = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
    let body = "0123456789".repeat(30);
    let reply = match kind {
        "length" => format!(
            "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 300\r\n\r\n{body}\
             HTTP/1.1 404 N\r\nContent-Length: 100\r\n\r\n{}",
            &body[..100]
        ),
        "chunks" => format!(
            "HTTP/1.1 200 OK\r\nServer: xyz\r\nTransfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n\
             HTTP/1.1 404 N\r\nContent-Length: 50\r\n\r\n{}",
            format!("3c\r\n{}\r\n", &body[..60]).repeat(5),
            &body[..50]
        ),
        "close" => format!(
            "HTTP/1.1 200 OK\r\nServer: a.example.test\r\nConnection: close\r\n\r\n{body}{body}"
        ),
        "dns" | "answers" => {
            let filler: &[u8] = match kind {
                "dns" => &[0],
                _ => &[0, 0x5a, 1, 9, 0],
            };
            let sizes = [(0, 0), (1, 150), (2, 0), (3, 200), (4, 0)];
            let data = sizes
                .iter()
                .flat_map(|&(n, size)| dns(n, true, size, filler));
            return (dns(9, false, 0, &[0]), data.collect());
        }
        "tls" => return (record(20), [record(60), record(220), record(95)].concat()),
        _ => unreachable!("{kind}"),
    };
    (get, reply.into_bytes())
}

struct Talk {
    flows: Flows,
    compat: Compat,
    port: u16,
    /// Frames so far, and the time in milliseconds.
    frames: u64,
    now: u32,
    /// The frames of the server that show a message or a reassembly, as the golden files have them.
    seen: String,
}

impl Talk {
    /// `kept`: how much of the data the capture has.
    fn send(&mut self, client: bool, (seq, ack): (usize, usize), flags: u8, d: &[u8], kept: usize) {
        let ports = if client {
            [40000, self.port]
        } else {
            [self.port, 40000]
        };
        let mut tcp: Vec<u8> = ports.iter().flat_map(|p| p.to_be_bytes()).collect();
        tcp.extend(u32::try_from(seq).unwrap().to_be_bytes());
        tcp.extend(u32::try_from(ack).unwrap().to_be_bytes());
        tcp.extend([5 << 4, flags, 0x10, 0, 0, 0, 0, 0]);
        tcp.extend(d);
        let (a, b) = if client { (1, 2) } else { (2, 1) };
        let total = u16::try_from(20 + tcp.len()).unwrap().to_be_bytes();
        let mut p = vec![2, 0, 0, 0, 0, b, 2, 0, 0, 0, 0, a, 8, 0];
        p.extend([0x45, 0, total[0], total[1], 0, 0, 0, 0, 64, 6, 0, 0]);
        p.extend([10, 0, 0, a, 10, 0, 0, b]);
        p.extend(tcp);
        self.frames += 1;
        let f = self.flows.dissect(
            &Frame {
                number: self.frames,
                ts_sec: u64::from(1000 + self.now / 1000),
                ts_nsec: self.now % 1000 * 1_000_000,
                orig_len: u32::try_from(p.len()).unwrap(),
                linktype: 1,
                data: &p[..54 + kept.min(d.len())],
            },
            self.compat,
        );
        self.now += 1;
        let all = |name| f.get_all(name).collect::<Vec<_>>().join(",");
        let ids: Vec<String> = f
            .get_all("dns.id")
            .map(|id| {
                let id = u16::from_str_radix(id.trim_start_matches("0x"), 16).unwrap();
                id.to_string()
            })
            .collect();
        let ids = ids.join(",") + &all("tls.record.length");
        let codes = all("http.response.code");
        let (length, segments) = (all("tcp.reassembled.length"), all("tcp.segment"));
        let shows = ![&codes, &ids, &length].iter().all(|v| v.is_empty());
        if !client && shows {
            let space = if self.seen.is_empty() { "" } else { " " };
            let n = self.frames;
            write!(self.seen, "{space}{n}={codes}{ids}:{length}:{segments}").unwrap();
        }
    }
}

fn play(compat: Compat, kind: &str, script: &str) -> String {
    let (ask, blob) = talk(kind);
    let end = blob.len();
    let cuts = |n: &str| *CUTS.get(n.parse::<usize>().unwrap()).unwrap_or(&end);
    let mut t = Talk {
        flows: Flows::new(Prefs::default(), Limits::default()),
        compat,
        port: match kind {
            "dns" | "answers" => 53,
            "tls" => 443,
            _ => 80,
        },
        frames: 0,
        now: 0,
        seen: String::new(),
    };
    let (mut c, s) = (1001, 5001);
    let steps = script.strip_prefix("n ").unwrap_or_else(|| {
        t.send(true, (1000, 0), SYN, b"", 0);
        t.send(false, (5000, 1001), SYN | ACK, b"", 0);
        t.send(true, (1001, 5001), ACK, b"", 0);
        t.send(true, (1001, 5001), ACK | PSH, &ask, usize::MAX);
        c += ask.len();
        script
    });
    for step in steps.split(' ') {
        let (kind, n) = step.split_at(1);
        match kind {
            "g" => t.now += 400,
            "a" => {
                let to = if n.is_empty() { end } else { cuts(n) };
                t.send(true, (c, s + to), ACK, b"", 0);
            }
            "d" => {
                for _ in 0..4 {
                    t.send(true, (c, s + cuts(&n[2..])), ACK, b"", 0);
                }
            }
            "k" => {
                let at = cuts(n);
                let byte = if at > 0 { blob[at - 1] } else { 0 };
                t.send(false, (s + at - 1, c), ACK, &[byte], usize::MAX);
            }
            "F" => t.send(false, (s + end, c), FIN | ACK, b"", 0),
            _ => {
                let piece = step.trim_end_matches('F');
                let fin = if piece == step { 0 } else { FIN };
                let (piece, kept) = piece.split_once('.').unwrap_or((piece, ""));
                let (piece, skip) = piece.split_once('+').unwrap_or((piece, "0"));
                let (first, last) = piece.split_once('-').unwrap_or((piece, piece));
                let at = cuts(first) + skip.parse::<usize>().unwrap();
                let to = cuts(&(last.parse::<usize>().unwrap() + 1).to_string());
                let kept = kept.parse().unwrap_or(usize::MAX);
                t.send(false, (s + at, c), fin | ACK | PSH, &blob[at..to], kept);
            }
        }
    }
    t.seen
}

fn check(golden: &str, releases: &[Compat]) {
    let mut cases = 0;
    let mut wrong = String::new();
    for line in golden.lines().filter(|l| !l.starts_with('#')) {
        let mut parts = line.split(" | ");
        let (kind, script) = (parts.next().unwrap(), parts.next().unwrap());
        let want = parts.next().unwrap_or("").trim();
        for &compat in releases {
            let got = play(compat, kind, script.trim_end_matches(" |"));
            if got != want {
                writeln!(
                    wrong,
                    "{compat:?} {kind} | {script}\n  want {want}\n  got  {got}"
                )
                .unwrap();
            }
        }
        cases += 1;
    }
    assert_eq!(cases, 313);
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn like_tshark_4_2_and_4_4() {
    let golden = include_str!("golden/tcp_loss_4.2.txt");
    check(golden, &[Compat::V40, Compat::V42, Compat::V44]);
}

#[test]
fn like_tshark_4_6() {
    let golden = include_str!("golden/tcp_loss_4.6.txt");
    check(golden, &[Compat::V46Early, Compat::V46]);
}

/// A fast retransmission that fills the hole of a waiting message completes it, on 4.6 too, where
/// one of data seen before is not read by itself (tshark 4.2.2, 4.4.7 and 4.6.4 alike).
#[test]
fn a_fast_retransmission_completes_the_message_it_belongs_to() {
    for (kind, script, want) in [
        // The last segment of the response is the one sent again.
        (
            "length",
            "0 1 3 4 5 ddd2 2 a F",
            "9=404:: 14=200:351:5,6,14,7,8,9",
        ),
        ("length", "0-1 3-5 ddd2 2 F", "6=404:: 11=200:351:5,11,6"),
        (
            "dns",
            "0 1 3 4 5 ddd2 2 a F",
            "5=0:: 7=2:: 9=3,4:229:7,8,9 14=1:179:5,6,14,7",
        ),
        (
            "tls",
            "0 1 3 4 5 ddd2 2 a F",
            "6=60:65:5,6 9=95:100:8,9 14=220:225:6,14,7,8",
        ),
        ("tls", "0-1 3-5 ddd2 2 F", "5=60:: 6=95:: 11=220:225:5,11,6"),
        // It completes nothing here, and the segments behind it do.
        (
            "tls",
            "0 1 2 3 4 ddd2 2-3 5 F",
            "6=60:65:5,6 9=220:225:6,7,8,9 15=95:100:9,15",
        ),
    ] {
        for compat in [
            Compat::V40,
            Compat::V42,
            Compat::V44,
            Compat::V46Early,
            Compat::V46,
        ] {
            assert_eq!(
                play(compat, kind, script),
                want,
                "{compat:?} {kind} {script}"
            );
        }
    }
}

/// A server that sends the same response again and again, far apart: the numbers may be more than
/// 2^31 behind a message that was put together from several segments.
#[test]
fn messages_more_than_2_gib_after_a_reassembled_one() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let mut t = Talk {
        flows: Flows::new(Prefs::default(), Limits::default()),
        compat: Compat::V42,
        port: 80,
        frames: 0,
        now: 0,
        seen: String::new(),
    };
    t.send(true, (1000, 0), SYN, b"", 0);
    t.send(false, (5000, 1001), SYN | ACK, b"", 0);
    t.send(true, (1001, 5001), ACK, b"", 0);
    t.send(false, (5001, 1001), ACK | PSH, &reply[..20], usize::MAX);
    t.send(false, (5021, 1001), ACK | PSH, &reply[20..], usize::MAX);
    for offset in [1 << 30, (1 << 31) - 100, (1 << 31) + 1000, 3 << 30] {
        t.send(true, (1001, 5001 + offset), ACK, b"", 0);
        let at = (5001 + offset, 1001);
        t.send(false, at, ACK | PSH, reply, usize::MAX);
    }
    assert_eq!(t.seen, "5=200:43:4,5 7=200:: 9=200:: 11=200:: 13=200::");
}

/// Segments are ordered by the number that tshark shows, which is the one in the packet when
/// relative numbers or the analysis are off.
#[test]
fn an_ack_in_front_of_the_data_with_the_numbers_of_the_packets() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let shown = |analyze, relative| {
        let prefs = Prefs {
            analyze,
            relative,
            ..Prefs::default()
        };
        let mut t = Talk {
            flows: Flows::new(prefs, Limits::default()),
            compat: Compat::V42,
            port: 80,
            frames: 0,
            now: 0,
            seen: String::new(),
        };
        t.send(true, (1001, 5011), ACK, b"", 0);
        t.send(false, (5001, 1001), ACK | PSH, &reply[..20], usize::MAX);
        t.send(false, (5021, 1001), ACK | PSH, &reply[20..], usize::MAX);
        t.seen
    };
    assert_eq!(shown(true, true), "");
    assert_eq!(shown(true, false), "3=200:43:2,3");
    assert_eq!(shown(false, true), "3=200:43:2,3");
}
