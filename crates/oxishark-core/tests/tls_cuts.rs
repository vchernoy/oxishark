//! TLS records that the capture cuts, and `tls.resumed`. The expectations are what tshark 4.2.2,
//! 4.4.19, 4.6.4 and 4.6.10 show for the same segments; see "TLS records that the capture cuts" in
//! `docs/tshark-behaviour.md` and `tools/oracle/tls_cuts.py`.

#![allow(clippy::expect_used, clippy::indexing_slicing)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

/// One segment: whether the server sent it, its payload, and how much of it was captured.
type Segment<'a> = (bool, &'a [u8], usize);

fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("a small record");
    [&[kind, 3, 3], &len.to_be_bytes()[..], body].concat()
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u8::try_from(body.len()).expect("a small message");
    [&[kind, 0, 0, len], body].concat()
}

/// The version, random and session id of a hello, then `rest`.
fn hello(kind: u8, session: &[u8], rest: &[u8]) -> Vec<u8> {
    let len = u8::try_from(session.len()).expect("a session id");
    let head = [&[3, 3], &[5; 32][..], &[len], session].concat();
    message(kind, &[&head, rest].concat())
}

/// The protocols above TCP and the values of `names` for every segment of one connection.
fn rows(compat: Compat, segments: &[Segment<'_>], names: &[&str]) -> Vec<String> {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let (mut client_seq, mut server_seq) = (1u32, 1u32);
    let mut out = Vec::new();
    for (number, &(server, payload, captured)) in (1..).zip(segments) {
        let size = u16::try_from(40 + payload.len()).expect("a small segment");
        let [hi, lo] = size.to_be_bytes();
        let mut d = vec![0x45, 0, hi, lo, 0, 1, 0, 0, 64, 6, 0, 0];
        let (client, https) = ([10, 0, 0, 1, 0x9c, 0x41], [10, 0, 0, 2, 1, 187]);
        let [from, to] = if server {
            [https, client]
        } else {
            [client, https]
        };
        d.extend_from_slice(&from[..4]);
        d.extend_from_slice(&to[..4]);
        d.extend_from_slice(&from[4..]);
        d.extend_from_slice(&to[4..]);
        let (seq, ack) = if server {
            (&mut server_seq, client_seq)
        } else {
            (&mut client_seq, server_seq)
        };
        d.extend_from_slice(&seq.to_be_bytes());
        d.extend_from_slice(&ack.to_be_bytes());
        *seq += u32::from(size) - 40;
        d.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        d.extend_from_slice(payload);
        d.truncate(40 + captured);
        let fr = Frame {
            number,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::from(size),
            linktype: 101,
            data: &d,
        };
        let f = flows.dissect(&fr, compat);
        let chain = f.chain().iter().skip_while(|p| **p != "tcp").skip(1);
        let mut row = chain.copied().collect::<Vec<_>>().join(":");
        for name in names {
            row.push(' ');
            row.push_str(&f.get_all(name).collect::<Vec<_>>().join(","));
        }
        out.push(row);
    }
    out
}

const RELEASES: [Compat; 4] = [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46];

#[test]
fn a_cut_segment_shows_the_records_up_to_the_cut() {
    let first = record(22, &hello(2, &[], &[0xc0, 0x2f, 0]));
    let flight = [first.clone(), record(22, &message(12, &[4; 60]))].concat();
    let next = record(23, &[9; 20]);
    let names = [
        "tls.record.length",
        "tls.handshake.type",
        "tls.handshake.ciphersuite",
        "tls.app_data",
    ];
    for compat in RELEASES {
        for (captured, want) in [
            (0, ""),
            // (the header of the first record is not all there)
            (4, "tls:_ws.short   "),
            (5, "tls:_ws.short 42   "),
            // (the version of a ServerHello comes first)
            (10, "tls:_ws.short 42   "),
            (11, "tls:_ws.short 42 2  "),
            (first.len() - 1, "tls:_ws.short 42 2 0xc02f "),
            (first.len(), "tls:_ws.short 42 2 0xc02f "),
            (first.len() + 4, "tls:_ws.short 42 2 0xc02f "),
            (first.len() + 5, "tls:_ws.short 42,64 2 0xc02f "),
            (flight.len(), "tls 42,64 2,12 0xc02f "),
        ] {
            let sent = [(true, &flight[..], captured), (true, &next[..], next.len())];
            let got = rows(compat, &sent, &names);
            let want = if captured == 0 { "   " } else { want };
            assert_eq!(got[0].trim_end(), want.trim_end(), "{compat:?} {captured}");
            // The segment behind the cut one is read from its first byte.
            assert!(got[1].starts_with("tls 20 "), "{compat:?} {captured}");
        }
    }
}

#[test]
fn application_data_and_alerts_need_their_bytes() {
    let names = [
        "tls.record.length",
        "tls.app_data",
        "tls.alert_message.level",
    ];
    let data = record(23, &[9; 3]);
    let alert = record(21, &[2, 40]);
    let sealed = record(21, &[9; 26]);
    for compat in RELEASES {
        for (sent, captured, want) in [
            (&data, 7, "tls:_ws.short 3"),
            (&data, 8, "tls 3 090909"),
            (&alert, 5, "tls:_ws.short 2"),
            (&alert, 6, "tls:_ws.short 2"),
            (&alert, 7, "tls 2  2"),
            // (an encrypted alert is only a label)
            (&sealed, 6, "tls 26"),
        ] {
            let got = rows(compat, &[(false, sent, captured)], &names);
            assert_eq!(got[0].trim_end(), want, "{compat:?} {captured}");
        }
    }
}

#[test]
fn a_message_over_two_records_needs_its_first_piece_and_its_own_bytes() {
    let done = message(14, &[]);
    let whole = hello(1, &[], &[0, 2, 0xc0, 0x2f, 1, 0]);
    let first = record(22, &whole[..20]);
    let second = record(22, &[&whole[20..], &done].concat());
    let names = ["tls.handshake.type", "tls.handshake.fragment.count"];
    for compat in RELEASES {
        for (cuts, want) in [
            ([first.len(), second.len()], ["tls", "tls 1,14 2"]),
            // The cut takes only the message behind it.
            (
                [first.len(), second.len() - 4],
                ["tls", "tls:_ws.short 1 2"],
            ),
            ([first.len(), second.len() - 5], ["tls", "tls"]),
            ([first.len() - 1, second.len()], ["tls", "tls"]),
        ] {
            let sent = [(false, &first[..], cuts[0]), (false, &second[..], cuts[1])];
            let got = rows(compat, &sent, &names);
            let got = got.iter().map(|row| row.trim_end()).collect::<Vec<_>>();
            assert_eq!(got, want, "{compat:?} {cuts:?}");
        }
    }
}

/// The session id does not tell it: a server may return the one of the client and still do the whole
/// handshake (#1292).
#[test]
fn a_change_cipher_spec_without_server_hello_done_resumes_the_session() {
    let client = record(22, &hello(1, &[7; 32], &[0, 2, 0xc0, 0x2f, 1, 0]));
    let server = |session: &[u8]| record(22, &hello(2, session, &[0xc0, 0x2f, 0]));
    let (done, change) = (record(22, &message(14, &[])), record(20, &[1]));
    for session in [&[7; 32][..], &[]] {
        for (parts, want) in [
            (vec![server(session), change.clone()], ["", "1"]),
            (
                vec![[&server(session)[..], &done].concat(), change.clone()],
                ["", ""],
            ),
            (vec![[&server(session)[..], &change].concat()], ["1", ""]),
        ] {
            let mut sent = vec![(false, &client[..], client.len())];
            sent.extend(parts.iter().map(|p| (true, &p[..], p.len())));
            for compat in RELEASES {
                let got = rows(compat, &sent, &["tls.resumed"]);
                for (row, want) in got[1..].iter().zip(want) {
                    assert_eq!(row.trim_end(), format!("tls {want}").trim_end());
                }
            }
        }
    }
}
