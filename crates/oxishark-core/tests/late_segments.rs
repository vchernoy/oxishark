//! `tcp.reassembled_in` on segments that come when their message is finished. The rows are what
//! tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10 print for the same segments; the wider comparison is in
//! `tools/oracle/tcp_reassembled_in.py`.

#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};
use std::sync::Arc;

/// A segment from the server's `port`, in raw IPv4.
fn segment(port: u16, seq: usize, payload: &[u8]) -> Vec<u8> {
    let total = (40 + payload.len() as u16).to_be_bytes();
    let mut p = vec![0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0];
    p.extend([10, 0, 0, 2, 10, 0, 0, 1]);
    p.extend(port.to_be_bytes());
    p.extend(40000u16.to_be_bytes());
    p.extend((1000 + seq as u32).to_be_bytes());
    p.extend([0, 0, 0, 1, 0x50, 0x18, 3, 232, 0, 0, 0, 0]);
    p.extend(payload);
    p
}

/// `tcp.reassembled_in` of each segment (`from`, `to`) of `data`. `second`: with `-2`, but for the
/// frames that only the first pass knows.
fn run(
    (port, data): (u16, &[u8]),
    ranges: &[(usize, usize)],
    (compat, second): (Compat, bool),
) -> String {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    if second {
        flows.set_reassembled_in(Arc::default());
    }
    let mut out = Vec::new();
    for (i, &(from, to)) in ranges.iter().enumerate() {
        let data = segment(port, from, &data[from..to]);
        let f = flows.dissect(
            &Frame {
                number: i as u64 + 1,
                ts_sec: 1000,
                ts_nsec: i as u32 * 1_000_000,
                orig_len: data.len() as u32,
                linktype: 101,
                data: &data,
            },
            compat,
        );
        let shown = f.get_all("tcp.reassembled_in").collect::<Vec<_>>();
        out.push(if shown.is_empty() {
            "-".into()
        } else {
            shown.join(",")
        });
    }
    out.join(" ")
}

/// A message of HTTP, DNS and TLS and the port it comes from.
fn messages() -> [(u16, Vec<u8>); 3] {
    let http = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd".to_vec();
    let mut dns = vec![0, 25, 0, 7, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
    dns.extend(b"\x04h001\x02ab\0\0\x01\0\x01");
    let mut tls = vec![0x17, 3, 3, 0, 20];
    tls.extend(100..120u8);
    [(80, http), (53, dns), (443, tls)]
}

const NEWER: [Compat; 4] = [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46];

#[test]
fn a_late_segment_shows_the_frame_that_ended_its_message() {
    for (port, message) in messages() {
        let n = message.len();
        let data = message.repeat(2);
        let ranges = [
            (0, 8),
            (8, n), // the message is finished
            (0, 8), // from its first byte on, to its end at most: not shown
            (0, n),
            (3, 9), // from another one on
            (8, n),
            (n - 1, n + 3), // its last byte and new ones
            (0, n + 6),     // all of it and new ones
        ];
        let show = |compat| run((port, &data), &ranges, (compat, false));
        for compat in NEWER {
            assert_eq!(show(compat), "- - - - 2 2 2 2", "port {port}, {compat:?}");
        }
        assert_eq!(show(Compat::V40), "- - - - - - - -", "port {port}");
    }
}

/// With `-2` a retransmission past the end of the message does not show it, unless the next message
/// waits for more.
#[test]
fn the_second_pass_leaves_out_what_goes_past_the_message() {
    for (port, message) in messages() {
        let n = message.len();
        let data = message.repeat(2);
        // 4.6 calls the third segment a retransmission, the others call only the fourth one so.
        let ranges = [(0, 8), (8, n), (3, n + 6), (3, n + 6)];
        let show = |compat, second| run((port, &data), &ranges, (compat, second));
        for compat in NEWER {
            assert_eq!(show(compat, false), "- - 2 2", "port {port}, {compat:?}");
            let v46 = matches!(compat, Compat::V46 | Compat::V46Early);
            let two = if v46 { "- - - -" } else { "- - 2 -" };
            assert_eq!(show(compat, true), two, "port {port}, {compat:?}");
        }
        let ranges = [(0, 8), (8, n + 3), (3, n + 6)];
        let got = run((port, &data), &ranges, (Compat::V46, true));
        assert_eq!(got, "- - 2", "port {port}");
    }
}

#[test]
fn a_late_link_is_consumed_by_its_own_segment() {
    for (port, message) in messages() {
        let n = message.len();
        let data = message.repeat(2);
        let ranges = [
            (0, 8),
            (8, n),
            (3, 9),
            (n, n + 8),
            (n + 8, 2 * n),
            (n + 3, n + 9),
        ];
        for second in [false, true] {
            let show = |compat| run((port, &data), &ranges, (compat, second));
            for compat in NEWER {
                assert_eq!(show(compat), "- - 2 - - 5", "port {port}, {compat:?}");
            }
            assert_eq!(show(Compat::V40), "- - - - - -", "port {port}");
        }
    }
}
