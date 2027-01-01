//! What a SYN leaves for the analyzers: the place in the stream where the data of the client begins.
//! They keep nothing before the packet after it, and get its sequence number then.
#![allow(clippy::unwrap_used)]

use oxishark_core::Frame;
use oxiwatch::Stream;

const SYN: u8 = 2;
const PSH: u8 = 8;
const ACK: u8 = 16;

/// An Ethernet frame of the client (port 40000) or of the server.
fn segment(client: bool, port: u16, (seq, ack): (u32, u32), flags: u8, data: &[u8]) -> Vec<u8> {
    let ends = [(1, 40000), (2, port)];
    let [from, to] = if client { ends } else { [ends[1], ends[0]] };
    let mut out = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
    out.extend(u16::try_from(40 + data.len()).unwrap().to_be_bytes());
    out.extend([0, 1, 0, 0, 64, 6, 0, 0, 10, 0, 0, from.0, 10, 0, 0, to.0]);
    out.extend([from.1, to.1].map(u16::to_be_bytes).concat());
    out.extend([seq, ack].map(u32::to_be_bytes).concat());
    out.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    out.extend(data);
    out
}

/// The rows of a log about a connection in which the client sends `first` in two segments and the
/// server answers.
fn rows(log: &str, port: u16, (first, answer): (&[u8], &[u8]), swapped: bool) -> Vec<String> {
    let (one, two) = first.split_at(first.len() / 2);
    let middle = 1000 + u32::try_from(one.len()).unwrap();
    let end = 1000 + u32::try_from(first.len()).unwrap();
    let mut halves = [
        segment(true, port, (1000, 5000), PSH | ACK, one),
        segment(true, port, (middle, 5000), PSH | ACK, two),
    ];
    if swapped {
        halves.reverse();
    }
    let mut frames = vec![
        segment(true, port, (999, 0), SYN, &[]),
        segment(false, port, (4999, 1000), SYN | ACK, &[]),
    ];
    frames.extend(halves);
    frames.push(segment(false, port, (5000, end), PSH | ACK, answer));
    let mut stream = Stream::new(false);
    for (n, data) in (1..).zip(&frames) {
        stream.frame(&Frame {
            number: n,
            ts_sec: 1_700_000_000 + n,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).unwrap(),
            linktype: 1,
            data,
        });
    }
    stream.end();
    let found = stream.finished().filter(|row| row.spec.path == log);
    // (without the time and the random id)
    found
        .map(|row| row.row.cells().skip(2).collect::<Vec<_>>().join(" "))
        .collect()
}

/// A TLS 1.2 `ClientHello` for the server name `a.test`.
fn client_hello() -> Vec<u8> {
    let name = [&[0, 0, 0, 11, 0, 9, 0, 0, 6][..], b"a.test"].concat();
    let mut hello = vec![3, 3];
    hello.extend([7; 32]);
    hello.extend([0, 0, 2, 0xc0, 0x2f, 1, 0, 0, 15]);
    hello.extend(name);
    let size = u8::try_from(hello.len()).unwrap();
    [&[22, 3, 1, 0, size + 4, 1, 0, 0, size][..], &hello].concat()
}

#[test]
fn the_first_message_is_read_when_its_halves_come_in_the_wrong_order() {
    let request = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    let hello = client_hello();
    let alert = [21, 3, 3, 0, 2, 2, 40];
    for (log, port, first, answer, holds) in [
        ("http", 80, &request[..], &response[..], "GET h /a"),
        ("ssl", 443, &hello, &alert, "a.test"),
        (
            "ssh",
            22,
            b"SSH-2.0-c\r\n",
            b"SSH-2.0-s\r\n",
            "SSH-2.0-c SSH-2.0-s",
        ),
    ] {
        let messages = (first, answer);
        let want = rows(log, port, messages, false);
        assert_eq!(want.len(), 1, "{log}");
        assert!(want[0].contains(holds), "{log}: {want:?}");
        assert_eq!(rows(log, port, messages, true), want, "{log}");
    }
}
