//! The tests of `OpenLine` against `extent`.

use super::*;

/// The headers so far, split anywhere, wait for [`OpenLine`] only when they do for [`extent`],
/// which reads all of them again (#893).
#[test]
fn an_open_line_waits_as_long_as_the_whole_message_does() {
    let heads: &[&[u8]] = &[
        b"no message",
        b"GET / HTTP/1.1",
        b"HTTP/1.1 200 OK",
        b"\r\nPOST /a",
        b"ICY 200",
    ];
    let ends: &[&[u8]] = &[b"\r\n", b"\n", b"\r", b"\r\r\n", b"\n\r"];
    let lines: &[&[u8]] = &[
        b"X: y",
        b"no colon",
        b"GET / HTTP/1.1",
        b"Content-Length: 3",
        b" ",
    ];
    let wait = |d: &[u8]| {
        let mut f = Fields::scratch(Compat::V46);
        extent(d, Reply::Plain, &mut f).0 == Extent::More(Need::OneMore)
    };
    let mut waits = 0;
    for (n, head) in heads.iter().enumerate() {
        for pick in 0..ends.len() * lines.len() * ends.len() {
            let (one, two) = (pick % ends.len(), pick / ends.len() / lines.len());
            let mut d = head.to_vec();
            d.extend_from_slice(ends[one]);
            d.extend_from_slice(lines[pick / ends.len() % lines.len()]);
            d.extend_from_slice(ends[two]);
            d.extend_from_slice(b"A: b\r\n\r\n");
            for step in 1..5 {
                let mut open: Option<OpenLine> = None;
                for at in (n % 3 + 1..=d.len()).step_by(step) {
                    let part = &d[..at];
                    open = open.and_then(|line| line.still_open(part));
                    let known = open.is_some();
                    assert!(!known || wait(part), "{}", part.escape_ascii());
                    // Otherwise all of it is read again, as the reassembly does.
                    open = open.or_else(|| {
                        let more = wait(part);
                        more.then(|| OpenLine::of_headers(part)).flatten()
                    });
                    assert_eq!(open.is_some(), wait(part), "{}", part.escape_ascii());
                    waits += u32::from(known);
                }
            }
        }
    }
    assert!(waits > 5000);
}
