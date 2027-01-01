use super::*;

#[test]
fn a_blank_line_and_two_lengths_are_malformed_items() {
    let malformed = |d: &[u8], cut| {
        let mut f = Fields::default();
        dissect(d, false, cut, &mut f);
        assert!(!f.chain().contains(&"_ws.malformed"));
        f.fieldless_protocol("_ws.malformed")
    };
    for (data, expected) in [
        (&b"GET / HTTP/1.1\r\n\r\n"[..], false),
        (b"\r\nGET / HTTP/1.1\r\n\r\n", true),
        (b"\nGET / HTTP/1.1\r\n\r\n", false),
        (b"GET / HTTP/1.1\r\n\r\n\r\nGET / HTTP/1.1\r\n\r\n", true),
        (b"GET / HTTP/1.1\r\n\r\n\r\n", false),
        (
            b"GET / HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: gzip\r\n\r\nab",
            true,
        ),
        (
            b"GET / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nContent-Length: 2\r\n\r\nab",
            true,
        ),
        (
            b"GET / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nContent-Length: x\r\n\r\nab",
            false,
        ),
        (
            b"GET / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab",
            false,
        ),
    ] {
        assert_eq!(malformed(data, false), expected, "{}", data.escape_ascii());
    }
    // Only in front of printable bytes, and of one only when more of them were not captured.
    assert!(blank_before(b"\r\nab", 0, 2, false) && !blank_before(b"\r\n\0b", 0, 2, false));
    assert!(blank_before(b"\r\na", 0, 2, true) && !blank_before(b"\r\na", 0, 2, false));
}

#[test]
fn every_method_is_found_at_the_start_of_a_line() {
    for name in METHODS {
        assert!(name.len() <= LONGEST_METHOD);
        assert_eq!(method(name.as_bytes()), Some(name.as_bytes()));
        let line = format!("{name} {}", "x".repeat(100));
        assert_eq!(method(line.as_bytes()), Some(name.as_bytes()));
    }
    assert_eq!(method(&[b'x'; 100]), None);
    assert_eq!(method(b"GETS / HTTP/1.1"), None);
}

#[test]
fn long_lines_still_use_the_first_terminator() {
    for len in [15, 16, 31, 32, 63, 64, 1000, 65536] {
        let mut data = vec![b'x'; len];
        data.extend_from_slice(b" HTTP/1.1");
        let end = data.len();
        assert!(!heuristic(&data));
        data.push(b'\r');
        assert!(!heuristic(&data));
        data.extend_from_slice(b"\nHost: test\n\r");
        assert!(heuristic(&data));
        assert_eq!(
            line(&data, 0).map(|(l, n)| (l.len(), n)),
            Some((end, end + 2))
        );
        assert_eq!(
            line(&data, end + 2),
            Some((b"Host: test".as_slice(), end + 13))
        );
        assert_eq!(line(&data, end + 13), Some((b"".as_slice(), end + 14)));
    }
}

#[test]
fn ports_500_and_199_take_a_segment_by_its_payload() {
    let get = b"GET /a HTTP/1.1\r\nHost: \r\n\r\n"; // 27 bytes
    let long = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n"; // 28 bytes
    for (src, dst) in [(40001, 500), (500, 40001)] {
        assert_eq!(tcp_owner(src, dst, get, Compat::V42), Owner::Http);
        assert_eq!(tcp_owner(src, dst, long, Compat::V42), Owner::Other);
    }
    let delete = b"DELETE /a HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(tcp_owner(40001, 199, long, Compat::V46), Owner::Http);
    assert_eq!(tcp_owner(40001, 199, delete, Compat::V46), Owner::Other);
    // The next port is looked at when the first one does not take the segment.
    assert_eq!(tcp_owner(199, 8080, long, Compat::V46), Owner::Http);
    assert_eq!(tcp_owner(199, 8080, delete, Compat::V46), Owner::Other);
    assert!(by_heuristic(199, 40001));
    assert!(!by_heuristic(199, 8080));
}
