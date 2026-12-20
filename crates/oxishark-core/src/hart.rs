//! HART-IP over TCP (port 5094): which segments of a direction its dissector takes from HTTP.
//!
//! Only this is modelled, not the HART-IP fields. Found with the oracle (identical on 4.2.2,
//! 4.4.19, 4.6.4 and 4.6.10; #98): see `docs/tshark-behaviour.md`.

/// What is left of the HART-IP message being read in one direction (none: nothing).
#[derive(Debug, Clone)]
pub(crate) enum State {
    /// This many bytes of a message are still to come.
    Need(usize),
    /// The start of a header (fewer than 8 bytes); the next segment completes it.
    Head(Vec<u8>),
    /// A message that says it is 0 bytes long: reassembly never ends.
    Forever,
}

/// The first byte after the version (message type) is 0 to 3 or 15, the next (message id) 0 to 3.
fn valid(d: &[u8]) -> bool {
    matches!(d, [_, 0..=3 | 15, 0..=3, ..])
}

/// The length at bytes 6 and 7 of a header (it counts the 8 header bytes).
fn total(d: &[u8]) -> Option<usize> {
    match d {
        [_, _, _, _, _, _, hi, lo, ..] => Some(usize::from(u16::from_be_bytes([*hi, *lo]))),
        _ => None,
    }
}

/// Feeds a segment payload of one direction; true when HART-IP takes the segment (HTTP sees
/// nothing of it). `reassemble` is TCP reassembly.
///
/// With reassembly a segment of three bytes starts a message, and a header cut short is joined
/// with the next segment; without it a header must be complete (8 bytes) and what is left of a
/// segment after the last message is dropped.
pub(crate) fn feed(state: &mut Option<Box<State>>, p: &[u8], reassemble: bool) -> bool {
    let starts = |d: &[u8]| valid(d) && (reassemble || d.len() >= 8);
    let joined;
    let (data, mut at) = match state.take().map(|b| *b) {
        Some(State::Forever) => {
            *state = Some(Box::new(State::Forever));
            return true;
        }
        Some(State::Head(mut h)) => {
            h.extend_from_slice(p);
            if h.len() < 8 {
                *state = Some(Box::new(State::Head(h)));
                return true;
            }
            if !valid(&h) {
                return true;
            }
            joined = h;
            (joined.as_slice(), 0)
        }
        Some(State::Need(n)) => {
            if n > p.len() {
                *state = Some(Box::new(State::Need(n - p.len())));
                return true;
            }
            // What follows the end of the message has to look like a start again.
            if !p
                .get(n..)
                .is_some_and(|rest| rest.is_empty() || starts(rest))
            {
                return true;
            }
            (p, n)
        }
        None => {
            if !starts(p) {
                return false;
            }
            (p, 0)
        }
    };
    loop {
        let rest = data.get(at..).unwrap_or_default();
        let Some(len) = total(rest) else {
            // Nothing, or a header cut short.
            if reassemble && !rest.is_empty() {
                *state = Some(Box::new(State::Head(rest.to_vec())));
            }
            return true;
        };
        if len == 0 {
            if reassemble {
                *state = Some(Box::new(State::Forever));
            }
            return true;
        }
        if len < 8 {
            return true;
        }
        if len > rest.len() {
            *state = Some(Box::new(State::Need(len - rest.len())));
            return true;
        }
        at += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(total: u16, kind: u8, id: u8) -> Vec<u8> {
        let mut h = vec![0, kind, id, 0, 0, 0];
        h.extend(total.to_be_bytes());
        h
    }

    #[test]
    fn three_bytes_start_a_message_only_with_reassembly() {
        let mut st = None;
        assert!(feed(&mut st, &[0, 1, 2], true));
        let mut st = None;
        assert!(!feed(&mut st, &[0, 1, 2], false));
        let mut st = None;
        assert!(!feed(&mut st, &[0, 4, 2], true));
        let mut st = None;
        assert!(!feed(&mut st, &[0, 1, 4], true));
    }

    #[test]
    fn a_message_takes_the_segments_up_to_its_length() {
        for reassemble in [false, true] {
            let mut st = None;
            let mut first = header(30, 1, 0);
            first.extend([0; 4]); // 12 of 30 bytes
            assert!(feed(&mut st, &first, reassemble));
            assert!(feed(&mut st, &[b'x'; 10], reassemble)); // 22 of 30
            assert!(feed(&mut st, &[b'x'; 8], reassemble)); // done
            assert!(!feed(&mut st, b"Host: a\r\n\r\n", reassemble));
        }
    }

    #[test]
    fn a_length_of_zero_takes_everything_with_reassembly_only() {
        let mut st = None;
        assert!(feed(&mut st, &header(0, 1, 0), true));
        assert!(feed(&mut st, b"Host: a\r\n\r\n", true));
        let mut st = None;
        assert!(feed(&mut st, &header(0, 1, 0), false));
        assert!(!feed(&mut st, b"Host: a\r\n\r\n", false));
    }

    #[test]
    fn a_header_cut_short_is_joined_with_the_next_segment() {
        // Three bytes that start a message, and a text segment that gives it a huge length.
        let mut st = None;
        assert!(feed(&mut st, &[0, 1, 2], true));
        assert!(feed(&mut st, b"Host: a\r\n\r\n", true));
        assert!(feed(&mut st, b"Host: a\r\n\r\n", true));
        // The rest of a message that does not look like a header: the next segment is lost with it.
        let mut st = None;
        let mut first = header(8, 1, 0);
        first.extend([0, 9, 9]);
        assert!(feed(&mut st, &first, true));
        assert!(feed(&mut st, b"Host: a\r\n\r\n", true));
        assert!(!feed(&mut st, b"Host: a\r\n\r\n", true));
    }
}
