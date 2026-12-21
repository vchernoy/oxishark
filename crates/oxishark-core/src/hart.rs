//! HART-IP over TCP (port 5094): which segments of a direction its dissector takes from HTTP.
//!
//! Only the effect on HTTP and the reassembly fields are modelled, not the HART-IP fields. Found with the oracle (identical on 4.2.2,
//! 4.4.19, 4.6.4 and 4.6.10; #98): see `docs/tshark-behaviour.md`.

/// What is left of the HART-IP message being read in one direction (none: nothing).
#[derive(Debug, Clone)]
pub(crate) enum State {
    /// This many bytes of a message of `total` bytes are still to come; `frames` are the frames
    /// that carried the message so far.
    Need {
        left: usize,
        total: usize,
        frames: Vec<u32>,
    },
    /// The start of a header (fewer than 8 bytes) and the frames that carried it; the next
    /// segment completes it.
    Head(Vec<u8>, Vec<u32>),
    /// A message that says it is 0 bytes long: reassembly never ends.
    Forever,
}

/// A message that took more than one segment and ends in this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Done {
    /// The length of the message (`tcp.reassembled.length`).
    pub length: usize,
    /// The frames that carried it, the last one this frame (`tcp.segment`).
    pub frames: Vec<u32>,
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

/// What HART-IP does with a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Took {
    /// Nothing: the segment goes on to the next dissector.
    No,
    /// The whole segment: HTTP sees nothing of it.
    All,
    /// A message ends in the segment and what follows (from this offset) does not start another:
    /// HTTP gets those bytes as a segment of their own.
    Rest(usize),
}

/// Feeds a segment payload of one direction (see [`Took`]). `reassemble` is TCP reassembly.
///
/// With reassembly a segment of three bytes starts a message, and a header cut short is joined
/// with the next segment; without it a header must be complete (8 bytes) and what is left of a
/// segment after the last message is dropped. With reassembly the message that ends in this
/// segment and began in an earlier one is returned as [`Done`].
#[allow(clippy::too_many_lines)]
pub(crate) fn feed(
    state: &mut Option<Box<State>>,
    p: &[u8],
    frame: u32,
    reassemble: bool,
) -> (Took, Option<Done>) {
    let starts = |d: &[u8]| valid(d) && (reassemble || d.len() >= 8);
    let joined;
    let mut done = None;
    // The frames of the message that starts at `at`, when it began in an earlier segment.
    let mut earlier: Vec<u32> = Vec::new();
    let (data, mut at) = match state.take().map(|b| *b) {
        Some(State::Forever) => {
            *state = Some(Box::new(State::Forever));
            return (Took::All, None);
        }
        Some(State::Head(mut h, mut frames)) => {
            h.extend_from_slice(p);
            frames.push(frame);
            if h.len() < 8 {
                *state = Some(Box::new(State::Head(h, frames)));
                return (Took::All, None);
            }
            if !valid(&h) {
                // Not a header, but the segments were joined all the same (reassembly of one
                // more segment); the message the bytes announce is not read.
                let done = reassemble.then_some(Done {
                    length: h.len(),
                    frames,
                });
                return (Took::All, done);
            }
            joined = h;
            earlier = frames;
            (joined.as_slice(), 0)
        }
        Some(State::Need {
            left,
            total,
            mut frames,
        }) => {
            frames.push(frame);
            if left > p.len() {
                *state = Some(Box::new(State::Need {
                    left: left - p.len(),
                    total,
                    frames,
                }));
                return (Took::All, None);
            }
            done = reassemble.then_some(Done {
                length: total,
                frames,
            });
            // What follows the end of the message has to look like a start again.
            if !p
                .get(left..)
                .is_some_and(|rest| rest.is_empty() || starts(rest))
            {
                return (Took::Rest(left), done);
            }
            (p, left)
        }
        None => {
            if !starts(p) {
                return (Took::No, None);
            }
            (p, 0)
        }
    };
    loop {
        let rest = data.get(at..).unwrap_or_default();
        let Some(len) = total(rest) else {
            // Nothing, or a header cut short.
            if reassemble && !rest.is_empty() {
                *state = Some(Box::new(State::Head(rest.to_vec(), vec![frame])));
            }
            return (Took::All, done);
        };
        if len == 0 {
            if reassemble {
                *state = Some(Box::new(State::Forever));
            }
            return (Took::All, done);
        }
        if len < 8 {
            // The joined header is a reassembled segment all the same.
            if !earlier.is_empty() {
                done = Some(Done {
                    length: data.len(),
                    frames: std::mem::take(&mut earlier),
                });
            }
            return (Took::All, done);
        }
        if len > rest.len() {
            let mut frames = std::mem::take(&mut earlier);
            if frames.is_empty() {
                frames.push(frame);
            }
            *state = Some(Box::new(State::Need {
                left: len - rest.len(),
                total: len,
                frames,
            }));
            return (Took::All, done);
        }
        if !earlier.is_empty() {
            // A header joined with a segment is one more segment of a reassembly: all the bytes
            // count, whatever the message length says.
            done = Some(Done {
                length: data.len(),
                frames: std::mem::take(&mut earlier),
            });
        }
        at += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether HART-IP takes any of the segment.
    fn feed(state: &mut Option<Box<State>>, p: &[u8], reassemble: bool) -> bool {
        super::feed(state, p, 0, reassemble).0 != Took::No
    }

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

    #[test]
    fn what_follows_the_end_of_a_message_goes_to_http() {
        for reassemble in [false, true] {
            let mut st = None;
            let mut first = header(20, 1, 0);
            first.extend([0; 6]); // 14 of 20 bytes
            assert_eq!(super::feed(&mut st, &first, 1, reassemble).0, Took::All);
            let mut next = vec![0; 6];
            next.extend(b"cde");
            assert_eq!(super::feed(&mut st, &next, 2, reassemble).0, Took::Rest(6));
            // The state is clean: the next segment starts afresh.
            assert_eq!(super::feed(&mut st, b"Host: a", 3, reassemble).0, Took::No);
        }
        // A rest that starts a message (a header of three bytes with reassembly on) is HART-IP's.
        let mut st = Some(Box::new(State::Need {
            left: 2,
            total: 10,
            frames: vec![1],
        }));
        assert_eq!(super::feed(&mut st, &[1, 2, 0, 1, 2], 2, true).0, Took::All);
        let mut st = Some(Box::new(State::Need {
            left: 2,
            total: 10,
            frames: vec![1],
        }));
        assert_eq!(
            super::feed(&mut st, &[1, 2, 0, 1, 2], 2, false).0,
            Took::Rest(2)
        );
    }

    #[test]
    fn a_message_of_several_segments_is_reported_where_it_ends() {
        let mut st = None;
        let mut m = header(30, 1, 0);
        m.extend([0; 22]);
        assert_eq!(super::feed(&mut st, &m[..3], 1, true), (Took::All, None));
        assert_eq!(super::feed(&mut st, &m[3..12], 2, true), (Took::All, None));
        let (took, done) = super::feed(&mut st, &m[12..], 3, true);
        assert_eq!(took, Took::All);
        assert_eq!(
            done,
            Some(Done {
                length: 30,
                frames: vec![1, 2, 3]
            })
        );
        // One segment is no reassembly, and without reassembly there are no fields.
        assert_eq!(super::feed(&mut st, &m, 4, true), (Took::All, None));
        let mut st = None;
        super::feed(&mut st, &m[..14], 1, false);
        assert_eq!(super::feed(&mut st, &m[14..], 2, false), (Took::All, None));
    }
}
