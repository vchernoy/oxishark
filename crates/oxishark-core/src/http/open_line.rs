//! The last line of headers of a message that is cut short, which the reassembly follows as
//! bytes come (`OpenLine`).

use super::{line, skip_blank, terminated};
use std::num::NonZeroU32;

/// The last line of headers whose blank line is still to come. Small, as many messages may wait.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OpenLine {
    /// Where it starts.
    start: u32,
    /// How many bytes were there; it does not end in them (the last one may be a CR).
    seen: NonZeroU32,
}

impl OpenLine {
    /// The headers of the message at the start of `d`, which [`super::extent`] found cut short
    /// ([`super::Need::OneMore`]). As long as the first line is not finished, or it is and no blank line
    /// comes, `extent` says so again when more bytes follow (see [`super::awaited`]).
    pub(crate) fn of_headers(d: &[u8]) -> Option<Self> {
        let first = skip_blank(d, 0);
        let (text, next) = line(d, first)?;
        let finished = terminated(d, first, text, next);
        Self::from(d, if finished { next } else { first }, 0)
    }

    /// The same after more bytes came: `None` when one of the lines behind it is blank, or when it
    /// was the first line and is finished.
    pub(crate) fn still_open(self, d: &[u8]) -> Option<Self> {
        Self::from(d, self.start as usize, self.seen.get() as usize)
    }

    fn from(d: &[u8], mut start: usize, seen: usize) -> Option<Self> {
        // (a long line that comes in many pieces is not searched from its start again)
        let new = d.get(seen.saturating_sub(1).max(start)..)?;
        if memchr::memchr2(b'\r', b'\n', new).is_some() {
            while let Some((t, n)) = line(d, start).filter(|(t, n)| terminated(d, start, t, *n)) {
                // (the first line starts at 0 or behind a CRLF, and has three bytes or more)
                if t.is_empty() || start <= 2 {
                    return None;
                }
                start = n;
            }
        }
        Some(Self {
            start: u32::try_from(start).ok()?,
            seen: u32::try_from(d.len()).ok().and_then(NonZeroU32::new)?,
        })
    }
}
