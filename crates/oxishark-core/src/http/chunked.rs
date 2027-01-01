//! Chunked bodies: where a chunked message ends, for the reassembly (`chunked_end`, with its
//! checkpoints) and for the dissection (`chunk_walk`), the chunk size lines as tshark reads them
//! (`size_line`), and the data of the chunks joined (`dechunk`).
//!
//! All of it is pure over the bytes of the body; the answers are [`Chunks`] and [`Walk`].

use super::{line, terminated};
use crate::dissect::Compat;

/// What the reassembly makes of the chunks that are there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chunks {
    /// The body is not complete: one more segment.
    More,
    /// The body is complete.
    End(Walk),
    /// The packet is malformed: nothing of the message is shown and nothing is waited for.
    Broken,
}

/// Where the dissection of a chunked body ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Walk {
    /// What comes after it is the next message.
    pub(crate) end: usize,
    /// The packet is malformed (see [`Walk::is_malformed`]): nothing more is read.
    pub(crate) broken: bool,
    /// It is so because a chunk is not all there: the data, or the two bytes behind it.
    pub(crate) lost: bool,
    /// The data of a chunk is not all there, so the message has no body for the export; with
    /// the data there and the two bytes behind it cut, the chunks so far are the body (observed
    /// with sizes that the reassembly does not wait for: `+1\r\na`).
    pub(crate) short: bool,
}

impl Walk {
    /// Whether tshark takes the packet for malformed. A last chunk with at most one byte behind
    /// it is an error up to 4.2 only (observed on 4.2.2, 4.4.7 and 4.6.4).
    pub(crate) fn is_malformed(self, compat: Compat) -> bool {
        self.broken && (self.lost || compat.is_40_or_42())
    }

    fn at(end: usize) -> Self {
        Self {
            end,
            broken: false,
            lost: false,
            short: false,
        }
    }
}

/// A finished chunk size line as tshark reads it (observed the same on 4.2.2, 4.4.7 and 4.6.4 with
/// one size line per capture).
pub(super) struct SizeLine {
    /// The size in front of the line, `None` if it is too big for tshark (above 0x80000000). It is
    /// what C's `strtoll` reads in base 16 (white space, a sign and `0x` are fine, no digits are
    /// 0, the greatest or least signed 64-bit number for one beyond them), cut to 32 bits: `-1` and
    /// `8000000000000005` are too big, `100000002` is 2, `-8000000000000005` is 0.
    pub(super) size: Option<usize>,
    /// The reassembly takes the line for a size too. It is stricter: digits, with `0x` or not, and
    /// behind them the end of the line, a space, a tab, a semicolon or a NUL. At any other line
    /// the body is complete.
    pub(super) awaited: bool,
}

pub(super) fn size_line(l: &[u8]) -> SizeLine {
    let blank = |c: &u8| matches!(c, b' ' | 9..=13);
    let text = l.get(l.iter().take_while(|c| blank(c)).count()..);
    let text = text.unwrap_or(&[]);
    let (minus, unsigned) = match text.split_first() {
        Some((b'-', t)) => (true, t),
        Some((b'+', t)) => (false, t),
        _ => (false, text),
    };
    let digits = match unsigned {
        [b'0', b'x' | b'X', t @ ..] if t.first().is_some_and(u8::is_ascii_hexdigit) => t,
        _ => unsigned,
    };
    let (mut value, mut count) = (Some(0u64), 0usize);
    while let Some(digit) = digits.get(count).and_then(|&c| char::from(c).to_digit(16)) {
        value = value
            .and_then(|v| v.checked_mul(16))
            .map(|v| v | u64::from(digit));
        count += 1;
    }
    let number = match value.and_then(|v| i64::try_from(v).ok()) {
        Some(v) if minus => -v,
        Some(v) => v,
        None if minus => i64::MIN,
        None => i64::MAX,
    };
    let fits = |v: u64| v <= 0x8000_0000;
    SizeLine {
        size: usize::try_from(number & 0xffff_ffff)
            .ok()
            .filter(|&n| fits(n as u64)),
        awaited: count > 0
            && unsigned.len() == l.len()
            && value.is_some_and(fits)
            && matches!(digits.get(count), None | Some(b' ' | b'\t' | b';' | 0)),
    }
}

/// Offset after the lines from `at` to a blank one, or to the last finished line.
fn trailers(d: &[u8], mut at: usize) -> usize {
    while let Some((t, after)) = line(d, at).filter(|(t, n)| terminated(d, at, t, *n)) {
        at = after;
        if t.is_empty() {
            break;
        }
    }
    at
}

/// Where in a chunked body a walk over the chunks begins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum WalkFrom {
    /// At its first size line.
    #[default]
    Start,
    /// At a size line behind a chunk.
    Size,
    /// At the end of a chunk's data, before its line end.
    DataEnd,
}

/// Whether the chunked body is complete, and where it ends, walking the chunks from `start`.
pub(crate) fn chunked_end(d: &[u8], start: usize, from: WalkFrom) -> Chunks {
    let mut pos = start;
    let mut data_ends = from == WalkFrom::DataEnd;
    loop {
        if data_ends {
            // Two bytes follow the chunk data, whatever they are (observed: `5\r\nhelloXX0\r\n` is
            // read like `5\r\nhello\r\n0\r\n`).
            pos = pos.saturating_add(2);
            if pos > d.len() {
                return Chunks::More;
            }
        }
        // A size line that is not finished yet is waited for.
        let Some((text, next)) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n)) else {
            return Chunks::More;
        };
        let of = size_line(text);
        match of.size.filter(|_| of.awaited) {
            Some(0) => {
                // Trailer lines up to a blank line. One finished line is enough, whatever it
                // says; no finished line is waited for, but a CR with nothing behind it makes the
                // packet malformed (observed on 4.2.2).
                return match line(d, next) {
                    Some((t, after)) if terminated(d, next, t, after) => {
                        Chunks::End(chunk_walk(d, pos, true))
                    }
                    Some((t, after)) if after > next + t.len() => Chunks::Broken,
                    _ => Chunks::More,
                };
            }
            Some(size) => pos = next.saturating_add(size),
            None => {
                return Chunks::End(chunk_walk(d, pos, pos > start || from != WalkFrom::Start));
            }
        }
        data_ends = true;
    }
}

/// Where the dissection of the chunks from `start` ends, once the reassembly takes the body for
/// complete or does not ask (`more`: there is a chunk in front of `start`). Observed: chunk data
/// that is not all there, or its size too big, makes the packet malformed, and on 4.2.2 a last
/// chunk with at most one byte behind it does too. An empty or unfinished line in place of a size
/// ends the body.
pub(super) fn chunk_walk(d: &[u8], start: usize, more: bool) -> Walk {
    let mut pos = start;
    loop {
        let found = line(d, pos).filter(|(t, n)| !t.is_empty() && terminated(d, pos, t, *n));
        let Some((text, next)) = found else {
            // Behind a chunk the rest is read as the start of a message, in front of the first one
            // it is all body.
            return Walk::at(if more || pos > start { pos } else { d.len() });
        };
        let size = size_line(text).size;
        if size == Some(0) {
            return Walk {
                broken: next + 1 >= d.len(),
                ..Walk::at(trailers(d, next))
            };
        }
        match size.and_then(|n| next.checked_add(n)) {
            Some(data_end) if data_end.saturating_add(2) <= d.len() => pos = data_end + 2,
            data_end => {
                return Walk {
                    end: d.len(),
                    broken: true,
                    lost: true,
                    short: data_end.is_none_or(|end| end > d.len()),
                };
            }
        }
    }
}

/// Where the data of the chunk at the start of `d` ends.
pub(crate) fn chunk_data_end(d: &[u8]) -> Option<usize> {
    let (text, next) = line(d, 0).filter(|(t, n)| terminated(d, 0, t, *n))?;
    let of = size_line(text);
    next.checked_add(of.size.filter(|_| of.awaited)?)
}

/// Offset in `d` up to which `chunked_end` from `from` has surely passed whole chunks: after each
/// chunk (size line, data, two bytes) that no later byte can change. Bytes before it need not be
/// kept to find the end of the body.
pub(crate) fn chunk_checkpoint(d: &[u8], from: usize) -> usize {
    let mut pos = from;
    while let Some((text, next)) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n)) {
        let of = size_line(text);
        let size = of.size.filter(|&n| of.awaited && n > 0);
        match size.and_then(|n| next.checked_add(n)?.checked_add(2)) {
            Some(end) if end <= d.len() => pos = end,
            _ => break,
        }
    }
    pos
}

/// The data of a chunked body, joined. Reads the chunks as [`chunk_walk`] does, and takes what is
/// there of a chunk that is cut short.
pub(crate) fn dechunk(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some((text, next)) = line(d, pos).filter(|(t, n)| terminated(d, pos, t, *n)) {
        let Some(size) = size_line(text).size.filter(|&n| n > 0) else {
            break;
        };
        let end = next.saturating_add(size).min(d.len());
        out.extend_from_slice(d.get(next..end).unwrap_or(&[]));
        pos = end + 2;
    }
    out
}

/// Whether the chunks end at the first one, if its line is there.
pub(crate) fn first_chunk_is_empty(d: &[u8]) -> Option<bool> {
    let (text, _) = line(d, 0).filter(|(text, _)| !text.is_empty())?;
    Some(size_line(text).size == Some(0))
}
