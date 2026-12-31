//! TLS records that continue in later segments, put together by sequence number as tshark does.
//!
//! Every rule was observed on tshark 4.2.2, 4.4.7 and 4.6.4 with hand-made segments (issues #819,
//! #820 and #823); see "TLS records and lost or reordered segments" in `docs/tshark-behaviour.md`.
//!
//! A direction holds a list of records in the making. A lost segment leaves its record waiting;
//! the segments behind the hole start records of their own, and a late segment completes the old
//! one. The list and the bytes of a record are bounded, and [`Held::size`] counts them for the
//! table's limits.

use crate::dissect::Compat;
use crate::flow::flag;
use crate::reasm::{Built, Late, Segments};
use std::collections::BTreeMap;

/// Records of one direction that wait at the same time; the oldest one goes first.
const MAX_WAITING: usize = 8;
/// The frames listed for one record.
const MAX_FRAMES: usize = 1 << 16;
/// What a piece of [`Record::early`] takes beside its bytes, roughly.
const PIECE: usize = 64;

/// A record in the making.
#[derive(Debug, Clone)]
pub(crate) struct Record {
    /// The sequence number of its first byte.
    start: u32,
    /// Its size, once its header is known. Before that the dissector asks for one more segment.
    need: Option<usize>,
    /// The bytes received in order from the start.
    data: Vec<u8>,
    /// Bytes behind a hole, by their offsets. The pieces do not overlap.
    early: BTreeMap<usize, Vec<u8>>,
    /// The memory `early` takes.
    early_size: usize,
    /// The offset of the data of each frame that took part, in the order they came.
    frames: Vec<(usize, u32)>,
    /// The segments that took part. One whose bytes differ from the held ones is counted and not
    /// listed.
    count: u32,
    /// A segment already held came again while the header was not known: the next one is taken
    /// twice.
    twice: bool,
}

impl Record {
    fn new(start: u32, data: Vec<u8>, frame: u32, seen: bool) -> Self {
        Self {
            start,
            need: cut_record(&data, seen),
            data,
            early: BTreeMap::new(),
            early_size: 0,
            frames: vec![(0, frame)],
            count: 1,
            twice: false,
        }
    }

    /// Where the record ends, as far as known: a segment that starts before that is part of it.
    fn end(&self) -> usize {
        self.need.unwrap_or(self.data.len())
    }

    /// Whether a segment of `len` bytes at offset `rel` belongs to the record.
    fn takes(&self, rel: i32, len: usize, flagged: bool) -> bool {
        match usize::try_from(rel) {
            Err(_) => false,
            // A repeat of the first segment is not looked at, unless it reaches past the end.
            // Then one the analysis did not flag is read on its own once the header is known.
            Ok(0) => len > self.end() && (flagged || self.need.is_none()),
            // Before the header is known: the segment right after what is there, too.
            Ok(rel) => rel < self.end() || (self.need.is_none() && rel == self.end()),
        }
    }

    fn add(&mut self, off: usize, bytes: &[u8], frame: u32) {
        self.count += 1;
        let common = self.data.len().saturating_sub(off).min(bytes.len());
        let same = common == 0 || self.data.get(off..off + common) == bytes.get(..common);
        if same && self.frames.len() < MAX_FRAMES {
            self.frames.push((off, frame));
        }
        // Nothing past the end of the record is held.
        let bytes = match self.need {
            Some(n) => bytes
                .get(..n.saturating_sub(off).min(bytes.len()))
                .unwrap_or(bytes),
            None => bytes,
        };
        if off > self.data.len() {
            self.add_early(off, bytes);
            return;
        }
        self.data
            .extend_from_slice(bytes.get(self.data.len() - off..).unwrap_or(&[]));
        while let Some(piece) = self.early.first_entry() {
            if *piece.key() > self.data.len() {
                break;
            }
            let (at, bytes) = piece.remove_entry();
            self.early_size -= bytes.len() + PIECE;
            self.data
                .extend_from_slice(bytes.get(self.data.len() - at..).unwrap_or(&[]));
        }
    }

    /// Keeps the parts of `bytes` that no piece has yet.
    fn add_early(&mut self, off: usize, bytes: &[u8]) {
        let end = off + bytes.len();
        let before = self.early.range(..=off).next_back();
        let mut at = before.map_or(off, |(o, b)| off.max(o + b.len()));
        while at < end {
            let next = self.early.range(at..).next();
            let (stop, resume) = next.map_or((end, end), |(o, b)| (end.min(*o), o + b.len()));
            if let Some(new) = bytes.get(at - off..stop - off).filter(|n| !n.is_empty()) {
                self.early_size += new.len() + PIECE;
                self.early.insert(at, new.to_vec());
            }
            at = resume;
        }
    }

    /// The `tcp.reassembled.length` and `tcp.segment*` fields of the frame that ends the record.
    fn fields(&mut self, length: usize) -> Vec<(&'static str, String)> {
        // (in the order of their data; a repeated segment after the first one)
        self.frames.sort_by_key(|(off, _)| *off);
        let mut out = vec![
            ("tcp.reassembled.length", length.to_string()),
            ("tcp.segment.count", self.count.to_string()),
        ];
        out.extend(
            self.frames
                .iter()
                .map(|(_, n)| ("tcp.segment", n.to_string())),
        );
        out.push(("tcp.segments", "1".to_string()));
        out
    }

    fn size(&self) -> usize {
        size_of::<Self>()
            + self.data.capacity()
            + self.early_size
            + self.frames.capacity() * size_of::<(usize, u32)>()
    }
}

/// What a segment does to the records of its direction.
pub(crate) enum Step {
    /// It is part of no waiting record: TLS reads it, from the byte `skip` on.
    Alone { skip: usize },
    /// The analysis flagged it and it is part of no waiting record, or it holds nothing new:
    /// nothing is read.
    Dropped,
    /// It is part of a record that still waits. `header`: TLS was asked and wants more, so the
    /// frame shows TLS. `tail` is where the bytes behind the record start in the segment (behind a
    /// hole, the segment that reaches past the end of the record). `shown` are the bytes held so
    /// far when this segment brought the end of the record's header.
    Waits {
        header: bool,
        tail: Option<usize>,
        shown: Option<Vec<u8>>,
    },
    /// It ends a record: the bytes TLS reads and their sequence number, and the fields that list
    /// the segments.
    Ends {
        data: Vec<u8>,
        start: u32,
        /// How much of `data` is the reassembled part.
        length: usize,
        tcp: Vec<(&'static str, String)>,
        segments: Segments,
    },
}

/// How the sequence analysis marked a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mark {
    /// Not at all, or (tshark 4.6) as out of order only.
    Plain,
    /// A spurious retransmission: it counts in a record and starts none.
    Spurious,
    /// A retransmission, out of order or a keep-alive: it counts in a record, starts none and is
    /// not read, or (tshark 4.6) read only when it ends a record.
    Flagged { read: bool },
}

impl Mark {
    /// `flags` are the analysis flags of a segment that is `flagged` when they keep it from the
    /// dissectors.
    pub(crate) fn new(flagged: bool, flags: u16, compat: Compat) -> Self {
        let v46 = matches!(compat, Compat::V46 | Compat::V46Early);
        let on = |f: u16| flags & f != 0;
        let only_late = v46 && on(flag::OUT_OF_ORDER) && !on(flag::RETRANSMISSION);
        if !flagged || only_late {
            Self::Plain
        } else if on(flag::SPURIOUS_RETRANSMISSION) {
            Self::Spurious
        } else {
            Self::Flagged { read: v46 }
        }
    }
}

/// The records of one direction that wait for bytes.
#[derive(Debug, Clone, Default)]
pub(crate) struct Held {
    waiting: Vec<Record>,
    /// The sequence numbers of the last record put together: a segment that starts inside it is
    /// looked at from its end on.
    done: Option<Built>,
    /// What the segment just read shows of that one.
    pub late: Late,
}

#[allow(clippy::cast_possible_wrap)]
fn distance(from: u32, to: u32) -> i32 {
    to.wrapping_sub(from) as i32
}

impl Held {
    pub(crate) fn size(&self) -> usize {
        size_of::<Self>() + self.waiting.iter().map(Record::size).sum::<usize>()
    }

    /// The bytes `data` of `frame`, from sequence number `start` on, wait for the rest.
    pub(crate) fn hold(&mut self, start: u32, data: Vec<u8>, frame: u32, seen: bool) {
        // The last record put together ends where this one starts.
        if let Some(last) = self.done.as_mut().filter(|d| distance(start, d.end) > 0) {
            last.end = start;
        }
        if self.waiting.len() >= MAX_WAITING {
            self.waiting.remove(0);
        }
        self.waiting.push(Record::new(start, data, frame, seen));
    }

    /// Whether any record waits for bytes.
    pub(crate) fn waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Whether a segment of `len` bytes is part of a waiting record.
    pub(crate) fn waits(&self, seq: u32, len: usize) -> bool {
        self.waiting
            .iter()
            .any(|r| r.takes(distance(r.start, seq), len, false))
    }

    /// The last record put together, if `seq` is in it.
    fn inside(&self, seq: u32) -> Option<Built> {
        self.done
            .filter(|d| distance(d.start, seq) >= 0 && distance(seq, d.end) > 0)
    }

    /// Takes a segment that holds data. `seen`: the conversation has had a record (see
    /// [`crate::tls::starts_record`]).
    pub(crate) fn feed(
        &mut self,
        (mut seq, mut payload, frame): (u32, &[u8], u32),
        mark: Mark,
        seen: bool,
    ) -> Step {
        let mut skip = 0;
        if let Some(last) = self.inside(seq) {
            let over = last.end.wrapping_sub(seq) as usize;
            let starts = self.waiting.iter().map(|r| r.start);
            self.late = last.late(seq, payload.len(), starts);
            let Some(rest) = payload.get(over..).filter(|r| !r.is_empty()) else {
                return Step::Dropped;
            };
            #[allow(clippy::cast_possible_truncation)]
            {
                seq = seq.wrapping_add(over as u32);
            }
            payload = rest;
            skip = over;
        }
        let flagged = !matches!(mark, Mark::Plain);
        let read = !matches!(mark, Mark::Flagged { read: false });
        // The nearest record that starts before the segment, the newest of two that start there.
        let found = self
            .waiting
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, r)| r.takes(distance(r.start, seq), payload.len(), flagged))
            .min_by_key(|(_, r)| distance(r.start, seq))
            .map(|(k, _)| k);
        let Some((k, r)) = found.and_then(|k| Some((k, self.waiting.get_mut(k)?))) else {
            let repeat = |r: &Record| r.start == seq && payload.len() <= r.end();
            return if flagged || self.waiting.iter().any(repeat) {
                Step::Dropped
            } else {
                Step::Alone { skip }
            };
        };
        let off = seq.wrapping_sub(r.start) as usize;
        let before = r.data.len();
        r.add(off, payload, frame);
        let end = off + payload.len();
        if let Some(need) = r.need {
            let tail = (end > need && !flagged).then(|| need - off);
            if r.data.len() < need {
                return Step::Waits {
                    header: false,
                    tail: tail.map(|t| t + skip),
                    shown: None,
                };
            }
            let mut step = self.ends(k, need, frame);
            if let (Step::Ends { data, .. }, Some(tail)) = (&mut step, tail) {
                data.extend_from_slice(payload.get(tail..).unwrap_or(&[]));
            }
            return step;
        }
        let grew = r.data.len() > before;
        if flagged && !grew {
            r.twice = true;
        }
        let twice = r.twice && !flagged && payload.len() > 1;
        if twice {
            r.twice = false;
            r.add(off, payload, frame);
        }
        if !grew {
            return Step::Waits {
                header: !flagged,
                tail: None,
                shown: None,
            };
        }
        let need = cut_record(&r.data, seen);
        // A flagged segment that nobody reads ends the wait: nobody asks for another one.
        if twice || (read && (need.is_some() || r.data.len() < 5)) {
            r.need = need;
            return Step::Waits {
                header: true,
                tail: None,
                shown: need.map(|_| r.data.clone()),
            };
        }
        let length = r.data.len();
        self.ends(k, length, frame)
    }

    fn ends(&mut self, k: usize, length: usize, frame: u32) -> Step {
        let mut r = self.waiting.remove(k);
        #[allow(clippy::cast_possible_truncation)]
        {
            let end = r.start.wrapping_add(length as u32);
            self.done = Some(Built::new(r.start, end, frame));
        }
        Step::Ends {
            tcp: r.fields(length),
            start: r.start,
            length,
            data: r.data,
            segments: (r.frames, r.count),
        }
    }
}

/// The size of the record at the start of `d` when its header is there and its end is not. Bytes
/// that are no record are not waited for.
fn cut_record(d: &[u8], seen: bool) -> Option<usize> {
    crate::tls::record_size(d).filter(|n| *n > d.len() && crate::tls::starts_record(d, seen))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{Held, Mark, Step};

    /// A record of 1000 bytes with its first 100 bytes held.
    fn held() -> (Vec<u8>, Held) {
        let mut record = vec![23, 3, 3, 3, 0xe3];
        record.extend((0..=250u8).cycle().take(995));
        let mut held = Held::default();
        held.hold(1, record.get(..100).expect("bytes").to_vec(), 1, true);
        (record, held)
    }

    #[test]
    fn repeats_behind_a_hole_take_no_more_bytes() {
        let (record, mut held) = held();
        let early = record.get(200..900).expect("bytes");
        let _ = held.feed((201, early, 2), Mark::Plain, true);
        let size = held.size();
        for frame in 3..1000 {
            let _ = held.feed((201, early, frame), Mark::Plain, true);
        }
        // Only the list of the frames grows.
        assert!(held.size() < size + 2048 * 16, "{} bytes", held.size());
    }

    #[test]
    fn overlapping_pieces_in_any_order_give_the_record() {
        let (record, mut held) = held();
        let pieces = [(500, 700), (900, 1000), (450, 950), (150, 460), (120, 160)];
        for (frame, (from, to)) in (2..).zip(pieces) {
            let bytes = record.get(from..to).expect("bytes");
            let step = held.feed((1 + from as u32, bytes, frame), Mark::Plain, true);
            assert!(matches!(step, Step::Waits { header: false, .. }));
        }
        let last = record.get(90..130).expect("bytes");
        let Step::Ends { data, length, .. } = held.feed((91, last, 7), Mark::Plain, true) else {
            panic!("the record is whole");
        };
        assert_eq!((data, length), (record, 1000));
    }

    #[test]
    fn sequence_numbers_wrap() {
        let mut held = Held::default();
        held.hold(u32::MAX - 1, vec![23, 3, 3, 0, 3], 1, true);
        let Step::Ends { data, .. } = held.feed((3, &[7, 8, 9], 2), Mark::Plain, true) else {
            panic!("the record is whole");
        };
        assert_eq!(data, [23, 3, 3, 0, 3, 7, 8, 9]);
    }
}
