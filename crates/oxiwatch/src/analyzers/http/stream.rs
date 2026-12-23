//! One direction of a TCP connection put back in sequence order.
use std::collections::BTreeMap;

/// Segments of one direction, delivered in order of their sequence numbers. Retransmitted and
/// overlapping bytes are delivered once (the first copy counts); bytes after a hole wait until
/// the hole is filled or acknowledged ([`Stream::acked`]).
#[derive(Debug, Default)]
pub(in crate::analyzers) struct Stream {
    /// Sequence number of the byte at offset 0 (the one after the SYN).
    base: Option<u32>,
    /// Offset of the next byte to deliver.
    next: u64,
    /// Segments after a hole, by offset.
    pending: BTreeMap<u64, Vec<u8>>,
    /// The [`cost`] of `pending`.
    held: usize,
    /// The most to hold after holes, by [`cost`] (no limit when `None`): a segment beyond is lost.
    limit: Option<usize>,
    /// Offset of the FIN, once seen.
    fin: Option<u64>,
    /// The FIN has been delivered (every byte before it was).
    pub(in crate::analyzers) ended: bool,
}

/// What became deliverable when holes were given up.
#[derive(Debug, Default)]
pub(in crate::analyzers) struct Delivery {
    /// Bytes skipped because they were never captured (a hole before `data`).
    pub(in crate::analyzers) gap: u64,
    /// Bytes now in order, one piece per segment.
    pub(in crate::analyzers) data: Vec<Vec<u8>>,
}

/// TCP flag bits used here.
pub(in crate::analyzers) const SYN: u16 = 0x02;
pub(in crate::analyzers) const FIN: u16 = 0x01;

/// What holding a segment takes: its bytes and a flat amount for the bookkeeping, so that a stream
/// cut into tiny segments is bounded too.
fn cost(data: &[u8]) -> usize {
    data.len() + 128
}

impl Stream {
    /// A stream that holds at most `limit` bytes after holes.
    pub(in crate::analyzers) fn holding(limit: usize) -> Self {
        Self {
            limit: Some(limit),
            ..Self::default()
        }
    }

    /// Changes the limit of [`Stream::holding`].
    pub(in crate::analyzers) fn hold(&mut self, limit: usize) {
        self.limit = Some(limit);
    }

    /// Adds one segment; returns the bytes that are now in order (possibly none), one piece per
    /// segment: the receiver sees each segment's data as one delivery.
    pub(in crate::analyzers) fn segment(
        &mut self,
        flags: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        if self.ended {
            // Nothing comes after the FIN.
            return Vec::new();
        }
        let mut seq = seq;
        if flags & SYN != 0 {
            if self.base.is_none() {
                self.base = Some(seq.wrapping_add(1));
            }
            seq = seq.wrapping_add(1);
        }
        let base = *self.base.get_or_insert(seq);
        // The segment's offset, measured from the next byte expected so that long streams wrap
        // around the sequence space correctly.
        let expected = base.wrapping_add(self.next as u32);
        let diff = i64::from(seq.wrapping_sub(expected));
        let delta = if diff < 1 << 31 {
            diff
        } else {
            diff - (1 << 32)
        };
        let Some(start) = self.next.checked_add_signed(delta) else {
            // Entirely before the start of the stream.
            return Vec::new();
        };
        let end = start + payload.len() as u64;
        if flags & FIN != 0 && self.fin.is_none() {
            self.fin = Some(end);
        }
        let mut out = Vec::new();
        if end > self.next {
            let skip = usize::try_from(self.next.saturating_sub(start)).unwrap_or(usize::MAX);
            let data = payload.get(skip..).unwrap_or_default();
            let at = start.max(self.next);
            if at == self.next {
                if !data.is_empty() {
                    out.push(data.to_vec());
                }
                self.next = end;
            } else {
                let keep = self
                    .pending
                    .get(&at)
                    .is_none_or(|old| old.len() < data.len());
                let room = self
                    .limit
                    .is_none_or(|l| self.held.saturating_add(cost(data)) <= l);
                if keep && room {
                    self.held += cost(data);
                    if let Some(old) = self.pending.insert(at, data.to_vec()) {
                        self.held = self.held.saturating_sub(cost(&old));
                    }
                }
            }
        }
        self.drain(&mut out);
        out
    }

    /// Moves every pending segment that now starts at or before `next` into `out`.
    fn drain(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(entry) = self.pending.first_entry() {
            let at = *entry.key();
            if at > self.next {
                break;
            }
            let data = entry.remove();
            self.held = self.held.saturating_sub(cost(&data));
            let end = at + data.len() as u64;
            if end > self.next {
                let skip = usize::try_from(self.next - at).unwrap_or(usize::MAX);
                out.push(data.get(skip..).unwrap_or_default().to_vec());
                self.next = end;
            }
        }
        if self.fin.is_some_and(|f| f <= self.next) {
            self.ended = true;
        }
    }

    /// The other side acknowledges what comes before sequence number `ack`: bytes missing there
    /// were lost by the capture and will not come. Skips them, as Zeek does, into `gap` and gives
    /// the segments now in order. (Only a capture that has the acknowledgement skips.)
    pub(in crate::analyzers) fn acked(&mut self, ack: u32) -> Delivery {
        let mut out = Delivery::default();
        // Before the first segment nothing tells a hole from what the capture has yet to show.
        let Some(base) = self.base else {
            return out;
        };
        let ahead = ack.wrapping_sub(base.wrapping_add(self.next as u32));
        if ahead == 0 || ahead >= 1 << 31 {
            return out;
        }
        let mut to = self.next + u64::from(ahead);
        if let Some(fin) = self.fin {
            // The FIN takes a number of its own.
            to = to.min(fin);
        }
        while self.next < to {
            let at = self.pending.first_key_value().map_or(to, |(&at, _)| at);
            let at = at.min(to);
            out.gap += at.saturating_sub(self.next);
            self.next = self.next.max(at);
            self.drain(&mut out.data);
        }
        out
    }

    /// Bytes delivered so far.
    pub(in crate::analyzers) fn offset(&self) -> u64 {
        self.next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: [Vec<u8>; 0] = [];

    #[test]
    fn in_order_out_of_order_and_retransmitted() {
        let mut s = Stream::default();
        assert_eq!(s.segment(SYN, 99, b""), NONE);
        assert_eq!(s.segment(0, 100, b"abc"), [b"abc"]);
        // Out of order: waits for the hole.
        assert_eq!(s.segment(0, 106, b"ghi"), NONE);
        assert_eq!(s.segment(0, 103, b"def"), [b"def", b"ghi"]);
        // A retransmission that overlaps delivered bytes gives only the new ones.
        assert_eq!(s.segment(FIN, 107, b"hijk"), [b"jk"]);
        assert!(s.ended);
    }

    #[test]
    fn an_acknowledgement_skips_holes() {
        let mut s = Stream::holding(2 * 128 + 6);
        s.segment(SYN, 99, b"");
        assert_eq!(s.acked(100).gap, 0);
        assert_eq!(s.segment(0, 105, b"abc"), NONE);
        assert_eq!(s.segment(0, 110, b"xyz"), NONE);
        // Over the limit: dropped.
        assert_eq!(s.segment(0, 120, b"!"), NONE);
        let d = s.acked(108);
        assert_eq!((d.gap, d.data), (5, vec![b"abc".to_vec()]));
        // Late data was given up.
        assert_eq!(s.segment(0, 100, b"12345"), NONE);
        let d = s.acked(114);
        assert_eq!((d.gap, d.data), (3, vec![b"xyz".to_vec()]));
        // The number of the FIN is no hole.
        s.segment(FIN, 114, b"");
        assert_eq!(s.acked(115).gap, 0);
        assert!(s.ended);
    }
}
