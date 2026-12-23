//! One direction of a TCP connection put back in sequence order.
use std::collections::BTreeMap;

/// Segments of one direction, delivered in order of their sequence numbers. Retransmitted and
/// overlapping bytes are delivered once (the first copy counts); bytes after a hole wait until
/// the hole is filled or the capture ends.
#[derive(Debug, Default)]
pub(in crate::analyzers) struct Stream {
    /// Sequence number of the byte at offset 0 (the one after the SYN).
    base: Option<u32>,
    /// Offset of the next byte to deliver.
    next: u64,
    /// Segments after a hole, by offset.
    pending: BTreeMap<u64, Vec<u8>>,
    /// Offset of the FIN, once seen.
    fin: Option<u64>,
    /// The FIN has been delivered (every byte before it was).
    pub(in crate::analyzers) ended: bool,
}

/// What became deliverable at the end of the capture, after a hole.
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

impl Stream {
    /// Adds one segment; returns the bytes that are now in order (possibly none), one piece per
    /// segment: the receiver sees each segment's data as one delivery.
    pub(in crate::analyzers) fn segment(
        &mut self,
        flags: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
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
                if keep {
                    self.pending.insert(at, data.to_vec());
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

    /// Bytes delivered so far.
    pub(in crate::analyzers) fn offset(&self) -> u64 {
        self.next
    }

    /// At the end of the capture: the segments still waiting behind holes, one delivery per
    /// hole, in order.
    pub(in crate::analyzers) fn flush(&mut self) -> Vec<Delivery> {
        let mut out = Vec::new();
        while let Some((&at, _)) = self.pending.first_key_value() {
            let gap = at.saturating_sub(self.next);
            self.next = self.next.max(at);
            let mut data = Vec::new();
            self.drain(&mut data);
            out.push(Delivery { gap, data });
        }
        out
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
    fn holes_are_flushed_at_the_end() {
        let mut s = Stream::default();
        s.segment(SYN, u32::MAX - 1, b"");
        assert_eq!(s.segment(0, u32::MAX, b"ab"), [b"ab"]);
        assert_eq!(s.segment(0, 5, b"xy"), NONE);
        let d = s.flush();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].gap, 4);
        assert_eq!(d[0].data, [b"xy"]);
    }
}
