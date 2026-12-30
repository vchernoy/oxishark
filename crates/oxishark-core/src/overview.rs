//! Whole-read capture facts, shared between browser Overview and streaming CLI analysis.

use crate::Frame;

/// Fixed-memory counts and extrema over the complete records read; no sample limits.
#[derive(Default)]
pub struct CaptureFacts {
    bytes: u128,
    timed: u64,
    first: Option<(u64, u32)>,
    last: Option<(u64, u32)>,
}

impl CaptureFacts {
    /// Observe captured bytes (not file headers or transmitted lengths). Ignore untimed
    /// records, unsupported precision and invalid subsecond timestamps for the time span.
    pub fn observe(&mut self, frame: &Frame<'_>, precision: Option<u32>) {
        self.bytes += frame.data.len() as u128;
        if matches!(precision, Some(0..=9)) && frame.ts_nsec < 1_000_000_000 {
            let t = (frame.ts_sec, frame.ts_nsec);
            self.timed += 1;
            self.first = Some(self.first.map_or(t, |previous| previous.min(t)));
            self.last = Some(self.last.map_or(t, |previous| previous.max(t)));
        }
    }

    /// Sum of captured packet lengths.
    #[must_use]
    pub fn bytes(&self) -> u128 {
        self.bytes
    }

    /// Number of records with valid timestamps.
    #[must_use]
    pub fn timed_frames(&self) -> u64 {
        self.timed
    }

    /// Earliest-to-latest time span in nanoseconds, absent when no timestamp was valid.
    #[must_use]
    pub fn span_ns(&self) -> Option<u128> {
        self.first.zip(self.last).map(|(first, last)| {
            let ns = |(sec, nano)| u128::from(sec) * 1_000_000_000 + u128::from(nano);
            ns(last) - ns(first)
        })
    }
}
