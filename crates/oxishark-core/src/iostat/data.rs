//! The first column of `io,stat` as rows, for a page that draws it (a table and a chart).
//!
//! The interval labels are the ones the CLI prints in its table (same layout code), so the page
//! and `oxishark -z io,stat,<interval>` show the same text.

use super::{IoStat, Layout};
use crate::dissect::Compat;
use crate::stats::Times;

/// One interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoRow {
    /// The two times of the label, as the CLI prints them (`0.0` and `0.5`).
    pub start: String,
    /// The end label; `Dur` for the last interval of a table whose labels are whole seconds.
    pub end: String,
    /// Start and end of the interval, microseconds since the first frame.
    pub start_us: u64,
    /// The end, never past the last frame.
    pub end_us: u64,
    /// Frames of the first column.
    pub frames: u64,
    /// Bytes of the first column.
    pub bytes: u64,
}

/// The table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoData {
    /// `Duration:` of the CLI, seconds.
    pub duration: String,
    /// `Interval:` of the CLI, seconds, trimmed.
    pub interval: String,
    /// How many intervals the capture has (rows are cut at the limit asked for).
    pub intervals: u64,
    /// The intervals in order.
    pub rows: Vec<IoRow>,
    /// More intervals than rows.
    pub truncated: bool,
}

impl IoStat {
    /// How many intervals hold a frame; the memory of the statistic grows with it.
    #[must_use]
    pub fn used_intervals(&self) -> usize {
        self.buckets.len()
    }

    /// The first `max_rows` intervals with their counters.
    #[must_use]
    pub fn data(&self, compat: Compat, max_rows: u64) -> IoData {
        let l = Layout::new(self, compat, Times::Relative);
        let (duration, interval) = l.texts();
        let take = l.nint.min(max_rows);
        let rows = (0..take)
            .map(|i| {
                let (start, end) = l.label_pair(i);
                let c = self.buckets.get(&i).and_then(|c| c.first()).copied();
                let [frames, bytes] = c.unwrap_or([0, 0]);
                let start_us = i * l.iv_us;
                let end_us = ((i + 1) * l.iv_us).min(l.dur_us);
                IoRow {
                    start,
                    end,
                    start_us,
                    end_us,
                    frames,
                    bytes,
                }
            })
            .collect();
        IoData {
            duration,
            interval: interval.trim().to_owned(),
            intervals: l.nint,
            rows,
            truncated: l.nint > take,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Frame;
    use crate::iostat::IoSpec;

    #[test]
    fn final_boundary_has_a_counter_and_a_clipped_time_range() {
        let spec = IoSpec::parse("io,stat,19.355676", Compat::V46)
            .and_then(Result::ok)
            .unwrap_or_else(|| unreachable!());
        let mut io = IoStat::new(spec);
        for (number, ts_sec, ts_nsec) in [(1, 0, 0), (2, 19, 355_676_000)] {
            io.add(
                &Frame {
                    number,
                    ts_sec,
                    ts_nsec,
                    orig_len: 70,
                    linktype: 1,
                    data: &[],
                },
                &[true],
                true,
            );
        }
        for (compat, last) in [
            (Compat::V42, "19.4"),
            (Compat::V44, "19.4"),
            (Compat::V46, "38.7"),
        ] {
            let d = io.data(compat, 2);
            assert_eq!(d.intervals, 2);
            assert_eq!(d.rows[0].end, "19.3");
            let row = &d.rows[1];
            assert_eq!((row.start.as_str(), row.end.as_str()), ("19.3", last));
            assert_eq!((row.start_us, row.end_us), (19_355_676, 19_355_676));
            assert_eq!((row.frames, row.bytes), (1, 70));
            assert!(io.data(compat, 1).truncated);
        }
    }

    #[test]
    fn rows_carry_the_cli_labels_and_counters() {
        let spec = IoSpec::parse("io,stat,1", Compat::V46)
            .and_then(Result::ok)
            .unwrap_or_else(|| unreachable!());
        let mut io = IoStat::new(spec);
        // Frames at 0.0 s, 0.5 s and 2.5 s: the interval 1 to 2 holds none.
        for (i, ms) in [0u32, 500, 2500].into_iter().enumerate() {
            let fr = Frame {
                number: i as u64 + 1,
                ts_sec: u64::from(ms / 1000),
                ts_nsec: ms % 1000 * 1_000_000,
                orig_len: 100,
                linktype: 1,
                data: &[],
            };
            io.add(&fr, &[true], true);
        }
        let d = io.data(Compat::V46, 100);
        assert_eq!(d.intervals, 3);
        let counts: Vec<_> = d.rows.iter().map(|r| (r.frames, r.bytes)).collect();
        assert_eq!(counts, [(2, 200), (0, 0), (1, 100)]);
        assert_eq!(
            (d.rows[1].start.as_str(), d.rows[1].end.as_str()),
            ("1", "2")
        );
        assert_eq!(d.rows[2].end, "Dur");
        assert!(!d.truncated);
        let cut = io.data(Compat::V46, 2);
        assert!(cut.truncated);
        assert_eq!(cut.rows.len(), 2);
        assert_eq!(io.used_intervals(), 2);
    }
}
