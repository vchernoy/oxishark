//! The time at which the statistics count a frame that has none (#1334).

use crate::capture::Frame;
use crate::dissect::Compat;

/// A second in the far future: the start of a capture whose first frame has no time. The times of
/// the others may be before the first of them.
const START: u64 = 1 << 33;

/// Times for the statistics of a capture with frames that have no time (pcapng Simple Packet
/// Blocks). Such a frame counts at the time of the first frame. If the first frame itself has none,
/// tshark 4.4 and later count every frame at the start; before, the capture starts with the first
/// frame that has a time.
///
/// Not for response times: tshark takes them from the times in the file, and one that is missing
/// is 0.
///
/// Observed with tshark 4.2.2, 4.4.19, 4.6.4 and 4.6.10, see `docs/tshark-behaviour.md`.
#[derive(Debug, Default)]
pub struct StatClock {
    compat: Compat,
    /// The time of the first frame, and whether it has one (`None`: there was no frame yet).
    first: Option<(Time, bool)>,
    /// The first time in the file, if the first frame has none.
    base: Option<i128>,
    /// The latest time after that one, in nanoseconds.
    span: i128,
}

/// Seconds and nanoseconds.
type Time = (u64, u32);

impl StatClock {
    /// A clock for the statistics of `compat`.
    #[must_use]
    pub fn new(compat: Compat) -> Self {
        Self {
            compat,
            ..Self::default()
        }
    }

    /// The frame with its time for the statistics, or `None` if it keeps its own. Call it once for
    /// every frame of the capture, shown or not. `timed`: whether the file has a time for it.
    pub fn frame<'a>(&mut self, fr: &Frame<'a>, timed: bool) -> Option<Frame<'a>> {
        let (start, normal) = *self.first.get_or_insert(if timed {
            ((fr.ts_sec, fr.ts_nsec), true)
        } else {
            ((START, 0), false)
        });
        // 4.4 takes a frame without a time as one of 1970, which is what the reader gives.
        if normal && (timed || self.compat == Compat::V44) {
            return None;
        }
        let time = if timed { self.after_start(fr) } else { start };
        Some(Frame {
            ts_sec: time.0,
            ts_nsec: time.1,
            ..fr.clone()
        })
    }

    /// The time of a frame that has one, in a capture whose first frame has none.
    fn after_start(&mut self, fr: &Frame<'_>) -> Time {
        let time = i128::from(fr.ts_sec) * 1_000_000_000 + i128::from(fr.ts_nsec);
        let since = time - *self.base.get_or_insert(time);
        if !self.compat.is_40_or_42() {
            self.span = self.span.max(since);
            return (START, 0);
        }
        let ns = i128::from(START) * 1_000_000_000 + since;
        (
            u64::try_from(ns.div_euclid(1_000_000_000)).unwrap_or(0),
            u32::try_from(ns.rem_euclid(1_000_000_000)).unwrap_or(0),
        )
    }

    /// How long the capture lasts, in nanoseconds, if [`Self::frame`] moved all of its frames to
    /// the start: `io,stat` still prints it. Otherwise 0.
    #[must_use]
    pub fn span(&self) -> i128 {
        self.span
    }
}

#[cfg(test)]
mod tests {
    use super::StatClock;
    use crate::capture::Frame;
    use crate::dissect::Compat;

    /// The times of the frames in milliseconds after the first one, and the length that `io,stat`
    /// has to add.
    fn counted(compat: Compat, times: &[Option<u64>]) -> (Vec<i64>, i128) {
        let mut clock = StatClock::new(compat);
        let mut out = Vec::new();
        for time in times {
            let own = time.map_or(0, |ms| 1_700_000_000_000 + ms);
            let fr = Frame {
                number: 1,
                ts_sec: own / 1000,
                ts_nsec: u32::try_from(own % 1000).unwrap() * 1_000_000,
                orig_len: 0,
                linktype: 1,
                data: &[],
            };
            let fr = clock.frame(&fr, time.is_some()).unwrap_or(fr);
            out.push(i64::try_from(fr.ts_sec * 1000).unwrap() + i64::from(fr.ts_nsec / 1_000_000));
        }
        let first = out[0];
        let times = out.iter().map(|t| t - first).collect();
        (times, clock.span() / 1_000_000)
    }

    #[test]
    fn a_frame_without_a_time_counts_with_the_first() {
        let times = [Some(250), None, Some(1500), None, None, Some(3700)];
        for compat in [Compat::V42, Compat::V46Early, Compat::V46] {
            let want = (vec![0, 0, 1250, 0, 0, 3450], 0);
            assert_eq!(counted(compat, &times), want, "{compat:?}");
        }
        assert_eq!(counted(Compat::V44, &times).0[1], -1_700_000_000_250);
    }

    #[test]
    fn a_capture_that_starts_without_a_time() {
        let times = [None, None, Some(3000), Some(1500), None, Some(5000)];
        let want = (vec![0, 0, 0, -1500, 0, 2000], 0);
        assert_eq!(counted(Compat::V42, &times), want);
        for compat in [Compat::V44, Compat::V46Early, Compat::V46] {
            assert_eq!(counted(compat, &times), (vec![0; 6], 2000));
        }
        assert_eq!(counted(Compat::V46, &[None, None]), (vec![0, 0], 0));
    }
}
