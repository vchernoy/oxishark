//! Time formats of the table's time column (issue #225), the page's counterpart of the CLI's
//! `-t e|r|d|u|ud|udoy` (the time line of `-x --hexdump time`, issues #59 and #186): the same text for the
//! same frame. The formats that need a time zone database (`a`, `ad`, `adoy`) and the one that depends on
//! the displayed frames (`dd`) are not offered.
//!
//! The text of a frame is computed from its own timestamp and, for relative and delta times, the
//! first or the previous frame of the capture, so rows can be formatted in any order and nothing is
//! stored per frame.

use std::fmt::Write as _;

/// What the time column shows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum TimeMode {
    /// The `frame.time_epoch` cell as the table has it (seconds, nine digits): the default.
    #[default]
    Raw,
    /// `-t e`: epoch seconds with the capture's precision.
    Epoch,
    /// `-t r`: seconds since the first frame.
    Relative,
    /// `-t d`: seconds since the previous frame (nothing for the first).
    Delta,
    /// `-t u`: UTC time of day.
    Utc,
    /// `-t ud`: UTC date and time.
    UtcDate,
    /// `-t udoy`: UTC year/day of the year and time.
    UtcOrdinal,
}

impl TimeMode {
    /// The mode named like the CLI's `-t` argument, or `raw`.
    pub(super) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "raw" => Self::Raw,
            "e" => Self::Epoch,
            "r" => Self::Relative,
            "d" => Self::Delta,
            "u" => Self::Utc,
            "ud" => Self::UtcDate,
            "udoy" => Self::UtcOrdinal,
            _ => return None,
        })
    }
}

/// Days from a civil date algorithm in the style of the CLI's calendar: Gregorian, March as month zero.
/// Returns `(year, month, day, ordinal)`, the ordinal counted from March 1.
fn parts(seconds: u64) -> (i128, i128, i128, i128) {
    let days = i128::from(seconds).div_euclid(86_400) + 719_468;
    let cycle = days / 146_097;
    let day = days % 146_097;
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let ordinal = day - (365 * year + year / 4 - year / 100);
    let month = (5 * ordinal + 2) / 153;
    let d = ordinal - (153 * month + 2) / 5 + 1;
    let y = 400 * cycle + year + i128::from(month >= 10);
    let m = (month + 2) % 12 + 1;
    (y, m, d, ordinal)
}

/// `yyyy-mm-dd`, or `yyyy/ddd` (day of the year) when `day_of_year`.
fn date(seconds: u64, day_of_year: bool) -> String {
    let (y, m, d, ordinal) = parts(seconds);
    if day_of_year {
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let n = if m <= 2 {
            ordinal - 305
        } else {
            ordinal + 60 + i128::from(leap)
        };
        format!("{y:04}/{n:03}")
    } else {
        format!("{y:04}-{m:02}-{d:02}")
    }
}

/// The text of a time, as the CLI writes it. `now` and `then` are nanoseconds since the epoch, `then`
/// the base of a relative or delta time (`None`: no base, the text is empty), `digits` the capture's
/// timestamp precision.
pub(super) fn format(mode: TimeMode, now: i128, then: Option<i128>, digits: u32) -> String {
    let base = match mode {
        TimeMode::Raw => return String::new(),
        TimeMode::Relative | TimeMode::Delta => then,
        TimeMode::Epoch | TimeMode::Utc | TimeMode::UtcDate | TimeMode::UtcOrdinal => Some(0),
    };
    let Some(base) = base else {
        return String::new();
    };
    let delta = now - base;
    let mut out = String::new();
    if delta < 0 {
        out.push('-');
    }
    let magnitude = delta.unsigned_abs();
    let seconds = magnitude / 1_000_000_000;
    let fraction = magnitude % 1_000_000_000;
    let utc_date = matches!(mode, TimeMode::UtcDate | TimeMode::UtcOrdinal);
    if utc_date || mode == TimeMode::Utc {
        let seconds = u64::try_from(seconds).unwrap_or_default();
        if utc_date {
            let _ = write!(out, "{} ", date(seconds, mode == TimeMode::UtcOrdinal));
        }
        let day = seconds % 86_400;
        let _ = write!(
            out,
            "{:02}:{:02}:{:02}",
            day / 3600,
            day / 60 % 60,
            day % 60
        );
    } else {
        let _ = write!(out, "{seconds}");
    }
    if digits >= 7 && mode == TimeMode::Utc {
        // The time-only UTC format of the CLI keeps seven digits.
        let _ = write!(out, ".{:07}Z", fraction / 100);
    } else if digits > 0 {
        let width = digits as usize;
        let value = fraction / 10u128.pow(9 - digits.min(9));
        let _ = write!(out, ".{value:0width$}");
    }
    if utc_date && (mode == TimeMode::UtcDate || digits > 0) {
        out.push('Z');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i128 = 1_700_000_000_000_000_000; // 2023-11-14 22:13:20 UTC

    #[test]
    fn formats_like_the_cli() {
        assert_eq!(
            format(TimeMode::Epoch, T0 + 10_000_000, None, 6),
            "1700000000.010000"
        );
        assert_eq!(
            format(TimeMode::Relative, T0 + 10_000_000, Some(T0), 6),
            "0.010000"
        );
        assert_eq!(
            format(TimeMode::Relative, T0, Some(T0 + 1_500_000_000), 3),
            "-1.500"
        );
        assert_eq!(format(TimeMode::Delta, T0, None, 6), "");
        assert_eq!(
            format(TimeMode::Utc, T0 + 10_000_000, None, 6),
            "22:13:20.010000"
        );
        assert_eq!(
            format(TimeMode::Utc, T0 + 123_456_789, None, 9),
            "22:13:20.1234567Z"
        );
        assert_eq!(
            format(TimeMode::UtcDate, T0 + 10_000_000, None, 6),
            "2023-11-14 22:13:20.010000Z"
        );
        assert_eq!(
            format(TimeMode::UtcDate, T0, None, 0),
            "2023-11-14 22:13:20Z"
        );
        assert_eq!(
            format(TimeMode::UtcOrdinal, T0, None, 6),
            "2023/318 22:13:20.000000Z"
        );
        assert_eq!(
            format(TimeMode::UtcOrdinal, T0, None, 0),
            "2023/318 22:13:20"
        );
        assert_eq!(date(0, true), "1970/001");
        assert_eq!(date(951_782_400, true), "2000/060");
        assert_eq!(date(951_868_800, true), "2000/061");
    }
}
