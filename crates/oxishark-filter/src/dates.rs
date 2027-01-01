//! Absolute times in a filter: `"2023-11-14 22:13:20"`, `2023-11-14T22:13:20Z`,
//! `"Nov 14, 2023 22:13:20.5 EST"`, `1700000000.5`.
//!
//! What each tshark release reads was measured, not looked up: see "Dates in a display filter" in
//! `docs/tshark-behaviour.md`, which also lists what is refused here on purpose.

use oxishark_core::Compat;

/// The zone of a date that names none. It gets the seconds from 1970-01-01 00:00:00 to the date and
/// time that a clock there shows, and returns the seconds since 1970 in UTC at that moment; `None`
/// if the zone is not known.
pub type Zone<'a> = &'a dyn Fn(i64) -> Option<i64>;

/// The [`Zone`] of a caller without a local time.
#[must_use]
pub fn utc(shown: i64) -> Option<i64> {
    Some(shown)
}

const MONTHS: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];

/// Hours from UTC of the zones with a name, which tshark takes in any letter case.
const NAMED: [(&str, i64); 8] = [
    ("EST", -5),
    ("EDT", -4),
    ("CST", -6),
    ("CDT", -5),
    ("MST", -7),
    ("MDT", -6),
    ("PST", -8),
    ("PDT", -7),
];

/// What is left to read.
struct Text<'a>(&'a str);

impl<'a> Text<'a> {
    fn take(&mut self, c: char) -> bool {
        let rest = self.0.strip_prefix(c);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    fn blanks(&mut self) {
        self.0 = self.0.trim_ascii_start();
    }

    /// The characters at the start that `wanted` accepts.
    fn run(&mut self, wanted: impl Fn(char) -> bool) -> &'a str {
        let n = self.0.find(|c| !wanted(c)).unwrap_or(self.0.len());
        let (run, rest) = self.0.split_at(n);
        self.0 = rest;
        run
    }

    /// A number of one digit to `most` digits that is in `range`.
    fn number(&mut self, most: usize, range: std::ops::RangeInclusive<i64>) -> Option<i64> {
        let digits = self.0.bytes().take_while(u8::is_ascii_digit).count();
        let (number, rest) = self.0.split_at(digits.min(most));
        self.0 = rest;
        number.parse().ok().filter(|n| range.contains(n))
    }
}

/// How the text of a time began, which decides what can follow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `2023-11-14`.
    Numbers,
    /// `Nov 14, 2023`.
    Month,
}

/// Days from 1970-01-01 to a date, counting from March so that a leap day ends the year. A day after
/// the end of its month counts on into the next one, as in tshark (`2023-02-30` is March 2).
fn days(year: i64, month: i64, day: i64) -> i64 {
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leaps = y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400);
    365 * y + leaps + (153 * m + 2) / 5 + day - 1 - 719_468
}

/// `2023-11-14` or `Nov 14, 2023`, in days since 1970.
fn date(t: &mut Text<'_>) -> Option<(Form, i64)> {
    if t.0.starts_with(|c: char| c.is_ascii_digit()) {
        let year = t.number(4, 0..=9999)?;
        let month = t.take('-').then(|| t.number(2, 1..=12))??;
        let day = t.take('-').then(|| t.number(2, 1..=31))??;
        return Some((Form::Numbers, days(year, month, day)));
    }
    let name = t.run(|c| c.is_ascii_alphabetic()).to_ascii_lowercase();
    let month = (1..)
        .zip(MONTHS)
        .find_map(|(n, m)| (name == m || Some(name.as_str()) == m.get(..3)).then_some(n))?;
    t.blanks();
    let day = t.number(2, 1..=31)?;
    t.take(',').then(|| t.blanks())?;
    Some((Form::Month, days(t.number(4, 0..=9999)?, month, day)))
}

/// `22:13`, `22:13:20` or `22:13:20.5`, in nanoseconds. (A minute can have a leap second.)
fn clock(t: &mut Text<'_>, form: Form) -> Option<i64> {
    let hour = t.number(2, 0..=23)?;
    let minute = t.take(':').then(|| t.number(2, 0..=59))??;
    let mut nanos = (hour * 60 + minute) * 60 * 1_000_000_000;
    if t.take(':') {
        nanos += t.number(2, 0..=61)? * 1_000_000_000;
        if t.take('.') || form == Form::Numbers && t.take(',') {
            nanos += fraction(t.run(|c| c.is_ascii_digit()))?;
        }
    }
    Some(nanos)
}

/// The digits behind the point of a second, in nanoseconds.
fn fraction(digits: &str) -> Option<i64> {
    let missing = 9_usize.checked_sub(digits.len())?;
    Some(digits.parse::<i64>().ok()? * 10_i64.pow(u32::try_from(missing).ok()?))
}

/// What a zone is.
enum Where {
    /// Seconds from UTC, to the east.
    Offset(i64),
    Local,
}

/// The zone at the end: `Z`, `UTC`, `+01:00`, `-0500`, from 4.2 on also `EST` and the letters of
/// military time.
fn zone(t: &mut Text<'_>, compat: Compat) -> Option<Where> {
    let hours = |n: i64| Some(Where::Offset(n * 3600));
    if t.0.is_empty() {
        return Some(Where::Local);
    }
    if t.0.starts_with(['+', '-']) {
        let (sign, rest) = t.0.split_at(1);
        t.0 = rest;
        let hour = t.number(2, 0..=99)?;
        let more = t.take(':') || t.0.starts_with(|c: char| c.is_ascii_digit());
        let minute = if more { t.number(2, 0..=99)? } else { 0 };
        let offset = (hour * 60 + minute) * 60;
        return Some(Where::Offset(if sign == "-" { -offset } else { offset }));
    }
    let name = t.run(|c| c.is_ascii_alphabetic());
    match (name, name.as_bytes()) {
        ("Z" | "UTC", _) => hours(0),
        _ if compat == Compat::V40 => None,
        ("UT" | "GMT", _) => hours(0),
        (_, b"J") => Some(Where::Local),
        (_, &[c @ b'A'..=b'I']) => hours(i64::from(c - b'A') + 1),
        (_, &[c @ b'L'..=b'M']) => hours(i64::from(c - b'A')),
        (_, &[c @ b'N'..=b'Y']) => hours(-i64::from(c - b'M')),
        _ => {
            let named = NAMED.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
            named.and_then(|&(_, n)| hours(n))
        }
    }
}

/// Seconds since 1970 as a number: `1700000000.5`, `-1`.
fn epoch(text: &str) -> Option<i128> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    if digits.len() == usize::from(digits.contains('.')) {
        return None;
    }
    let number = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
    if !number(whole) || !number(part) {
        return None;
    }
    let whole: i64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let part = if part.is_empty() { 0 } else { fraction(part)? };
    let nanos = i128::from(whole) * 1_000_000_000 + i128::from(part);
    Some(if text.starts_with('-') { -nanos } else { nanos })
}

/// Reads an absolute time as the release does, in nanoseconds since 1970.
pub(crate) fn parse(text: &str, compat: Compat, local: Zone<'_>) -> Option<i128> {
    if compat != Compat::V40 {
        if let Some(nanos) = epoch(text) {
            return Some(nanos);
        }
    }
    let mut t = Text(text);
    let (form, day) = date(&mut t)?;
    // `T` can also be a zone.
    let after = t.0;
    let t_between = form == Form::Numbers && t.take('T');
    t.blanks();
    let timed = t.0.starts_with(|c: char| c.is_ascii_digit());
    let nanos = if timed {
        clock(&mut t, form)?
    } else {
        t.0 = after;
        0
    };
    // Behind a time with `T` only `Z` or an offset can follow, without a blank.
    let strict = t_between && timed;
    if strict && t.0.starts_with(|c: char| c.is_ascii_alphabetic()) && t.0 != "Z" {
        return None;
    }
    let attached = form == Form::Numbers && timed && t.0 == t.0.trim_ascii_start();
    if !strict {
        t.blanks();
    }
    // 4.0 reads only `UTC` behind a blank, a date alone or a month with a name.
    if compat == Compat::V40 && !attached && !matches!(t.0, "" | "UTC") {
        return None;
    }
    let place = zone(&mut t, compat)?;
    if compat != Compat::V40 && !strict {
        t.blanks();
    }
    if !t.0.is_empty() {
        return None;
    }
    let shown = day * 86_400 + nanos / 1_000_000_000;
    let seconds = match place {
        Where::Offset(offset) => shown - offset,
        Where::Local => local(shown)?,
    };
    Some(i128::from(seconds) * 1_000_000_000 + i128::from(nanos % 1_000_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seconds since 1970 in a zone five hours behind UTC.
    fn at(text: &str, compat: Compat) -> Option<i128> {
        parse(text, compat, &|shown| Some(shown + 5 * 3600)).map(|t| t / 1_000_000_000)
    }

    #[test]
    fn days_of_the_calendar() {
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(days(1969, 12, 31), -1);
        assert_eq!(days(2000, 2, 29), 11_016);
        assert_eq!(days(2000, 3, 1), 11_017);
        assert_eq!(days(2100, 3, 1), days(2100, 2, 28) + 1);
        assert_eq!(days(2023, 2, 30), days(2023, 3, 2));
    }

    // 1672567872 is 2023-01-01 10:11:12 UTC.
    #[test]
    fn zones() {
        let utc = 1_672_567_872;
        for (zone, offset) in [
            ("", -5),
            (" ", -5),
            ("Z", 0),
            (" UTC", 0),
            (" GMT", 0),
            ("+02:00", 2),
            (" +0200", 2),
            ("-05", -5),
            (" EST", -5),
            (" pdt ", -7),
            (" A", 1),
            (" I", 9),
            (" J", -5),
            (" L", 11),
            (" M", 12),
            (" N", -1),
            (" Y", -12),
        ] {
            let text = format!("2023-01-01 10:11:12{zone}");
            assert_eq!(at(&text, Compat::V46), Some(utc - offset * 3600), "{text}");
            // 4.0 knows only UTC and, next to the time, offsets.
            let old = matches!(zone, "" | " " | "Z" | " UTC" | "+02:00" | "-05");
            assert_eq!(at(&text, Compat::V40).is_some(), old, "{text}");
        }
        for zone in [
            " K", " CET", " gmt", " UTC+1", "+", "+12345", " UTCx", "x", "-+05", "+-05",
        ] {
            let text = format!("2023-01-01 10:11:12{zone}");
            assert_eq!(at(&text, Compat::V46), None, "{text}");
        }
    }

    #[test]
    fn forms() {
        let midnight = 1_672_531_200 + 5 * 3600;
        for (text, seconds) in [
            ("2023-1-1", 0),
            ("2023-01-01 10:11", 36_660),
            ("2023-01-01T10:11:12", 36_672),
            ("2023-01-01 23:59:60", 86_400),
            ("Jan 1, 2023", 0),
            ("january  1,2023 10:11:12", 36_672),
        ] {
            assert_eq!(at(text, Compat::V46), Some(midnight + seconds), "{text}");
        }
        for text in [
            "",
            "2023-01",
            "2023-13-01",
            "2023-00-01",
            "2023-01-32",
            "12023-01-01",
            "2023/01/01",
            "2023-01-01 10",
            "2023-01-01 24:00",
            "2023-01-01 10:60",
            "2023-01-01 10:11:62",
            "2023-01-01 10:11.5",
            "2023-01-01T10:11:12 UTC",
            "2023-01-01T10:11:12UTC",
            "Ja 1, 2023",
            "Jan 1 2023",
            "1 Jan 2023",
        ] {
            assert_eq!(at(text, Compat::V46), None, "{text}");
        }
    }

    #[test]
    fn parts_of_a_second() {
        let nanos = |text| parse(text, Compat::V46, &utc);
        assert_eq!(nanos("1970-01-01 00:00:01.5"), Some(1_500_000_000));
        assert_eq!(nanos("1970-01-01 00:00:01,000000001Z"), Some(1_000_000_001));
        assert_eq!(nanos("1969-12-31 23:59:59.25"), Some(-750_000_000));
        assert_eq!(nanos("1970-01-01 00:00:01.0000000001"), None);
        assert_eq!(nanos("1.5"), Some(1_500_000_000));
        assert_eq!(nanos("-1.5"), Some(-1_500_000_000));
        assert_eq!(nanos("."), None);
        assert_eq!(nanos("-"), None);
        assert_eq!(nanos("1e9"), None);
        assert_eq!(nanos("99999999999999999999"), None);
    }
}
