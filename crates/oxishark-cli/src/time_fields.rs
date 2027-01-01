//! Time fields use nanosecond precision even for a microsecond file.
//! Track captured and displayed frames independently, including missing times.
use crate::output::Selector;
use oxishark_core::{Compat, Fields, Frame};

use oxishark_filter::registry::CAPTURE_TIMES;
use std::fmt::Write as _;

/// The capture time in the local zone.
const LOCAL: &str = "frame.time";
/// The same in UTC, from 4.2 on.
const UTC: &str = "frame.time_utc";

/// Every column of this module.
pub(crate) const NAMES: [&str; 5] = [
    LOCAL,
    UTC,
    CAPTURE_TIMES[0],
    CAPTURE_TIMES[1],
    CAPTURE_TIMES[2],
];

/// The columns of this module that a release has.
pub(crate) fn names(compat: Compat) -> impl Iterator<Item = &'static str> {
    NAMES
        .into_iter()
        .filter(move |&name| name != UTC || compat != Compat::V40)
}

pub(crate) fn needed(filter: &oxishark_filter::Filter) -> bool {
    CAPTURE_TIMES
        .iter()
        .any(|name| filter.references_field(name))
}

#[derive(Default)]
pub(crate) struct Times {
    first: Option<i128>,
    previous: Option<i128>,
    current: Option<i128>,
    displayed: Option<i128>,
    legacy_untimed: bool,
    empty_delta: bool,
    zone: Option<tz::TimeZone>,
    utc: bool,
}

impl Times {
    pub(crate) fn selected(
        selectors: &[Selector<'_>],
        compat: Compat,
        filtering: bool,
    ) -> Result<Option<Self>, tz::Error> {
        let wants = |names: &[&str]| {
            let mut specs = selectors.iter().flatten();
            specs.any(|(_, s)| names.contains(&s.name))
        };
        if !filtering && !wants(&NAMES) {
            return Ok(None);
        }
        Ok(Some(Self {
            legacy_untimed: crate::reports::family(compat) == "4.0",
            empty_delta: matches!(compat, Compat::V46 | Compat::V46Early),
            utc: wants(&[UTC]),
            zone: wants(&[LOCAL]).then(crate::hex::local_zone).transpose()?,
            ..Self::default()
        }))
    }

    /// The capture origin survives rejection by the read filter.
    pub(crate) fn observe_origin(&mut self, frame: &Frame<'_>, timed: bool) {
        if self.first.is_none() {
            self.first = timestamp(frame, timed).or_else(|| self.legacy_untimed.then_some(0));
        }
    }

    pub(crate) fn observe(&mut self, frame: &Frame<'_>, timed: bool, two_pass: bool) {
        self.previous = self
            .current
            .or_else(|| (self.legacy_untimed && frame.number > 1).then_some(0));
        self.current = timestamp(frame, timed);
        self.observe_origin(frame, timed);
        // In two-pass output, a delta referencing retained frame one
        // uses the capture origin even if -R skipped that input packet.
        if two_pass && frame.number == 2 {
            self.previous = self.first;
            if self.displayed.is_some() {
                self.displayed = self.first;
            }
        }
    }

    /// Rejected read candidates preserve the origin, but the next
    /// candidate still measures its gap from the last retained frame.
    pub(crate) fn reject_candidate(&mut self) {
        self.current = self.previous;
    }

    // The first packet in a new session has no capture predecessor.
    // References to packet one use the original capture time, including
    // when the first displayed packet belongs to a later session.
    pub(crate) fn session_packet(&mut self, number: u64) {
        match number {
            1 => self.current = None,
            2 => self.current = self.first,
            _ => {}
        }
    }

    pub(crate) fn accept_origin(&mut self) {
        self.displayed = self.first;
    }

    pub(crate) fn accept(&mut self) {
        self.displayed = self.current.or_else(|| self.legacy_untimed.then_some(0));
    }

    pub(crate) fn add_fields(&self, fields: &mut Fields) {
        let prior = self.displayed;
        let Some(now) = self.current else { return };
        if self.utc {
            let text = absolute(now, None, self.empty_delta);
            fields.0.insert(0, (UTC, text));
        }
        if let Some(zone) = &self.zone {
            let text = absolute(now, Some(zone), self.empty_delta);
            fields.0.insert(0, (LOCAL, text));
        }
        for (name, reference) in CAPTURE_TIMES
            .into_iter()
            .zip([self.previous, prior, self.first])
        {
            if reference.is_none() && self.empty_delta {
                continue;
            }
            let delta = now - reference.unwrap_or(now);
            let sign = if delta < 0 { "-" } else { "" };
            let n = delta.unsigned_abs();
            fields.0.insert(
                0,
                (
                    name,
                    format!("{sign}{}.{:09}", n / 1_000_000_000, n % 1_000_000_000),
                ),
            );
        }
    }
}

/// The capture time of a frame in the general information of PDML, which every release writes so.
pub(crate) fn captured(frame: &Frame<'_>, zone: Option<&tz::TimeZone>) -> String {
    absolute(nanoseconds(frame), zone, false)
}

/// Nanoseconds since 1970 as tshark writes an absolute time in a zone: `Nov  4, 2023 17:13:20.000000000 EST`,
/// from 4.6 `2023-11-04T17:13:20.000000000-0500`. Without a zone it is UTC, which ends in `Z` there.
fn absolute(now: i128, zone: Option<&tz::TimeZone>, iso: bool) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = u64::try_from(now / 1_000_000_000).unwrap_or_default();
    let nanos = now % 1_000_000_000;
    let kind = i64::try_from(seconds)
        .ok()
        .and_then(|at| zone?.find_local_time_type(at).ok());
    let offset = kind.map_or(0, tz::LocalTimeType::ut_offset);
    let (year, month, day, _) = crate::calendar::parts(seconds, offset);
    let of_day = (i128::from(seconds) + i128::from(offset)).rem_euclid(86_400);
    let time = format!(
        "{:02}:{:02}:{:02}.{nanos:09}",
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60
    );
    let mut text = String::new();
    let _ = if iso && zone.is_none() {
        write!(text, "{year:04}-{month:02}-{day:02}T{time}Z")
    } else if iso {
        let sign = if offset < 0 { '-' } else { '+' };
        let minutes = offset.unsigned_abs() / 60;
        write!(
            text,
            "{year:04}-{month:02}-{day:02}T{time}{sign}{:02}{:02}",
            minutes / 60,
            minutes % 60
        )
    } else {
        let name = usize::try_from(month - 1).ok().and_then(|m| MONTHS.get(m));
        let zone = kind.map_or("UTC", tz::LocalTimeType::time_zone_designation);
        write!(
            text,
            "{} {day:2}, {year} {time} {zone}",
            name.copied().unwrap_or_default()
        )
    };
    text
}

fn nanoseconds(frame: &Frame<'_>) -> i128 {
    i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec)
}

fn timestamp(frame: &Frame<'_>, timed: bool) -> Option<i128> {
    timed.then(|| nanoseconds(frame))
}
