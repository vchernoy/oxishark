//! Time fields use nanosecond precision even for a microsecond file.
//! Track captured and displayed frames independently, including missing times.
use crate::output::Selector;
use oxishark_core::{Compat, Fields, Frame};

pub(crate) use oxishark_filter::registry::CAPTURE_TIMES as NAMES;

pub(crate) fn needed(filter: &oxishark_filter::Filter) -> bool {
    NAMES.iter().any(|name| filter.references_field(name))
}

#[derive(Default)]
pub(crate) struct Times {
    first: Option<i128>,
    previous: Option<i128>,
    current: Option<i128>,
    displayed: Option<i128>,
    legacy_untimed: bool,
    empty_delta: bool,
}

impl Times {
    pub(crate) fn selected(
        selectors: &[Selector<'_>],
        compat: Compat,
        filtering: bool,
    ) -> Option<Self> {
        (filtering
            || selectors
                .iter()
                .flatten()
                .any(|(_, s)| NAMES.contains(&s.name)))
        .then(|| Self {
            legacy_untimed: crate::reports::family(compat) == "4.0",
            empty_delta: matches!(compat, Compat::V46 | Compat::V46Early),
            ..Self::default()
        })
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
        for (name, reference) in NAMES.into_iter().zip([self.previous, prior, self.first]) {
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

fn timestamp(frame: &Frame<'_>, timed: bool) -> Option<i128> {
    timed.then(|| i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec))
}
