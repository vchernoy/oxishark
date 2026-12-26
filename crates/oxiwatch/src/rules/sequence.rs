//! Rules of two steps: `first` a row of one log, `then` a later row of another (or the same) log
//! with the same values in some columns.

use super::{Fired, Matching, Part, SPEC, Timed, alerts, expr, notice_row, set_all};
use crate::writer::{LogSpec, UNSET};
use std::borrow::Cow;
use std::collections::HashMap;

/// One step: a log, and which of its rows count.
#[derive(Debug, Clone)]
pub(super) struct Step {
    pub(super) log: &'static LogSpec,
    pub(super) cond: Option<expr::Expr>,
}

/// A rule with `first` and `then`.
#[derive(Debug, Clone)]
pub(super) struct Sequence {
    pub(super) name: String,
    pub(super) first: Step,
    pub(super) then: Step,
    /// `by`: columns of `first` and of `then` whose cells have to be equal.
    pub(super) by: Vec<(usize, usize)>,
    pub(super) within: i64,
    pub(super) within_text: String,
    pub(super) suppress: i64,
    pub(super) msg: Option<Vec<Part>>,
    pub(super) sub: Option<Vec<Part>>,
}

/// What is known of one key (the cells of `by`).
#[derive(Default)]
struct Key {
    /// The newest `first` row: its time (an alert's is the last time its rule was over the
    /// threshold) and index.
    first: Option<(i64, usize)>,
    /// The end of the quiet time after the last alert, and which alert of the rule that was.
    fired: Option<(i64, usize)>,
}

impl Sequence {
    fn key(columns: impl Iterator<Item = usize>, row: &[Cow<'_, str>]) -> Option<Vec<String>> {
        let set = |i| row.get(i).filter(|c: &&Cow<'_, str>| expr::is_set(c));
        columns.map(|i| set(i).map(ToString::to_string)).collect()
    }

    fn expand(&self, parts: &[Part], first: &[Cow<'_, str>], then: &[Cow<'_, str>]) -> String {
        let cell = |row: &[Cow<'_, str>], i: usize| row.get(i).map_or(UNSET.into(), Cow::to_string);
        let mut out = String::new();
        for p in parts {
            match p {
                Part::Text(t) => out.push_str(t),
                Part::First(i) => out.push_str(&cell(first, *i)),
                Part::Column(i) => out.push_str(&cell(then, *i)),
                Part::Window => out.push_str(&self.within_text),
                Part::Group => out.push_str(&self.key_text(then)),
                Part::Rule => out.push_str(&self.name),
                Part::N | Part::Threshold => {}
            }
        }
        out
    }

    fn key_text(&self, then: &[Cow<'_, str>]) -> String {
        let one = |(_, i): &(usize, usize)| {
            let name = self.then.log.fields.get(*i).map_or("?", |(n, _)| *n);
            format!("{name}={}", then.get(*i).map_or(UNSET, Cow::as_ref))
        };
        self.by.iter().map(one).collect::<Vec<_>>().join(" ")
    }

    /// Runs the rule over the rows of its two logs; returns the notices, which name the connection
    /// of the `then` row.
    pub(super) fn run(
        &self,
        (first, first_bits): (&Timed<'_>, &Matching),
        (then, then_bits): (&Timed<'_>, &Matching),
        keep: bool,
    ) -> Vec<Fired> {
        let shown = |spec: &LogSpec, columns: &mut dyn Iterator<Item = usize>| {
            let mut shown = vec![false; spec.fields.len()];
            columns.for_each(|i| set_all(&mut shown, i));
            shown
        };
        let first_shown = shown(self.first.log, &mut self.by.iter().map(|b| b.0));
        let then_shown = shown(self.then.log, &mut self.by.iter().map(|b| b.1));
        let mut keys: HashMap<Vec<String>, Key> = HashMap::new();
        let mut out: Vec<Fired> = Vec::new();
        let (mut row, mut other) = (Vec::new(), Vec::new());
        let mut firsts = first.matched(first_bits).peekable();
        for (t, index) in then.matched(then_bits) {
            if then.again(t, index) {
                continue;
            }
            // Strictly later than `first`.
            while let Some((at, index)) = firsts.next_if(|(at, _)| *at < t) {
                first.cells(index, &first_shown, &mut row);
                if let Some(key) = Self::key(self.by.iter().map(|b| b.0), &row) {
                    keys.entry(key).or_default().first = Some((at, index));
                }
            }
            then.cells(index, &then_shown, &mut row);
            let key = Self::key(self.by.iter().map(|b| b.1), &row);
            let Some(state) = key.and_then(|k| keys.get_mut(&k)) else {
                continue;
            };
            let Some((_, start)) = state.first.filter(|(at, _)| t - at <= self.within) else {
                continue;
            };
            if let Some((_, k)) = state.fired.filter(|(quiet, _)| t < *quiet) {
                if keep {
                    alerts::again(&mut out, k, t);
                }
                continue;
            }
            then.cells(index, &vec![true; then_shown.len()], &mut row);
            first.cells(start, &vec![true; first_shown.len()], &mut other);
            state.fired = Some((t.saturating_add(self.suppress), out.len()));
            out.push(Fired {
                t,
                again: Vec::new(),
                row: self.notice(&other, &row),
                parts: vec![
                    (self.first.log.path, vec![start]),
                    (self.then.log.path, vec![index]),
                ],
            });
        }
        out
    }

    pub(super) fn notice(
        &self,
        first: &[Cow<'_, str>],
        then: &[Cow<'_, str>],
    ) -> crate::writer::Row {
        let msg = match &self.msg {
            Some(parts) => self.expand(parts, first, then),
            None => format!(
                "a row of {}.log, then one of {}.log for {} within {}",
                self.first.log.path,
                self.then.log.path,
                self.key_text(then),
                self.within_text
            ),
        };
        let sub = self.sub.as_ref();
        let sub = sub.map(|parts| self.expand(parts, first, then));
        let alert = self.then.log.path == SPEC.path;
        let cell = |name: &str| {
            let name = match name {
                "src" if !alert => "id.orig_h",
                "dst" if !alert => "id.resp_h",
                "p" if !alert => "id.resp_p",
                n => n,
            };
            let at = super::column(self.then.log, name);
            at.and_then(|i| then.get(i))
                .map_or(UNSET.into(), Cow::to_string)
        };
        notice_row(&self.name, &msg, sub, None, self.suppress, cell)
    }
}
