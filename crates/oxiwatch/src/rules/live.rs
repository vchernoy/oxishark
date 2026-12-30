//! Rules on rows that come one by one, while the capture goes on: an alert is raised with the row that
//! makes it true, and is never taken back.

use super::kept::{Counts, Pairs, Raised, Run, Seen, State, of_alerts};
use super::{Entry, Rules, SPEC, cells, column, expr, micros, set_all};
use crate::conn::Sweep;
use crate::log::seconds;
use crate::writer::{LogSpec, Row, ascii_cell};
use std::borrow::Cow;

/// How late a row may come, in microseconds of the capture after its `ts`, and still find every row
/// that it goes together with: longer than a TCP connection is kept when it is quiet.
const LATE: i64 = 600_000_000;

/// About how many bytes a rule may keep.
const LIMIT: usize = 64 << 20;

/// A step of a rule that reads a log.
struct Reader<'r> {
    rule: usize,
    /// The first step of a sequence.
    first: bool,
    /// Whether the rule reads alerts, in this step or the other: then no rule reads its own.
    over_alerts: bool,
    cond: Option<&'r expr::Expr>,
}

/// A log that rules read.
struct Log<'r> {
    path: &'static str,
    readers: Vec<Reader<'r>>,
    /// The columns that the conditions and groups need.
    shown: Vec<bool>,
}

/// The rules of a capture that has not ended. They raise the alerts of [`Rules::notices`], but on
/// what is known when a row comes; `docs/oxiwatch.md` has the differences. What is kept for each
/// rule is bounded.
pub struct Live<'r> {
    rules: &'r Rules,
    states: Vec<State<'r>>,
    /// When each state was last looked through, in microseconds.
    looked: Vec<i64>,
    warned: Vec<bool>,
    logs: Vec<Log<'r>>,
    /// Whether rules read the alerts of the others.
    layered: bool,
    start: Option<i64>,
    sweep: Sweep,
    limit: usize,
    warnings: Vec<String>,
}

impl<'r> Live<'r> {
    /// The rules before the first row.
    #[must_use]
    pub fn new(rules: &'r Rules) -> Self {
        let mut logs: Vec<Log<'r>> = Vec::new();
        for (rule, entry) in rules.list.iter().enumerate() {
            for (step, (spec, cond)) in entry.steps().into_iter().enumerate() {
                let at = logs.iter().position(|l| l.path == spec.path);
                let at = at.unwrap_or_else(|| {
                    logs.push(Log {
                        path: spec.path,
                        readers: Vec::new(),
                        shown: vec![false; spec.fields.len()],
                    });
                    logs.len() - 1
                });
                let Some(log) = logs.get_mut(at) else {
                    continue;
                };
                let first = step == 0;
                let mut show = |i| set_all(&mut log.shown, i);
                match entry {
                    Entry::Count(r) => r.columns(&mut show),
                    Entry::Sequence(s) => {
                        let by = s.by.iter().map(|b| if first { b.0 } else { b.1 });
                        by.for_each(&mut show);
                    }
                }
                if let Some(cond) = cond {
                    cond.columns(&mut show);
                }
                log.readers.push(Reader {
                    rule,
                    first,
                    over_alerts: entry.reads_alerts(),
                    cond,
                });
            }
        }
        let state = |entry: &'r Entry| match entry {
            Entry::Count(rule) => State::Count(rule, Counts::default()),
            Entry::Sequence(rule) => State::Pair(rule, Pairs::new(rule)),
        };
        Self {
            rules,
            states: rules.list.iter().map(state).collect(),
            looked: vec![i64::MIN; rules.len()],
            warned: vec![false; rules.len()],
            logs,
            layered: rules.list.iter().any(Entry::reads_alerts),
            start: None,
            sweep: Sweep::default(),
            limit: LIMIT,
            warnings: Vec::new(),
        }
    }

    /// The same with another limit for what is kept for each rule, in bytes.
    #[must_use]
    pub fn with_limit(mut self, bytes: usize) -> Self {
        self.limit = bytes;
        self
    }

    /// The time of the first packet, in nanoseconds since the Unix epoch: fixed windows start there.
    /// Without it they start with the first row that comes.
    pub fn starts(&mut self, first: u64) {
        self.start = micros(&ascii_cell("time", &seconds(first)));
    }

    /// Adds a finished row of the log `spec`, which came when the latest packet had the time `now`.
    /// Returns the rows of `notice.log` that it raises.
    pub fn row(&mut self, spec: &'static LogSpec, row: &Row, now: u64) -> Vec<Row> {
        // The alerts of others do not come from a capture.
        if of_alerts(spec) || !self.logs.iter().any(|l| l.path == spec.path) {
            return Vec::new();
        }
        let ts = column(spec, "ts").and_then(|i| row.get(i));
        let Some(t) = ts.and_then(|ts| micros(&ascii_cell("time", ts))) else {
            return Vec::new();
        };
        let mut raised = Vec::new();
        let mut combined = Vec::new();
        self.read(spec, row, t, None, &mut raised, &mut combined);
        // As in a file: at one time the new alerts count before those that count again, and these in
        // their own order.
        raised.sort_by_key(|r| match r {
            Raised::New(..) => (false, 0),
            Raised::Again(alert, _) => (true, alert.t),
        });
        let mut out = Vec::new();
        for raised in raised {
            let (alert, t, again) = match raised {
                Raised::New(alert, t) => (alert, t, false),
                Raised::Again(alert, t) => (alert, t, true),
            };
            if self.layered {
                let id = Some((alert.id.as_str(), again));
                self.read(&SPEC, &alert.row, t, id, &mut Vec::new(), &mut combined);
            }
            if !again {
                out.push(alert.row.clone());
            }
        }
        out.extend(combined.into_iter().filter_map(|raised| match raised {
            Raised::New(alert, _) => Some(alert.row.clone()),
            Raised::Again(..) => None,
        }));
        self.look_through(now);
        out
    }

    /// Gives a row to the rules that read its log, in the order of the rules. What the rules over
    /// alerts raise goes to `combined`.
    fn read(
        &mut self,
        spec: &'static LogSpec,
        row: &Row,
        t: i64,
        alert: Option<(&str, bool)>,
        out: &mut Vec<Raised>,
        combined: &mut Vec<Raised>,
    ) {
        let Some(log) = self.logs.iter().find(|l| l.path == spec.path) else {
            return;
        };
        let start = *self.start.get_or_insert(t);
        let mut row_cells: Vec<Cow<'_, str>> = Vec::with_capacity(spec.fields.len());
        cells(spec, row, &log.shown, &mut row_cells);
        // Keep just the last count-rule key for this row. Groups with identical ordered columns
        // can reuse it even if a different condition, aggregation or sequence separates them.
        // A missing key on an alert is cached too. Nothing is retained across rows or logs.
        let mut group_key: Option<(&[usize], Option<String>)> = None;
        for reader in &log.readers {
            if reader.cond.is_some_and(|c| !c.matches(&row_cells)) {
                continue;
            }
            let Some(state) = self.states.get_mut(reader.rule) else {
                continue;
            };
            let seen = Seen {
                spec,
                row,
                cells: &row_cells,
                t,
                alert,
            };
            let run = Run {
                start,
                keep: self.layered && !reader.over_alerts,
            };
            let out = if reader.over_alerts {
                &mut *combined
            } else {
                &mut *out
            };
            match state {
                State::Count(rule, counts) => {
                    let rule = *rule;
                    let columns = rule.group.as_slice();
                    if group_key.as_ref().is_none_or(|(prev, _)| *prev != columns) {
                        group_key =
                            Some((columns, seen.key(columns.iter().copied(), alert.is_some())));
                    }
                    // Alerts without the address they are grouped by have nothing in common.
                    if let Some((_, Some(key))) = &group_key {
                        counts.row(rule, &seen, key, run, out);
                    }
                }
                State::Pair(rule, pairs) => pairs.row(rule, reader.first, &seen, run, out),
            }
            if state.cost() > self.limit && state.shrink(self.limit) {
                if let Some(warned) = self.warned.get_mut(reader.rule).filter(|w| !**w) {
                    *warned = true;
                    let name = self.rules.list.get(reader.rule).map_or("?", Entry::name);
                    self.warnings.push(format!(
                        "rule {name}: more than {} MiB of rows to keep: the oldest are forgotten, \
                         so alerts may be missed or come twice",
                        self.limit >> 20
                    ));
                }
            }
        }
    }

    /// Drops now and then what no later row can need.
    fn look_through(&mut self, now: u64) {
        let kept: usize = self.states.iter().map(State::cost).sum();
        let Some(now) = self.sweep.at(now, kept / 256) else {
            return;
        };
        let now = i64::try_from(now / 1000).unwrap_or(i64::MAX);
        for (state, looked) in self.states.iter_mut().zip(&mut self.looked) {
            let pause = state.span().saturating_add(LATE) / 4;
            if state.cost() > 0 && now.abs_diff(*looked) >= pause.unsigned_abs() {
                *looked = now;
                state.forget_before(now.saturating_sub(LATE));
            }
        }
    }

    /// What to tell the user, each once: a rule that has reached the limit.
    pub fn warnings(&mut self) -> std::vec::Drain<'_, String> {
        self.warnings.drain(..)
    }

    /// About how many bytes are kept.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.states.iter().map(State::cost).sum()
    }
}
