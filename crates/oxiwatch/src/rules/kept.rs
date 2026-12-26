//! What a rule keeps of the rows that have come, while the capture goes on ([`super::live`]).
//!
//! A row can come later than rows that have a later `ts`: that of a connection has the time of its
//! start and comes at its end. So a rule looks at every window that holds the new row, before and
//! after it, and the quiet time of an alert is on both sides of it. When the rows come in the order
//! of their times, the alerts are those of [`super::Rule::run`] and [`super::sequence`].

use super::sequence::Sequence;
use super::series::{self, Series};
use super::{Agg, Part, Row, Rule, SPEC, amount, cells, column, expr, time};
use crate::writer::{LogSpec, UNSET};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

/// An alert counts again at most this often, in microseconds, as in [`super::alerts`].
const STEP: i64 = 1_000_000;

/// An alert, as the rules over alerts see it.
pub(super) struct Alert {
    /// Tells it from others.
    pub(super) id: String,
    pub(super) t: i64,
    pub(super) row: Row,
}

/// What came of a row.
pub(super) enum Raised {
    New(Rc<Alert>, i64),
    /// The rule of the alert is over its threshold again, at this time in its quiet time.
    Again(Rc<Alert>, i64),
}

/// A row for a rule.
pub(super) struct Seen<'a> {
    pub(super) spec: &'static LogSpec,
    pub(super) row: &'a Row,
    /// The cells of `row`; those that the conditions and rules need are as the log shows them.
    pub(super) cells: &'a [Cow<'a, str>],
    pub(super) t: i64,
    /// Of an alert: what it is, and whether it counts again.
    pub(super) alert: Option<(&'a str, bool)>,
}

impl Seen<'_> {
    /// All cells as the log shows them.
    fn shown(&self) -> Vec<Cow<'_, str>> {
        let all = vec![true; self.spec.fields.len()];
        let mut out = Vec::with_capacity(all.len());
        cells(self.spec, self.row, &all, &mut out);
        out
    }

    /// The cells at `columns` as the log shows them, joined with tabs in the order of `columns`.
    fn key(&self, columns: impl Iterator<Item = usize>, need: bool) -> Option<String> {
        let mut key = String::new();
        for i in columns {
            let cell = self.cells.get(i).map_or(UNSET, Cow::as_ref);
            if need && !expr::is_set(cell) {
                return None;
            }
            key.push_str(cell);
            key.push('\t');
        }
        Some(key)
    }
}

/// An alert that was raised, for its quiet time.
struct Quiet {
    t: i64,
    /// The latest time at which it counted.
    counted: i64,
    /// With rules over alerts.
    alert: Option<Rc<Alert>>,
}

/// The alerts of one group in time order.
#[derive(Default)]
struct Raises(Vec<Quiet>);

impl Raises {
    const COST: usize = 48;

    /// The alert that keeps the group quiet at `t`: less than `suppress` before or after it.
    fn at(&mut self, t: i64, suppress: i64) -> Option<&mut Quiet> {
        let next = self.0.partition_point(|a| a.t <= t);
        let near = |a: &Quiet| a.t.abs_diff(t) < suppress.unsigned_abs();
        let before = next.checked_sub(1);
        let before = before.filter(|i| self.0.get(*i).is_some_and(near));
        let at = before.or_else(|| Some(next).filter(|i| self.0.get(*i).is_some_and(near)))?;
        self.0.get_mut(at)
    }

    /// Whether a row at `t` cannot be in a window that ends outside of the quiet times.
    fn buries(&mut self, t: i64, suppress: i64, window: i64) -> bool {
        let rest = suppress.saturating_sub(window);
        self.at(t, suppress)
            .is_some_and(|a| suppress >= window && t <= a.t.saturating_add(rest))
    }

    fn add(&mut self, t: i64, alert: Option<Rc<Alert>>) {
        let at = self.0.partition_point(|a| a.t <= t);
        let counted = t;
        self.0.insert(at, Quiet { t, counted, alert });
    }

    /// The rule is over its threshold at `t`, in a quiet time.
    fn again(&mut self, t: i64, suppress: i64, out: &mut Vec<Raised>) {
        if let Some(quiet) = self.at(t, suppress) {
            if t.saturating_sub(quiet.counted) >= STEP {
                quiet.counted = t;
                if let Some(alert) = &quiet.alert {
                    out.push(Raised::Again(Rc::clone(alert), t));
                }
            }
        }
    }

    fn forget(&mut self, until: i64) {
        self.0.retain(|a| a.t > until);
        if self.0.is_empty() {
            self.0 = Vec::new();
        }
    }

    fn cost(&self) -> usize {
        let alert = |a: &Quiet| Self::COST + if a.alert.is_some() { 300 } else { 0 };
        self.0.iter().map(alert).sum()
    }
}

/// The rows of a group in one fixed window, or in the capture.
struct Total {
    /// The number of the window.
    epoch: i64,
    sum: f64,
    /// The latest time of a row.
    last: i64,
    /// What counts only once.
    values: Option<HashSet<Box<str>>>,
}

enum Rows {
    /// In any window that slides over them.
    Sliding(Series),
    /// In time order.
    Totals(Vec<Total>),
}

struct Group {
    rows: Rows,
    raised: Raises,
    /// Whether an alert was written since this group's last one, as in [`super::Counted`].
    fresh: bool,
}

/// What a row adds to its group.
struct Added<'a> {
    t: i64,
    x: f64,
    /// What counts only once.
    value: Option<&'a str>,
}

impl Group {
    /// Adds a row under a sliding window. Returns the end of the window that it brings over the
    /// threshold, and what that holds.
    fn slide(
        &mut self,
        rule: &Rule,
        added: &Added<'_>,
        run: Run,
        out: &mut Vec<Raised>,
    ) -> Option<(i64, f64)> {
        let Rows::Sliding(rows) = &mut self.rows else {
            return None;
        };
        let window = rule.window.as_ref().map_or(i64::MAX, |w| w.micros);
        let (t, suppress) = (added.t, rule.suppress);
        if !run.keep && self.raised.buries(t, suppress, window) {
            return None;
        }
        let quiet = self.raised.at(t, suppress).is_some();
        let at = rows.insert(t, added.x, added.value, window, quiet);
        let until = t.saturating_add(window);
        let over = rows.first_over(at, until, rule.above);
        let Some((at, end, n)) = over.filter(|_| self.fresh) else {
            if run.keep {
                if let Some(t) = rows.last_over(at, until, rule.above) {
                    self.raised.again(t, suppress, out);
                }
            }
            return None;
        };
        rows.take(at, window);
        let (start, stop) = (end.saturating_sub(suppress), end.saturating_add(suppress));
        if suppress > 0 {
            rows.quiet(start, stop);
        }
        if !run.keep && suppress >= window {
            rows.clear(start, stop.saturating_sub(window), window);
        }
        Some((end, n))
    }

    /// The same for a fixed window, or none.
    fn total(
        &mut self,
        rule: &Rule,
        added: &Added<'_>,
        run: Run,
        out: &mut Vec<Raised>,
    ) -> Option<(i64, f64)> {
        let Rows::Totals(totals) = &mut self.rows else {
            return None;
        };
        let since = added.t.saturating_sub(run.start);
        let epoch = |w: &super::Window| since.div_euclid(w.micros.max(1));
        let epoch = rule.window.as_ref().map_or(0, epoch);
        let at = totals.partition_point(|total| total.epoch < epoch);
        if totals.get(at).is_none_or(|total| total.epoch != epoch) {
            let total = Total {
                epoch,
                sum: 0.0,
                last: i64::MIN,
                values: None,
            };
            totals.insert(at, total);
        }
        let total = totals.get_mut(at)?;
        total.last = total.last.max(added.t);
        let known = added.value.is_some_and(|v| {
            let values = total.values.get_or_insert_default();
            values.contains(v) || !values.insert(v.into())
        });
        if !known {
            total.sum += added.x;
        }
        if total.sum <= rule.above || !self.fresh {
            return None;
        }
        let (end, n) = (total.last, total.sum);
        if self.raised.at(end, rule.suppress).is_some() {
            if run.keep {
                self.raised.again(end, rule.suppress, out);
            }
            return None;
        }
        totals.remove(at);
        Some((end, n))
    }
}

impl Group {
    /// About how many bytes it takes.
    fn cost(&self, key: &str) -> usize {
        let value = |v: &str| series::cost(Some(v)) / 2;
        let total = |t: &Total| {
            let values = t.values.iter().flat_map(|v| v.iter());
            size_of::<Total>() + values.map(|v| value(v)).sum::<usize>()
        };
        let rows = match &self.rows {
            Rows::Sliding(series) => series.cost(),
            Rows::Totals(totals) => totals.iter().map(total).sum(),
        };
        GROUP + key.len() + rows + self.raised.cost()
    }
}

/// What is known when a row comes, besides the rows before it.
#[derive(Clone, Copy)]
pub(super) struct Run {
    /// Where the fixed windows start.
    pub(super) start: i64,
    /// Whether other rules read the alerts.
    pub(super) keep: bool,
}

/// About how many bytes a group takes, besides its key.
const GROUP: usize = 250;

/// The state of a rule with a threshold.
#[derive(Default)]
pub(super) struct Counts {
    groups: HashMap<Box<str>, Group>,
    cost: usize,
    number: u64,
}

/// The notice of `rule` for `n` at `t`, which `seen` has completed.
fn alert(rule: &Rule, seen: &Seen<'_>, n: f64, t: i64, number: &mut u64) -> Rc<Alert> {
    let mut row = seen.shown();
    if seen.alert.is_none() && t != seen.t {
        if let Some(ts) = column(seen.spec, "ts").and_then(|i| row.get_mut(i)) {
            *ts = Cow::Owned(time(t));
        }
    }
    *number += 1;
    Rc::new(Alert {
        id: format!("{} {number}", rule.name),
        t,
        row: rule.notice(&row, n, t),
    })
}

impl Counts {
    /// Adds a row for which the condition of the rule holds.
    pub(super) fn row(&mut self, rule: &Rule, seen: &Seen<'_>, run: Run, out: &mut Vec<Raised>) {
        // Alerts without the address they are grouped by have nothing in common.
        let Some(key) = seen.key(rule.group.iter().copied(), seen.alert.is_some()) else {
            return;
        };
        let cell = |i: usize| seen.cells.get(i).map_or(UNSET, Cow::as_ref);
        // What the row adds, and what makes it count only once.
        let id = seen.alert.map(|(id, _)| id);
        let (x, value) = match rule.agg {
            Agg::Rows => (1.0, id),
            Agg::Sum(i) => (amount(cell(i)), id),
            Agg::Distinct(i) if expr::is_set(cell(i)) => (1.0, Some(cell(i))),
            Agg::Distinct(_) => return,
        };
        if !self.groups.contains_key(key.as_str()) {
            let sliding = rule.window.as_ref().is_some_and(|w| !w.fixed);
            let rows = if sliding {
                Rows::Sliding(Series::default())
            } else {
                Rows::Totals(Vec::new())
            };
            self.cost += GROUP + key.len();
            let group = Group {
                rows,
                raised: Raises::default(),
                fresh: false,
            };
            self.groups.insert(key.as_str().into(), group);
        }
        let Some(group) = self.groups.get_mut(key.as_str()) else {
            return;
        };
        group.fresh |= seen.alert.is_none_or(|(_, again)| !again);
        // More than there is, when the row is not kept: it is counted at the limit.
        self.cost += series::cost(value);
        let added = Added {
            t: seen.t,
            x,
            value,
        };
        let sliding = matches!(group.rows, Rows::Sliding(_));
        let over = if sliding {
            group.slide(rule, &added, run, out)
        } else {
            group.total(rule, &added, run, out)
        };
        let Some((end, n)) = over else {
            return;
        };
        group.fresh = false;
        let alert = alert(rule, seen, n, end, &mut self.number);
        if rule.suppress > 0 {
            let kept = run.keep.then(|| Rc::clone(&alert));
            group.raised.add(end, kept);
            self.cost += Raises::COST;
        }
        out.push(Raised::New(alert, end));
    }

    /// Drops the rows up to `rows` and the alerts up to `alerts`.
    fn forget(&mut self, rule: &Rule, rows: i64, alerts: i64) {
        let window = rule.window.as_ref().map_or(i64::MAX, |w| w.micros);
        let mut cost = 0;
        self.groups.retain(|key, group| {
            group.raised.forget(alerts);
            let empty = match &mut group.rows {
                Rows::Sliding(series) => {
                    series.clear(i64::MIN, rows, window);
                    series.is_empty()
                }
                Rows::Totals(totals) => {
                    totals.retain(|total| total.last > rows);
                    totals.is_empty()
                }
            };
            let keep = !(empty && group.raised.0.is_empty());
            if keep {
                cost += group.cost(key);
            }
            keep
        });
        shrink(&mut self.groups);
        self.cost = cost;
    }

    fn count(&self) -> usize {
        self.groups.iter().map(|(key, group)| group.cost(key)).sum()
    }

    fn times(&self, take: &mut impl FnMut(i64)) {
        for group in self.groups.values() {
            match &group.rows {
                Rows::Sliding(series) => series.each_time(take),
                Rows::Totals(totals) => totals.iter().for_each(|t| take(t.last)),
            }
            group.raised.0.iter().for_each(|a| take(a.t));
        }
    }
}

/// Gives memory back when most of a table is free.
fn shrink<V>(groups: &mut HashMap<Box<str>, V>) {
    if groups.capacity() > 1024 && groups.len() < groups.capacity() / 4 {
        groups.shrink_to(2 * groups.len());
    }
}

/// The rows of one value of `by`.
#[derive(Default)]
struct Pair {
    /// By time, and by the order in which they came. Only the cells that the rule needs.
    firsts: BTreeMap<(i64, u64), Row>,
    /// Those that no `first` row has been found for.
    thens: BTreeMap<(i64, u64), Row>,
    raised: Raises,
}

/// About how many bytes a key takes, and a row besides its cells.
const PAIR: usize = 500;
const STEP_ROW: usize = 100;

/// The state of a rule with `first` and `then`.
pub(super) struct Pairs {
    keys: HashMap<Box<str>, Pair>,
    cost: usize,
    number: u64,
    /// The columns of `first` and of `then` that alerts are made from.
    first: Vec<usize>,
    then: Vec<usize>,
}

/// The cells at `columns` alone.
fn pack(columns: &[usize], cells: &[Cow<'_, str>]) -> Row {
    let cell = |i: &usize| cells.get(*i).map_or(UNSET, Cow::as_ref);
    columns.iter().map(cell).collect::<Vec<_>>().into()
}

/// The opposite of [`pack`]: a row of `spec`, in which the other cells are unset.
fn unpack<'a>(spec: &LogSpec, columns: &[usize], row: &'a Row) -> Vec<Cow<'a, str>> {
    let mut out = vec![Cow::Borrowed(UNSET); spec.fields.len()];
    for (i, cell) in columns.iter().zip(row.cells()) {
        if let Some(c) = out.get_mut(*i) {
            *c = Cow::Borrowed(cell);
        }
    }
    out
}

impl Pairs {
    pub(super) fn new(rule: &Sequence) -> Self {
        let parts = || rule.msg.iter().chain(&rule.sub).flatten();
        let first = parts().filter_map(|p| match p {
            Part::First(i) => Some(*i),
            _ => None,
        });
        let own = parts().filter_map(|p| match p {
            Part::Column(i) => Some(*i),
            _ => None,
        });
        let notice = [
            "ts",
            "uid",
            "id.orig_h",
            "id.orig_p",
            "id.resp_h",
            "id.resp_p",
            "proto",
            "src",
            "dst",
            "p",
        ];
        let notice = notice.iter().filter_map(|name| column(rule.then.log, name));
        let then = own.chain(notice).chain(rule.by.iter().map(|b| b.1));
        let once = |columns: &mut dyn Iterator<Item = usize>| {
            let mut columns: Vec<usize> = columns.collect();
            columns.sort_unstable();
            columns.dedup();
            // A row has a cell at least.
            columns.extend(columns.is_empty().then_some(0));
            columns
        };
        Self {
            keys: HashMap::new(),
            cost: 0,
            number: 0,
            first: once(&mut { first }),
            then: once(&mut { then }),
        }
    }

    /// Adds a row for which the condition of `first`, or that of `then`, holds.
    pub(super) fn row(
        &mut self,
        rule: &Sequence,
        first: bool,
        seen: &Seen<'_>,
        run: Run,
        out: &mut Vec<Raised>,
    ) {
        // An alert that counts again is no other `then` row.
        if !first && seen.alert.is_some_and(|(_, again)| again) {
            return;
        }
        let by = rule.by.iter().map(|b| if first { b.0 } else { b.1 });
        let Some(key) = seen.key(by, true) else {
            return;
        };
        if !self.keys.contains_key(key.as_str()) {
            self.cost += PAIR + key.len();
            self.keys.insert(key.as_str().into(), Pair::default());
        }
        let Some(pair) = self.keys.get_mut(key.as_str()) else {
            return;
        };
        self.number += 1;
        let (t, order) = (seen.t, self.number);
        let columns = if first { &self.first } else { &self.then };
        let row = pack(columns, &seen.shown());
        let cost = STEP_ROW + row.cells().map(|c| c.len() + 1).sum::<usize>();
        let mut found: Vec<(i64, Row, Row)> = Vec::new();
        if first {
            // The `then` rows that came before it, also those that are not its next one.
            let last = t.saturating_add(rule.within);
            while let Some(at) = pair
                .thens
                .range((t.saturating_add(1), 0)..=(last, u64::MAX))
                .next()
                .map(|(at, _)| *at)
            {
                if let Some(then) = pair.thens.remove(&at) {
                    found.push((at.0, row.clone(), then));
                }
            }
            pair.firsts.insert((t, order), row);
            self.cost += cost;
        } else {
            let newest = pair.firsts.range(..(t, 0)).next_back();
            let newest = newest.filter(|((at, _), _)| t.saturating_sub(*at) <= rule.within);
            if let Some((_, first)) = newest {
                found.push((t, first.clone(), row));
            } else {
                pair.thens.insert((t, order), row);
                self.cost += cost;
            }
        }
        for (t, first, then) in found {
            if pair.raised.at(t, rule.suppress).is_some() {
                if run.keep {
                    pair.raised.again(t, rule.suppress, out);
                }
                continue;
            }
            let first = unpack(rule.first.log, &self.first, &first);
            let then = unpack(rule.then.log, &self.then, &then);
            self.number += 1;
            let alert = Rc::new(Alert {
                id: format!("{} {}", rule.name, self.number),
                t,
                row: rule.notice(&first, &then),
            });
            if rule.suppress > 0 {
                pair.raised.add(t, run.keep.then(|| Rc::clone(&alert)));
                self.cost += Raises::COST;
            }
            out.push(Raised::New(alert, t));
        }
    }

    /// Drops the `first` rows up to `firsts`, the `then` rows up to `thens` and the alerts up to
    /// `alerts`. Of the `first` rows up to `thens` only the newest can be needed.
    fn forget(&mut self, firsts: i64, thens: i64, alerts: i64) {
        let after = |t: i64| (t.saturating_add(1), 0);
        self.keys.retain(|_, pair| {
            pair.raised.forget(alerts);
            pair.thens = pair.thens.split_off(&after(thens));
            pair.firsts = pair.firsts.split_off(&after(firsts));
            let newest = pair.firsts.range(..after(thens)).next_back();
            if let Some(newest) = newest.map(|(at, _)| *at) {
                pair.firsts = pair.firsts.split_off(&newest);
            }
            !(pair.firsts.is_empty() && pair.thens.is_empty() && pair.raised.0.is_empty())
        });
        shrink(&mut self.keys);
        self.cost = self.count();
    }

    fn count(&self) -> usize {
        let row = |row: &Row| STEP_ROW + row.cells().map(|c| c.len() + 1).sum::<usize>();
        let pair = |(key, pair): (usize, &Pair)| {
            let rows = pair.firsts.values().chain(pair.thens.values());
            PAIR + key + rows.map(row).sum::<usize>() + pair.raised.cost()
        };
        self.keys.iter().map(|(k, p)| (k.len(), p)).map(pair).sum()
    }

    fn times(&self, take: &mut impl FnMut(i64)) {
        for pair in self.keys.values() {
            let rows = pair.firsts.keys().chain(pair.thens.keys());
            rows.for_each(|(t, _)| take(*t));
            pair.raised.0.iter().for_each(|a| take(a.t));
        }
    }
}

/// The state of any rule.
pub(super) enum State<'r> {
    Count(&'r Rule, Counts),
    Pair(&'r Sequence, Pairs),
}

impl State<'_> {
    /// About how many bytes are kept.
    pub(super) fn cost(&self) -> usize {
        match self {
            State::Count(_, s) => s.cost,
            State::Pair(_, s) => s.cost,
        }
    }

    /// How long a row can be of use, besides the time that it comes late.
    pub(super) fn span(&self) -> i64 {
        match self {
            State::Count(rule, _) => rule.window.as_ref().map_or(0, |w| w.micros),
            State::Pair(rule, _) => rule.within,
        }
    }

    /// Drops what no row after `now` can need.
    pub(super) fn forget_before(&mut self, now: i64) {
        match self {
            State::Count(rule, s) => {
                let window = rule.window.as_ref().map_or(i64::MAX, |w| w.micros);
                s.forget(
                    rule,
                    now.saturating_sub(window),
                    now.saturating_sub(rule.suppress),
                );
            }
            State::Pair(rule, s) => s.forget(
                now.saturating_sub(rule.within),
                now,
                now.saturating_sub(rule.suppress),
            ),
        }
    }

    /// Drops the older half until there is less than `limit` by a quarter. `false` when counting shows
    /// clearly less than that: a little less would have to be counted again soon.
    pub(super) fn shrink(&mut self, limit: usize) -> bool {
        let cost = match self {
            State::Count(_, s) => {
                s.cost = s.count();
                s.cost
            }
            State::Pair(_, s) => {
                s.cost = s.count();
                s.cost
            }
        };
        if cost <= limit / 8 * 7 {
            return false;
        }
        while self.cost() > limit / 4 * 3 {
            let mut times = Vec::new();
            let mut take = |t| times.push(t);
            match self {
                State::Count(_, s) => s.times(&mut take),
                State::Pair(_, s) => s.times(&mut take),
            }
            let half = times.len() / 2;
            if times.is_empty() {
                break;
            }
            let (_, t, _) = times.select_nth_unstable(half);
            let t = *t;
            match self {
                State::Count(rule, s) => s.forget(rule, t, t),
                State::Pair(_, s) => s.forget(t, t, t),
            }
        }
        true
    }
}

/// Whether a log is that of the alerts.
pub(super) fn of_alerts(spec: &LogSpec) -> bool {
    spec.path == SPEC.path
}
