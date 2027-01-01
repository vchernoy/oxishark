//! Threshold rules over log rows, written as Zeek's `notice.log` (`oxiwatch --rules <file>`).
//!
//! A rule is a filter, a grouping, an aggregate with a threshold and a time window: "more than 50
//! distinct `id.resp_p` with `conn_state` `REJ` or `S0` from one `id.orig_h` within 60 s". This
//! covers what most small Zeek scripts do (scan detection, floods, error storms) without a
//! scripting language. The format and the semantics are described in `docs/oxiwatch.md`
//! (section "Rules and notice.log").
//!
//! Rules read the finished rows of a log ([`crate::Output`]), so every log oxiwatch writes can be
//! used, by its column names, and `conn.log` itself is not changed. A rule may also read the alerts
//! of the others (`alerts`), or look for a row of one log after a row of another (`sequence`).
//!
//! [`Rules::notices`] works on whole logs. [`Live`] does the same on rows that come one by one.
mod alerts;
mod calc;
mod condition;
mod expr;
mod kept;
mod list;
mod live;
mod load;
mod parse;
mod sequence;
mod series;

use crate::Output;
use crate::analyzers::FINGERPRINTS;
use crate::writer::{EMPTY, LogSpec, Row, UNSET, ascii_cell};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::rc::Rc;

pub use condition::Condition;
pub use live::Live;
pub use load::{load, load_with_builtin};
pub use parse::RuleError;

/// The built-in rules of the web page's Alerts tab (`crates/oxiwatch/rules/builtin.rules`), the
/// same file `oxiwatch --rules` reads.
pub const BUILTIN: &str = include_str!("../../rules/builtin.rules");

/// The columns of Zeek 9's default `notice.log`, as Zeek 9.0.2 writes them.
pub static SPEC: LogSpec = LogSpec {
    path: "notice",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("fuid", "string"),
        ("file_mime_type", "string"),
        ("file_desc", "string"),
        ("proto", "enum"),
        ("note", "enum"),
        ("msg", "string"),
        ("sub", "string"),
        ("src", "addr"),
        ("dst", "addr"),
        ("p", "port"),
        ("n", "count"),
        ("peer_descr", "string"),
        ("actions", "set[enum]"),
        ("email_dest", "set[string]"),
        ("suppress_for", "interval"),
        ("remote_location.country_code", "string"),
        ("remote_location.region", "string"),
        ("remote_location.city", "string"),
        ("remote_location.latitude", "double"),
        ("remote_location.longitude", "double"),
    ],
};

/// What a rule counts in each group.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Agg {
    /// Matching rows.
    Rows,
    /// Distinct set values of a column.
    Distinct(usize),
    /// The sum of a numeric column (unset cells count as 0).
    Sum(usize),
}

/// A time window: its length in microseconds, whether it is fixed (epochs) or sliding, and its
/// text as written in the rule.
#[derive(Debug, Clone)]
struct Window {
    micros: i64,
    fixed: bool,
    text: String,
}

/// A part of a `msg` or `sub` template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    /// Escaped, as the cells of the columns are.
    Text(String),
    Column(usize),
    /// A column of the `first` row ([`sequence`]); there `Column` is one of the `then` row.
    First(usize),
    N,
    Threshold,
    Window,
    Group,
    Rule,
}

/// A rule with a threshold.
#[derive(Debug, Clone)]
struct Rule {
    name: String,
    log: &'static LogSpec,
    cond: Option<expr::Expr>,
    group: Vec<usize>,
    agg: Agg,
    above: f64,
    above_text: String,
    window: Option<Window>,
    suppress: i64,
    msg: Option<Vec<Part>>,
    sub: Option<Vec<Part>>,
}

/// One rule of a rules file.
#[derive(Debug, Clone)]
enum Entry {
    Count(Box<Rule>),
    Sequence(Box<sequence::Sequence>),
}

impl Entry {
    fn name(&self) -> &str {
        match self {
            Entry::Count(r) => &r.name,
            Entry::Sequence(s) => &s.name,
        }
    }

    /// The logs that the rule reads, with the condition on their rows.
    fn steps(&self) -> Vec<(&'static LogSpec, Option<&expr::Expr>)> {
        match self {
            Entry::Count(r) => vec![(r.log, r.cond.as_ref())],
            Entry::Sequence(s) => [&s.first, &s.then]
                .map(|step| (step.log, step.cond.as_ref()))
                .to_vec(),
        }
    }

    /// The columns that the rule names, with their log.
    fn columns(&self) -> Vec<(&'static LogSpec, usize)> {
        let mut out = Vec::new();
        for (log, cond) in self.steps() {
            if let Some(cond) = cond {
                cond.columns(&mut |i| out.push((log, i)));
            }
        }
        let (first, then, msg, sub) = match self {
            Entry::Count(r) => {
                let counted = match r.agg {
                    Agg::Rows => None,
                    Agg::Distinct(i) | Agg::Sum(i) => Some(i),
                };
                out.extend(r.group.iter().copied().chain(counted).map(|i| (r.log, i)));
                (r.log, r.log, &r.msg, &r.sub)
            }
            Entry::Sequence(s) => {
                let by = s.by.iter();
                out.extend(by.flat_map(|(a, b)| [(s.first.log, *a), (s.then.log, *b)]));
                (s.first.log, s.then.log, &s.msg, &s.sub)
            }
        };
        out.extend(
            [msg, sub]
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|p| match p {
                    Part::Column(i) => Some((then, *i)),
                    Part::First(i) => Some((first, *i)),
                    _ => None,
                }),
        );
        out
    }
}

/// A parsed rules file.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    list: Vec<Entry>,
    notes: Vec<String>,
    files: Vec<PathBuf>,
    /// The names of those that are the built-in ones.
    builtin: Vec<String>,
}

/// The alerts that a group counts.
#[derive(Default)]
struct Counted {
    /// When each one did so last, by its index. An entry of [`Group::events`] with another time is
    /// out of date.
    last: HashMap<usize, i64>,
    /// Whether one of them was written since the group's last notice: old alerts that only count
    /// again raise no other one.
    fresh: bool,
}

/// The state of one group of one rule. There can be a million, so it is kept small.
struct Group {
    /// Rows in the window: time, the value they add (a distinct value or a number) and the row's
    /// index in the log.
    events: VecDeque<(i64, Item, usize)>,
    distinct: HashMap<String, usize>,
    sum: f64,
    epoch: i64,
    /// The end of the quiet time after the last notice.
    quiet_until: i64,
    /// Of a rule over alerts.
    alerts: Option<Box<Counted>>,
}

enum Item {
    None,
    Value(String),
    Number(f64),
}

impl Default for Group {
    fn default() -> Self {
        Self {
            events: VecDeque::new(),
            distinct: HashMap::new(),
            sum: 0.0,
            epoch: 0,
            quiet_until: i64::MIN,
            alerts: None,
        }
    }
}

impl Group {
    fn clear(&mut self) {
        self.events.clear();
        self.distinct.clear();
        self.sum = 0.0;
        if let Some(alerts) = &mut self.alerts {
            alerts.last.clear();
        }
    }

    /// An alert counts at `t`, for the first time or `again`; `true` when it is counted already,
    /// which only moves it to that time.
    fn renew(&mut self, index: usize, t: i64, again: bool) -> bool {
        let alerts = self.alerts.get_or_insert_default();
        alerts.fresh |= !again;
        alerts.last.insert(index, t).is_some()
    }

    fn pop(&mut self) {
        let front = self.events.pop_front();
        if let Some(((t, _, index), alerts)) = front.as_ref().zip(self.alerts.as_mut()) {
            if alerts.last.get(index) != Some(t) {
                return;
            }
            alerts.last.remove(index);
        }
        match front {
            Some((_, Item::Value(v), _)) => {
                if let Some(c) = self.distinct.get_mut(&v) {
                    *c -= 1;
                    if *c == 0 {
                        self.distinct.remove(&v);
                    }
                }
            }
            Some((_, Item::Number(x), _)) => self.sum -= x,
            _ => {}
        }
    }

    /// The rows counted, each once.
    fn rows(&self) -> Vec<usize> {
        let alerts = self.alerts.as_ref();
        let current =
            |(t, _, at): &&(i64, Item, usize)| alerts.is_none_or(|a| a.last.get(at) == Some(t));
        let events = self.events.iter().filter(current);
        events.map(|(_, _, at)| *at).collect()
    }

    fn value(&self, agg: &Agg) -> f64 {
        match agg {
            #[allow(clippy::cast_precision_loss)]
            Agg::Rows => self
                .alerts
                .as_ref()
                .map_or(self.events.len(), |a| a.last.len()) as f64,
            #[allow(clippy::cast_precision_loss)]
            Agg::Distinct(_) => self.distinct.len() as f64,
            Agg::Sum(_) => self.sum,
        }
    }
}

/// A notice of one rule: its time, its notice.log row and the rows that were counted when it fired
/// (see [`Trigger`]).
struct Fired {
    t: i64,
    /// Later times at which the rule was over its threshold in the quiet time ([`alerts`]).
    again: Vec<i64>,
    row: Row,
    parts: Vec<(&'static str, Vec<usize>)>,
}

/// The rows of a log that made a notice fire: the rows of the group counted in the window when the
/// value went above the threshold (for a `count distinct`, every counted row, repeated values too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trigger {
    /// The log the rule reads (`conn`, `dns`, ...); `notice` for a rule over alerts.
    pub log: &'static str,
    /// Indices into that log's rows ([`Output::rows`]), in time order; for `notice`, into the
    /// notices that come with the triggers.
    pub rows: Vec<usize>,
}

/// A Zeek time cell (`1700000000.123456`) in microseconds.
pub(crate) fn micros(cell: &str) -> Option<i64> {
    let (secs, frac) = cell.split_once('.').unwrap_or((cell, ""));
    let secs: i64 = secs.parse().ok()?;
    let mut f: String = frac.chars().take(6).collect();
    if !f.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    while f.len() < 6 {
        f.push('0');
    }
    let f: i64 = f.parse().ok()?;
    let secs = secs.checked_mul(1_000_000)?;
    // (`-0.5` has no negative seconds.)
    secs.checked_add(if cell.starts_with('-') { -f } else { f })
}

/// The time cell of [`micros`].
fn time(t: i64) -> String {
    let sign = if t < 0 { "-" } else { "" };
    let t = t.unsigned_abs();
    format!("{sign}{}.{:06}", t / 1_000_000, t % 1_000_000)
}

fn column(spec: &LogSpec, name: &str) -> Option<usize> {
    spec.fields.iter().position(|(n, _)| *n == name)
}

fn set_all(shown: &mut [bool], i: usize) {
    if let Some(s) = shown.get_mut(i) {
        *s = true;
    }
}

/// What a cell adds to a sum.
fn amount(cell: &str) -> f64 {
    let number = cell.parse::<f64>().ok();
    number.filter(|x| x.is_finite()).unwrap_or(0.0)
}

/// A notice.log row; `cell` gives `ts`, `uid`, `id.*`, `proto`, `src`, `dst` and `p`.
fn notice_row(
    name: &str,
    msg: &str,
    sub: Option<String>,
    n: Option<String>,
    suppress: i64,
    cell: impl Fn(&str) -> String,
) -> Row {
    #[allow(clippy::cast_precision_loss)]
    let suppress = format!("{:.6}", suppress as f64 / 1e6);
    let unset = || UNSET.to_string();
    vec![
        cell("ts"),
        cell("uid"),
        cell("id.orig_h"),
        cell("id.orig_p"),
        cell("id.resp_h"),
        cell("id.resp_p"),
        unset(),
        unset(),
        unset(),
        cell("proto"),
        name.to_owned(),
        msg.to_owned(),
        sub.unwrap_or_else(unset),
        cell("src"),
        cell("dst"),
        cell("p"),
        n.unwrap_or_else(unset),
        unset(),
        "Notice::ACTION_LOG".into(),
        EMPTY.into(),
        suppress,
        unset(),
        unset(),
        unset(),
        unset(),
        unset(),
    ]
    .into()
}

impl Rule {
    /// The columns that it groups by and counts.
    fn columns(&self, take: &mut impl FnMut(usize)) {
        self.group.iter().copied().for_each(&mut *take);
        match self.agg {
            Agg::Rows => {}
            Agg::Distinct(i) | Agg::Sum(i) => take(i),
        }
    }

    fn cell<'r>(&self, row: &'r [Cow<'_, str>], name: &str) -> &'r str {
        column(self.log, name)
            .and_then(|i| row.get(i))
            .map_or(UNSET, Cow::as_ref)
    }

    fn grouped(&self, name: &str) -> bool {
        column(self.log, name).is_some_and(|i| self.group.contains(&i))
    }

    fn describe(&self) -> String {
        let col = |i: usize| self.log.fields.get(i).map_or("?", |(n, _)| *n);
        match self.agg {
            Agg::Rows => format!("{} rows", self.log.path),
            Agg::Distinct(i) => format!("distinct {}", col(i)),
            Agg::Sum(i) => format!("sum of {}", col(i)),
        }
    }

    fn group_text(&self, row: &[Cow<'_, str>]) -> String {
        if self.group.is_empty() {
            return "all rows".into();
        }
        self.group
            .iter()
            .map(|&i| {
                let name = self.log.fields.get(i).map_or("?", |(n, _)| *n);
                let value = row.get(i).map_or(UNSET, Cow::as_ref);
                format!("{name}={value}")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn expand(&self, parts: &[Part], row: &[Cow<'_, str>], n: &str) -> String {
        let mut out = String::new();
        for p in parts {
            match p {
                Part::Text(t) => out.push_str(t),
                Part::Column(i) => out.push_str(row.get(*i).map_or(UNSET, Cow::as_ref)),
                Part::N => out.push_str(n),
                Part::Threshold => out.push_str(&self.above_text),
                Part::Window => {
                    out.push_str(self.window.as_ref().map_or("the capture", |w| &w.text));
                }
                Part::Group => out.push_str(&self.group_text(row)),
                Part::Rule => out.push_str(&self.name),
                Part::First(_) => {}
            }
        }
        out
    }

    /// The notice.log row for a group that went over the threshold at `row`, at time `t` (that of an
    /// alert that counts again is not in its row).
    fn notice(&self, row: &[Cow<'_, str>], value: f64, t: i64) -> Row {
        // `n` is a count: a sum is cut to a whole number.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let n = (value.max(0.0).floor() as u64).to_string();
        let msg = match &self.msg {
            Some(parts) => self.expand(parts, row, &n),
            None => format!(
                "{} is {n}, above {}, for {} within {}",
                self.describe(),
                self.above_text,
                self.group_text(row),
                self.window.as_ref().map_or("the capture", |w| &w.text)
            ),
        };
        let sub = self.sub.as_ref();
        let sub = sub.map(|parts| self.expand(parts, row, &n));
        let conn = self.grouped("uid");
        let alert = self.log.path == SPEC.path;
        let from = |name: &str, on: bool| if on { self.cell(row, name) } else { UNSET }.to_string();
        let cell = |name: &str| {
            // The column of the rule's log that gives `name`.
            let source = match name {
                "src" if !alert => "id.orig_h",
                "dst" if !alert => "id.resp_h",
                "p" if !alert => "id.resp_p",
                _ => name,
            };
            match name {
                "ts" if alert => time(t),
                "ts" => from("ts", true),
                "src" | "dst" | "p" => from(source, conn || self.grouped(source)),
                // Zeek takes `proto` from the connection or from the port `p`.
                "proto" => {
                    let p = if alert { "p" } else { "id.resp_p" };
                    let port = self.grouped(p) && self.cell(row, p) != UNSET;
                    from("proto", conn || port)
                }
                _ => from(source, conn),
            }
        };
        notice_row(&self.name, &msg, sub, Some(n), self.suppress, cell)
    }
}

/// Adds the cells of a row; those of the columns in `shown` as the tab-separated log shows them (times
/// and intervals with six decimals; see [`crate::writer`]).
fn cells<'l>(spec: &LogSpec, row: &'l Row, shown: &[bool], out: &mut Vec<Cow<'l, str>>) {
    let columns = spec.fields.iter().zip(shown);
    out.extend(columns.zip(row.cells()).map(|(((_, ty), shown), cell)| {
        if *shown {
            ascii_cell(ty, cell)
        } else {
            Cow::Borrowed(cell)
        }
    }));
}

/// The rows of a log in time order, for the rules that read it.
struct Timed<'l> {
    log: &'l Output,
    /// The time of each row with one, and the row's index.
    rows: Vec<(i64, usize)>,
    /// Of `notice`: the time of each alert. Its other entries in `rows` are the later times at
    /// which it counts again.
    begun: Vec<Option<i64>>,
}

/// For a rule: one bit for each of [`Timed::rows`], set where its condition holds. `None` for a rule
/// without a condition.
type Matching = Option<Vec<u64>>;

impl<'l> Timed<'l> {
    /// `again`: for `notice`, the later times at which each alert counts.
    fn new(log: &'l Output, again: &[Vec<i64>]) -> Self {
        let ts = column(log.spec, "ts");
        let mut rows: Vec<(i64, usize)> = log
            .rows
            .iter()
            .enumerate()
            .filter_map(|(k, r)| Some((micros(&ascii_cell("time", r.get(ts?)?))?, k)))
            .collect();
        let mut begun = Vec::new();
        if log.spec.path == SPEC.path {
            begun.resize(log.rows.len(), None);
            for (t, k) in &rows {
                if let Some(b) = begun.get_mut(*k) {
                    *b = Some(*t);
                }
            }
            let later = again.iter().enumerate();
            rows.extend(later.flat_map(|(k, times)| times.iter().map(move |t| (*t, k))));
        }
        rows.sort_by_key(|(t, _)| *t);
        Self { log, rows, begun }
    }

    /// Whether the entry (`t`, `index`) of `rows` is an alert that counts again.
    fn again(&self, t: i64, index: usize) -> bool {
        self.begun.get(index).is_some_and(|b| *b != Some(t))
    }

    /// The entries of `rows` that match.
    fn matched<'a>(&'a self, matching: &'a Matching) -> impl Iterator<Item = (i64, usize)> + 'a {
        let hit = move |n: usize| {
            let bit = |bits: &Vec<u64>| bits.get(n / 64).is_some_and(|w| w >> (n % 64) & 1 != 0);
            matching.as_ref().is_none_or(bit)
        };
        let rows = self.rows.iter().enumerate();
        rows.filter(move |(n, _)| hit(*n)).map(|(_, r)| *r)
    }

    /// The [`cells`] of row `index`.
    fn cells(&self, index: usize, shown: &[bool], out: &mut Vec<Cow<'l, str>>) {
        out.clear();
        if let Some(row) = self.log.rows.get(index) {
            cells(self.log.spec, row, shown, out);
        }
    }

    /// Tests all the conditions in one pass, so the cells they read are made once.
    fn matching(&self, conds: &[Option<&expr::Expr>]) -> Vec<Matching> {
        let mut shown = vec![false; self.log.spec.fields.len()];
        for cond in conds.iter().flatten() {
            cond.columns(&mut |i| set_all(&mut shown, i));
        }
        let words = self.rows.len().div_ceil(64);
        let mut out: Vec<Matching> = conds.iter().map(|c| c.map(|_| vec![0; words])).collect();
        if out.iter().all(Option::is_none) {
            return out;
        }
        let mut row = Vec::new();
        for (n, (_, index)) in self.rows.iter().enumerate() {
            self.cells(*index, &shown, &mut row);
            for (cond, bits) in conds.iter().zip(&mut out) {
                if cond.is_some_and(|c| c.matches(&row)) {
                    if let Some(word) = bits.as_mut().and_then(|b| b.get_mut(n / 64)) {
                        *word |= 1 << (n % 64);
                    }
                }
            }
        }
        out
    }
}

impl Rule {
    /// Runs the rule over the rows of its log for which its condition holds; returns the notices,
    /// with the times at which they count again when `keep` asks for them.
    fn run(&self, log: &Timed<'_>, matching: &Matching, keep: bool) -> Vec<Fired> {
        let start = log.rows.first().map_or(0, |(t, _)| *t);
        let mut shown = vec![false; self.log.fields.len()];
        self.columns(&mut |i| set_all(&mut shown, i));
        let alerts = !log.begun.is_empty();
        let mut row = Vec::new();
        let mut groups: HashMap<Vec<String>, Group> = HashMap::new();
        let mut out: Vec<Fired> = Vec::new();
        // With `keep`: the last notice of each group that has one.
        let mut latest: HashMap<Vec<String>, usize> = HashMap::new();
        for (t, index) in log.matched(matching) {
            log.cells(index, &shown, &mut row);
            // Alerts without the address they are grouped by have nothing in common.
            let unset = |i: &usize| row.get(*i).is_none_or(|c| !expr::is_set(c));
            if alerts && self.group.iter().any(unset) {
                continue;
            }
            let cell = |i: &usize| row.get(*i).map(ToString::to_string).unwrap_or_default();
            let group = groups
                .entry(self.group.iter().map(cell).collect())
                .or_default();
            match &self.window {
                Some(w) if w.fixed => {
                    let epoch = (t - start).div_euclid(w.micros);
                    if epoch != group.epoch {
                        group.clear();
                        group.epoch = epoch;
                    }
                }
                Some(w) => {
                    let old = |e: &(i64, Item, usize)| e.0 <= t - w.micros;
                    while group.events.front().is_some_and(old) {
                        group.pop();
                    }
                }
                None => {}
            }
            let counted = |group: &mut Group| alerts && group.renew(index, t, log.again(t, index));
            let item = match self.agg {
                Agg::Rows => {
                    counted(group);
                    Item::None
                }
                Agg::Distinct(i) => {
                    let value = row.get(i).map_or(UNSET, Cow::as_ref);
                    if !expr::is_set(value) {
                        continue;
                    }
                    if !counted(group) {
                        *group.distinct.entry(value.to_string()).or_default() += 1;
                    }
                    Item::Value(value.to_string())
                }
                Agg::Sum(i) => {
                    let value = row.get(i).map_or(0.0, |c| amount(c));
                    if !counted(group) {
                        group.sum += value;
                    }
                    Item::Number(value)
                }
            };
            group.events.push_back((t, item, index));
            let value = group.value(&self.agg);
            if value <= self.above || group.alerts.as_ref().is_some_and(|a| !a.fresh) {
                continue;
            }
            let key = || -> Vec<String> { self.group.iter().map(cell).collect() };
            if t < group.quiet_until {
                if let Some(k) = keep.then(|| latest.get(&key())).flatten() {
                    alerts::again(&mut out, *k, t);
                }
                continue;
            }
            if keep {
                latest.insert(key(), out.len());
            }
            log.cells(index, &vec![true; shown.len()], &mut row);
            group.quiet_until = t.saturating_add(self.suppress);
            out.push(Fired {
                t,
                again: Vec::new(),
                row: self.notice(&row, value, t),
                parts: vec![(self.log.path, group.rows())],
            });
            group.clear();
            if let Some(alerts) = &mut group.alerts {
                alerts.fresh = false;
            }
        }
        out
    }
}

impl Rules {
    fn new(list: Vec<Entry>, notes: Vec<String>) -> Self {
        Self {
            list,
            notes,
            ..Self::default()
        }
    }

    /// The rules of [`BUILTIN`].
    #[must_use]
    pub fn builtin() -> Rules {
        // The file is part of the program, and a test reads it.
        let mut rules = Rules::parse(BUILTIN).unwrap_or_default();
        rules.builtin = rules.list.iter().map(|r| r.name().to_owned()).collect();
        rules
    }

    /// Whether the rule of this name is a built-in one ([`Rules::builtin`]), with a threshold for
    /// short captures, and not one from a file that took its place.
    #[must_use]
    pub fn is_builtin(&self, name: &str) -> bool {
        self.builtin.iter().any(|b| b == name)
    }

    /// Parses a rules file (format in `docs/oxiwatch.md`).
    ///
    /// # Errors
    /// The first problem found, with its line number.
    pub fn parse(text: &str) -> Result<Rules, RuleError> {
        Rules::parse_with(text, &mut |_| {
            Err("lists from files are only read by the programs oxiwatch and oxishark; write {a, b}".into())
        })
    }

    /// [`Rules::parse`] for a file that may read lists from other files (`set .. from "<path>"`):
    /// `load` gives the text of one, by the path in the rules file.
    ///
    /// # Errors
    /// The first problem found, with its line number, also one in a list file.
    pub fn parse_with(
        text: &str,
        load: &mut dyn FnMut(&str) -> Result<String, String>,
    ) -> Result<Rules, RuleError> {
        let (mut rules, remarks) = parse::parse(text, load)?;
        rules.notes.extend(remarks.iter().map(ToString::to_string));
        Ok(rules)
    }

    /// What to tell the user about the rules, such as entries of a list file that were left out.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// The files that [`load`] read: rules files and their lists.
    #[must_use]
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// Adds the rules of another file after these.
    ///
    /// # Errors
    /// The name of a rule that is here already: its alerts would be written twice.
    pub fn extend(&mut self, other: Rules) -> Result<(), String> {
        let known = |r: &&Entry| self.list.iter().any(|k| k.name() == r.name());
        if let Some(twice) = other.list.iter().find(known) {
            return Err(twice.name().to_owned());
        }
        self.list.extend(other.list);
        self.notes.extend(other.notes);
        self.files.extend(other.files);
        Ok(())
    }

    /// The number of rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Whether there is no rule.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The names of the logs the rules read (`conn`, `dns`, ...), each once.
    #[must_use]
    pub fn logs(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for (log, _) in self.list.iter().flat_map(Entry::steps) {
            if !out.contains(&log.path) {
                out.push(log.path);
            }
        }
        out
    }

    /// The fingerprint columns ([`FINGERPRINTS`]) that the rules name, each once, as (log, column).
    /// With any, the logs of a capture have to be made with [`crate::Logs::with_fingerprints`].
    #[must_use]
    pub fn fingerprints(&self) -> Vec<(&'static str, &'static str)> {
        let mut out = Vec::new();
        for (log, i) in self.list.iter().flat_map(Entry::columns) {
            let name = log.fields.get(i).map_or("", |(name, _)| *name);
            if FINGERPRINTS.contains(&name) && !out.contains(&(log.path, name)) {
                out.push((log.path, name));
            }
        }
        out
    }

    /// Evaluates every rule on the finished logs and returns `notice.log`, its rows in time order
    /// (rules in file order for the same time). It has no rows when no rule fired.
    #[must_use]
    pub fn notices(&self, logs: &[Output]) -> Output {
        self.notices_with_triggers(logs).0
    }

    /// [`Rules::notices`], and for each notice row the log rows that made it fire (the browser
    /// links an alert to their packets): of one log, or of the logs of `first` and `then`.
    ///
    /// `logs` may have a `notice` log, one that was written before: its alerts count for the rules
    /// over alerts (but not those of these rules), and are not in the result.
    #[must_use]
    pub fn notices_with_triggers(&self, logs: &[Output]) -> (Output, Vec<Vec<Trigger>>) {
        let (given, logs): (Vec<&Output>, Vec<&Output>) =
            logs.iter().partition(|o| o.spec.path == SPEC.path);
        let layered = self.list.iter().any(Entry::reads_alerts);
        let mut all = self.layer(false, &logs, &[], layered);
        let base = all.len();
        // The alerts that rules over alerts see: the given ones, then those of the first layer.
        let mut rows: Vec<Row> = Vec::new();
        if layered {
            // Without those of the same rules from an earlier run: they are raised again.
            let note = column(&SPEC, "note");
            let own = |r: &&Row| {
                let name = note.and_then(|i| r.get(i));
                self.list.iter().any(|rule| Some(rule.name()) == name)
            };
            rows.extend(
                given
                    .iter()
                    .flat_map(|o| &o.rows)
                    .filter(|r| !own(r))
                    .cloned(),
            );
        }
        let given = rows.len();
        if layered {
            let own = all.iter_mut().map(|f| std::mem::take(&mut f.again));
            let again: Vec<_> = vec![Vec::new(); given].into_iter().chain(own).collect();
            rows.extend(all.iter().map(|f| f.row.clone()));
            let alerts = Output { spec: &SPEC, rows };
            let logs: Vec<&Output> = logs.into_iter().chain([&alerts]).collect();
            all.extend(self.layer(true, &logs, &again, false));
        }
        let mut all: Vec<(usize, Fired)> = all.into_iter().enumerate().collect();
        all.sort_by_key(|(_, f)| f.t);
        // Where the alerts of the first layer are now, for the rules over them.
        let mut places = vec![0; base];
        for (now, (was, _)) in all.iter().enumerate() {
            if let Some(place) = places.get_mut(*was) {
                *place = now;
            }
        }
        let mut rows = Vec::new();
        let mut triggers = Vec::new();
        for (_, f) in all {
            rows.push(f.row);
            let trigger = |(log, rows): (&'static str, Vec<usize>)| {
                let rows = if log == SPEC.path {
                    let place = |k: usize| places.get(k.checked_sub(given)?).copied();
                    rows.into_iter().filter_map(place).collect()
                } else {
                    rows
                };
                Trigger { log, rows }
            };
            triggers.push(f.parts.into_iter().map(trigger).collect());
        }
        (Output { spec: &SPEC, rows }, triggers)
    }

    /// The notices of the rules that read alerts (`alerts`) or of the others, in time order.
    fn layer(&self, alerts: bool, logs: &[&Output], again: &[Vec<i64>], keep: bool) -> Vec<Fired> {
        // Each rule's notices, in the order of the rules, and what a sequence waits for.
        let mut fired: Vec<Vec<Fired>> = self.list.iter().map(|_| Vec::new()).collect();
        let mut held: HashMap<(usize, usize), (Rc<Timed<'_>>, Matching)> = HashMap::new();
        for log in logs {
            let rules = self.list.iter().enumerate();
            let steps: Vec<_> = rules
                .filter(|(_, r)| r.reads_alerts() == alerts)
                .flat_map(|(k, r)| {
                    let steps = r.steps().into_iter().enumerate();
                    steps.map(move |(step, (spec, cond))| (k, r, step, spec, cond))
                })
                .filter(|(_, _, _, spec, _)| spec.path == log.spec.path)
                .collect();
            if steps.is_empty() {
                continue;
            }
            let timed = Rc::new(Timed::new(log, again));
            let conds: Vec<_> = steps.iter().map(|(_, _, _, _, cond)| *cond).collect();
            let matching = timed.matching(&conds);
            // One rule after the other: only one has its groups in memory.
            for ((k, rule, step, _, _), matching) in steps.into_iter().zip(matching) {
                if let Entry::Count(rule) = rule {
                    if let Some(slot) = fired.get_mut(k) {
                        *slot = rule.run(&timed, &matching, keep);
                    }
                } else {
                    held.insert((k, step), (Rc::clone(&timed), matching));
                }
            }
        }
        for ((k, rule), slot) in self.list.iter().enumerate().zip(&mut fired) {
            if let Entry::Sequence(rule) = rule {
                let steps = held.remove(&(k, 0)).zip(held.remove(&(k, 1)));
                if let Some(((first, bits), (then, then_bits))) = steps {
                    *slot = rule.run((&first, &bits), (&then, &then_bits), keep);
                }
            }
        }
        let mut all: Vec<Fired> = fired.into_iter().flatten().collect();
        all.sort_by_key(|f| f.t);
        all
    }
}

impl fmt::Display for Rules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for r in &self.list {
            match r {
                Entry::Count(r) => writeln!(
                    f,
                    "{} ({}.log, {} above {})",
                    r.name,
                    r.log.path,
                    r.describe(),
                    r.above_text
                )?,
                Entry::Sequence(s) => writeln!(
                    f,
                    "{} ({}.log, then {}.log within {})",
                    s.name, s.first.log.path, s.then.log.path, s.within_text
                )?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn_row(ts: &str, orig: &str, resp: &str, port: &str, state: &str) -> Vec<String> {
        let mut row = vec![UNSET.to_string(); crate::log::SPEC.fields.len()];
        let mut set = |name: &str, v: &str| {
            if let Some(i) = column(&crate::log::SPEC, name) {
                row[i] = v.to_string();
            }
        };
        set("ts", ts);
        set("uid", "CAbc");
        set("id.orig_h", orig);
        set("id.orig_p", "40000");
        set("id.resp_h", resp);
        set("id.resp_p", port);
        set("proto", "tcp");
        set("conn_state", state);
        row
    }

    fn cells(rows: &[Row]) -> Vec<Vec<String>> {
        rows.iter()
            .map(|r| r.cells().map(str::to_string).collect())
            .collect()
    }

    fn run(rules: &str, rows: Vec<Vec<String>>) -> Vec<Vec<String>> {
        let r = Rules::parse(rules).unwrap();
        let out = r.notices(&[Output {
            spec: &crate::log::SPEC,
            rows: rows.into_iter().map(Row::from).collect(),
        }]);
        cells(&out.rows)
    }

    #[test]
    fn time_cells() {
        assert_eq!(micros("1700000000.123456"), Some(1_700_000_000_123_456));
        assert_eq!(micros("12.5"), Some(12_500_000));
        assert_eq!(micros("12"), Some(12_000_000));
        assert_eq!(micros("-"), None);
        for before_1970 in ["-1.500000", "-0.500000", "-0.000001"] {
            assert_eq!(micros(before_1970).map(time).as_deref(), Some(before_1970));
        }
    }

    const SCAN: &str = "rule Scan::Port_Scan {
        where conn_state in {REJ, S0}
        group id.orig_h
        count distinct id.resp_p
        above 3
        window 10s
        msg \"{id.orig_h} scanned {n} ports in {window}\"
    }";

    #[test]
    fn sliding_window() {
        // Ports 1..=4 within 10 s: the 4th crosses "above 3".
        let rows: Vec<_> = (1..=6)
            .map(|p| {
                conn_row(
                    &format!("{}.000000", 100 + p),
                    "10.0.0.9",
                    "10.0.0.1",
                    &p.to_string(),
                    "REJ",
                )
            })
            .collect();
        let n = run(SCAN, rows);
        assert_eq!(n.len(), 1, "suppressed after the first notice: {n:?}");
        let row = &n[0];
        assert_eq!(row[0], "104.000000");
        assert_eq!(row[1], "-");
        assert_eq!(row[9], "-");
        assert_eq!(row[10], "Scan::Port_Scan");
        assert_eq!(row[11], "10.0.0.9 scanned 4 ports in 10s");
        assert_eq!(row[13], "10.0.0.9");
        assert_eq!(row[14], "-");
        assert_eq!(row[16], "4");
        assert_eq!(row[20], "3600.000000");
        // Slow: one port every 4 s never has 4 in a 10 s window.
        let slow: Vec<_> = (1..=20)
            .map(|p| {
                conn_row(
                    &format!("{}.0", 100 + 4 * p),
                    "10.0.0.9",
                    "10.0.0.1",
                    &p.to_string(),
                    "S0",
                )
            })
            .collect();
        assert_eq!(run(SCAN, slow).len(), 0);
        // The same port again is not a new distinct value.
        let same: Vec<_> = (1..=6)
            .map(|p| {
                conn_row(
                    &format!("{}.0", 100 + p),
                    "10.0.0.9",
                    "10.0.0.1",
                    "22",
                    "REJ",
                )
            })
            .collect();
        assert_eq!(run(SCAN, same).len(), 0);
    }

    #[test]
    fn builtin_rules_parse() {
        let r = Rules::parse(BUILTIN).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r.logs(), vec!["conn", "dns"]);
    }

    #[test]
    fn triggers_are_the_rows_counted() {
        // Rows out of time order; one SF row that does not match; the 2nd port repeats.
        let rows = vec![
            conn_row("104.0", "10.0.0.9", "10.0.0.1", "4", "S0"),
            conn_row("101.0", "10.0.0.9", "10.0.0.1", "1", "REJ"),
            conn_row("102.0", "10.0.0.9", "10.0.0.1", "2", "SF"),
            conn_row("102.5", "10.0.0.9", "10.0.0.1", "2", "REJ"),
            conn_row("103.0", "10.0.0.9", "10.0.0.1", "3", "REJ"),
            conn_row("103.5", "10.0.0.9", "10.0.0.1", "3", "REJ"),
            conn_row("105.0", "10.0.0.9", "10.0.0.1", "5", "REJ"),
        ];
        let r = Rules::parse(SCAN).unwrap();
        let (out, triggers) = r.notices_with_triggers(&[Output {
            spec: &crate::log::SPEC,
            rows: rows.into_iter().map(Row::from).collect(),
        }]);
        assert_eq!(out.rows.len(), 1);
        assert_eq!(
            triggers.concat(),
            vec![Trigger {
                log: "conn",
                rows: vec![1, 3, 4, 5, 0]
            }]
        );
    }

    #[test]
    fn window_edges_and_suppression() {
        let rules = "rule A { above 1; window 2s; suppress 0 }";
        // Rows at 0, 2 and 4 s: (t-2, t] never holds two rows.
        let rows = |ts: &[&str]| {
            ts.iter()
                .map(|t| conn_row(t, "1.1.1.1", "2.2.2.2", "80", "SF"))
                .collect::<Vec<_>>()
        };
        assert_eq!(run(rules, rows(&["10.0", "12.0", "14.0"])).len(), 0);
        // Suppress 0: every second row fires, as the group starts again after a notice.
        assert_eq!(
            run(rules, rows(&["10.0", "10.5", "11.0", "11.5", "12.0"])).len(),
            2
        );
        // Fixed 2 s epochs from the first row (10 s): 13.5 and 14.5 are in different epochs,
        // though a sliding window would hold both.
        let fixed = "rule A { above 1; window 2s fixed }";
        assert_eq!(run(fixed, rows(&["10.0", "13.5", "14.5"])).len(), 0);
        assert_eq!(
            run(
                "rule A { above 1; window 2s }",
                rows(&["10.0", "13.5", "14.5"])
            )
            .len(),
            1
        );
        assert_eq!(run(fixed, rows(&["10.0", "13.5", "14.5", "15.0"])).len(), 1);
        // Suppression is per group and lasts `suppress`; rows keep counting meanwhile, so the
        // first row after it (11.0, with 2.0 and 3.0 still in the window) fires again.
        let sup = "rule A { above 1; window 1h; suppress 10s }";
        let n = run(sup, rows(&["0.0", "1.0", "2.0", "3.0", "11.0", "12.0"]));
        let ts: Vec<_> = n.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(ts, ["1.000000", "11.000000"]);
    }

    #[test]
    fn sum_and_connection_groups() {
        let mut rows = Vec::new();
        for (i, bytes) in ["400", "-", "700"].iter().enumerate() {
            let mut r = conn_row(&format!("{i}.0"), "10.0.0.5", "8.8.8.8", "443", "SF");
            r[column(&crate::log::SPEC, "orig_bytes").unwrap()] = (*bytes).to_string();
            rows.push(r);
        }
        let n = run(
            "rule Exfil::Big_Upload {\n group id.orig_h, id.resp_h, id.resp_p\n sum orig_bytes\n above 1000\n}",
            rows.clone(),
        );
        assert_eq!(n.len(), 1);
        assert_eq!(n[0][9], "tcp");
        assert_eq!(
            (n[0][13].as_str(), n[0][14].as_str(), n[0][15].as_str()),
            ("10.0.0.5", "8.8.8.8", "443")
        );
        assert_eq!(n[0][16], "1100");
        assert!(
            n[0][11].contains("sum of orig_bytes is 1100, above 1000"),
            "{}",
            n[0][11]
        );
        // Grouped by uid: the notice names the connection.
        let n = run("rule C { group uid; above 2 }", rows);
        assert_eq!(n[0][1], "CAbc");
        assert_eq!(n[0][2], "10.0.0.5");
        assert_eq!(n[0][5], "443");
        assert_eq!(n[0][13], "10.0.0.5");
        assert_eq!(n[0][15], "443");
    }

    /// The cells of a notice with `src` and `n` only, against the row Zeek 9.0.2 writes for
    /// `NOTICE([$note=Test::B, $msg="src n", $src=10.1.0.1, $n=3, $identifier="x"])` raised at
    /// 1700000020.01 (`tests/rules.rs` checks a notice with a port against Zeek too).
    #[test]
    fn zeek_row_format() {
        let rows = vec![conn_row(
            "1700000020.010000",
            "10.1.0.1",
            "10.1.0.2",
            "80",
            "SF",
        )];
        let n = run("rule Test::B { group id.orig_h; above 0; msg src n }", rows);
        let zeek = "1700000020.010000\t-\t-\t-\t-\t-\t-\t-\t-\t-\tTest::B\tsrc n\t-\t10.1.0.1\t-\t-\t3\t-\tNotice::ACTION_LOG\t(empty)\t3600.000000\t-\t-\t-\t-\t-";
        let mut ours = n[0].clone();
        ours[16] = "3".into();
        assert_eq!(ours.join("\t"), zeek);
    }

    #[test]
    fn a_name_is_used_once_in_all_files() {
        let one = "rule A::One { log conn; group id.orig_h; above 0 }";
        let two = "rule A::Two { log dns; group id.orig_h; above 0 }";
        let mut rules = Rules::parse(one).unwrap();
        rules.extend(Rules::parse(two).unwrap()).unwrap();
        let again = rules.extend(Rules::parse(one).unwrap());
        assert_eq!(again, Err("A::One".to_string()));
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn rules_of_several_logs_fire_in_the_order_of_the_file() {
        let rules = Rules::parse(
            "rule A::Dns { log dns; above 0 }
             rule A::Conn { log conn; above 0 }
             rule A::Dns_Too { log dns; above 0 }",
        )
        .unwrap();
        let output = |spec: &'static LogSpec| {
            let mut row = vec![UNSET.to_string(); spec.fields.len()];
            row[0] = "5.000000".into();
            Output {
                spec,
                rows: vec![row.into()],
            }
        };
        let specs = crate::analyzers::specs();
        let dns = specs.iter().find(|s| s.path == "dns").unwrap();
        let notices = rules.notices(&[output(&crate::log::SPEC), output(dns)]);
        let names: Vec<_> = notices.rows.iter().map(|r| r.get(10).unwrap()).collect();
        assert_eq!(names, ["A::Dns", "A::Conn", "A::Dns_Too"]);
    }
}
