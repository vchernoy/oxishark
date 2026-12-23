//! Threshold rules over log rows, written as Zeek's `notice.log` (`oxiwatch --rules <file>`).
//!
//! A rule is a filter, a grouping, an aggregate with a threshold and a time window: "more than 50
//! distinct `id.resp_p` with `conn_state` `REJ` or `S0` from one `id.orig_h` within 60 s". This
//! covers what most small Zeek scripts do (scan detection, floods, error storms) without a
//! scripting language. The format and the semantics are described in `docs/oxiwatch.md`
//! (section "Rules and notice.log").
//!
//! Rules read the finished rows of a log ([`crate::Output`]), so every log oxiwatch writes can be
//! used, by its column names, and `conn.log` itself is not changed.
mod expr;
mod list;
mod load;
mod parse;

use crate::Output;
use crate::writer::{EMPTY, LogSpec, Row, UNSET, ascii_cell, escape};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;

pub use load::load;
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
    Text(String),
    Column(usize),
    N,
    Threshold,
    Window,
    Group,
    Rule,
}

/// One rule of a rules file.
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

/// A parsed rules file.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    list: Vec<Rule>,
    notes: Vec<String>,
    files: Vec<PathBuf>,
}

/// The state of one group of one rule.
#[derive(Default)]
struct Group {
    /// Rows in the window: time, the value they add (a distinct value or a number) and the row's
    /// index in the log.
    events: VecDeque<(i64, Item, usize)>,
    distinct: HashMap<String, usize>,
    sum: f64,
    epoch: i64,
    quiet_until: Option<i64>,
}

enum Item {
    None,
    Value(String),
    Number(f64),
}

impl Group {
    fn clear(&mut self) {
        self.events.clear();
        self.distinct.clear();
        self.sum = 0.0;
    }

    fn pop(&mut self) {
        match self.events.pop_front() {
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

    fn value(&self, agg: &Agg) -> f64 {
        match agg {
            #[allow(clippy::cast_precision_loss)]
            Agg::Rows => self.events.len() as f64,
            #[allow(clippy::cast_precision_loss)]
            Agg::Distinct(_) => self.distinct.len() as f64,
            Agg::Sum(_) => self.sum,
        }
    }
}

/// A notice of one rule: its time, its notice.log row and the rows of its log that were counted
/// when it fired.
struct Fired {
    t: i64,
    row: Row,
    log: &'static str,
    rows: Vec<usize>,
}

/// The rows of a log that made a notice fire: the rows of the group counted in the window when the
/// value went above the threshold (for a `count distinct`, every counted row, repeated values too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trigger {
    /// The log the rule reads (`conn`, `dns`, ...).
    pub log: &'static str,
    /// Indices into that log's rows ([`Output::rows`]), in time order.
    pub rows: Vec<usize>,
}

/// A Zeek time cell (`1700000000.123456`) in microseconds.
fn micros(cell: &str) -> Option<i64> {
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
    Some(secs * 1_000_000 + if secs < 0 { -f } else { f })
}

fn column(spec: &LogSpec, name: &str) -> Option<usize> {
    spec.fields.iter().position(|(n, _)| *n == name)
}

impl Rule {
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
            }
        }
        out
    }

    /// The notice.log row for a group that went over the threshold at `row`.
    fn notice(&self, row: &[Cow<'_, str>], value: f64) -> Row {
        // `n` is a count: a sum is cut to a whole number.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let n = (value.max(0.0).floor() as u64).to_string();
        let conn = self.grouped("uid");
        let from = |name: &str, on: bool| {
            if on {
                self.cell(row, name).to_string()
            } else {
                UNSET.to_string()
            }
        };
        let p = from("id.resp_p", conn || self.grouped("id.resp_p"));
        // Zeek takes `proto` from the connection or from the port `p`.
        let proto = from("proto", conn || p != UNSET);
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
        let sub = self.sub.as_ref().map_or(UNSET.to_string(), |parts| {
            escape(&self.expand(parts, row, &n))
        });
        #[allow(clippy::cast_precision_loss)]
        let suppress = format!("{:.6}", self.suppress as f64 / 1e6);
        vec![
            self.cell(row, "ts").to_string(),
            from("uid", conn),
            from("id.orig_h", conn),
            from("id.orig_p", conn),
            from("id.resp_h", conn),
            from("id.resp_p", conn),
            UNSET.into(),
            UNSET.into(),
            UNSET.into(),
            proto,
            self.name.clone(),
            escape(&msg),
            sub,
            from("id.orig_h", conn || self.grouped("id.orig_h")),
            from("id.resp_h", conn || self.grouped("id.resp_h")),
            p,
            n,
            UNSET.into(),
            "Notice::ACTION_LOG".into(),
            EMPTY.into(),
            suppress,
            UNSET.into(),
            UNSET.into(),
            UNSET.into(),
            UNSET.into(),
            UNSET.into(),
        ]
        .into()
    }
}

/// The rows of a log in time order, for the rules that read it.
struct Timed<'l> {
    log: &'l Output,
    /// The time of each row with one, and the row's index.
    rows: Vec<(i64, usize)>,
}

/// For a rule: one bit for each of [`Timed::rows`], set where its condition holds. `None` for a rule
/// without a condition.
type Matching = Option<Vec<u64>>;

impl<'l> Timed<'l> {
    fn new(log: &'l Output) -> Self {
        let ts = column(log.spec, "ts");
        let mut rows: Vec<(i64, usize)> = log
            .rows
            .iter()
            .enumerate()
            .filter_map(|(k, r)| Some((micros(&ascii_cell("time", r.get(ts?)?))?, k)))
            .collect();
        rows.sort_by_key(|(t, _)| *t);
        Self { log, rows }
    }

    /// The cells of row `index`; those of the columns in `shown` as the tab-separated log shows
    /// them (times and intervals with six decimals; see [`crate::writer`]).
    fn cells(&self, index: usize, shown: &[bool], out: &mut Vec<Cow<'l, str>>) {
        out.clear();
        let Some(row) = self.log.rows.get(index) else {
            return;
        };
        let columns = self.log.spec.fields.iter().zip(shown);
        out.extend(columns.zip(row.cells()).map(|(((_, ty), shown), cell)| {
            if *shown {
                ascii_cell(ty, cell)
            } else {
                Cow::Borrowed(cell)
            }
        }));
    }

    /// Tests the conditions of all `rules` in one pass, so the cells they read are made once.
    fn matching(&self, rules: &[&Rule]) -> Vec<Matching> {
        let mut shown = vec![false; self.log.spec.fields.len()];
        for cond in rules.iter().filter_map(|r| r.cond.as_ref()) {
            cond.columns(&mut |i| {
                if let Some(s) = shown.get_mut(i) {
                    *s = true;
                }
            });
        }
        let words = self.rows.len().div_ceil(64);
        let mut out: Vec<Matching> = rules
            .iter()
            .map(|r| r.cond.as_ref().map(|_| vec![0; words]))
            .collect();
        if out.iter().all(Option::is_none) {
            return out;
        }
        let mut row = Vec::new();
        for (n, (_, index)) in self.rows.iter().enumerate() {
            self.cells(*index, &shown, &mut row);
            for (rule, bits) in rules.iter().zip(&mut out) {
                if rule.cond.as_ref().is_some_and(|c| c.matches(&row)) {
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
    /// Runs the rule over the rows of its log for which its condition holds; returns the notices.
    fn run(&self, log: &Timed<'_>, matching: &Matching) -> Vec<Fired> {
        let start = log.rows.first().map_or(0, |(t, _)| *t);
        let mut shown = vec![false; self.log.fields.len()];
        let counted = match self.agg {
            Agg::Rows => None,
            Agg::Distinct(i) | Agg::Sum(i) => Some(i),
        };
        for i in self.group.iter().copied().chain(counted) {
            if let Some(s) = shown.get_mut(i) {
                *s = true;
            }
        }
        let mut row = Vec::new();
        let mut groups: HashMap<Vec<String>, Group> = HashMap::new();
        let mut out = Vec::new();
        for (n, &(t, index)) in log.rows.iter().enumerate() {
            let bit = |bits: &Vec<u64>| bits.get(n / 64).is_some_and(|w| w >> (n % 64) & 1 != 0);
            if !matching.as_ref().is_none_or(bit) {
                continue;
            }
            log.cells(index, &shown, &mut row);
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
            let item = match self.agg {
                Agg::Rows => Item::None,
                Agg::Distinct(i) => {
                    let value = row.get(i).map_or(UNSET, Cow::as_ref);
                    if matches!(value, "-" | "(empty)") {
                        continue;
                    }
                    *group.distinct.entry(value.to_string()).or_default() += 1;
                    Item::Value(value.to_string())
                }
                Agg::Sum(i) => {
                    let value = row
                        .get(i)
                        .and_then(|c| c.parse::<f64>().ok())
                        .filter(|x| x.is_finite())
                        .unwrap_or(0.0);
                    group.sum += value;
                    Item::Number(value)
                }
            };
            group.events.push_back((t, item, index));
            let value = group.value(&self.agg);
            if value > self.above && group.quiet_until.is_none_or(|q| t >= q) {
                log.cells(index, &vec![true; shown.len()], &mut row);
                out.push(Fired {
                    t,
                    row: self.notice(&row, value),
                    log: self.log.path,
                    rows: group.events.iter().map(|(_, _, at)| *at).collect(),
                });
                group.clear();
                group.quiet_until = Some(t.saturating_add(self.suppress));
            }
        }
        out
    }
}

impl Rules {
    fn new(list: Vec<Rule>, notes: Vec<String>) -> Self {
        let files = Vec::new();
        Self { list, notes, files }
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
        parse::parse(text, load)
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
        let known = |r: &&Rule| self.list.iter().any(|k| k.name == r.name);
        if let Some(twice) = other.list.iter().find(known) {
            return Err(twice.name.clone());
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
        for r in &self.list {
            if !out.contains(&r.log.path) {
                out.push(r.log.path);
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
    /// links an alert to their packets).
    #[must_use]
    pub fn notices_with_triggers(&self, logs: &[Output]) -> (Output, Vec<Trigger>) {
        // Each rule's notices, in the order of the rules.
        let mut fired: Vec<Vec<Fired>> = self.list.iter().map(|_| Vec::new()).collect();
        for log in logs {
            let reads = |r: &&Rule| r.log.path == log.spec.path;
            let rules: Vec<&Rule> = self.list.iter().filter(reads).collect();
            if rules.is_empty() {
                continue;
            }
            let timed = Timed::new(log);
            let matching = timed.matching(&rules);
            let slots = fired.iter_mut().zip(&self.list);
            let slots = slots.filter(|(_, r)| r.log.path == log.spec.path);
            // One rule after the other: only one has its groups in memory.
            for ((slot, rule), matching) in slots.zip(&matching) {
                *slot = rule.run(&timed, matching);
            }
        }
        let mut all: Vec<Fired> = fired.into_iter().flatten().collect();
        all.sort_by_key(|f| f.t);
        let triggers = all
            .iter()
            .map(|f| Trigger {
                log: f.log,
                rows: f.rows.clone(),
            })
            .collect();
        let out = Output {
            spec: &SPEC,
            rows: all.into_iter().map(|f| f.row).collect(),
        };
        (out, triggers)
    }
}

impl fmt::Display for Rules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for r in &self.list {
            writeln!(
                f,
                "{} ({}.log, {} above {})",
                r.name,
                r.log.path,
                r.describe(),
                r.above_text
            )?;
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
            triggers,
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
