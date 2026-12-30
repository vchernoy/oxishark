//! `log`: rows of a protocol log, or groups of them with counts and sums.

use super::Answer;
use super::args::{Args, quoted, schema};
use crate::answer::{CELL, Cursor, Table, begin, size, within};
use crate::files::Root;
use crate::pass::{Limits, Pass};
use crate::settings::Settings;
use crate::text::{head, visible};
use oxiwatch::rules::Condition;
use oxiwatch::writer::{LogSpec, Row, UNSET, json_row};
use oxiwatch::{Conn, Logs, Output};
use serde_json::{Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// The column that leads from a row to its packets.
const FILTER: &str = "packet_filter";
/// The longest filter that is given: the tool `packets` takes 8 KiB.
const MAX_FILTER: usize = 2048;
/// The most remarks on a condition.
const MAX_NOTES: usize = 5;
/// How many rows are looked at before the next look at whether the client has cancelled.
const STEP: usize = 4096;

/// Columns of `conn.log` that are left out unless asked for.
const PLAIN: [&str; 6] = [
    "local_orig",
    "local_resp",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "tunnel_parents",
    "ip_proto",
];

/// Text columns that no sender of a packet writes.
const OWN_TEXT: [&str; 8] = [
    "uid",
    "uids",
    "history",
    "conn_state",
    "service",
    "fuid",
    "orig_fuids",
    "resp_fuids",
];

pub(super) fn input() -> Value {
    schema(
        json!({
            "log": {"type": "string", "enum": oxiwatch::save::names()},
            "where": {"type": "string", "description": "condition on the columns, such as: conn_state in {S0, REJ} and id.resp_p < 1024; query contains \"corp\"; any(answers) in 10.0.0.0/8; duration > 5m. Also matches \"regex\", startswith, endswith, or, not; a bare column name means that it is set"},
            "fields": {"type": "array", "items": {"type": "string"}, "description": "columns to show (default: all that are set); packet_filter can be added in every log with a uid"},
            "sort": {"type": "string", "description": "column to sort by, with - in front for the largest first (default: time, or -rows with group_by)"},
            "group_by": {"type": "array", "items": {"type": "string"}, "description": "one row per value of these columns, with the number of rows"},
            "sum": {"type": "array", "items": {"type": "string"}, "description": "columns to add up, in each group or over all selected rows"},
            "distinct": {"type": "array", "items": {"type": "string"}, "description": "columns whose different values are counted, in each group or over all selected rows"},
        }),
        &["log"],
    )
}

/// The logs of a capture, its connections, and why it was not read to the end.
pub(super) fn read(pass: &mut Pass) -> Result<(Vec<Conn>, Vec<Output>), String> {
    let mut logs = Logs::default();
    while let Some((frame, _)) = pass.next_frame()? {
        logs.frame(&frame);
        pass.connections(logs.len());
    }
    pass.wanted()?;
    Ok(logs.finish_with_conns())
}

/// The place of a column.
fn column(spec: &LogSpec, name: &str) -> Result<usize, String> {
    let found = spec.fields.iter().position(|(n, _)| *n == name);
    found.ok_or_else(|| {
        let names: Vec<&str> = spec.fields.iter().map(|(n, _)| *n).collect();
        let (name, log) = (quoted(name), spec.path);
        format!(
            "no column {name} in the log {log}; there are: {}",
            names.join(", ")
        )
    })
}

fn columns(spec: &LogSpec, names: &[&str]) -> Result<Vec<usize>, String> {
    names.iter().map(|n| column(spec, n)).collect()
}

/// Whether a column holds text that comes from the packets.
fn is_text(spec: &LogSpec, name: &str) -> bool {
    let of = |(n, ty): &(&str, &str)| *n == name && ty.contains("string");
    !OWN_TEXT.contains(&name) && spec.fields.iter().any(of)
}

/// Numbers by their value and before texts; unset cells come last in either direction.
fn compare(a: &str, b: &str, down: bool) -> Ordering {
    match (a == UNSET, b == UNSET) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    let order = match (a.parse::<f64>(), b.parse::<f64>()) {
        (Ok(a), Ok(b)) => a.total_cmp(&b),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    };
    if down { order.reverse() } else { order }
}

/// The column of a `sort` argument, and whether the largest come first.
fn direction(sort: &str) -> (&str, bool) {
    sort.strip_prefix('-')
        .map_or((sort, false), |name| (name, true))
}

/// The cells of a row as JSON, by column name, as `oxiwatch --json` writes them.
pub(super) fn values(spec: &LogSpec, row: &Row) -> Value {
    let mut text = String::new();
    json_row(&mut text, spec, row);
    serde_json::from_str(&text).unwrap_or_default()
}

/// The display filter for the packets of a row's connections; none when it would be too long.
fn packet_filter(row: &Value, by_uid: &HashMap<String, &Conn>) -> Value {
    let named = |v: &Value| v.as_str().and_then(|uid| by_uid.get(uid).copied());
    let mut conns: Vec<&Conn> = row.get("uid").and_then(named).into_iter().collect();
    if let Some(uids) = row.get("uids").and_then(Value::as_array) {
        conns.extend(uids.iter().filter_map(named));
    }
    if conns.is_empty() {
        return Value::Null;
    }
    let filter = oxiwatch::log::selector_of(&conns);
    if filter.len() > MAX_FILTER {
        return Value::Null;
    }
    filter.into()
}

/// What is counted of a group of rows.
#[derive(Default)]
struct Group {
    rows: u64,
    sums: Vec<f64>,
    values: Vec<HashSet<String>>,
}

/// A sum as a whole number when it is one.
fn number(sum: f64) -> Value {
    // 2^53: above it a double does not hold every whole number.
    if sum.fract() == 0.0 && sum.abs() < 9_007_199_254_740_992.0 {
        #[allow(clippy::cast_possible_truncation)]
        return (sum as i64).into();
    }
    sum.into()
}

/// The arguments that make groups.
struct Grouping {
    by: Vec<usize>,
    sum: Vec<usize>,
    distinct: Vec<usize>,
}

impl Grouping {
    fn new(spec: &LogSpec, args: &Args<'_>) -> Result<Option<Self>, String> {
        let columns = |name| columns(spec, &args.list(name)?);
        let g = Self {
            by: columns("group_by")?,
            sum: columns("sum")?,
            distinct: columns("distinct")?,
        };
        for i in &g.sum {
            if let Some((name, ty)) = spec.fields.get(*i) {
                if !matches!(*ty, "count" | "int" | "double" | "interval") {
                    return Err(format!("{name} has no numbers to add up"));
                }
            }
        }
        let any = !(g.by.is_empty() && g.sum.is_empty() && g.distinct.is_empty());
        Ok(any.then_some(g))
    }

    fn names(&self, spec: &LogSpec) -> Vec<String> {
        let name = |i: &usize| spec.fields.get(*i).map_or("", |f| f.0);
        let mut names: Vec<String> = self.by.iter().map(|i| name(i).to_owned()).collect();
        names.push("rows".into());
        names.extend(self.sum.iter().map(|i| format!("sum({})", name(i))));
        names.extend(
            self.distinct
                .iter()
                .map(|i| format!("distinct({})", name(i))),
        );
        names
    }

    /// One line of JSON values for each group, in the order in which the groups begin.
    fn collect(
        &self,
        pass: &Pass,
        spec: &LogSpec,
        rows: &[&Row],
    ) -> Result<Vec<Vec<Value>>, String> {
        let mut places: HashMap<Vec<&str>, usize> = HashMap::new();
        let mut groups: Vec<(&Row, Group)> = Vec::new();
        for (n, row) in rows.iter().enumerate() {
            if n % STEP == 0 {
                pass.wanted()?;
            }
            let cells: Vec<&str> = row.cells().collect();
            let cell = |i: &usize| cells.get(*i).copied().unwrap_or(UNSET);
            let at = *places
                .entry(self.by.iter().map(cell).collect())
                .or_insert(groups.len());
            if at == groups.len() {
                let empty = Group {
                    rows: 0,
                    sums: vec![0.0; self.sum.len()],
                    values: vec![HashSet::new(); self.distinct.len()],
                };
                groups.push((row, empty));
            }
            let Some((_, group)) = groups.get_mut(at) else {
                continue;
            };
            group.rows += 1;
            for (sum, i) in group.sums.iter_mut().zip(&self.sum) {
                *sum += cell(i).parse::<f64>().unwrap_or(0.0);
            }
            for (values, i) in group.values.iter_mut().zip(&self.distinct) {
                if cell(i) != UNSET && !values.contains(cell(i)) {
                    values.insert(cell(i).to_owned());
                }
            }
        }
        let line = |(row, group): (&Row, Group)| {
            let first = values(spec, row);
            let named = |i: &usize| {
                let name = spec.fields.get(*i).map_or("", |f| f.0);
                first.get(name).cloned().unwrap_or_default()
            };
            let mut line: Vec<Value> = self.by.iter().map(named).collect();
            line.push(group.rows.into());
            line.extend(group.sums.into_iter().map(number));
            line.extend(group.values.iter().map(|v| Value::from(v.len())));
            line
        };
        Ok(groups.into_iter().map(line).collect())
    }
}

/// A value of a group as a cell to sort by.
fn text_of(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => UNSET.to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    }
}

/// The rows of one page: `row` gives the cells of row `n`.
fn page(
    columns: Vec<String>,
    from: u64,
    (limit, bytes): (usize, usize),
    mut row: impl FnMut(usize) -> Option<Vec<Value>>,
) -> (Table, u64) {
    let mut table = Table::new(columns, limit, bytes.saturating_sub(700), CELL).keep_whole(FILTER);
    let mut at = usize::try_from(from).unwrap_or(usize::MAX);
    while let Some(cells) = row(at) {
        if !table.push(cells) {
            break;
        }
        at += 1;
    }
    (table, at as u64)
}

/// The arguments of a call, checked.
struct Question<'a> {
    spec: &'static LogSpec,
    condition: Option<Condition>,
    /// Remarks on the condition.
    notes: Vec<String>,
    /// The groups and the names of their columns.
    grouping: Option<(Grouping, Vec<String>)>,
    /// The column to sort by: of the log, or of the groups.
    sort: Option<usize>,
    /// Whether the largest come first.
    down: bool,
    fields: Vec<&'a str>,
    bounds: (usize, usize),
    cursor: Cursor,
    from: u64,
}

impl<'a> Question<'a> {
    fn new(args: &Args<'a>, stamp: &str) -> Result<Self, String> {
        let name = args.needed("log")?;
        let spec = std::iter::once(&oxiwatch::log::SPEC)
            .chain(oxiwatch::analyzers::specs())
            .find(|s| s.path == name)
            .ok_or_else(|| {
                let names = oxiwatch::save::names().join(", ");
                format!("no log {}; there are: {names}", quoted(name))
            })?;
        let mut notes = Vec::new();
        let condition = match args.text("where")?.filter(|w| !w.trim().is_empty()) {
            Some(text) => {
                let (condition, remarks) = Condition::parse(spec, text).map_err(|e| {
                    let names: Vec<&str> = spec.fields.iter().map(|(n, _)| *n).collect();
                    let e = visible(head(&e, 500));
                    format!("where: {e} (columns of {name}: {})", names.join(", "))
                })?;
                for r in remarks {
                    let r = visible(head(&r, 300)).into_owned();
                    if notes.len() < MAX_NOTES && !notes.contains(&r) {
                        notes.push(r);
                    }
                }
                Some(condition)
            }
            None => None,
        };
        let grouping = Grouping::new(spec, args)?.map(|g| {
            let names = g.names(spec);
            (g, names)
        });
        let fields = args.list("fields")?;
        for f in fields.iter().filter(|f| **f != FILTER) {
            column(spec, f)?;
        }
        if grouping.is_some() && !fields.is_empty() {
            return Err("fields does not go together with group_by, sum or distinct".into());
        }
        let sort = args.text("sort")?.filter(|s| !s.is_empty()).map(direction);
        let place = |by: &str| match &grouping {
            None => column(spec, by),
            Some((_, names)) => names.iter().position(|n| n == by).ok_or_else(|| {
                let names = names.join(", ");
                format!("sort: no column {}; there are: {names}", quoted(by))
            }),
        };
        let (by, down) = match sort {
            Some((by, down)) => (Some(place(by)?), down),
            // The largest groups first.
            None => (grouping.as_ref().map(|(g, _)| g.by.len()), true),
        };
        let mut bounds = args.bounds()?;
        bounds.1 = bounds.1.saturating_sub(size(&json!(notes)));
        let list = |name| args.list(name);
        let groups = (list("group_by")?, list("sum")?, list("distinct")?);
        let asked = format!("{:?}", (args.text("where")?, sort, groups));
        let cursor = Cursor::new(&["log", name, &asked], stamp);
        Ok(Self {
            spec,
            condition,
            notes,
            grouping,
            sort: by,
            down,
            fields,
            bounds,
            from: cursor.read(args.text("cursor")?)?,
            cursor,
        })
    }

    /// One page of groups; where it ends, and how many there are.
    fn groups(
        &self,
        pass: &Pass,
        (grouping, names): &(Grouping, Vec<String>),
        rows: &[&Row],
    ) -> Result<(Table, u64, usize), String> {
        let mut lines = grouping.collect(pass, self.spec, rows)?;
        if let Some(at) = self.sort {
            lines.sort_by_cached_key(|line| Key(text_of(line.get(at)), self.down));
        }
        let (table, end) = page(names.clone(), self.from, self.bounds, |n| {
            lines.get(n).cloned()
        });
        Ok((table, end, lines.len()))
    }

    /// One page of rows, and where it ends.
    fn rows(&self, mut rows: Vec<&Row>, conns: &[Conn]) -> (Table, u64) {
        if let Some(at) = self.sort {
            let cell = |r: &Row| r.get(at).unwrap_or(UNSET).to_owned();
            rows.sort_by_cached_key(|r| Key(cell(r), self.down));
        }
        let all = self.spec.fields.iter().map(|(n, _)| *n);
        let shown: Vec<&str> = match (self.fields.is_empty(), self.spec.path) {
            (false, _) => self.fields.clone(),
            (true, "conn") => all.filter(|n| !PLAIN.contains(n)).chain([FILTER]).collect(),
            (true, _) => all.collect(),
        };
        let by_uid: HashMap<String, &Conn> = if shown.contains(&FILTER) {
            conns.iter().map(|c| (c.uid.to_string(), c)).collect()
        } else {
            HashMap::new()
        };
        let names = shown.iter().map(|s| (*s).to_owned()).collect();
        page(names, self.from, self.bounds, |n| {
            let row = values(self.spec, rows.get(n)?);
            let cell = |f: &&str| {
                if *f == FILTER {
                    packet_filter(&row, &by_uid)
                } else {
                    row.get(*f).cloned().unwrap_or_default()
                }
            };
            Some(shown.iter().map(cell).collect())
        })
    }
}

/// The settings change no log: `-d`, `-o` and `--compat` are about the fields of tshark, and the logs
/// follow Zeek.
pub(super) fn call(root: &Root, _: &Settings, limits: &Limits, args: &Args<'_>) -> Answer {
    let opened = root.open(args.needed("capture")?)?;
    // Mistakes are told before the capture is read, which may take a while.
    let mut question = Question::new(args, &opened.stamp)?;
    let mut pass = Pass::new(opened, limits)?;
    let (conns, outputs) = read(&mut pass)?;
    let path = question.spec.path;
    let all = outputs.iter().find(|o| o.spec.path == path);
    let selected = |r: &&Row| question.condition.as_ref().is_none_or(|c| c.matches(r));
    let mut rows: Vec<&Row> = Vec::new();
    for some in all.map_or(&[][..], |o| &o.rows).chunks(STEP) {
        pass.wanted()?;
        rows.extend(some.iter().filter(selected));
    }

    let matched = rows.len();
    let mut groups = None;
    let mut unset = Vec::new();
    let (table, end, total) = if let Some(grouping) = &question.grouping {
        let (table, end, total) = question.groups(&pass, grouping, &rows)?;
        groups = Some(total);
        (table, end, total)
    } else {
        let (mut table, end) = question.rows(rows, &conns);
        if question.fields.is_empty() {
            unset = table.drop_unset(|_| false);
        }
        (table, end, matched)
    };
    pass.wanted()?;
    let more = end < total as u64;
    // Where the reading stops by the clock, the next one has other rows, so no place among them.
    let next = (more && pass.repeatable()).then(|| question.cursor.text(end));
    let mut answer = begin(pass.problem().as_deref(), next);
    if more && !pass.repeatable() {
        answer.insert("truncated".into(), true.into());
        question.notes.push("no next_cursor: a call that stops on time or memory gives other rows each time; select or group with fewer rows".into());
    }
    answer.insert("matched".into(), matched.into());
    if let Some(groups) = groups {
        answer.insert("groups".into(), groups.into());
    }
    if !question.notes.is_empty() {
        answer.insert("notes".into(), json!(question.notes));
    }
    if !unset.is_empty() {
        answer.insert("unset_columns".into(), json!(unset));
    }
    table.into_answer(&mut answer, |c| is_text(question.spec, c));
    within(answer, args.bounds()?.1)
}

/// A cell to sort by, and whether the largest come first.
struct Key(String, bool);

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Key {}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        compare(&self.0, &other.0, self.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_sort_as_numbers_and_unset_last() {
        let sorted = |down| {
            let mut cells = ["-", "10", "9", "x", "-", "100"];
            cells.sort_by(|a, b| compare(a, b, down));
            cells
        };
        assert_eq!(sorted(false), ["9", "10", "100", "x", "-", "-"]);
        assert_eq!(sorted(true), ["x", "100", "10", "9", "-", "-"]);
    }

    #[test]
    fn sums() {
        assert_eq!(number(3.0), json!(3));
        assert_eq!(number(0.5), json!(0.5));
        assert_eq!(number(1e300), json!(1e300));
    }
}
