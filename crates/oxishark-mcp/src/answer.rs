//! Answers of a bounded size: rows of cells, cut where they are too long, with a cursor to go on.

use crate::text::{head, visible, visible_head};
use serde_json::{Map, Value, json};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};

/// The version of the answers. `0`: they may still change (`docs/mcp.md`).
pub const SCHEMA_VERSION: &str = "0";

/// Rows of an answer: the default and the most.
pub const ROWS: (usize, usize) = (50, 200);
/// Bytes of an answer as JSON: the default and the most.
pub const BYTES: (usize, usize) = (16 * 1024, 64 * 1024);
/// The least that can be asked for, so that a row nearly always fits.
pub const LEAST_BYTES: usize = 4096;
/// Bytes of the text in one cell of a table, and of a frame shown alone.
pub const CELL: usize = 256;
/// See [`CELL`].
pub const LONG_CELL: usize = 1024;
/// How many cut cells are listed.
const MAX_CUT: usize = 100;
/// Texts are not made shorter than this to fit a row.
const LEAST_CELL: usize = 16;
/// The most values shown of a list in one cell.
const MAX_LIST: usize = 50;

/// Where the next page starts, for one question about one state of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    question: u64,
}

impl Cursor {
    /// The cursors of a question: `asked` is everything that decides which rows there are, `stamp` the
    /// state of the file.
    #[must_use]
    pub fn new(asked: &[&str], stamp: &str) -> Self {
        let mut hash = DefaultHasher::new();
        asked.hash(&mut hash);
        stamp.hash(&mut hash);
        Self {
            question: hash.finish(),
        }
    }

    /// The check of a position, so that a changed one is noticed.
    fn check(&self, at: u64) -> String {
        let mut hash = DefaultHasher::new();
        (self.question, at).hash(&mut hash);
        format!("{:016x}", hash.finish())
    }

    /// The text for the client.
    #[must_use]
    pub fn text(&self, at: u64) -> String {
        format!("{at}-{}", self.check(at))
    }

    /// Reads a text that the client sent back; 0 without one.
    ///
    /// # Errors
    /// With a message, when it belongs to another question or the file has changed.
    pub fn read(&self, text: Option<&str>) -> Result<u64, String> {
        let Some(text) = text.filter(|t| !t.is_empty()) else {
            return Ok(0);
        };
        text.split_once('-')
            .and_then(|(at, check)| Some((at.parse().ok()?, check)))
            .filter(|(at, check)| *check == self.check(*at))
            .map(|(at, _)| at)
            .ok_or_else(|| {
                "this cursor does not fit: use it with the same arguments, or start again without \
                 one when the file has changed"
                    .into()
            })
    }
}

/// The size of a value as JSON.
pub(crate) fn size(value: &Value) -> usize {
    match value {
        Value::Null => 4,
        Value::Bool(_) => 5,
        // Escapes are rare after `visible`: quotes and backslashes.
        Value::String(s) => s.len() + 2 + s.bytes().filter(|b| matches!(b, b'"' | b'\\')).count(),
        Value::Number(n) => n.to_string().len(),
        Value::Array(a) => a.iter().map(|v| size(v) + 1).sum::<usize>() + 2,
        Value::Object(o) => o.iter().map(|(k, v)| k.len() + 4 + size(v)).sum::<usize>() + 2,
    }
}

/// Rows of cells, as long as they fit.
#[derive(Debug)]
pub struct Table {
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
    cut: Vec<Value>,
    more_cut: usize,
    max_rows: usize,
    left: usize,
    cell: usize,
    whole: Option<&'static str>,
}

/// Makes a value safe and short: at most `max` bytes. Gives its length when it was cut.
fn shorten(value: &mut Value, max: usize) -> Option<usize> {
    match value {
        Value::String(text) => {
            let (short, cut) = visible_head(text, max);
            let whole = text.len();
            *text = short;
            cut.then_some(whole)
        }
        Value::Array(list) => {
            let whole = list.iter().map(size).sum();
            let mut cut = list.len() > MAX_LIST;
            list.truncate(MAX_LIST);
            let mut room = max;
            let mut kept = 0;
            for v in list.iter_mut() {
                if kept > 0 && room == 0 {
                    break;
                }
                cut |= shorten(v, max).is_some();
                room = room.saturating_sub(size(v));
                kept += 1;
            }
            cut |= kept < list.len();
            list.truncate(kept);
            cut.then_some(whole)
        }
        _ => None,
    }
}

impl Table {
    /// An empty table that takes `max_rows` rows and `bytes` bytes, with texts of `cell` bytes.
    #[must_use]
    pub fn new(columns: Vec<String>, max_rows: usize, bytes: usize, cell: usize) -> Self {
        // The names are there twice when they are listed as text from the capture, too.
        let names: usize = columns.iter().map(|c| 2 * c.len() + 6).sum();
        Self {
            columns,
            rows: Vec::new(),
            cut: Vec::new(),
            more_cut: 0,
            max_rows,
            left: bytes.saturating_sub(names),
            cell,
            whole: None,
        }
    }

    /// Never cuts the cells of this column.
    #[must_use]
    pub fn keep_whole(mut self, column: &'static str) -> Self {
        self.whole = Some(column);
        self
    }

    /// The number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether there are no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// A row with cells of at most `max` bytes, its cut cells and its size.
    fn cells(&self, mut row: Vec<Value>, max: usize) -> (Vec<Value>, Vec<Value>, usize) {
        let mut cut = Vec::new();
        for (value, column) in row.iter_mut().zip(&self.columns) {
            let whole = self.whole.is_some_and(|w| w == column);
            if let Some(length) = shorten(value, if whole { usize::MAX } else { max }) {
                cut.push(json!([self.rows.len(), column, length]));
            }
        }
        let room = row.iter().chain(&cut).map(|v| size(v) + 1).sum::<usize>() + 3;
        (row, cut, room)
    }

    /// Adds a row if there is room for it. The first one is there always, with shorter cells when they
    /// do not fit otherwise.
    pub fn push(&mut self, row: Vec<Value>) -> bool {
        if self.rows.len() >= self.max_rows {
            return false;
        }
        let first = self.rows.is_empty().then(|| row.clone());
        let (mut row, mut cut, mut room) = self.cells(row, self.cell);
        if room > self.left {
            let Some(whole) = first else { return false };
            let mut max = self.cell;
            while room > self.left && max > LEAST_CELL {
                max /= 2;
                (row, cut, room) = self.cells(whole.clone(), max);
            }
        }
        self.left = self.left.saturating_sub(room);
        self.rows.push(row);
        for c in cut {
            if self.cut.len() < MAX_CUT {
                self.cut.push(c);
            } else {
                self.more_cut += 1;
            }
        }
        true
    }

    /// Leaves out the columns that are unset in every row, except those that `keep` names, and gives
    /// their names.
    pub fn drop_unset(&mut self, keep: impl Fn(&str) -> bool) -> Vec<String> {
        if self.rows.is_empty() {
            return Vec::new();
        }
        let unset: Vec<bool> = self
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| {
                !keep(c)
                    && self
                        .rows
                        .iter()
                        .all(|r| r.get(i).is_none_or(Value::is_null))
            })
            .collect();
        let mut each = unset.iter();
        for row in &mut self.rows {
            let mut each = unset.iter();
            row.retain(|_| each.next() == Some(&false));
        }
        let mut dropped = Vec::new();
        self.columns.retain(|c| {
            let stays = each.next() == Some(&false);
            if !stays {
                dropped.push(c.clone());
            }
            stays
        });
        dropped
    }

    /// Writes the columns, the rows and the cut cells into an answer. `text` tells which columns hold
    /// text that comes from the capture.
    pub fn into_answer(self, answer: &mut Map<String, Value>, text: impl Fn(&str) -> bool) {
        let untrusted: Vec<&String> = self.columns.iter().filter(|c| text(c)).collect();
        if !untrusted.is_empty() {
            answer.insert("text_from_packets".into(), json!(untrusted));
        }
        if !self.cut.is_empty() {
            answer.insert("cut_cells".into(), Value::Array(self.cut));
        }
        if self.more_cut > 0 {
            answer.insert("more_cut_cells".into(), self.more_cut.into());
        }
        answer.insert("columns".into(), json!(self.columns));
        let rows = self.rows.into_iter().map(Value::Array).collect();
        answer.insert("rows".into(), Value::Array(rows));
    }
}

/// The answer if it keeps to its size.
///
/// # Errors
/// With a message: not even one short row fits.
pub fn within(answer: Map<String, Value>, bytes: usize) -> Result<Map<String, Value>, String> {
    let answer = Value::Object(answer);
    let size = size(&answer);
    match answer {
        Value::Object(answer) if size <= bytes => Ok(answer),
        _ => Err(format!(
            "one row takes {size} bytes: ask for fewer fields or raise max_bytes"
        )),
    }
}

/// The beginning of every answer. `problem`: why the capture was not read to its end; `next`: the cursor
/// for the rest of the rows.
#[must_use]
pub fn begin(problem: Option<&str>, next: Option<String>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("schema_version".into(), SCHEMA_VERSION.into());
    m.insert("complete".into(), problem.is_none().into());
    if let Some(problem) = problem {
        m.insert("problem".into(), visible(head(problem, 500)).into());
    }
    m.insert("truncated".into(), next.is_some().into());
    m.insert(
        "next_cursor".into(),
        next.map_or(Value::Null, Value::String),
    );
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(rows: usize, bytes: usize) -> Table {
        Table::new(vec!["a".into(), "b".into()], rows, bytes, 8)
    }

    #[test]
    fn rows_stop_at_the_limits() {
        let mut t = table(2, 1000);
        assert!(t.push(vec![1.into(), "x".into()]));
        assert!(t.push(vec![2.into(), Value::Null]));
        assert!(!t.push(vec![3.into(), Value::Null]));
        let mut t = table(100, 60);
        let mut n = 0;
        while t.push(vec![1.into(), "12345678".into()]) {
            n += 1;
        }
        assert_eq!((n, t.len()), (2, 2));
        // One row is there however little fits.
        let mut t = table(100, 0);
        assert!(t.push(vec!["12345678".into(), "12345678".into()]) && !t.push(vec![]));
        // Its cells are cut shorter if that helps.
        let mut t = Table::new(vec!["a".into(), "b".into()], 9, 200, 256);
        assert!(t.push(vec!["x".repeat(300).into(), "y".repeat(300).into()]));
        assert_eq!(t.rows[0][0].as_str().map(str::len), Some(64));
    }

    #[test]
    fn long_cells_are_cut_and_listed() {
        let mut t = table(9, 1000);
        t.push(vec!["123456789".into(), json!(["12345", "67890", "x"])]);
        t.push(vec!["\x1b".into(), json!([1, 2])]);
        let mut a = Map::new();
        t.into_answer(&mut a, |c| c == "a");
        assert_eq!(
            a["rows"],
            json!([["12345678", ["12345", "67890"]], ["\\u{1b}", [1, 2]]])
        );
        assert_eq!(a["cut_cells"], json!([[0, "a", 9], [0, "b", 17]]));
        assert_eq!(a["text_from_packets"], json!(["a"]));
    }

    #[test]
    fn unset_columns_are_left_out() {
        let mut t = table(9, 1000);
        t.push(vec![Value::Null, 1.into()]);
        t.push(vec![Value::Null, Value::Null]);
        assert_eq!(t.drop_unset(|c| c == "a"), Vec::<String>::new());
        assert_eq!(t.drop_unset(|_| false), ["a"]);
        let mut a = Map::new();
        t.into_answer(&mut a, |_| false);
        assert_eq!(
            (&a["columns"], &a["rows"]),
            (&json!(["b"]), &json!([[1], [null]]))
        );
    }

    #[test]
    fn a_cursor_belongs_to_its_question() {
        let c = Cursor::new(&["log", "conn"], "10-1");
        assert_eq!(c.read(None), Ok(0));
        assert_eq!(c.read(Some(&c.text(50))), Ok(50));
        assert!(
            Cursor::new(&["log", "conn"], "11-1")
                .read(Some(&c.text(50)))
                .is_err()
        );
        assert!(
            Cursor::new(&["log", "dns"], "10-1")
                .read(Some(&c.text(50)))
                .is_err()
        );
        assert_eq!(c.read(Some("")), Ok(0));
        let moved = c.text(50).replacen("50", "51", 1);
        for bad in ["50", "x-1", "-", "50-", &moved] {
            assert!(c.read(Some(bad)).is_err(), "{bad}");
        }
    }
}
