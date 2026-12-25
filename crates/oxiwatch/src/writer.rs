//! Zeek's log formats for any log: tab-separated text (Zeek's default) and JSON lines (Zeek with
//! `LogAscii::use_json=T`, `oxiwatch --json`).
//!
//! An analyzer gives each row as text cells in the order of its [`LogSpec`], written as in Zeek's
//! tab-separated format, with one difference: a `time` or `interval` cell holds the whole double
//! (`1797748113.374405`, `0.0007929801940917969`), and the tab-separated writer rounds it to six
//! decimals as Zeek does, while the JSON writer prints all of it as Zeek does there.
use std::borrow::Cow;
use std::fmt::{Display, Write as _};
use std::io;

/// A log's file name (without `.log`) and its columns as (name, Zeek type).
#[derive(Debug)]
pub struct LogSpec {
    /// `#path` and the file name: `dns` for `dns.log`.
    pub path: &'static str,
    /// The `#fields` and `#types` lines.
    pub fields: &'static [(&'static str, &'static str)],
}

/// One row of a log: its cells in one text, joined with tabs. A cell never holds a tab itself
/// (Zeek's writers escape it as `\x09`, and so does every analyzer). A log can have a great many
/// rows, so they take one allocation each instead of one per cell.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Row(Box<str>);

impl Row {
    /// The cells, in the order of the log's columns.
    #[must_use]
    pub fn cells(&self) -> std::str::Split<'_, char> {
        self.0.split('\t')
    }

    /// The cell of column `i`.
    #[must_use]
    pub fn get(&self, i: usize) -> Option<&str> {
        self.cells().nth(i)
    }
}

/// The cells must not hold a tab: it would start another cell.
impl<S: AsRef<str>> From<Vec<S>> for Row {
    fn from(cells: Vec<S>) -> Self {
        debug_assert!(cells.iter().all(|c| !c.as_ref().contains('\t')));
        let mut text =
            String::with_capacity(cells.iter().map(|c| c.as_ref().len() + 1).sum::<usize>());
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                text.push('\t');
            }
            text.push_str(c.as_ref());
        }
        Row(text.into())
    }
}

/// Builds a [`Row`] cell by cell.
#[derive(Debug, Default)]
pub(crate) struct Builder {
    text: String,
    started: bool,
}

impl Builder {
    /// Adds a cell (which must not hold a tab).
    pub(crate) fn cell(&mut self, value: impl Display) -> &mut Self {
        if self.started {
            self.text.push('\t');
        }
        self.started = true;
        let _ = write!(self.text, "{value}");
        self
    }

    /// A builder with room for `n` bytes.
    pub(crate) fn with_capacity(n: usize) -> Self {
        Self {
            text: String::with_capacity(n),
            started: false,
        }
    }

    /// Adds a cell that may be unset.
    pub(crate) fn opt(&mut self, value: Option<impl Display>) -> &mut Self {
        match value {
            Some(value) => self.cell(value),
            None => self.cell(UNSET),
        }
    }

    /// Adds a set or vector cell, unset if it has no elements.
    pub(crate) fn list<T: Display>(&mut self, items: impl IntoIterator<Item = T>) -> &mut Self {
        let mut items = items.into_iter();
        self.opt(items.next());
        for item in items {
            let _ = write!(self.text, ",{item}");
        }
        self
    }

    /// Ends the row; the builder can then take the next one.
    pub(crate) fn row(&mut self) -> Row {
        let row = Row(self.text.as_str().into());
        self.text.clear();
        self.started = false;
        row
    }
}

/// Zeek's text for an unset value and for an empty set or string.
pub const UNSET: &str = "-";
/// Zeek's text for an empty string or container.
pub const EMPTY: &str = "(empty)";

/// Escapes a string cell the way Zeek's ASCII writer does for these characters: tab, newline and
/// other control bytes as `\xNN`, and a lone `-` or `(empty)` is not changed here.
#[must_use]
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' || c.is_control() {
            for b in c.to_string().bytes() {
                let _ = write!(out, "\\x{b:02x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The element type of a `set[..]` or `vector[..]` column.
fn container(ty: &str) -> Option<&str> {
    ty.strip_prefix("set[")
        .or_else(|| ty.strip_prefix("vector["))
        .and_then(|t| t.strip_suffix(']'))
}

fn is_seconds(ty: &str) -> bool {
    matches!(ty, "time" | "interval")
}

/// A `time` or `interval` value with six decimals, as the tab-separated writer prints it.
fn six(cell: &str) -> Cow<'_, str> {
    if let Some(exact) = six_digits(cell) {
        return exact;
    }
    match cell.parse::<f64>() {
        Ok(v) if cell != UNSET => Cow::Owned(format!("{v:.6}")),
        _ => Cow::Borrowed(cell),
    }
}

/// [`six`] for a value that has no more than six decimals and is small enough that a double tells
/// it from its neighbours: its own digits, with zeros after them.
fn six_digits(cell: &str) -> Option<Cow<'_, str>> {
    let digits = cell.strip_prefix('-').unwrap_or(cell);
    let (whole, decimals) = digits.split_once('.').unwrap_or((digits, ""));
    let number = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    let small = !whole.is_empty() && whole.len() <= 9 || whole.len() == 10 && whole < "8";
    if !small || decimals.len() > 6 || !number(whole) || !number(decimals) {
        return None;
    }
    if decimals.len() == 6 {
        return Some(Cow::Borrowed(cell));
    }
    let point = if decimals.is_empty() { "." } else { "" };
    let zeros = "000000".get(decimals.len()..)?;
    let cell = cell.strip_suffix('.').unwrap_or(cell);
    Some(Cow::Owned([cell, point, zeros].concat()))
}

/// How the tab-separated writer prints the cells of a column.
#[derive(Clone, Copy)]
enum Print {
    AsIs,
    Seconds,
    ListOfSeconds,
}

impl Print {
    fn of(ty: &str) -> Print {
        if is_seconds(ty) {
            Print::Seconds
        } else if container(ty).is_some_and(is_seconds) {
            Print::ListOfSeconds
        } else {
            Print::AsIs
        }
    }

    fn cell(self, cell: &str) -> Cow<'_, str> {
        match self {
            Print::Seconds => six(cell),
            Print::ListOfSeconds if cell != UNSET && cell != EMPTY => {
                Cow::Owned(cell.split(',').map(six).collect::<Vec<_>>().join(","))
            }
            Print::AsIs | Print::ListOfSeconds => Cow::Borrowed(cell),
        }
    }
}

/// One cell as Zeek's tab-separated writer prints it.
#[must_use]
pub fn ascii_cell<'a>(ty: &str, cell: &'a str) -> Cow<'a, str> {
    Print::of(ty).cell(cell)
}

/// A row's cells as Zeek's tab-separated writer prints them.
pub fn ascii<'a>(spec: &LogSpec, row: &'a Row) -> impl Iterator<Item = Cow<'a, str>> {
    spec.fields
        .iter()
        .zip(row.cells())
        .map(|((_, ty), cell)| ascii_cell(ty, cell))
}

/// The whole log text: header, rows and `#close`.
#[must_use]
pub fn text(spec: &'static LogSpec, rows: &[Row], opened: &str, closed: &str) -> String {
    let mut out = Vec::new();
    // Writing to memory does not fail.
    let _ = write_text(&mut out, spec, rows, opened, || closed.to_string());
    String::from_utf8(out).unwrap_or_default()
}

/// Writes the whole log text row by row; `closed` gives the `#close` stamp once the rows are
/// written.
///
/// # Errors
/// Any write error.
pub fn write_text(
    out: &mut impl io::Write,
    spec: &'static LogSpec,
    rows: &[Row],
    opened: &str,
    closed: impl FnOnce() -> String,
) -> io::Result<()> {
    let mut lines = Lines::new(spec, false);
    lines.head(out, opened)?;
    for row in rows {
        lines.row(out, row)?;
    }
    lines.end(out, closed)
}

/// Writes a log row by row, tab-separated or as JSON lines.
pub struct Lines {
    spec: &'static LogSpec,
    json: bool,
    /// How the first columns are printed; the last of these stands for all the others, which are
    /// printed as they are.
    prints: Vec<Print>,
    line: String,
}

impl Lines {
    /// A writer for one log.
    #[must_use]
    pub fn new(spec: &'static LogSpec, json: bool) -> Self {
        let mut prints: Vec<Print> = spec.fields.iter().map(|(_, ty)| Print::of(ty)).collect();
        let changed = prints.iter().rposition(|p| !matches!(p, Print::AsIs));
        prints.truncate(changed.map_or(0, |i| i + 1));
        prints.push(Print::AsIs);
        Self {
            spec,
            json,
            prints,
            line: String::new(),
        }
    }

    /// The log.
    #[must_use]
    pub fn spec(&self) -> &'static LogSpec {
        self.spec
    }

    /// Writes the lines before the first row (none for JSON).
    ///
    /// # Errors
    /// Any write error.
    pub fn head(&self, out: &mut impl io::Write, opened: &str) -> io::Result<()> {
        if self.json {
            return Ok(());
        }
        let names: Vec<&str> = self.spec.fields.iter().map(|(n, _)| *n).collect();
        let types: Vec<&str> = self.spec.fields.iter().map(|(_, t)| *t).collect();
        write!(
            out,
            "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\t{}\n#open\t{opened}\n#fields\t{}\n#types\t{}\n",
            self.spec.path,
            names.join("\t"),
            types.join("\t")
        )
    }

    /// Writes one row.
    ///
    /// # Errors
    /// Any write error.
    pub fn row(&mut self, out: &mut impl io::Write, row: &Row) -> io::Result<()> {
        let line = &mut self.line;
        line.clear();
        if self.json {
            json_row(line, self.spec, row);
        } else {
            // The cells after the last one that is not printed as it is are written in one piece.
            let cells = row.0.splitn(self.prints.len(), '\t');
            for (i, (print, cell)) in self.prints.iter().zip(cells).enumerate() {
                if i > 0 {
                    line.push('\t');
                }
                line.push_str(&print.cell(cell));
            }
        }
        line.push('\n');
        out.write_all(line.as_bytes())
    }

    /// Writes what follows the last row (nothing for JSON).
    ///
    /// # Errors
    /// Any write error.
    pub fn end(&self, out: &mut impl io::Write, closed: impl FnOnce() -> String) -> io::Result<()> {
        if self.json {
            return Ok(());
        }
        writeln!(out, "#close\t{}", closed())
    }
}

/// The whole log as JSON lines, one object per row, as Zeek writes it with
/// `LogAscii::use_json=T`: no header, columns in the log's order, unset columns left out.
#[must_use]
pub fn json(spec: &LogSpec, rows: &[Row]) -> String {
    let mut out = String::new();
    for row in rows {
        json_row(&mut out, spec, row);
        out.push('\n');
    }
    out
}

/// Writes the whole log as JSON lines, row by row (see [`json`]).
///
/// # Errors
/// Any write error.
pub fn write_json(
    out: &mut impl io::Write,
    spec: &'static LogSpec,
    rows: &[Row],
) -> io::Result<()> {
    let mut lines = Lines::new(spec, true);
    rows.iter().try_for_each(|row| lines.row(out, row))
}

/// Appends one row as a JSON object (without the newline), as Zeek writes it with
/// `LogAscii::use_json=T` (observed with Zeek 9.0.2):
///
/// - an unset column (`-`) is left out;
/// - `count`, `int` and `port` are numbers (a port without its protocol), `bool` is `true` or
///   `false`;
/// - `time`, `interval` and `double` are numbers printed as Zeek prints doubles (see `dtoa`);
/// - `string`, `addr`, `subnet` and `enum` are strings; `set[..]` and `vector[..]` are arrays,
///   `(empty)` being `""` or `[]`;
/// - a string holds the same text as the tab-separated cell except where that writer escapes
///   only for its own format: a backslash is one backslash, `\x08`, `\x09`, `\x0a`, `\x0c` and
///   `\x0d` are the control characters themselves (written `\b`, `\t`, `\n`, `\f`, `\r`), and an
///   escaped printable character (`\x2c` in a set, `\x2d`, `\x28empty)`) is the character; every
///   other `\xNN` stays as the four characters, as Zeek writes it;
/// - Zeek writes a string that is not valid UTF-8, or holds another control character, with every
///   byte outside printable ASCII escaped. The tab-separated writer judges each element of a set
///   or vector between its `,` separators on its own and the JSON writer the whole element, so an
///   element with such an escape has all its non-ASCII text escaped here too.
pub fn json_row(out: &mut String, spec: &LogSpec, row: &Row) {
    out.push('{');
    let mut first = true;
    for ((name, ty), cell) in spec.fields.iter().zip(row.cells()) {
        if cell == UNSET {
            continue;
        }
        if !first {
            out.push(',');
        }
        first = false;
        push_json_str(out, name);
        out.push(':');
        match container(ty) {
            Some(inner) => {
                out.push('[');
                if cell != EMPTY {
                    for (i, element) in cell.split(',').enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        if element == UNSET {
                            out.push_str("null");
                        } else {
                            json_value(out, inner, element);
                        }
                    }
                }
                out.push(']');
            }
            None => json_value(out, ty, cell),
        }
    }
    out.push('}');
}

fn json_value(out: &mut String, ty: &str, cell: &str) {
    match ty {
        "count" | "int" | "port" if cell.parse::<i128>().is_ok() => out.push_str(cell),
        "bool" if cell == "T" || cell == "F" => {
            out.push_str(if cell == "T" { "true" } else { "false" });
        }
        "time" | "interval" | "double" if cell.parse::<f64>().is_ok() => {
            crate::dtoa::push(out, cell.parse().unwrap_or(0.0));
        }
        _ if cell == EMPTY => out.push_str("\"\""),
        _ => push_json_str(out, &unescape(cell)),
    }
}

/// The text of a tab-separated string cell as Zeek's JSON writer holds it (see [`json_row`]).
fn unescape(cell: &str) -> Cow<'_, str> {
    if !cell.contains('\\') {
        return Cow::Borrowed(cell);
    }
    let mut out = String::with_capacity(cell.len());
    let mut rest = cell;
    let mut kept = false;
    while let Some(i) = rest.find('\\') {
        let (before, after) = rest.split_at(i);
        out.push_str(before);
        if let Some(tail) = after.strip_prefix("\\\\") {
            out.push('\\');
            rest = tail;
            continue;
        }
        let byte = after
            .strip_prefix("\\x")
            .and_then(|h| h.get(..2))
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match byte {
            Some(b @ (0x08..=0x0a | 0x0c | 0x0d | 0x20..=0x7e)) => {
                out.push(char::from(b));
                rest = after.get(4..).unwrap_or_default();
            }
            Some(_) => {
                kept = true;
                out.push('\\');
                rest = after.get(1..).unwrap_or_default();
            }
            None => {
                out.push('\\');
                rest = after.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    if kept && !out.is_ascii() {
        let mut all = String::with_capacity(out.len() * 2);
        for c in out.chars() {
            if c.is_ascii() {
                all.push(c);
            } else {
                let mut bytes = [0; 4];
                for b in c.encode_utf8(&mut bytes).bytes() {
                    let _ = write!(all, "\\x{b:02x}");
                }
            }
        }
        return Cow::Owned(all);
    }
    Cow::Owned(out)
}

/// Appends `s` as a JSON string: `"` and `\` escaped, control characters as `\b`, `\t`, `\n`,
/// `\f`, `\r` or `\u00NN`, everything else (`/` and non-ASCII text included) as it is.
fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    static SPEC: LogSpec = LogSpec {
        path: "t",
        fields: &[
            ("s", "string"),
            ("t", "time"),
            ("i", "interval"),
            ("a", "addr"),
            ("p", "port"),
            ("n", "count"),
            ("b", "bool"),
            ("e", "enum"),
            ("ss", "set[string]"),
            ("vs", "vector[string]"),
            ("vi", "vector[interval]"),
        ],
    };

    fn row(cells: &[&str]) -> Row {
        cells.to_vec().into()
    }

    /// Rows that Zeek 9.0.2 wrote in both formats from one script (`Log::write` of the same
    /// records with and without `LogAscii::use_json=T`).
    #[test]
    fn json_like_zeek() {
        let cases = [
            (
                row(&[
                    "a\\\\b\"c\\x01\\xff\\xc3\\xa9/\\x09,-",
                    "1797748113.374405",
                    "9.5367431640625e-7",
                    "1.2.3.4",
                    "80",
                    "5",
                    "T",
                    "udp",
                    "x\\x2cy,b",
                    "q,(empty),\\x2d",
                    "300.0,0.5",
                ]),
                r#"{"s":"a\\b\"c\\x01\\xff\\xc3\\xa9/\t,-","t":1797748113.374405,"i":9.5367431640625e-7,"a":"1.2.3.4","p":80,"n":5,"b":true,"e":"udp","ss":["x,y","b"],"vs":["q","","-"],"vi":[300.0,0.5]}"#,
            ),
            (
                row(&[
                    "(empty)",
                    "-",
                    "-",
                    "2001:db8::1",
                    "-",
                    "-",
                    "-",
                    "-",
                    "(empty)",
                    "(empty)",
                    "-",
                ]),
                r#"{"s":"","a":"2001:db8::1","ss":[],"vs":[]}"#,
            ),
            (
                row(&[
                    "\\x28empty)",
                    "0.0",
                    "-1.5",
                    "-",
                    "-",
                    "-",
                    "-",
                    "-",
                    "-",
                    "-",
                    "-",
                ]),
                r#"{"s":"(empty)","t":0.0,"i":-1.5}"#,
            ),
            (
                row(&[
                    "caf\u{e9}\\x09 \u{1f600} a\\\\x41",
                    "-",
                    "-",
                    "-",
                    "-",
                    "-",
                    "F",
                    "-",
                    "-",
                    "-",
                    "-",
                ]),
                "{\"s\":\"caf\u{e9}\\t \u{1f600} a\\\\x41\",\"b\":false}",
            ),
        ];
        for (cells, want) in cases {
            assert_eq!(json(&SPEC, &[cells]), format!("{want}\n"));
        }
    }

    /// An element judged in parts by the tab-separated writer (Zeek 9.0.2, `dns.log` answers).
    #[test]
    fn json_element_escapes_as_a_whole() {
        static ANSWERS: LogSpec = LogSpec {
            path: "a",
            fields: &[("answers", "vector[string]")],
        };
        let cells = row(&["TXT 10 na\u{ef}ve\\x2c ok \\xff,caf\u{e9}"]);
        assert_eq!(
            json(&ANSWERS, &[cells]),
            "{\"answers\":[\"TXT 10 na\\\\xc3\\\\xafve, ok \\\\xff\",\"caf\u{e9}\"]}\n"
        );
    }

    #[test]
    fn rows_keep_their_cells() {
        let cells = ["", "a b", "-", ""];
        let row = Row::from(cells.to_vec());
        assert_eq!(row.cells().collect::<Vec<_>>(), cells);
        assert_eq!((row.get(1), row.get(4)), (Some("a b"), None));
        let mut b = Builder::default();
        assert_eq!(b.cell("").cell("a b").cell(UNSET).cell("").row(), row);
        assert_eq!(b.cell(7).row(), Row::from(vec!["7"]));
    }

    #[test]
    fn ascii_rounds_seconds() {
        let cells = row(&[
            "x",
            "1.0000004",
            "0.0007929801940917969",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
            "300.0,0.5",
        ]);
        let ascii: Vec<_> = ascii(&SPEC, &cells).collect();
        assert_eq!(ascii[1], "1.000000");
        assert_eq!(ascii[2], "0.000793");
        assert_eq!(ascii[10], "300.000000,0.500000");
        assert_eq!(ascii_cell("time", "-"), "-");
    }
}
