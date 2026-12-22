//! Zeek's log formats for any log: tab-separated text (Zeek's default) and JSON lines (Zeek with
//! `LogAscii::use_json=T`, `oxiwatch --json`).
//!
//! An analyzer gives each row as text cells in the order of its [`LogSpec`], written as in Zeek's
//! tab-separated format, with one difference: a `time` or `interval` cell holds the whole double
//! (`1797748113.374405`, `0.0007929801940917969`), and the tab-separated writer rounds it to six
//! decimals as Zeek does, while the JSON writer prints all of it as Zeek does there.
use std::borrow::Cow;
use std::fmt::Write as _;

/// A log's file name (without `.log`) and its columns as (name, Zeek type).
#[derive(Debug)]
pub struct LogSpec {
    /// `#path` and the file name: `dns` for `dns.log`.
    pub path: &'static str,
    /// The `#fields` and `#types` lines.
    pub fields: &'static [(&'static str, &'static str)],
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
    match cell.parse::<f64>() {
        Ok(v) if cell != UNSET => Cow::Owned(format!("{v:.6}")),
        _ => Cow::Borrowed(cell),
    }
}

/// One cell as Zeek's tab-separated writer prints it.
#[must_use]
pub fn ascii_cell<'a>(ty: &str, cell: &'a str) -> Cow<'a, str> {
    if is_seconds(ty) {
        return six(cell);
    }
    match container(ty) {
        Some(inner) if is_seconds(inner) && cell != UNSET && cell != EMPTY => {
            Cow::Owned(cell.split(',').map(six).collect::<Vec<_>>().join(","))
        }
        _ => Cow::Borrowed(cell),
    }
}

/// A row's cells as Zeek's tab-separated writer prints them.
#[must_use]
pub fn ascii(spec: &LogSpec, row: &[String]) -> Vec<String> {
    spec.fields
        .iter()
        .zip(row)
        .map(|((_, ty), cell)| ascii_cell(ty, cell).into_owned())
        .collect()
}

/// The whole log text: header, rows and `#close`.
#[must_use]
pub fn text(spec: &LogSpec, rows: &[Vec<String>], opened: &str, closed: &str) -> String {
    let names: Vec<&str> = spec.fields.iter().map(|(n, _)| *n).collect();
    let types: Vec<&str> = spec.fields.iter().map(|(_, t)| *t).collect();
    let mut out = format!(
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\t{}\n#open\t{opened}\n#fields\t{}\n#types\t{}\n",
        spec.path,
        names.join("\t"),
        types.join("\t")
    );
    for row in rows {
        for (i, ((_, ty), cell)) in spec.fields.iter().zip(row).enumerate() {
            if i > 0 {
                out.push('\t');
            }
            out.push_str(&ascii_cell(ty, cell));
        }
        out.push('\n');
    }
    let _ = writeln!(out, "#close\t{closed}");
    out
}

/// The whole log as JSON lines, one object per row, as Zeek writes it with
/// `LogAscii::use_json=T`: no header, columns in the log's order, unset columns left out.
#[must_use]
pub fn json(spec: &LogSpec, rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for row in rows {
        json_row(&mut out, spec, row);
        out.push('\n');
    }
    out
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
pub fn json_row(out: &mut String, spec: &LogSpec, row: &[String]) {
    out.push('{');
    let mut first = true;
    for ((name, ty), cell) in spec.fields.iter().zip(row) {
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

    fn row(cells: &[&str]) -> Vec<String> {
        cells.iter().map(|c| (*c).to_string()).collect()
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
        let ascii = ascii(&SPEC, &cells);
        assert_eq!(ascii[1], "1.000000");
        assert_eq!(ascii[2], "0.000793");
        assert_eq!(ascii[10], "300.000000,0.500000");
        assert_eq!(ascii_cell("time", "-"), "-");
    }
}
