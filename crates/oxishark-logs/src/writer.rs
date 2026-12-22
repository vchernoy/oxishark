//! Zeek's tab-separated log format for any log.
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
        out.push_str(&row.join("\t"));
        out.push('\n');
    }
    let _ = writeln!(out, "#close\t{closed}");
    out
}
