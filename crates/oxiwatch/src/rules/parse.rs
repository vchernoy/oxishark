//! The rules file: `rule <Name> { ... }` blocks of `key value` statements.
use super::list::{Kind, List, MAX_ENTRIES};
use super::sequence::{Sequence, Step};
use super::{Agg, Entry, Part, Rule, Rules, Window, column, expr};
use crate::writer::{LogSpec, escape};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

/// A problem in a rules file, with the line it is on (from 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// The line of the rules file.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for RuleError {}

/// A log rules can read, by name: `conn`, every protocol log, and `notice`.
fn log_spec(name: &str) -> Option<&'static LogSpec> {
    [&crate::log::SPEC, &super::SPEC]
        .into_iter()
        .chain(crate::analyzers::specs_with_fingerprints())
        .find(|s| s.path == name)
}

/// The quiet time after an alert when the rule has no `suppress`: 1 h, as Zeek.
const SUPPRESS: i64 = 3_600_000_000;

fn log_names() -> String {
    let mut names = vec![crate::log::SPEC.path];
    names.extend(crate::analyzers::specs().iter().map(|s| s.path));
    names.push(super::SPEC.path);
    names.join(", ")
}

/// One statement: its line and text (comments removed, trimmed).
struct Stmt {
    line: usize,
    text: String,
}

fn flush(out: &mut Vec<Stmt>, cur: &mut String, line: usize) {
    let t = cur.trim();
    if !t.is_empty() {
        out.push(Stmt {
            line,
            text: t.to_string(),
        });
    }
    cur.clear();
}

/// Splits the file into statements at newlines and `;`, outside double quotes, dropping `#`
/// comments; the `{` after `rule <Name>` and the `}` that closes a block are statements of their
/// own (braces inside a statement, as in `in {...}`, stay in it).
fn statements(src: &str) -> Result<Vec<Stmt>, RuleError> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut line = 1;
    let mut start = 1;
    let mut quoted = false;
    let mut escaped = false;
    let mut comment = false;
    let mut depth = 0usize;
    let unterminated = |line: usize| RuleError {
        line,
        message: "unterminated string".into(),
    };
    for c in src.chars() {
        if c == '\n' {
            if quoted {
                return Err(unterminated(line));
            }
            flush(&mut out, &mut cur, start);
            depth = 0;
            comment = false;
            line += 1;
            start = line;
            continue;
        }
        if comment {
            continue;
        }
        if quoted {
            cur.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        match c {
            '"' => {
                quoted = true;
                cur.push(c);
            }
            '#' => comment = true,
            ';' => {
                flush(&mut out, &mut cur, start);
                depth = 0;
                start = line;
            }
            '{' | '}' if depth == 0 && (c == '}' || cur.trim_start().starts_with("rule ")) => {
                flush(&mut out, &mut cur, start);
                out.push(Stmt {
                    line,
                    text: c.to_string(),
                });
                start = line;
            }
            '{' => {
                depth += 1;
                cur.push(c);
            }
            '}' => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            _ => cur.push(c),
        }
    }
    if quoted {
        return Err(unterminated(line));
    }
    flush(&mut out, &mut cur, start);
    Ok(out)
}

fn valid_name(name: &str) -> bool {
    name.split("::").all(|part| {
        let mut chars = part.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// A duration: a number with `us`, `ms`, `s`, `m`, `min`, `h` or `d` (seconds without a unit),
/// in microseconds.
pub(super) fn duration(text: &str) -> Result<i64, String> {
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (num, unit) = text.split_at(split);
    let value: f64 = num
        .parse()
        .map_err(|_| format!("'{text}' is not a duration (for example 60s, 5m, 1h)"))?;
    let scale = match unit.trim() {
        "us" => 1.0,
        "ms" => 1e3,
        "" | "s" | "sec" | "secs" => 1e6,
        "m" | "min" | "mins" => 60e6,
        "h" | "hr" | "hrs" => 3600e6,
        "d" | "day" | "days" => 86_400e6,
        other => return Err(format!("unknown time unit '{other}' in '{text}'")),
    };
    let micros = (value * scale).round();
    if !(0.0..=1e17).contains(&micros) {
        return Err(format!("'{text}' is out of range"));
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok(micros as i64)
}

/// The value of `msg`/`sub`: a quoted string or the bare rest of the line.
fn unquote(text: &str) -> Result<String, String> {
    let Some(inner) = text.strip_prefix('"') else {
        return Ok(text.to_string());
    };
    let inner = inner
        .strip_suffix('"')
        .ok_or_else(|| format!("text after the closing quote in {text}"))?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(e) => out.push(e),
                None => out.push('\\'),
            }
        } else if c == '"' {
            return Err(format!("text after the closing quote in {text}"));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// A `msg`/`sub` template: text with `{n}`, `{threshold}`, `{window}`, `{group}`, `{rule}` and
/// `{<column>}`, which `placeholder` looks up; `{{` and `}}` are literal braces.
fn template(
    text: &str,
    placeholder: &dyn Fn(&str) -> Result<Part, String>,
) -> Result<Vec<Part>, String> {
    let text = unquote(text)?;
    let mut parts = Vec::new();
    let mut lit = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                lit.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                lit.push('}');
            }
            '{' => {
                let mut name = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(ch) => name.push(ch),
                        None => return Err("'{' without '}' in the text".into()),
                    }
                }
                if !lit.is_empty() {
                    parts.push(Part::Text(escape(&std::mem::take(&mut lit))));
                }
                parts.push(placeholder(name.trim())?);
            }
            _ => lit.push(c),
        }
    }
    if !lit.is_empty() {
        parts.push(Part::Text(escape(&lit)));
    }
    Ok(parts)
}

/// The placeholders of a rule with a threshold.
fn count_part(name: &str, spec: &LogSpec) -> Result<Part, String> {
    Ok(match name {
        "n" => Part::N,
        "threshold" => Part::Threshold,
        "window" => Part::Window,
        "group" => Part::Group,
        "rule" => Part::Rule,
        col => Part::Column(column(spec, col).ok_or_else(|| {
            format!(
                "unknown placeholder '{{{col}}}' (use n, threshold, window, group, rule or a \
                 column of {}.log)",
                spec.path
            )
        })?),
    })
}

/// The placeholders of a rule with `first` and `then`.
fn step_part(name: &str, first: &LogSpec, then: &LogSpec) -> Result<Part, String> {
    let known = match name.split_once('.') {
        Some(("first", col)) => column(first, col).map(Part::First),
        Some(("then", col)) => column(then, col).map(Part::Column),
        _ => match name {
            "within" => Some(Part::Window),
            "group" => Some(Part::Group),
            "rule" => Some(Part::Rule),
            _ => None,
        },
    };
    known.ok_or_else(|| {
        format!(
            "unknown placeholder '{{{name}}}' (use within, group, rule, first.<column of {}.log> \
             or then.<column of {}.log>)",
            first.path, then.path
        )
    })
}

/// The statements of one block, gathered before the log is known.
#[derive(Default)]
struct Block {
    log: Option<(usize, String)>,
    wheres: Vec<(usize, String)>,
    group: Option<(usize, String)>,
    count: Option<(usize, String)>,
    above: Option<(usize, String)>,
    window: Option<(usize, String)>,
    first: Option<(usize, String)>,
    then: Option<(usize, String)>,
    by: Option<(usize, String)>,
    within: Option<(usize, String)>,
    suppress: Option<(usize, String)>,
    msg: Option<(usize, String)>,
    sub: Option<(usize, String)>,
}

impl Block {
    /// Where the value of `key` goes.
    fn slot(&mut self, key: &str) -> Option<&mut Option<(usize, String)>> {
        Some(match key {
            "log" => &mut self.log,
            "group" => &mut self.group,
            "count" | "sum" => &mut self.count,
            "above" => &mut self.above,
            "window" => &mut self.window,
            "first" => &mut self.first,
            "then" => &mut self.then,
            "by" => &mut self.by,
            "within" => &mut self.within,
            "suppress" => &mut self.suppress,
            "msg" => &mut self.msg,
            "sub" => &mut self.sub,
            _ => return None,
        })
    }
}

type ColumnOf<'a> = dyn Fn(usize, &str) -> Result<usize, RuleError> + 'a;

/// `count`, `count distinct <column>` or `sum <column>` (kept as `sum <column>`).
fn aggregate(count: Option<&(usize, String)>, col: &ColumnOf<'_>) -> Result<Agg, RuleError> {
    let Some((at, text)) = count else {
        return Ok(Agg::Rows);
    };
    let words: Vec<&str> = text.split_whitespace().collect();
    match words.as_slice() {
        [] | ["rows"] => Ok(Agg::Rows),
        ["distinct", c] => Ok(Agg::Distinct(col(*at, c)?)),
        ["sum", c] => Ok(Agg::Sum(col(*at, c)?)),
        _ => Err(RuleError {
            line: *at,
            message: format!("'{text}': use 'count', 'count distinct <column>' or 'sum <column>'"),
        }),
    }
}

/// `window <duration> [sliding|fixed]`.
fn window(text: &str) -> Result<Window, String> {
    let mut words = text.split_whitespace();
    let len = words.next().unwrap_or_default();
    let micros = duration(len)?;
    if micros == 0 {
        return Err("the window must be longer than 0".into());
    }
    let fixed = match words.next() {
        None | Some("sliding") => false,
        Some("fixed") => true,
        Some(other) => {
            return Err(format!(
                "'{other}': a window is 'sliding' (the default) or 'fixed'"
            ));
        }
    };
    if let Some(extra) = words.next() {
        return Err(format!("unexpected '{extra}' after the window"));
    }
    Ok(Window {
        micros,
        fixed,
        text: len.to_string(),
    })
}

type Lists = HashMap<String, Arc<List>>;

/// Parses a condition on the rows of `log` that stands on line `line`. `remarks` gets what the user
/// should know about it.
fn condition(
    text: &str,
    log: &LogSpec,
    lists: &Lists,
    line: usize,
    remarks: &mut Vec<RuleError>,
) -> Result<expr::Expr, String> {
    let columns = log.fields;
    let mut notes = Vec::new();
    let cond = expr::parse(text, expr::Names { columns, lists }, &mut notes)
        .map_err(|m| format!("in where: {m} ({}.log)", log.path))?;
    remarks.extend(notes.into_iter().map(|m| RuleError {
        line,
        message: format!("in where: {m} ({}.log)", log.path),
    }));
    Ok(cond)
}

/// Gives the text of a list file, by its path as the rules file has it.
pub(super) type Load<'a> = dyn FnMut(&str) -> Result<String, String> + 'a;

/// `set <name> <kind> {a, b}` or `set <name> <kind> from "<file>"`: adds the list. `notes` gets what
/// the user should know about it.
fn set(
    text: &str,
    lists: &mut Lists,
    load: &mut Load<'_>,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let usage = "use 'set <name> <kind> {a, b}' or 'set <name> <kind> from \"<file>\"'";
    let word = |s: &str| {
        let s = s.trim_start();
        let end = s.find(char::is_whitespace).unwrap_or(s.len());
        let (word, rest) = s.split_at(end);
        (word.to_string(), rest.trim_start().to_string())
    };
    let (name, rest) = word(text);
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("'{name}' is not a name for a list: {usage}"));
    }
    if lists.contains_key(&name) {
        return Err(format!("the list {name} is defined twice"));
    }
    let (kind, rest) = word(&rest);
    let kind = Kind::parse(&kind).ok_or_else(|| {
        format!("'{kind}' is not a kind of list (addr, domain, zone, hash, text): {usage}")
    })?;
    let mut list = List::new(kind);
    if let Some(path) = rest
        .strip_prefix("from")
        .filter(|p| !p.starts_with(char::is_alphanumeric))
    {
        let path = path.trim();
        if path.is_empty() {
            return Err(usage.into());
        }
        // As it stands: a backslash is a part of a Windows path.
        let path = match path.strip_prefix('"') {
            Some(p) => p.strip_suffix('"').filter(|p| !p.contains('"')),
            None => Some(path),
        };
        let path = path.ok_or(usage)?;
        let file = load(path).map_err(|e| format!("{path}: {e}"))?;
        let skipped = list
            .add_file(&file)
            .map_err(|(line, m)| format!("{path}: line {line}: {m}"))?;
        if skipped > 0 {
            notes.push(format!(
                "{path}: {skipped} entries of other types are not in the list {name} ({} are)",
                list.len()
            ));
        }
    } else if rest.starts_with('{') {
        for entry in expr::values(&rest)? {
            list.add(&entry)?;
        }
    } else {
        return Err(usage.into());
    }
    let all: usize = lists.values().map(|l| l.len()).sum();
    if all + list.len() > MAX_ENTRIES {
        return Err(format!(
            "the lists have more than {MAX_ENTRIES} entries together"
        ));
    }
    lists.insert(name, Arc::new(list));
    Ok(())
}

fn build(
    name: String,
    line: usize,
    b: Block,
    lists: &Lists,
    remarks: &mut Vec<RuleError>,
) -> Result<Entry, RuleError> {
    if b.first.is_some() || b.then.is_some() || b.by.is_some() || b.within.is_some() {
        let rule = sequence(name, line, b, lists, remarks)?;
        return Ok(Entry::Sequence(Box::new(rule)));
    }
    let err = |line: usize, message: String| RuleError { line, message };
    let (log_line, log_name) = b.log.unwrap_or((line, "conn".into()));
    let log = log_spec(&log_name).ok_or_else(|| {
        err(
            log_line,
            format!("unknown log '{log_name}' (rules read: {})", log_names()),
        )
    })?;
    let col = |at: usize, name: &str| {
        column(log, name)
            .ok_or_else(|| err(at, format!("unknown column '{name}' in {}.log", log.path)))
    };
    let mut conds = Vec::new();
    for (at, text) in b.wheres {
        conds.push(condition(&text, log, lists, at, remarks).map_err(|m| err(at, m))?);
    }
    let cond = (!conds.is_empty()).then(|| expr::one_or(conds, expr::Expr::All));
    let mut group = Vec::new();
    if let Some((at, text)) = &b.group {
        for name in text.split(|c: char| c == ',' || c.is_whitespace()) {
            if !name.is_empty() {
                group.push(col(*at, name)?);
            }
        }
    }
    let agg = aggregate(b.count.as_ref(), &col)?;
    let (above_line, above_text) = b
        .above
        .ok_or_else(|| err(line, format!("rule {name} has no 'above <number>'")))?;
    let above: f64 = above_text
        .parse()
        .ok()
        .filter(|v: &f64| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| {
            err(
                above_line,
                format!("'above {above_text}': the threshold is a number of 0 or more"),
            )
        })?;
    let window = b
        .window
        .map(|(at, text)| window(&text).map_err(|m| err(at, m)))
        .transpose()?;
    let suppress = match b.suppress {
        None => SUPPRESS,
        Some((at, text)) => duration(&text).map_err(|m| err(at, m))?,
    };
    let msg = b
        .msg
        .map(|(at, t)| template(&t, &|p| count_part(p, log)).map_err(|m| err(at, m)))
        .transpose()?;
    let sub = b
        .sub
        .map(|(at, t)| template(&t, &|p| count_part(p, log)).map_err(|m| err(at, m)))
        .transpose()?;
    Ok(Entry::Count(Box::new(Rule {
        name,
        log,
        cond,
        group,
        agg,
        above,
        above_text,
        window,
        suppress,
        msg,
        sub,
    })))
}

/// `first`/`then <log> [where <condition>]`.
fn step(
    text: &str,
    lists: &Lists,
    line: usize,
    remarks: &mut Vec<RuleError>,
) -> Result<Step, String> {
    let (name, rest) = text
        .split_once(char::is_whitespace)
        .map_or((text, ""), |(name, rest)| (name, rest.trim()));
    let log = log_spec(name)
        .ok_or_else(|| format!("unknown log '{name}' (rules read: {})", log_names()))?;
    if rest.is_empty() {
        return Ok(Step { log, cond: None });
    }
    let cond = rest
        .strip_prefix("where")
        .filter(|c| c.starts_with([' ', '\t', '(']))
        .ok_or("use '<log>' or '<log> where <condition>'")?;
    let cond = Some(condition(cond, log, lists, line, remarks)?);
    Ok(Step { log, cond })
}

/// A rule with `first` and `then`.
fn sequence(
    name: String,
    line: usize,
    b: Block,
    lists: &Lists,
    remarks: &mut Vec<RuleError>,
) -> Result<Sequence, RuleError> {
    let err = |line: usize, message: String| RuleError { line, message };
    let other = [&b.log, &b.group, &b.count, &b.above, &b.window];
    let other = other.into_iter().flatten().map(|(at, _)| *at);
    if let Some(at) = other.chain(b.wheres.iter().map(|(at, _)| *at)).min() {
        let keys = "a rule with 'first' and 'then' has only by, within, suppress, msg and sub \
                    besides them (conditions stand behind the log: 'then ssh where ..')";
        return Err(err(at, keys.into()));
    }
    let need = |key: &str, slot: Option<(usize, String)>| {
        slot.ok_or_else(|| {
            let all = "first, then, by and within belong together";
            err(line, format!("rule {name} has no '{key}' ({all})"))
        })
    };
    let (at, text) = need("first", b.first)?;
    let first = step(&text, lists, at, remarks).map_err(|m| err(at, format!("in first: {m}")))?;
    let (at, text) = need("then", b.then)?;
    let then = step(&text, lists, at, remarks).map_err(|m| err(at, format!("in then: {m}")))?;
    let (at, text) = need("by", b.by)?;
    let mut by = Vec::new();
    for pair in text.split(',') {
        let (a, b) = pair.split_once('=').unwrap_or((pair, pair));
        let col = |log: &LogSpec, name: &str| {
            let name = name.trim();
            column(log, name)
                .ok_or_else(|| err(at, format!("unknown column '{name}' in {}.log", log.path)))
        };
        by.push((col(first.log, a)?, col(then.log, b)?));
    }
    let (at, within_text) = need("within", b.within)?;
    let within = duration(&within_text).map_err(|m| err(at, m))?;
    if within == 0 {
        return Err(err(at, "'within' must be longer than 0".into()));
    }
    let suppress = match b.suppress {
        None => SUPPRESS,
        Some((at, text)) => duration(&text).map_err(|m| err(at, m))?,
    };
    let text = |slot: Option<(usize, String)>| {
        let part = |p: &str| step_part(p, first.log, then.log);
        slot.map(|(at, t)| template(&t, &part).map_err(|m| err(at, m)))
            .transpose()
    };
    let (msg, sub) = (text(b.msg)?, text(b.sub)?);
    Ok(Sequence {
        name,
        first,
        then,
        by,
        within,
        within_text,
        suppress,
        msg,
        sub,
    })
}

/// The statements of a file without its `set` ones, and the lists of those: a rule may use a list
/// that stands below it.
fn take_lists(
    src: &str,
    load: &mut Load<'_>,
    notes: &mut Vec<String>,
) -> Result<(Vec<Stmt>, Lists), RuleError> {
    let mut lists = Lists::new();
    let mut stmts = Vec::new();
    let mut inside = false;
    for s in statements(src)? {
        match s.text.as_str() {
            "{" => inside = true,
            "}" => inside = false,
            text if !inside => {
                let set_text = text.strip_prefix("set");
                if let Some(text) = set_text.filter(|t| t.starts_with(char::is_whitespace)) {
                    set(text, &mut lists, load, notes).map_err(|message| RuleError {
                        line: s.line,
                        message,
                    })?;
                    continue;
                }
            }
            _ => {}
        }
        stmts.push(s);
    }
    Ok((stmts, lists))
}

/// The rules of a file, and remarks about its lines.
pub(super) fn parse(src: &str, load: &mut Load<'_>) -> Result<(Rules, Vec<RuleError>), RuleError> {
    let err = |line: usize, message: String| RuleError { line, message };
    let mut rules = Vec::new();
    let mut notes = Vec::new();
    let mut remarks = Vec::new();
    let (stmts, lists) = take_lists(src, load, &mut notes)?;
    let mut stmts = stmts.into_iter();
    while let Some(s) = stmts.next() {
        let Some(name) = s.text.strip_prefix("rule ").map(str::trim) else {
            return Err(err(
                s.line,
                format!(
                    "expected 'rule <Name> {{' or 'set <name> ..', found '{}'",
                    s.text
                ),
            ));
        };
        if !valid_name(name) {
            return Err(err(
                s.line,
                format!(
                    "'{name}' is not a notice name (letters, digits, _ and ::, like Scan::Port_Scan)"
                ),
            ));
        }
        if rules.iter().any(|r: &Entry| r.name() == name) {
            return Err(err(s.line, format!("rule {name} is defined twice")));
        }
        match stmts.next() {
            Some(o) if o.text == "{" => {}
            _ => return Err(err(s.line, format!("expected '{{' after rule {name}"))),
        }
        let mut b = Block::default();
        let mut closed = false;
        for st in stmts.by_ref() {
            if st.text == "}" {
                closed = true;
                break;
            }
            let (key, value) = st
                .text
                .split_once(char::is_whitespace)
                .map_or((st.text.as_str(), ""), |(k, v)| (k, v.trim()));
            let slot = match key {
                "where" => {
                    b.wheres.push((st.line, value.to_string()));
                    continue;
                }
                "rule" => {
                    return Err(err(st.line, format!("rule {name} is not closed with '}}'")));
                }
                "set" => {
                    return Err(err(
                        st.line,
                        format!("a list stands outside the rules: close rule {name} with '}}'"),
                    ));
                }
                other => b.slot(other).ok_or_else(|| {
                    err(
                        st.line,
                        format!(
                            "unknown key '{other}' (keys: log, where, group, count, above, \
                             window, suppress, msg, sub; or first, then, by, within)"
                        ),
                    )
                })?,
            };
            if slot.is_some() {
                let what = if matches!(key, "count" | "sum") {
                    "'count' or 'sum'"
                } else {
                    key
                };
                return Err(err(
                    st.line,
                    format!("{what} is given twice in rule {name}"),
                ));
            }
            if value.is_empty() && key != "count" {
                return Err(err(st.line, format!("'{key}' needs a value")));
            }
            // `sum <column>` is kept as the count text `sum <column>`.
            let value = if key == "sum" {
                format!("sum {value}")
            } else {
                value.to_string()
            };
            *slot = Some((st.line, value));
        }
        if !closed {
            return Err(err(s.line, format!("rule {name} is not closed with '}}'")));
        }
        rules.push(build(name.to_string(), s.line, b, &lists, &mut remarks)?);
    }
    Ok((Rules::new(rules, notes), remarks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration("60s"), Ok(60_000_000));
        assert_eq!(duration("1.5m"), Ok(90_000_000));
        assert_eq!(duration("1h"), Ok(3_600_000_000));
        assert_eq!(duration("250ms"), Ok(250_000));
        assert_eq!(duration("10"), Ok(10_000_000));
        assert!(duration("10 parsecs").is_err());
        assert!(duration("s").is_err());
    }

    #[test]
    fn lists() {
        let text = "rule A { log dns; where query in $names; above 0 }
                    set names zone {a.test, \"b.test\"}   # inline
                    set hosts addr from \"hosts.txt\"
                    rule B { where id.orig_h in $hosts; above 0 }";
        let mut load = |path: &str| {
            assert_eq!(path, "hosts.txt");
            Ok(
                "#fields\tindicator\tindicator_type\n1.2.3.4\tIntel::ADDR\nx.y\tIntel::DOMAIN\n"
                    .into(),
            )
        };
        let r = super::parse(text, &mut load).unwrap().0;
        assert_eq!(r.len(), 2);
        let note = "hosts.txt: 1 entries of other types are not in the list hosts (1 are)";
        assert_eq!(r.notes(), [note]);
        for (text, line, want) in [
            (
                "rule A { first dns; then conn; by id.orig_h }",
                1,
                "no 'within'",
            ),
            ("rule A {\nfirst dns\nabove 1 }", 3, "besides them"),
            (
                "rule A { first dns; then conn; by uid; within 0 }",
                1,
                "longer than 0",
            ),
            (
                "rule A { first dns if x; then conn; by uid; within 1s }",
                1,
                "in first: use",
            ),
            (
                "rule A { first dns; then conn where y; by uid; within 1s }",
                1,
                "in then: in where",
            ),
            (
                "rule A { first dns; then conn; by query = uid, x; within 1s }",
                1,
                "'x' in dns.log",
            ),
            (
                "rule A { first dns; then conn; by uid; within 1s; msg {n} }",
                1,
                "placeholder",
            ),
            (
                "rule A { first dns; then conn; by uid; within 1s; msg {first.service} }",
                1,
                "placeholder",
            ),
            ("set a addr {1.2.3.4}\nset a addr {::1}", 2, "defined twice"),
            ("set a addr {1.2.3.4, x}", 1, "no address"),
            ("set a addr {1.2.3.4", 1, "expected '}'"),
            ("set a addr", 1, "use 'set"),
            ("set a names {x}", 1, "kind of list"),
            ("set a-b addr {::1}", 1, "name for a list"),
            ("\nset a addr from \"f\"", 2, "f: no files here"),
            (
                "rule A { where uid in $b; above 0 }\nset a text {x}",
                1,
                "no list $b",
            ),
            (
                "rule A {\n set a text {x}\n above 0 }",
                2,
                "outside the rules",
            ),
            // A path stands as it is.
            (
                r#"set a addr from "C:\temp\new.txt""#,
                1,
                r"C:\temp\new.txt: no files",
            ),
            ("set\ta\taddr {x}", 1, "no address"),
            ("set a addr from \"a\" b", 1, "use 'set"),
        ] {
            let e = parse(text).unwrap_err();
            assert!(e.line == line && e.message.contains(want), "{text}: {e}");
        }
    }

    fn parse(text: &str) -> Result<Rules, RuleError> {
        super::parse(text, &mut |_| Err("no files here".into())).map(|(rules, _)| rules)
    }

    #[test]
    fn statements_and_errors() {
        let ok = "# comment\nrule A::B {   # trailing\n  where conn_state in {\"REJ\", \"S0\"}; above 5\n  msg \"a # b; c {n}\"\n}\nrule C { log dns; above 1 }\n";
        let r = parse(ok).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r.logs(), ["conn", "dns"]);
        let bad = |src: &str| parse(src).unwrap_err();
        assert_eq!(bad("rule A {\n above x\n}").line, 2);
        assert!(bad("rule A {\n}").message.contains("no 'above"));
        assert!(bad("rule A { above 1").message.contains("not closed"));
        assert!(bad("rule A { above 1; above 2 }").message.contains("twice"));
        assert!(
            bad("rule A { above 1 }\nrule A { above 1 }")
                .message
                .contains("defined twice")
        );
        assert!(
            bad("rule A { log nope; above 1 }")
                .message
                .contains("unknown log")
        );
        assert!(
            bad("rule A { group nope; above 1 }")
                .message
                .contains("unknown column")
        );
        assert!(
            bad("rule A { count distinct; above 1 }")
                .message
                .contains("count")
        );
        assert!(
            bad("rule A { count; sum orig_bytes; above 1 }")
                .message
                .contains("twice")
        );
        assert!(
            bad("rule A { sum; above 1 }")
                .message
                .contains("needs a value")
        );
        assert!(
            bad("rule A { above 1; window 0s }")
                .message
                .contains("longer than 0")
        );
        assert!(
            bad("rule A { above 1; window 1s tumbling }")
                .message
                .contains("fixed")
        );
        assert!(
            bad("rule A { above 1; msg {nope} }")
                .message
                .contains("placeholder")
        );
        assert!(
            bad("rule A { above 1; where nope == 1 }")
                .message
                .contains("unknown column")
        );
        assert!(
            bad("rule A { above 1; colour red }")
                .message
                .contains("unknown key")
        );
        assert!(bad("rule 1x { above 1 }").message.contains("notice name"));
        assert!(bad("above 1").message.contains("expected 'rule"));
        assert_eq!(bad("rule A {\n msg \"x\n}").line, 2);
    }
}
