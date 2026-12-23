//! The condition of a rule (`where`): a small expression language over the columns of one log
//! row, with the look of oxishark's display filters (`conn_state in {"REJ", "S0"} and
//! id.resp_p < 1024`).
//!
//! Cells are Zeek's text (`-` unset, `(empty)` empty, sets joined by `,`), so values are compared
//! as text, as numbers when both sides read as numbers, and as address ranges when the value is a
//! CIDR block.
use super::list::List;
use oxishark_filter::regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// A parsed condition.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Expr {
    /// Both hold.
    And(Box<Expr>, Box<Expr>),
    /// Either holds.
    Or(Box<Expr>, Box<Expr>),
    /// The inner condition does not hold.
    Not(Box<Expr>),
    /// The operand compared with a value.
    Cmp(Operand, Op, Value),
    /// The operand equals one of the values.
    In(Operand, Vec<Value>),
    /// The operand is in a named list.
    Listed(Operand, Arc<List>),
    /// The operand has a match of a regular expression.
    Matches(Operand, Box<Regex>),
    /// The column is set: neither `-` nor `(empty)`.
    Set(usize),
}

/// What a comparison reads: a column, by its index in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operand {
    /// The cell.
    Cell(usize),
    /// `any(column)`: some element of a list.
    Any(usize),
    /// `len(column)`: the number of characters of a text or of elements of a list; 0 when unset.
    Len(usize, bool),
}

impl Operand {
    fn column(self) -> usize {
        match self {
            Operand::Cell(i) | Operand::Any(i) | Operand::Len(i, _) => i,
        }
    }

    /// Whether `test` holds for the value, or for one of the values.
    fn holds(self, row: &[Cow<'_, str>], test: impl Fn(&str) -> bool) -> bool {
        let cell = row.get(self.column()).map_or("-", Cow::as_ref);
        match self {
            Operand::Cell(_) => test(cell),
            Operand::Any(_) => is_set(cell) && cell.split(',').any(|e| e != "-" && test(e)),
            Operand::Len(_, list) => {
                let len = match (is_set(cell), list) {
                    (false, _) => 0,
                    (true, true) => cell.split(',').count(),
                    (true, false) => cell.chars().count(),
                };
                test(&len.to_string())
            }
        }
    }
}

pub(super) fn is_set(cell: &str) -> bool {
    !matches!(cell, "-" | "(empty)")
}

/// A comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    StartsWith,
    EndsWith,
}

/// A literal on the right of a comparison.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Value {
    text: String,
    number: Option<f64>,
    net: Option<(IpAddr, u32)>,
    addr: Option<IpAddr>,
}

impl Value {
    fn new(text: String) -> Self {
        let number = text.parse::<f64>().ok().filter(|n| n.is_finite());
        let net = text.split_once('/').and_then(|(a, l)| {
            let addr = a.parse::<IpAddr>().ok()?;
            let len = l.parse::<u32>().ok()?;
            (len <= width(addr)).then_some((addr, len))
        });
        let addr = text.parse().ok();
        Value {
            text,
            number,
            net,
            addr,
        }
    }

    /// A number, an address or a network: it cannot be the name of a list.
    fn is_plain(&self) -> bool {
        self.number.is_some() || self.net.is_some() || self.addr.is_some()
    }

    fn equals(&self, cell: &str) -> bool {
        if let Some((net, len)) = self.net {
            return cell.parse::<IpAddr>().is_ok_and(|a| in_net(a, net, len));
        }
        if let (Some(n), Ok(c)) = (self.number, cell.parse::<f64>()) {
            // Both are read from decimal text: `22` equals `22.0`, as written.
            #[allow(clippy::float_cmp)]
            return n == c;
        }
        // Addresses compare by value (`::1` equals `0:0::1`).
        self.text == cell
            || self
                .addr
                .is_some_and(|a| cell.parse::<IpAddr>().is_ok_and(|b| a == b))
    }
}

fn width(a: IpAddr) -> u32 {
    match a {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn bits(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(v) => u128::from(u32::from(v)),
        IpAddr::V6(v) => u128::from(v),
    }
}

fn in_net(a: IpAddr, net: IpAddr, len: u32) -> bool {
    let w = width(net);
    if width(a) != w {
        return false;
    }
    let shift = w - len;
    shift >= w || (bits(a) >> shift) == (bits(net) >> shift)
}

impl Expr {
    /// Gives `take` every column that the condition reads.
    pub(crate) fn columns(&self, take: &mut impl FnMut(usize)) {
        match self {
            Expr::And(a, b) | Expr::Or(a, b) => {
                a.columns(take);
                b.columns(take);
            }
            Expr::Not(a) => a.columns(take),
            Expr::Set(i) => take(*i),
            Expr::In(o, _) | Expr::Cmp(o, _, _) | Expr::Listed(o, _) | Expr::Matches(o, _) => {
                take(o.column());
            }
        }
    }

    /// Gives `take` the texts that the cell of `column` is compared with for equality, except under
    /// a `not`.
    pub(crate) fn wanted(&self, column: usize, take: &mut impl FnMut(&str)) {
        match self {
            Expr::And(a, b) | Expr::Or(a, b) => {
                a.wanted(column, take);
                b.wanted(column, take);
            }
            Expr::In(Operand::Cell(i), values) if *i == column => {
                for v in values {
                    take(&v.text);
                }
            }
            Expr::Cmp(Operand::Cell(i), Op::Eq, v) if *i == column => take(&v.text),
            _ => {}
        }
    }

    /// Whether the condition holds for a row (cells in the order of the log's columns).
    pub(crate) fn matches(&self, row: &[Cow<'_, str>]) -> bool {
        match self {
            Expr::And(a, b) => a.matches(row) && b.matches(row),
            Expr::Or(a, b) => a.matches(row) || b.matches(row),
            Expr::Not(a) => !a.matches(row),
            Expr::Set(i) => row.get(*i).is_some_and(|c| is_set(c)),
            Expr::In(o, values) => o.holds(row, |c| values.iter().any(|v| v.equals(c))),
            Expr::Cmp(o, op, v) => o.holds(row, |c| compare(c, *op, v)),
            Expr::Listed(o, list) => o.holds(row, |c| is_set(c) && list.has(c)),
            Expr::Matches(o, regex) => o.holds(row, |c| is_set(c) && regex.is_match(c.as_bytes())),
        }
    }
}

fn compare(cell: &str, op: Op, v: &Value) -> bool {
    let numbers = || Some((cell.parse::<f64>().ok()?, v.number?));
    match op {
        Op::Eq => v.equals(cell),
        Op::Ne => !v.equals(cell),
        Op::Lt => numbers().is_some_and(|(a, b)| a < b),
        Op::Le => numbers().is_some_and(|(a, b)| a <= b),
        Op::Gt => numbers().is_some_and(|(a, b)| a > b),
        Op::Ge => numbers().is_some_and(|(a, b)| a >= b),
        Op::Contains => cell.contains(v.text.as_str()),
        Op::StartsWith => cell.starts_with(v.text.as_str()),
        Op::EndsWith => cell.ends_with(v.text.as_str()),
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    /// A string as it stands between the quotes, but for `\"`: for a pattern.
    Pattern(String),
    /// `$name`.
    List(String),
    Sym(&'static str),
}

/// The string that `src` begins with, its backslashes kept (they belong to the pattern) except
/// before a quote, and its length in `src`.
fn pattern(src: &str) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut chars = src.char_indices().skip(1);
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, i + 1)),
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, e)) => out.extend(['\\', e]),
                None => break,
            },
            _ => out.push(c),
        }
    }
    Err("unterminated string".into())
}

fn tokens(src: &str) -> Result<Vec<Tok>, String> {
    const SYMS: [&str; 14] = [
        "==", "!=", "<=", ">=", "&&", "||", "<", ">", "!", "(", ")", "{", "}", ",",
    ];
    let mut out = Vec::new();
    let mut rest = src;
    'outer: while let Some(c) = rest.chars().next() {
        if c.is_whitespace() {
            rest = &rest[c.len_utf8()..];
            continue;
        }
        if c == '"' && out.last() == Some(&Tok::Word("matches".into())) {
            let (pattern, len) = pattern(rest)?;
            out.push(Tok::Pattern(pattern));
            rest = &rest[len..];
            continue;
        }
        if let Some(name) = rest.strip_prefix('$') {
            let end = name
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(name.len());
            out.push(Tok::List(name[..end].to_string()));
            rest = &name[end..];
            continue;
        }
        if c == '"' {
            let mut s = String::new();
            let mut chars = rest.char_indices().skip(1);
            while let Some((i, ch)) = chars.next() {
                match ch {
                    '"' => {
                        out.push(Tok::Str(s));
                        rest = &rest[i + 1..];
                        continue 'outer;
                    }
                    '\\' => match chars.next() {
                        Some((_, 't')) => s.push('\t'),
                        Some((_, e)) => s.push(e),
                        None => break,
                    },
                    _ => s.push(ch),
                }
            }
            return Err("unterminated string".into());
        }
        for sym in SYMS {
            if let Some(r) = rest.strip_prefix(sym) {
                out.push(Tok::Sym(sym));
                rest = r;
                continue 'outer;
            }
        }
        let end = rest
            .find(|ch: char| !(ch.is_alphanumeric() || "._:/-+".contains(ch)))
            .unwrap_or(rest.len());
        if end == 0 {
            return Err(format!("unexpected character '{c}'"));
        }
        out.push(Tok::Word(rest[..end].to_string()));
        rest = &rest[end..];
    }
    Ok(out)
}

/// What a condition can name: the columns of its log (name, Zeek type) and the lists of the file.
#[derive(Clone, Copy)]
pub(super) struct Names<'a> {
    pub(super) columns: &'a [(&'static str, &'static str)],
    pub(super) lists: &'a HashMap<String, Arc<List>>,
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    names: Names<'a>,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn keyword(&mut self, words: &[&str], syms: &[&str]) -> bool {
        let hit = match self.peek() {
            Some(Tok::Word(w)) => words.contains(&w.as_str()),
            Some(Tok::Sym(s)) => syms.contains(s),
            _ => false,
        };
        if hit {
            self.pos += 1;
        }
        hit
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut e = self.and()?;
        while self.keyword(&["or"], &["||"]) {
            e = Expr::Or(Box::new(e), Box::new(self.and()?));
        }
        Ok(e)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut e = self.not()?;
        while self.keyword(&["and"], &["&&"]) {
            e = Expr::And(Box::new(e), Box::new(self.not()?));
        }
        Ok(e)
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.keyword(&["not"], &["!"]) {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn value(&mut self) -> Result<Value, String> {
        match self.next() {
            Some(Tok::Word(w) | Tok::Str(w)) => Ok(Value::new(w)),
            Some(Tok::Sym(s)) => Err(format!("expected a value, found '{s}'")),
            Some(t) => Err(t.unexpected()),
            None => Err("expected a value at the end".into()),
        }
    }

    fn column(&self, name: &str) -> Result<usize, String> {
        self.names
            .columns
            .iter()
            .position(|(n, _)| *n == name)
            .ok_or_else(|| format!("unknown column '{name}'"))
    }

    /// Whether the cells of a column are lists.
    fn is_list(&self, at: usize) -> bool {
        let ty = self.names.columns.get(at).map_or("", |(_, ty)| *ty);
        ty.starts_with("set[") || ty.starts_with("vector[")
    }

    /// `any(column)` or `len(column)`, with `(` next.
    fn function(&mut self, name: &str) -> Result<Operand, String> {
        self.pos += 1;
        let Some(Tok::Word(column)) = self.next() else {
            return Err(format!("{name}() needs a column"));
        };
        let at = self.column(&column)?;
        if self.next() != Some(Tok::Sym(")")) {
            return Err(format!("expected ')' after {name}({column}"));
        }
        let list = self.is_list(at);
        match name {
            "any" if list => Ok(Operand::Any(at)),
            "any" => Err(format!(
                "any({column}): the column is no list, use {column}"
            )),
            "len" => Ok(Operand::Len(at, list)),
            _ => Err(format!("unknown function '{name}' (there are any and len)")),
        }
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Sym("(")) => {
                let e = self.or()?;
                match self.next() {
                    Some(Tok::Sym(")")) => Ok(e),
                    _ => Err("expected ')'".into()),
                }
            }
            Some(Tok::Word(name)) => {
                let function = self.peek() == Some(&Tok::Sym("("));
                let operand = if function {
                    self.function(&name)?
                } else {
                    Operand::Cell(self.column(&name)?)
                };
                let op = match self.peek() {
                    Some(Tok::Sym("==")) => Op::Eq,
                    Some(Tok::Sym("!=")) => Op::Ne,
                    Some(Tok::Sym("<")) => Op::Lt,
                    Some(Tok::Sym("<=")) => Op::Le,
                    Some(Tok::Sym(">")) => Op::Gt,
                    Some(Tok::Sym(">=")) => Op::Ge,
                    Some(Tok::Word(w)) if w == "contains" => Op::Contains,
                    Some(Tok::Word(w)) if w == "startswith" => Op::StartsWith,
                    Some(Tok::Word(w)) if w == "endswith" => Op::EndsWith,
                    Some(Tok::Word(w)) if w == "in" => {
                        self.pos += 1;
                        return self.set(operand);
                    }
                    Some(Tok::Word(w)) if w == "matches" => {
                        self.pos += 1;
                        return match self.next() {
                            Some(Tok::Pattern(p)) => match Regex::new(&p) {
                                Ok(regex) => Ok(Expr::Matches(operand, Box::new(regex))),
                                Err(e) => Err(format!("in the pattern \"{p}\": {}", e.0)),
                            },
                            _ => Err("matches needs a pattern in quotes".into()),
                        };
                    }
                    _ if function => {
                        return Err(format!("{name}(..) needs a comparison"));
                    }
                    _ => return Ok(Expr::Set(operand.column())),
                };
                self.pos += 1;
                Ok(Expr::Cmp(operand, op, self.value()?))
            }
            Some(Tok::Str(s)) => Err(format!("expected a column name, found \"{s}\"")),
            Some(Tok::Sym(s)) => Err(format!("expected a column name, found '{s}'")),
            Some(t) => Err(t.unexpected()),
            None => Err("the condition ends too early".into()),
        }
    }

    fn set(&mut self, operand: Operand) -> Result<Expr, String> {
        match self.peek() {
            Some(Tok::Sym("{")) => self.pos += 1,
            Some(Tok::List(name)) => {
                let list = self.names.lists.get(name).cloned();
                let list = list.ok_or_else(|| format!("there is no list ${name}"))?;
                let column = |i: usize| self.names.columns.get(i).map_or("", |(n, _)| *n);
                let wrong = match operand {
                    Operand::Cell(at) if self.is_list(at) => Some(column(at)),
                    _ => None,
                };
                if let Some(c) = wrong {
                    return Err(format!("{c} is a list itself: write any({c}) in ${name}"));
                }
                self.pos += 1;
                return Ok(Expr::Listed(operand, list));
            }
            // `id.orig_h in 10.0.0.0/8`: one value, typically a network. A bare word would be a
            // list that does not exist, so it has to say that it is a text.
            Some(Tok::Word(w)) if !Value::new(w.clone()).is_plain() => {
                return Err(if w.contains('/') {
                    format!("'{w}' is no network")
                } else {
                    format!("'{w}' is a text, not a list (write ${w} or == \"{w}\")")
                });
            }
            _ => return Ok(Expr::Cmp(operand, Op::Eq, self.value()?)),
        }
        let mut values = Vec::new();
        loop {
            values.push(self.value()?);
            match self.next() {
                Some(Tok::Sym(",")) => {}
                Some(Tok::Sym("}")) => return Ok(Expr::In(operand, values)),
                _ => return Err("expected ',' or '}' in a set".into()),
            }
        }
    }
}

impl Tok {
    fn unexpected(&self) -> String {
        match self {
            Tok::Word(w) | Tok::Str(w) => format!("unexpected '{w}'"),
            Tok::Pattern(p) => format!("unexpected \"{p}\""),
            Tok::List(name) => format!("unexpected '${name}' (a list stands after 'in')"),
            Tok::Sym(s) => format!("unexpected '{s}'"),
        }
    }
}

/// Parses a condition.
pub(super) fn parse(src: &str, names: Names<'_>) -> Result<Expr, String> {
    let mut p = Parser {
        toks: tokens(src)?,
        pos: 0,
        names,
    };
    let e = p.or()?;
    p.next().map_or(Ok(e), |t| Err(t.unexpected()))
}

/// The values of `{a, "b", ...}`.
pub(super) fn values(src: &str) -> Result<Vec<String>, String> {
    let mut toks = tokens(src)?.into_iter();
    if toks.next() != Some(Tok::Sym("{")) {
        return Err("expected '{'".into());
    }
    let mut out = Vec::new();
    loop {
        match toks.next() {
            Some(Tok::Word(w) | Tok::Str(w)) => out.push(w),
            Some(t) => return Err(t.unexpected()),
            None => return Err("expected '}'".into()),
        }
        match toks.next() {
            Some(Tok::Sym(",")) => {}
            Some(Tok::Sym("}")) => break,
            Some(t) => return Err(t.unexpected()),
            None => return Err("expected '}'".into()),
        }
    }
    toks.next().map_or(Ok(out), |t| Err(t.unexpected()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const COLS: &[(&str, &str)] = &[
        ("id.orig_h", "addr"),
        ("id.resp_p", "port"),
        ("conn_state", "string"),
        ("service", "string"),
        ("duration", "interval"),
    ];

    fn parse(src: &str, columns: &[(&'static str, &'static str)]) -> Result<Expr, String> {
        let mut list = List::new(crate::rules::list::Kind::Addr);
        list.add("10.0.0.0/8").unwrap();
        let lists = HashMap::from([("inside".to_string(), Arc::new(list))]);
        super::parse(
            src,
            Names {
                columns,
                lists: &lists,
            },
        )
    }

    fn row<'a>(cells: &[&'a str]) -> Vec<Cow<'a, str>> {
        cells.iter().map(|s| Cow::Borrowed(*s)).collect()
    }

    fn check(src: &str, cells: &[&str]) -> bool {
        parse(src, COLS).unwrap().matches(&row(cells))
    }

    #[test]
    fn comparisons() {
        let r = ["10.1.2.3", "22", "REJ", "-", "0.5"];
        assert!(check(r#"conn_state == "REJ""#, &r));
        assert!(check("conn_state == REJ and id.resp_p == 22", &r));
        assert!(check(r#"conn_state in {"S0", "REJ"}"#, &r));
        assert!(!check(r#"conn_state in {"S0", "SF"}"#, &r));
        assert!(check("id.resp_p < 1024 && duration >= 0.5", &r));
        assert!(!check("id.resp_p > 1024 || duration > 1", &r));
        assert!(check("id.orig_h in 10.0.0.0/8", &r));
        assert!(check("id.orig_h == 10.1.0.0/16", &r));
        assert!(!check("id.orig_h == 192.168.0.0/16", &r));
        assert!(check("not service", &r));
        assert!(check("!(service) and conn_state != SF", &r));
        assert!(check(r#"conn_state startswith "RE""#, &r));
        assert!(check(r#"id.orig_h endswith ".3""#, &r));
        assert!(check("id.resp_p == 22.0", &r));
        // An unset cell is never a number.
        assert!(!check("duration < 1", &["10.1.2.3", "22", "REJ", "-", "-"]));
        assert!(check("duration != 1", &["10.1.2.3", "22", "REJ", "-", "-"]));
    }

    #[test]
    fn lists_patterns_and_functions() {
        let cols: &[(&str, &str)] = &[
            ("query", "string"),
            ("answers", "vector[string]"),
            ("id.orig_h", "addr"),
        ];
        let holds = |src: &str, cells: &[&str]| parse(src, cols).unwrap().matches(&row(cells));
        let r = ["www.a.test", "a.test,192.0.2.1,10.0.0.7", "10.0.0.1"];
        for (src, want) in [
            ("id.orig_h in $inside", true),
            ("not id.orig_h in $inside", false),
            ("any(answers) in $inside", true),
            ("any(answers) == 192.0.2.1", true),
            ("any(answers) in {192.0.2.0/30, x}", true),
            ("any(answers) endswith .8", false),
            ("any(answers) matches \"^10[.]\"", true),
            ("answers matches \"^10[.]\"", false),
            (r#"query matches "^WWW\.\w+\.test$""#, true),
            (r#"query matches "(?-i)^WWW""#, false),
            (r#"query matches "a\"b""#, false),
            ("len(query) == 10 and len(answers) == 3", true),
            ("len(query) > 10 or len(answers) in {1, 2}", false),
        ] {
            assert_eq!(holds(src, &r), want, "{src}");
        }
        // Nothing holds for an unset cell, but its length is 0.
        for unset in ["-", "(empty)"] {
            let r = [unset; 3];
            assert!(holds("len(query) == 0 and len(answers) < 1", &r));
            for src in [
                "id.orig_h in $inside",
                "any(answers) != x",
                "query matches \".*\"",
                "query matches \"\"",
            ] {
                assert!(!holds(src, &r), "{src}");
            }
        }
        for (src, text) in [
            ("query in $inside_", "no list $inside_"),
            ("answers in $inside", "write any(answers)"),
            ("query == $inside", "after 'in'"),
            ("$inside", "after 'in'"),
            ("query matches x", "in quotes"),
            ("query matches \"(\"", "in the pattern"),
            ("query matches \"x", "unterminated"),
            ("any(query) == x", "no list"),
            ("any(answers)", "needs a comparison"),
            ("sum(answers) > 1", "unknown function"),
            ("len(nope) > 1", "unknown column"),
            ("len(query > 1", "expected ')'"),
            ("len() > 1", "needs a column"),
        ] {
            let e = parse(src, cols).unwrap_err();
            assert!(e.contains(text), "{src}: {e}");
        }
    }

    #[test]
    fn errors() {
        assert!(
            parse("nope == 1", COLS)
                .unwrap_err()
                .contains("unknown column")
        );
        assert!(parse("conn_state ==", COLS).is_err());
        assert!(parse("conn_state in {1, 2", COLS).is_err());
        assert!(parse("(conn_state", COLS).is_err());
        // A list that does not exist, not the text "bad_hosts" (#778).
        let list = parse("id.orig_h in bad_hosts", COLS).unwrap_err();
        assert!(list.contains("bad_hosts"), "{list}");
        assert!(
            parse("id.orig_h in 10.0.0.0/33", COLS)
                .unwrap_err()
                .contains("network")
        );
        for one in ["::1", "22", "10.0.0.0/8", "\"bad_hosts\"", "{bad_hosts}"] {
            assert!(parse(&format!("id.orig_h in {one}"), COLS).is_ok(), "{one}");
        }
        assert!(parse(r#"conn_state == "x"#, COLS).is_err());
        assert!(parse("conn_state == S0 S1", COLS).is_err());
    }
}
