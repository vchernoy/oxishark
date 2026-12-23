//! The condition of a rule (`where`): a small expression language over the columns of one log
//! row, with the look of oxishark's display filters (`conn_state in {"REJ", "S0"} and
//! id.resp_p < 1024`).
//!
//! Cells are Zeek's text (`-` unset, `(empty)` empty, sets joined by `,`), so values are compared
//! as text, as numbers when both sides read as numbers, and as address ranges when the value is a
//! CIDR block.
use std::borrow::Cow;
use std::net::IpAddr;

/// A parsed condition.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Expr {
    /// Both hold.
    And(Box<Expr>, Box<Expr>),
    /// Either holds.
    Or(Box<Expr>, Box<Expr>),
    /// The inner condition does not hold.
    Not(Box<Expr>),
    /// The column (its index in the log) compared with a value.
    Cmp(usize, Op, Value),
    /// The column equals one of the values.
    In(usize, Vec<Value>),
    /// The column is set: neither `-` nor `(empty)`.
    Set(usize),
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
            Expr::Set(i) | Expr::In(i, _) | Expr::Cmp(i, _, _) => take(*i),
        }
    }

    /// Whether the condition holds for a row (cells in the order of the log's columns).
    pub(crate) fn matches(&self, row: &[Cow<'_, str>]) -> bool {
        let cell = |i: usize| row.get(i).map_or("-", Cow::as_ref);
        match self {
            Expr::And(a, b) => a.matches(row) && b.matches(row),
            Expr::Or(a, b) => a.matches(row) || b.matches(row),
            Expr::Not(a) => !a.matches(row),
            Expr::Set(i) => !matches!(cell(*i), "-" | "(empty)"),
            Expr::In(i, values) => values.iter().any(|v| v.equals(cell(*i))),
            Expr::Cmp(i, op, v) => compare(cell(*i), *op, v),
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
    Sym(&'static str),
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

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    columns: &'a [(&'static str, &'static str)],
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
            None => Err("expected a value at the end".into()),
        }
    }

    fn column(&self, name: &str) -> Result<usize, String> {
        self.columns
            .iter()
            .position(|(n, _)| *n == name)
            .ok_or_else(|| format!("unknown column '{name}'"))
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
                let col = self.column(&name)?;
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
                        return self.set(col);
                    }
                    _ => return Ok(Expr::Set(col)),
                };
                self.pos += 1;
                Ok(Expr::Cmp(col, op, self.value()?))
            }
            Some(Tok::Str(s)) => Err(format!("expected a column name, found \"{s}\"")),
            Some(Tok::Sym(s)) => Err(format!("expected a column name, found '{s}'")),
            None => Err("the condition ends too early".into()),
        }
    }

    fn set(&mut self, col: usize) -> Result<Expr, String> {
        match self.peek() {
            Some(Tok::Sym("{")) => self.pos += 1,
            // `id.orig_h in 10.0.0.0/8`: one value, typically a network. A bare word would be a
            // list that does not exist, so it has to say that it is a text.
            Some(Tok::Word(w)) if !Value::new(w.clone()).is_plain() => {
                return Err(if w.contains('/') {
                    format!("'{w}' is no network")
                } else {
                    format!("no list '{w}' (for the text itself: == \"{w}\")")
                });
            }
            _ => return Ok(Expr::Cmp(col, Op::Eq, self.value()?)),
        }
        let mut values = Vec::new();
        loop {
            values.push(self.value()?);
            match self.next() {
                Some(Tok::Sym(",")) => {}
                Some(Tok::Sym("}")) => return Ok(Expr::In(col, values)),
                _ => return Err("expected ',' or '}' in a set".into()),
            }
        }
    }
}

/// Parses a condition over the given columns (name, Zeek type).
pub(crate) fn parse(src: &str, columns: &[(&'static str, &'static str)]) -> Result<Expr, String> {
    let mut p = Parser {
        toks: tokens(src)?,
        pos: 0,
        columns,
    };
    let e = p.or()?;
    match p.next() {
        None => Ok(e),
        Some(Tok::Word(w) | Tok::Str(w)) => Err(format!("unexpected '{w}'")),
        Some(Tok::Sym(s)) => Err(format!("unexpected '{s}'")),
    }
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
