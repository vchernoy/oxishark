//! The condition of a rule (`where`): a small expression language over the columns of one log
//! row, with the look of oxishark's display filters (`conn_state in {"REJ", "S0"} and
//! id.resp_p < 1024`).
//!
//! Cells are Zeek's text (`-` unset, `(empty)` empty, sets joined by `,`), so values are compared
//! as text, as numbers when both sides read as numbers, and as address ranges when the value is a
//! CIDR block. Two columns can be compared too, and numbers and times calculated with
//! ([`super::calc`]): a bare word that is a column's name is the column.
use super::calc::{self, Arith, Calc, Num, Sum, Unit};
use super::list::List;
use super::parse::duration;
use oxishark_filter::regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// A parsed condition.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Expr {
    /// All hold. A long chain is one list, not nested, so that it needs no deep stack.
    All(Vec<Expr>),
    /// One holds.
    AnyOf(Vec<Expr>),
    /// The inner condition does not hold.
    Not(Box<Expr>),
    /// The operand compared with a value.
    Cmp(Operand, Op, Value),
    /// The operand compared with another column, as texts or addresses; both have to be set.
    Columns(Operand, Op, usize, Same),
    /// Two calculations compared.
    Calc(Box<Calc>),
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
        match self {
            Operand::Cell(i) => test(cell(row, i)),
            Operand::Any(i) => {
                let cell = cell(row, i);
                is_set(cell) && cell.split(',').any(|e| e != "-" && test(e))
            }
            Operand::Len(i, list) => test(&calc::len(cell(row, i), list).to_string()),
        }
    }
}

fn cell<'a>(row: &'a [Cow<'_, str>], column: usize) -> &'a str {
    row.get(column).map_or("-", Cow::as_ref)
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

impl Op {
    /// As it is written.
    fn sign(self) -> &'static str {
        match self {
            Op::Eq => "==",
            Op::Ne => "!=",
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Gt => ">",
            Op::Ge => ">=",
            Op::Contains => "contains",
            Op::StartsWith => "startswith",
            Op::EndsWith => "endswith",
        }
    }

    /// Whether it looks for a part of a text.
    fn searches(self) -> bool {
        matches!(self, Op::Contains | Op::StartsWith | Op::EndsWith)
    }

    /// `b op a` for `a op b`.
    fn flipped(self) -> Op {
        match self {
            Op::Lt => Op::Gt,
            Op::Le => Op::Ge,
            Op::Gt => Op::Lt,
            Op::Ge => Op::Le,
            op => op,
        }
    }

    /// Whether `a op b` holds for numbers.
    pub(super) fn orders(self, a: f64, b: f64) -> bool {
        #[allow(clippy::float_cmp)]
        match self {
            Op::Eq => a == b,
            Op::Ne => a != b,
            Op::Lt => a < b,
            Op::Le => a <= b,
            Op::Gt => a > b,
            Op::Ge => a >= b,
            Op::Contains | Op::StartsWith | Op::EndsWith => false,
        }
    }
}

/// How two cells are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Same {
    /// The same text.
    Text,
    /// The same text or the same address (`::1` and `0:0::1`).
    Address,
}

impl Same {
    fn holds(self, op: Op, a: &str, b: &str) -> bool {
        let same = || {
            let address = |s: &str| s.parse::<IpAddr>().ok();
            a == b || self == Same::Address && address(a).is_some_and(|a| address(b) == Some(a))
        };
        match op {
            Op::Eq => same(),
            Op::Ne => !same(),
            Op::Contains => a.contains(b),
            Op::StartsWith => a.starts_with(b),
            Op::EndsWith => a.ends_with(b),
            Op::Lt | Op::Le | Op::Gt | Op::Ge => false,
        }
    }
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

    /// The value of a calculation without columns.
    fn of(number: f64) -> Self {
        Value {
            text: number.to_string(),
            number: Some(number),
            net: None,
            addr: None,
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
        if let Some(n) = self.number {
            if let Some(c) = calc::number(cell) {
                // Both are read from decimal text: `22` equals `22.0`, as written.
                #[allow(clippy::float_cmp)]
                return n == c;
            }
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
            Expr::All(e) | Expr::AnyOf(e) => e.iter().for_each(|e| e.columns(take)),
            Expr::Columns(o, _, i, _) => {
                take(o.column());
                take(*i);
            }
            Expr::Calc(calc) => calc.columns(take),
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
            Expr::All(e) | Expr::AnyOf(e) => e.iter().for_each(|e| e.wanted(column, take)),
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
            // The last one is the result, which the compiler makes a jump and not a call.
            Expr::All(e) => match e.split_last() {
                Some((last, e)) => e.iter().all(|e| e.matches(row)) && last.matches(row),
                None => true,
            },
            Expr::AnyOf(e) => match e.split_last() {
                Some((last, e)) => e.iter().any(|e| e.matches(row)) || last.matches(row),
                None => false,
            },
            Expr::Not(a) => !a.matches(row),
            Expr::Set(i) => is_set(cell(row, *i)),
            Expr::In(o, values) => o.holds(row, |c| values.iter().any(|v| v.equals(c))),
            Expr::Cmp(o, op, v) => o.holds(row, |c| compare(c, *op, v)),
            Expr::Columns(o, op, i, same) => columns_match(*o, *op, *i, *same, row),
            Expr::Calc(calc) => calc.matches(row),
            Expr::Listed(o, list) => o.holds(row, |c| is_set(c) && list.has(c)),
            Expr::Matches(o, regex) => o.holds(row, |c| is_set(c) && regex.is_match(c.as_bytes())),
        }
    }
}

/// `a op b` for two columns; both have to be set.
#[inline(never)] // Conditions without it keep their small stack frame.
fn columns_match(a: Operand, op: Op, b: usize, same: Same, row: &[Cow<'_, str>]) -> bool {
    let b = cell(row, b);
    is_set(b) && a.holds(row, |a| is_set(a) && same.holds(op, a, b))
}

fn compare(cell: &str, op: Op, v: &Value) -> bool {
    let numbers = || Some((calc::number(cell)?, v.number?));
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
    const SYMS: [&str; 15] = [
        "==", "!=", "<=", ">=", "&&", "||", "<", ">", "!", "(", ")", "{", "}", ",", "*",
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

/// What the cells of a column hold, to tell a comparison that makes sense from one that never
/// holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Number,
    Time,
    Duration,
    Text,
    Address,
    Bool,
    List,
}

impl Kind {
    /// The kind of a column with this Zeek type.
    fn of(ty: &str) -> Kind {
        match ty {
            "count" | "int" | "double" | "port" => Kind::Number,
            "time" => Kind::Time,
            "interval" => Kind::Duration,
            "addr" => Kind::Address,
            "bool" => Kind::Bool,
            _ if ty.starts_with("set[") || ty.starts_with("vector[") => Kind::List,
            _ => Kind::Text,
        }
    }

    /// What a calculation has for it.
    fn unit(self) -> Option<Unit> {
        match self {
            Kind::Number => Some(Unit::Number),
            Kind::Time => Some(Unit::Time),
            Kind::Duration => Some(Unit::Duration),
            Kind::Text | Kind::Address | Kind::Bool | Kind::List => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Number => "a number",
            Kind::Time => "a time",
            Kind::Duration => "a duration",
            Kind::Text => "a text",
            Kind::Address => "an address",
            Kind::Bool => "T or F",
            Kind::List => "a list",
        }
    }
}

/// The number or duration that a bare word is.
fn constant(word: &str) -> Option<Sum> {
    if let Some(n) = Value::new(word.to_string()).number {
        return Some(Sum::new(Num::Const(n), Unit::Number));
    }
    #[allow(clippy::cast_precision_loss)]
    let micros = duration(word).ok()? as f64;
    Some(Sum::new(Num::Const(micros), Unit::Duration))
}

/// One side of a comparison.
enum Side {
    Column(Operand),
    /// A word that is no column's name, or a string (`true`).
    Literal(String, bool),
    Calc(Sum),
}

/// Of `ts+30d`, which is one word.
const SPACES: &str = " (+, - and / need spaces around them)";

/// How deep parentheses and `not` may be nested: it bounds the stack that a rules file can use.
const MAX_DEPTH: usize = 100;

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
    names: Names<'a>,
    notes: &'a mut Vec<String>,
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

    /// `parse`, one level deeper.
    fn nested<T>(
        &mut self,
        parse: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.depth == MAX_DEPTH {
            return Err(format!("nested more than {MAX_DEPTH} deep"));
        }
        self.depth += 1;
        let out = parse(self);
        self.depth -= 1;
        out
    }

    fn or(&mut self) -> Result<Expr, String> {
        let first = self.and()?;
        let mut all = vec![first];
        while self.keyword(&["or"], &["||"]) {
            all.push(self.and()?);
        }
        Ok(one_or(all, Expr::AnyOf))
    }

    fn and(&mut self) -> Result<Expr, String> {
        let first = self.not()?;
        let mut all = vec![first];
        while self.keyword(&["and"], &["&&"]) {
            all.push(self.not()?);
        }
        Ok(one_or(all, Expr::All))
    }

    fn not(&mut self) -> Result<Expr, String> {
        if self.keyword(&["not"], &["!"]) {
            return Ok(Expr::Not(Box::new(self.nested(Self::not)?)));
        }
        self.primary()
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.names.columns.iter().position(|(n, _)| *n == name)
    }

    fn column(&self, name: &str) -> Result<usize, String> {
        let unknown = || format!("unknown column '{name}'{}", self.hint(name));
        self.position(name).ok_or_else(unknown)
    }

    /// What to add to the message about a word such as `ts+30d`.
    fn hint(&self, word: &str) -> &'static str {
        let (first, rest) = word
            .find(['+', '-', '/'])
            .map_or((word, ""), |i| word.split_at(i));
        if !rest.is_empty() && self.position(first).is_some() {
            SPACES
        } else {
            ""
        }
    }

    fn name(&self, at: usize) -> &'static str {
        self.names.columns.get(at).map_or("?", |(n, _)| *n)
    }

    fn kind(&self, at: usize) -> Kind {
        Kind::of(self.names.columns.get(at).map_or("", |(_, ty)| *ty))
    }

    /// The kind of what is compared: for `any(..)`, of an element.
    fn operand_kind(&self, operand: Operand) -> Kind {
        match operand {
            Operand::Cell(at) => self.kind(at),
            Operand::Len(..) => Kind::Number,
            Operand::Any(at) => {
                let ty = self.names.columns.get(at).map_or("", |(_, ty)| *ty);
                let element = ty.split_once('[').and_then(|(_, t)| t.strip_suffix(']'));
                Kind::of(element.unwrap_or_default())
            }
        }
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
        let list = self.kind(at) == Kind::List;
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
        match self.peek() {
            Some(Tok::Sym("(")) if !self.calculates() => {
                self.pos += 1;
                let e = self.nested(Self::or)?;
                match self.next() {
                    Some(Tok::Sym(")")) => Ok(e),
                    _ => Err("expected ')'".into()),
                }
            }
            Some(Tok::Sym("(") | Tok::Word(_)) => self.comparison(),
            Some(Tok::Str(s)) => Err(format!("expected a column name, found \"{s}\"")),
            Some(Tok::Sym(s)) => Err(format!("expected a column name, found '{s}'")),
            Some(t) => Err(t.unexpected()),
            None => Err("the condition ends too early".into()),
        }
    }

    /// Whether the parentheses that open here hold a part of a calculation, not a condition: what
    /// follows them tells.
    fn calculates(&self) -> bool {
        let mut open = 0_usize;
        let mut rest = self.toks.iter().skip(self.pos);
        for t in rest.by_ref() {
            match t {
                Tok::Sym("(") => open += 1,
                Tok::Sym(")") => open -= 1,
                _ => {}
            }
            if open == 0 {
                break;
            }
        }
        match rest.next() {
            Some(Tok::Sym(s)) => matches!(*s, "==" | "!=" | "<" | "<=" | ">" | ">=" | "*"),
            Some(Tok::Word(w)) => matches!(
                w.as_str(),
                "+" | "-" | "/" | "contains" | "startswith" | "endswith" | "in" | "matches"
            ),
            _ => false,
        }
    }

    fn comparison(&mut self) -> Result<Expr, String> {
        let left = self.sum()?;
        if let Side::Literal(word, quoted) = &left {
            if *quoted {
                return Err(format!("expected a column name, found \"{word}\""));
            }
            if constant(word).is_none() {
                self.column(word)?;
            }
        }
        let op = match self.peek() {
            Some(Tok::Sym("==")) => Op::Eq,
            Some(Tok::Sym("!=")) => Op::Ne,
            Some(Tok::Sym("<")) => Op::Lt,
            Some(Tok::Sym("<=")) => Op::Le,
            Some(Tok::Sym(">")) => Op::Gt,
            Some(Tok::Sym(">=")) => Op::Ge,
            Some(Tok::Word(w)) => match w.as_str() {
                "contains" => Op::Contains,
                "startswith" => Op::StartsWith,
                "endswith" => Op::EndsWith,
                word @ ("in" | "matches") => {
                    let Side::Column(operand) = left else {
                        return Err(format!("'{word}' needs a column on its left"));
                    };
                    let set = word == "in";
                    self.pos += 1;
                    return if set {
                        self.set(operand)
                    } else {
                        self.pattern(operand)
                    };
                }
                _ => return self.alone(left),
            },
            _ => return self.alone(left),
        };
        self.pos += 1;
        let right = self.sum()?;
        self.compare(left, op, right)
    }

    /// A side without a comparison after it.
    fn alone(&self, side: Side) -> Result<Expr, String> {
        let name = match side {
            Side::Column(Operand::Cell(at)) => return Ok(Expr::Set(at)),
            Side::Column(Operand::Any(_)) => "any(..)".into(),
            Side::Column(Operand::Len(..)) => "len(..)".into(),
            Side::Literal(word, _) => return Err(format!("unknown column '{word}'")),
            Side::Calc(_) => match self.peek() {
                Some(t @ Tok::Word(w)) if w.starts_with(['+', '-', '/']) => {
                    return Err(t.unexpected());
                }
                _ => "a calculation".to_string(),
            },
        };
        Err(format!("{name} needs a comparison"))
    }

    fn pattern(&mut self, operand: Operand) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Pattern(p)) => match Regex::new(&p) {
                Ok(regex) => Ok(Expr::Matches(operand, Box::new(regex))),
                Err(e) => Err(format!("in the pattern \"{p}\": {}", e.0)),
            },
            _ => Err("matches needs a pattern in quotes".into()),
        }
    }

    /// Values with `+` and `-` between them. These and `/` are signs only as words of their own: a
    /// bare word may hold them.
    fn sum(&mut self) -> Result<Side, String> {
        let mut side = self.product()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Word(w)) if w == "+" => Arith::Add,
                Some(Tok::Word(w)) if w == "-" => Arith::Sub,
                _ => return Ok(side),
            };
            self.pos += 1;
            let left = self.calc(side)?;
            let right = self.product()?;
            side = Side::Calc(left.then(op, self.calc(right)?)?);
        }
    }

    fn product(&mut self) -> Result<Side, String> {
        let mut side = self.atom()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Sym("*")) => Arith::Mul,
                Some(Tok::Word(w)) if w == "/" => Arith::Div,
                _ => return Ok(side),
            };
            self.pos += 1;
            let left = self.calc(side)?;
            let right = self.atom()?;
            side = Side::Calc(left.then(op, self.calc(right)?)?);
        }
    }

    fn atom(&mut self) -> Result<Side, String> {
        match self.next() {
            Some(Tok::Sym("(")) => {
                let side = self.nested(Self::sum)?;
                match self.next() {
                    Some(Tok::Sym(")")) => Ok(side),
                    Some(t) => Err(format!("expected ')', {}", t.unexpected())),
                    None => Err("expected ')'".into()),
                }
            }
            Some(Tok::Word(w)) => Ok(if self.peek() == Some(&Tok::Sym("(")) {
                Side::Column(self.function(&w)?)
            } else if let Some(at) = self.position(&w) {
                Side::Column(Operand::Cell(at))
            } else {
                Side::Literal(w, false)
            }),
            Some(Tok::Str(s)) => Ok(Side::Literal(s, true)),
            Some(Tok::Sym(s)) => Err(format!("expected a value, found '{s}'")),
            Some(t) => Err(t.unexpected()),
            None => Err("expected a value at the end".into()),
        }
    }

    /// A side as a calculation.
    fn calc(&self, side: Side) -> Result<Sum, String> {
        let wrong = |what: &str| Err(format!("{what} cannot be calculated with"));
        match side {
            Side::Calc(sum) => Ok(sum),
            Side::Column(Operand::Any(at)) => wrong(&format!("any({})", self.name(at))),
            Side::Column(Operand::Len(at, list)) => Ok(Sum::new(Num::Len(at, list), Unit::Number)),
            Side::Column(Operand::Cell(at)) => {
                let kind = self.kind(at);
                match kind.unit() {
                    Some(Unit::Number) => Ok(Sum::new(Num::Cell(at), Unit::Number)),
                    Some(unit) => Ok(Sum::new(Num::CellMicros(at), unit)),
                    None => wrong(&format!("{} is {}: it", self.name(at), kind.name())),
                }
            }
            Side::Literal(text, true) => wrong(&format!("the text \"{text}\"")),
            Side::Literal(word, false) => match constant(&word) {
                Some(sum) => Ok(sum),
                None if Value::new(word.clone()).is_plain() => {
                    wrong(&format!("the address {word}"))
                }
                None => {
                    self.column(&word)?;
                    wrong(&word)
                }
            },
        }
    }

    fn compare(&mut self, left: Side, op: Op, right: Side) -> Result<Expr, String> {
        let kind = |side: &Side| match side {
            Side::Column(o) => Some(self.operand_kind(*o)),
            _ => None,
        };
        let numeric = |side: &Side| kind(side).is_none_or(|k| k.unit().is_some());
        match (left, right) {
            (Side::Column(l), Side::Literal(text, quoted)) => {
                Ok(Expr::Cmp(l, op, self.literal(l, op, text, quoted)?))
            }
            (left, right) if op.searches() => match (left, right) {
                (Side::Column(l), Side::Column(Operand::Cell(r))) => self.columns(l, op, r),
                _ => Err(format!(
                    "{} needs a column on its left and a text or a column on its right",
                    op.sign()
                )),
            },
            (_, Side::Column(Operand::Any(at))) => Err(format!(
                "any({}) stands on the left of a comparison",
                self.name(at)
            )),
            (left, right) if numeric(&left) && numeric(&right) => self.numbers(left, op, right),
            (Side::Column(l), Side::Column(Operand::Cell(r))) => self.columns(l, op, r),
            (Side::Column(l), _) => Err(self.mismatch(l, "a number")),
            (_, Side::Column(r)) => Err(self.mismatch(r, "a number")),
            _ => Err("nothing to compare".into()),
        }
    }

    fn mismatch(&self, operand: Operand, other: &str) -> String {
        let kind = self.operand_kind(operand).name();
        format!(
            "{} is {kind}: it cannot be compared with {other}",
            self.name(operand.column())
        )
    }

    /// Two numbers, times or durations.
    fn numbers(&mut self, left: Side, op: Op, right: Side) -> Result<Expr, String> {
        let column = |side: &Side| match side {
            Side::Column(o) => Some(*o),
            _ => None,
        };
        let (lone_left, lone_right) = (column(&left), column(&right));
        let (any, a) = match left {
            Side::Column(o @ Operand::Any(at)) => {
                let unit = self.operand_kind(o).unit().unwrap_or(Unit::Number);
                (Some(at), Sum::new(Num::Cell(at), unit))
            }
            side => (None, self.calc(side)?),
        };
        let b = self.calc(right)?;
        let units = (a.unit, b.unit);
        let seconds = |s: &Sum| {
            let n = s.constant()?;
            Some(Value::of(if s.unit == Unit::Number { n } else { n / 1e6 }))
        };
        // A number that is calculated is the number: `!=` holds for an unset cell as for `!= 10`.
        let plain = match (lone_left, seconds(&a), lone_right, seconds(&b)) {
            (Some(o), _, _, Some(v)) => Some(Expr::Cmp(o, op, v)),
            (_, Some(v), Some(o), _) => Some(Expr::Cmp(o, op.flipped(), v)),
            (_, Some(_), _, Some(_)) => {
                return Err("no column in the comparison".into());
            }
            _ => None,
        };
        let calc = Calc::new(a, any, op, b).ok_or_else(|| {
            let name = |unit| match unit {
                Unit::Number => Kind::Number.name(),
                Unit::Time => Kind::Time.name(),
                Unit::Duration => Kind::Duration.name(),
            };
            format!("{} is compared with {}", name(units.0), name(units.1))
        })?;
        Ok(plain.unwrap_or_else(|| Expr::Calc(Box::new(calc))))
    }

    /// `l op r` for two columns that are not both numbers.
    fn columns(&mut self, l: Operand, op: Op, r: usize) -> Result<Expr, String> {
        use Kind::{Address, Bool, List, Text};
        let (left, right) = (self.operand_kind(l), self.kind(r));
        let name = self.name(r);
        if right == List {
            return Err(format!(
                "{name} is a list: it can only stand on the left, as any({name})"
            ));
        }
        let same = match (left, right) {
            _ if op.searches() => Same::Text,
            (List, _) => {
                let list = self.name(l.column());
                return Err(format!("{list} is a list: write any({list})"));
            }
            _ if !matches!(op, Op::Eq | Op::Ne) => {
                let kind = if left.unit().is_none() { left } else { right };
                return Err(format!(
                    "{} compares numbers, not {}",
                    op.sign(),
                    kind.name()
                ));
            }
            (Text, Text) | (Bool, Bool) => Same::Text,
            (Address, Address | Text) | (Text, Address) => Same::Address,
            _ => return Err(self.mismatch(l, &format!("{name}, {}", right.name()))),
        };
        // Before columns could be compared, the word was a text. A search for part of a text can
        // mean any word; a whole text that reads like `id.orig_h` or `status_code` is unlikely.
        if op.searches() || (matches!(left, Text | List) && !name.contains(['.', '_'])) {
            self.notes.push(format!(
                "'{name}' is the column here, not the text (put it in quotes for the text)"
            ));
        }
        Ok(Expr::Columns(l, op, r, same))
    }

    /// A text on the right of `operand op`. One with which the comparison can never hold (or, for
    /// `!=`, always holds) is a mistake.
    fn literal(
        &mut self,
        operand: Operand,
        op: Op,
        text: String,
        quoted: bool,
    ) -> Result<Value, String> {
        let kind = self.operand_kind(operand);
        let value = Value::new(text);
        if op.searches() {
            self.looks_like_column(&value.text, quoted);
            return Ok(value);
        }
        let equality = matches!(op, Op::Eq | Op::Ne);
        let text = &value.text;
        let fits = match kind {
            _ if equality && !is_set(text) => true,
            Kind::Text | Kind::List if equality => {
                self.looks_like_column(text, quoted);
                true
            }
            Kind::Address | Kind::Bool if equality => {
                let fits = match kind {
                    Kind::Address => value.net.is_some() || value.addr.is_some(),
                    _ => matches!(text.as_str(), "T" | "F"),
                };
                if !fits && !quoted && self.like_column(text) {
                    return Err(if self.position(text).is_some() {
                        format!("'{text}' is a column, which cannot stand in a set")
                    } else {
                        format!("unknown column '{text}'")
                    });
                }
                if !fits {
                    let name = self.name(operand.column());
                    let kind = kind.name();
                    self.notes.push(format!(
                        "{name} is {kind}, so it is never equal to '{text}'"
                    ));
                }
                true
            }
            Kind::Address | Kind::Bool => {
                return Err(format!(
                    "{} compares numbers, not {}",
                    op.sign(),
                    kind.name()
                ));
            }
            _ => value.number.is_some(),
        };
        if fits {
            return Ok(value);
        }
        if quoted {
            let other = format!("the text \"{text}\"");
            return Err(if equality || kind.unit().is_some() {
                self.mismatch(operand, &other)
            } else {
                format!("{} compares numbers, not {other}", op.sign())
            });
        }
        if let Ok(micros) = duration(text) {
            #[allow(clippy::cast_precision_loss)]
            return match kind {
                Kind::Duration => Ok(Value::of(micros as f64 / 1e6)),
                _ => Err(self.mismatch(operand, &format!("the duration {text}"))),
            };
        }
        if self.position(text).is_some() {
            return Err(format!("'{text}' is a column: write == {text}, not a set"));
        }
        let wanted = if equality || kind.unit().is_some() {
            kind.name()
        } else {
            Kind::Number.name()
        };
        let hint = self.hint(text);
        Err(format!("'{text}' is neither {wanted} nor a column{hint}"))
    }

    /// Whether the word is no column but begins like one: `id.source`.
    fn like_column(&self, word: &str) -> bool {
        let group = |name: &str| name.rsplit_once('.').map(|(group, _)| group.to_owned());
        let of_word = group(word);
        let mut columns = self.names.columns.iter();
        of_word.is_some() && columns.any(|(n, _)| group(n) == of_word)
    }

    /// Notes a bare word that is taken as a text but reads like a column.
    fn looks_like_column(&mut self, word: &str, quoted: bool) {
        if quoted {
            return;
        }
        if self.position(word).is_some() {
            self.notes.push(format!(
                "'{word}' in a set is the text, not the column (put it in quotes)"
            ));
        } else if self.like_column(word) {
            self.notes.push(format!(
                "'{word}' is no column, so it is a text (put it in quotes if it is meant)"
            ));
        }
    }

    fn set(&mut self, operand: Operand) -> Result<Expr, String> {
        match self.peek() {
            Some(Tok::Sym("{")) => self.pos += 1,
            Some(Tok::List(name)) => {
                let list = self.names.lists.get(name).cloned();
                let list = list.ok_or_else(|| format!("there is no list ${name}"))?;
                if let Operand::Cell(at) = operand {
                    if self.kind(at) == Kind::List {
                        let c = self.name(at);
                        return Err(format!("{c} is a list itself: write any({c}) in ${name}"));
                    }
                }
                self.pos += 1;
                return Ok(Expr::Listed(operand, list));
            }
            // `id.orig_h in 10.0.0.0/8`: one value, typically a network. A bare word would be a
            // list that does not exist, so it has to say that it is a text.
            Some(Tok::Word(w)) if !Value::new(w.clone()).is_plain() => {
                return Err(if self.position(w).is_some() {
                    format!("'{w}' is a column, not a list (write == {w})")
                } else if w.contains('/') {
                    format!("'{w}' is no network")
                } else {
                    format!("'{w}' is a text, not a list (write ${w} or == \"{w}\")")
                });
            }
            _ => return Ok(Expr::Cmp(operand, Op::Eq, self.value(operand)?)),
        }
        let mut values = Vec::new();
        loop {
            values.push(self.value(operand)?);
            match self.next() {
                Some(Tok::Sym(",")) => {}
                Some(Tok::Sym("}")) => return Ok(Expr::In(operand, values)),
                _ => return Err("expected ',' or '}' in a set".into()),
            }
        }
    }

    /// One value of a set.
    fn value(&mut self, operand: Operand) -> Result<Value, String> {
        match self.next() {
            Some(Tok::Word(w)) => self.literal(operand, Op::Eq, w, false),
            Some(Tok::Str(s)) => self.literal(operand, Op::Eq, s, true),
            Some(Tok::Sym(s)) => Err(format!("expected a value, found '{s}'")),
            Some(t) => Err(t.unexpected()),
            None => Err("expected a value at the end".into()),
        }
    }
}

/// The only condition, or all of them as one.
pub(super) fn one_or(mut all: Vec<Expr>, many: fn(Vec<Expr>) -> Expr) -> Expr {
    match all.pop() {
        Some(e) if all.is_empty() => e,
        last => {
            all.extend(last);
            many(all)
        }
    }
}

impl Tok {
    fn unexpected(&self) -> String {
        match self {
            Tok::Word(w) if w.len() > 1 && w.starts_with(['+', '-', '/']) => {
                format!("unexpected '{w}'{SPACES}")
            }
            Tok::Word(w) | Tok::Str(w) => format!("unexpected '{w}'"),
            Tok::Pattern(p) => format!("unexpected \"{p}\""),
            Tok::List(name) => format!("unexpected '${name}' (a list stands after 'in')"),
            Tok::Sym(s) => format!("unexpected '{s}'"),
        }
    }
}

/// Parses a condition. `notes` gets what the user should know about it.
pub(super) fn parse(src: &str, names: Names<'_>, notes: &mut Vec<String>) -> Result<Expr, String> {
    let mut p = Parser {
        toks: tokens(src)?,
        pos: 0,
        depth: 0,
        names,
        notes,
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
            &mut Vec::new(),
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
