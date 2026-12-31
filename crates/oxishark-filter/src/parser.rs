//! Lexer and parser: filter text to [`Expr`].
//!
//! Grammar (precedence from loosest): `or`/`||`, `xor`/`^^`, `and`/`&&`, `not`/`!`, then a
//! parenthesised expression, a bare protocol or field name, or a test
//! `operand (== != === !== > >= < <= eq ne gt ge lt le any_eq all_eq any_ne all_ne) operand`,
//! `field contains literal`, `field matches "regex"` (or `~`), `field in {a, b, lo..hi}`,
//! `field & mask`. Literals take the type of the field they are compared with.
//!
//! Wireshark syntax that is valid but not implemented here (arithmetic, slices `f[0:2]`,
//! functions, `not in`, negative numbers on unsigned fields, date strings) fails with
//! [`ErrorKind::Unsupported`], never silently.

use crate::ast::{CmpOp, Expr, Operand, SetItem, Test};
use crate::error::{ErrorKind, FilterError};
use crate::regex::Regex;
use crate::registry::{CaptureFields, FieldDef, PROTOCOLS, lookup_as};
use crate::value::{FieldType, LiteralError, Value, parse_hex_bytes, parse_literal};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    EqEq,
    EqEqEq,
    Ne,
    NeNe,
    Gt,
    Ge,
    Lt,
    Le,
    AndAnd,
    OrOr,
    XorXor,
    Not,
    Amp,
    Tilde,
    Word(String),
    Str(String),
    Char(u8),
}

fn err<T>(kind: ErrorKind, offset: usize, m: impl Into<String>) -> Result<T, FilterError> {
    Err(FilterError {
        kind,
        offset,
        message: m.into(),
    })
}

pub(crate) fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-')
}

/// Escapes in a quoted string: `\\ \" \' \a \b \f \n \r \t \v`, `\xHH`, `\ooo`.
fn unescape(body: &str, at: usize) -> Result<String, FilterError> {
    let mut bytes = Vec::new();
    let mut it = body.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        let Some(e) = it.next() else {
            return err(ErrorKind::Syntax, at, "bad escape at end of string");
        };
        let b = match e {
            'a' => 7,
            'b' => 8,
            'f' => 12,
            'n' => b'\n',
            'r' => b'\r',
            't' => b'\t',
            'v' => 11,
            'x' => {
                let h: String = (0..2)
                    .filter_map(|_| it.next_if(char::is_ascii_hexdigit))
                    .collect();
                match u8::from_str_radix(&h, 16) {
                    Ok(v) if h.len() == 2 => v,
                    _ => return err(ErrorKind::Syntax, at, "bad \\x escape"),
                }
            }
            '0'..='7' => {
                let mut o = e.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    if let Some(d) = it.next_if(|c| ('0'..='7').contains(c)) {
                        o = o * 8 + d.to_digit(8).unwrap_or(0);
                    }
                }
                match u8::try_from(o) {
                    Ok(v) => v,
                    Err(_) => return err(ErrorKind::Syntax, at, "bad octal escape"),
                }
            }
            '\\' | '"' | '\'' => e as u8,
            _ => return err(ErrorKind::Syntax, at, format!("unknown escape \\{e}")),
        };
        bytes.push(b);
    }
    // Escapes may produce arbitrary bytes; text is carried as (lossy) UTF-8 internally.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn lex(src: &str) -> Result<Vec<(Tok, usize)>, FilterError> {
    let mut out = Vec::new();
    let chars: Vec<(usize, char)> = src.char_indices().collect();
    let mut i = 0;
    let at = |i: usize| chars.get(i).map(|&(_, c)| c);
    while let Some(&(pos, c)) = chars.get(i) {
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let (tok, len) = match (c, at(i + 1), at(i + 2)) {
            ('(', ..) => (Tok::LParen, 1),
            (')', ..) => (Tok::RParen, 1),
            ('{', ..) => (Tok::LBrace, 1),
            ('}', ..) => (Tok::RBrace, 1),
            (',', ..) => (Tok::Comma, 1),
            ('=', Some('='), Some('=')) => (Tok::EqEqEq, 3),
            ('=', Some('='), _) => (Tok::EqEq, 2),
            ('!', Some('='), Some('=')) => (Tok::NeNe, 3),
            ('!', Some('='), _) => (Tok::Ne, 2),
            ('!', ..) => (Tok::Not, 1),
            ('>', Some('='), _) => (Tok::Ge, 2),
            ('>', ..) => (Tok::Gt, 1),
            ('<', Some('='), _) => (Tok::Le, 2),
            ('<', ..) => (Tok::Lt, 1),
            ('&', Some('&'), _) => (Tok::AndAnd, 2),
            ('&', ..) => (Tok::Amp, 1),
            ('|', Some('|'), _) => (Tok::OrOr, 2),
            ('^', Some('^'), _) => (Tok::XorXor, 2),
            ('~', ..) => (Tok::Tilde, 1),
            ('+' | '*' | '%' | '[' | ']', ..) => {
                return err(
                    ErrorKind::Unsupported,
                    pos,
                    "arithmetic, slices and functions are not supported yet",
                );
            }
            ('"', ..) => {
                let mut j = i + 1;
                loop {
                    match at(j) {
                        None => {
                            return err(
                                ErrorKind::Syntax,
                                pos,
                                "The final quote was missing from a quoted string.",
                            );
                        }
                        Some('\\') => j += 2,
                        Some('"') => break,
                        Some(_) => j += 1,
                    }
                }
                let start = chars.get(i + 1).map_or(src.len(), |&(p, _)| p);
                let end = chars.get(j).map_or(src.len(), |&(p, _)| p);
                let body = src.get(start..end).unwrap_or("");
                (Tok::Str(unescape(body, pos)?), j + 1 - i)
            }
            ('\'', ..) => {
                // A character literal: 'a' or '\n'.
                let mut j = i + 1;
                while at(j).is_some_and(|c| c != '\'') {
                    j += if at(j) == Some('\\') { 2 } else { 1 };
                }
                if at(j) != Some('\'') {
                    return err(ErrorKind::Syntax, pos, "unterminated character constant");
                }
                let start = chars.get(i + 1).map_or(src.len(), |&(p, _)| p);
                let end = chars.get(j).map_or(src.len(), |&(p, _)| p);
                let body = unescape(src.get(start..end).unwrap_or(""), pos)?;
                match body.as_bytes() {
                    [b] => (Tok::Char(*b), j + 1 - i),
                    _ => return err(ErrorKind::Syntax, pos, "invalid character constant"),
                }
            }
            (c, ..) if is_word_char(c) => {
                let mut j = i;
                while at(j).is_some_and(is_word_char) {
                    j += 1;
                }
                let start = pos;
                let end = chars.get(j).map_or(src.len(), |&(p, _)| p);
                (
                    Tok::Word(src.get(start..end).unwrap_or("").to_string()),
                    j - i,
                )
            }
            _ => {
                return err(
                    ErrorKind::Syntax,
                    pos,
                    format!("\"{c}\" was unexpected in this context."),
                );
            }
        };
        out.push((tok, pos));
        i += len;
    }
    Ok(out)
}

struct Parser {
    capture: CaptureFields,
    compat: oxishark_core::Compat,
    toks: Vec<(Tok, usize)>,
    i: usize,
    end: usize,
    depth: usize,
    /// Boolean operators built so far; a long chain makes a deep tree for the evaluator.
    ops: usize,
    /// The `any` / `all` quantifier in front of the field test being parsed.
    quant: Option<Quant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quant {
    Any,
    All,
}

const MAX_DEPTH: usize = 200;
const MAX_OPS: usize = 5000;

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i).map(|(t, _)| t)
    }

    fn pos(&self) -> usize {
        self.toks.get(self.i).map_or(self.end, |&(_, p)| p)
    }

    fn word_is(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x == w)
    }

    fn unexpected<T>(&self) -> Result<T, FilterError> {
        match self.toks.get(self.i) {
            None => err(
                ErrorKind::Syntax,
                self.end,
                "Unexpected end of filter expression.",
            ),
            Some((t, p)) => err(
                ErrorKind::Syntax,
                *p,
                format!("{} was unexpected in this context.", describe(t)),
            ),
        }
    }

    fn count_op(&mut self) -> Result<(), FilterError> {
        self.ops += 1;
        if self.ops > MAX_OPS {
            return err(ErrorKind::Syntax, self.pos(), "expression is too complex");
        }
        Ok(())
    }

    fn expr(&mut self) -> Result<Expr, FilterError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return err(
                ErrorKind::Syntax,
                self.pos(),
                "expression nested too deeply",
            );
        }
        let mut lhs = self.xor()?;
        while matches!(self.peek(), Some(Tok::OrOr)) || self.word_is("or") {
            self.i += 1;
            self.count_op()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(self.xor()?));
        }
        self.depth -= 1;
        Ok(lhs)
    }

    fn xor(&mut self) -> Result<Expr, FilterError> {
        let mut lhs = self.and()?;
        while matches!(self.peek(), Some(Tok::XorXor)) || self.word_is("xor") {
            self.i += 1;
            self.count_op()?;
            lhs = Expr::Xor(Box::new(lhs), Box::new(self.and()?));
        }
        Ok(lhs)
    }

    fn and(&mut self) -> Result<Expr, FilterError> {
        let mut lhs = self.not()?;
        while matches!(self.peek(), Some(Tok::AndAnd)) || self.word_is("and") {
            self.i += 1;
            self.count_op()?;
            lhs = Expr::And(Box::new(lhs), Box::new(self.not()?));
        }
        Ok(lhs)
    }

    fn not(&mut self) -> Result<Expr, FilterError> {
        if matches!(self.peek(), Some(Tok::Not)) || self.word_is("not") {
            self.i += 1;
            self.count_op()?;
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return err(
                    ErrorKind::Syntax,
                    self.pos(),
                    "expression nested too deeply",
                );
            }
            let inner = self.not()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, FilterError> {
        let pos = self.pos();
        match self.peek().cloned() {
            Some(Tok::LParen) => {
                self.i += 1;
                let e = self.expr()?;
                if matches!(self.peek(), Some(Tok::RParen)) {
                    self.i += 1;
                    Ok(e)
                } else {
                    self.unexpected()
                }
            }
            Some(Tok::Word(w)) => {
                if (w == "any" || w == "all")
                    && matches!(self.toks.get(self.i + 1), Some((Tok::Word(f), _))
                        if lookup_as(f, self.compat, self.capture).is_some())
                {
                    return self.quantified(w == "all");
                }
                if let Some(def) = lookup_as(&w, self.compat, self.capture) {
                    self.i += 1;
                    return self.field_test(def, pos);
                }
                if let Some(p) = PROTOCOLS.iter().find(|p| **p == w) {
                    self.i += 1;
                    if matches!(self.peek(), Some(Tok::LParen)) {
                        return err(
                            ErrorKind::Unsupported,
                            pos,
                            "functions are not supported yet",
                        );
                    }
                    // tshark compares the bytes of a protocol with `contains` / `matches`.
                    if self.word_is("contains") || self.word_is("matches") {
                        return err(
                            ErrorKind::Unsupported,
                            self.pos(),
                            "comparing the bytes of a protocol is not supported yet",
                        );
                    }
                    return Ok(Expr::Proto(p));
                }
                // Accepted before tshark 4.6.4, where it is not a protocol any more.
                if w == crate::registry::PKCS_1
                    && !matches!(
                        self.compat,
                        oxishark_core::Compat::V46 | oxishark_core::Compat::V46Early
                    )
                {
                    self.i += 1;
                    return Ok(Expr::Proto(crate::registry::PKCS_1));
                }
                if matches!(self.toks.get(self.i + 1), Some((Tok::LParen, _))) {
                    return err(
                        ErrorKind::Unsupported,
                        pos,
                        "functions are not supported yet",
                    );
                }
                if w.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
                    return err(ErrorKind::Syntax, pos, "Constant expression is invalid.");
                }
                err(
                    ErrorKind::UnknownField,
                    pos,
                    format!(
                        "\"{w}\" is neither a field nor a protocol name (or not supported yet)."
                    ),
                )
            }
            Some(Tok::Str(_) | Tok::Char(_)) => {
                err(ErrorKind::Syntax, pos, "Constant expression is invalid.")
            }
            _ => self.unexpected(),
        }
    }

    /// `any field <op> value` and `all field <op> value`. `any` is the default meaning of `==`,
    /// `>` and the like, and makes `!=` mean "some value differs"; `all` makes `==` mean "every
    /// value is equal" and `!=` "no value is equal".
    fn quantified(&mut self, all: bool) -> Result<Expr, FilterError> {
        let pos = self.pos();
        self.i += 1;
        let fpos = self.pos();
        let Some(Tok::Word(name)) = self.peek().cloned() else {
            return self.unexpected();
        };
        let def = lookup_as(&name, self.compat, self.capture).ok_or_else(|| FilterError {
            kind: ErrorKind::UnknownField,
            offset: fpos,
            message: String::new(),
        })?;
        self.i += 1;
        self.quant = Some(if all { Quant::All } else { Quant::Any });
        let r = self.field_test(def, fpos);
        self.quant = None;
        let e = r?;
        match e {
            Expr::Test(Test::Cmp(lhs, op, rhs)) if all => match op {
                CmpOp::AnyEq | CmpOp::AllEq | CmpOp::AllNe | CmpOp::AnyNe => {
                    Ok(Expr::Test(Test::Cmp(lhs, op, rhs)))
                }
                CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => {
                    if !matches!(rhs, Operand::Const(_)) {
                        return err(
                            ErrorKind::Unsupported,
                            pos,
                            "`all` with a field on the right side is not supported yet",
                        );
                    }
                    let inverse = match op {
                        CmpOp::Gt => CmpOp::Le,
                        CmpOp::Ge => CmpOp::Lt,
                        CmpOp::Lt => CmpOp::Ge,
                        _ => CmpOp::Gt,
                    };
                    Ok(Expr::And(
                        Box::new(Expr::Test(Test::Present(def))),
                        Box::new(Expr::Not(Box::new(Expr::Test(Test::Cmp(
                            lhs, inverse, rhs,
                        ))))),
                    ))
                }
            },
            Expr::Test(Test::Cmp(..)) => Ok(e),
            Expr::Test(Test::Present(_)) => err(
                ErrorKind::Syntax,
                self.end,
                "Unexpected end of filter expression.",
            ),
            _ if all => err(
                ErrorKind::Unsupported,
                pos,
                "`all` is supported only with comparison operators for now",
            ),
            _ => Ok(e),
        }
    }

    fn cmp_op(&self) -> Option<CmpOp> {
        let op = self.cmp_op_token()?;
        Some(match (self.quant, op) {
            (Some(Quant::Any), CmpOp::AllNe) => CmpOp::AnyNe,
            (Some(Quant::All), CmpOp::AnyEq) => CmpOp::AllEq,
            _ => op,
        })
    }

    fn cmp_op_token(&self) -> Option<CmpOp> {
        Some(match self.peek()? {
            Tok::EqEq => CmpOp::AnyEq,
            Tok::EqEqEq => CmpOp::AllEq,
            Tok::Ne => CmpOp::AllNe,
            Tok::NeNe => CmpOp::AnyNe,
            Tok::Gt => CmpOp::Gt,
            Tok::Ge => CmpOp::Ge,
            Tok::Lt => CmpOp::Lt,
            Tok::Le => CmpOp::Le,
            Tok::Word(w) => match w.as_str() {
                "eq" | "any_eq" => CmpOp::AnyEq,
                "all_eq" => CmpOp::AllEq,
                "ne" | "all_ne" => CmpOp::AllNe,
                "any_ne" => CmpOp::AnyNe,
                "gt" => CmpOp::Gt,
                "ge" => CmpOp::Ge,
                "lt" => CmpOp::Lt,
                "le" => CmpOp::Le,
                _ => return None,
            },
            _ => return None,
        })
    }

    /// After a field name: bare field, `& mask`, or a comparison.
    fn field_test(&mut self, def: &'static FieldDef, pos: usize) -> Result<Expr, FilterError> {
        let mut lhs = Operand::Field(def);
        if matches!(self.peek(), Some(Tok::Amp)) {
            self.i += 1;
            if !matches!(def.ty, FieldType::Uint(_)) {
                return err(
                    ErrorKind::Type,
                    pos,
                    format!("{} cannot participate in a bitwise AND", def.name),
                );
            }
            let FieldType::Uint(bits) = def.ty else {
                return self.unexpected();
            };
            let mask = self.literal_operand(FieldType::Uint(bits))?;
            let Value::Uint(mask) = mask else {
                return self.unexpected();
            };
            if self.cmp_op().is_none() {
                return Ok(Expr::Test(Test::BitAnd(def, mask)));
            }
            lhs = Operand::Masked(def, mask);
        }
        if def.has_no_value() {
            self.no_comparison(def, pos)?;
        }
        if let Some(op) = self.cmp_op() {
            self.i += 1;
            return self.comparison(def, lhs, op);
        }
        let op_pos = self.pos();
        match self.peek().cloned() {
            Some(Tok::Word(w)) if w == "contains" => {
                self.i += 1;
                self.contains(def, op_pos)
            }
            Some(Tok::Word(w)) if w == "matches" => {
                self.i += 1;
                self.matches(def, op_pos)
            }
            Some(Tok::Tilde) => {
                self.i += 1;
                self.matches(def, op_pos)
            }
            Some(Tok::Word(w)) if w == "in" => {
                self.i += 1;
                self.set(def)
            }
            Some(Tok::Word(w)) if w == "not" => {
                if matches!(self.toks.get(self.i + 1), Some((Tok::Word(i), _)) if i == "in") {
                    return err(
                        ErrorKind::Unsupported,
                        op_pos,
                        "`not in` is not supported yet",
                    );
                }
                Ok(Expr::Test(Test::Present(def)))
            }
            _ => Ok(Expr::Test(Test::Present(def))),
        }
    }

    /// The error for an operator behind the field `def` at `pos`, which has no value (#1108).
    fn no_comparison(&self, def: &FieldDef, pos: usize) -> Result<(), FilterError> {
        let op = match self.peek() {
            Some(Tok::Word(w)) if matches!(w.as_str(), "in" | "contains" | "matches") => w.clone(),
            Some(Tok::Word(w)) if self.cmp_op_token().is_some() => w.clone(),
            Some(Tok::Tilde) => "~".to_owned(),
            Some(t) if self.cmp_op_token().is_some() => describe(t).replace('"', ""),
            _ => return Ok(()),
        };
        let bytes = matches!(
            self.compat,
            oxishark_core::Compat::V46 | oxishark_core::Compat::V46Early
        );
        if bytes && def.name == "tls.handshake.verify_data" {
            return err(
                ErrorKind::Unsupported,
                pos,
                format!("comparing the bytes of {} is not supported yet", def.name),
            );
        }
        err(
            ErrorKind::Type,
            pos,
            format!(
                "{} cannot participate in {op} comparison: it has no value, its name alone tells whether it is there",
                def.name
            ),
        )
    }

    /// Reads one literal token as a value of type `ty`.
    fn literal_operand(&mut self, ty: FieldType) -> Result<Value, FilterError> {
        let pos = self.pos();
        let (text, quoted) = match self.peek().cloned() {
            Some(Tok::Word(w)) => (w, false),
            Some(Tok::Str(s)) => (s, true),
            Some(Tok::Char(c)) => {
                self.i += 1;
                return match ty {
                    FieldType::Uint(_) => Ok(Value::Uint(u64::from(c))),
                    FieldType::Bool => Ok(Value::Bool(c != 0)),
                    _ => err(
                        ErrorKind::Type,
                        pos,
                        "character constants need an integer field",
                    ),
                };
            }
            _ => return self.unexpected(),
        };
        self.i += 1;
        literal(ty, &text, quoted, pos)
    }

    fn comparison(
        &mut self,
        def: &'static FieldDef,
        lhs: Operand,
        op: CmpOp,
    ) -> Result<Expr, FilterError> {
        let rpos = self.pos();
        // The right side is a field if its name is one, otherwise a literal of the left type.
        let rhs = match self.peek() {
            Some(Tok::Word(w)) if lookup_as(w, self.compat, self.capture).is_some() => {
                let other = lookup_as(w, self.compat, self.capture).ok_or_else(|| FilterError {
                    kind: ErrorKind::UnknownField,
                    offset: rpos,
                    message: String::new(),
                })?;
                self.i += 1;
                let same = other.ty == def.ty
                    || matches!((other.ty, def.ty), (FieldType::Uint(_), FieldType::Uint(_)));
                if !same || other.has_no_value() {
                    return err(
                        ErrorKind::Type,
                        rpos,
                        format!("{} and {} are not comparable", def.name, other.name),
                    );
                }
                Operand::Field(other)
            }
            _ => {
                let ty = match lhs {
                    Operand::Masked(..) => FieldType::Uint(64),
                    _ => def.ty,
                };
                Operand::Const(self.literal_operand(ty)?)
            }
        };
        Ok(Expr::Test(Test::Cmp(lhs, op, rhs)))
    }

    fn contains(&mut self, def: &'static FieldDef, op_pos: usize) -> Result<Expr, FilterError> {
        let pos = self.pos();
        let needle = match def.ty {
            FieldType::Str => match self.literal_operand(FieldType::Str)? {
                Value::Str(s) => s,
                _ => return self.unexpected(),
            },
            FieldType::Mac => {
                let (text, _) = match self.peek().cloned() {
                    Some(Tok::Word(w)) => (w, false),
                    Some(Tok::Str(s)) => (s, true),
                    _ => return self.unexpected(),
                };
                self.i += 1;
                match parse_hex_bytes(&text) {
                    Some(b) => b,
                    None => {
                        return err(
                            ErrorKind::Type,
                            pos,
                            format!("\"{text}\" cannot be converted to a byte string"),
                        );
                    }
                }
            }
            _ => {
                return err(
                    ErrorKind::Type,
                    op_pos,
                    format!("{} cannot participate in contains comparison", def.name),
                );
            }
        };
        Ok(Expr::Test(Test::Contains(def, needle)))
    }

    fn matches(&mut self, def: &'static FieldDef, op_pos: usize) -> Result<Expr, FilterError> {
        if def.ty != FieldType::Str {
            return err(
                ErrorKind::Type,
                op_pos,
                format!("{} cannot participate in matches comparison", def.name),
            );
        }
        let pos = self.pos();
        let Value::Str(text) = self.literal_operand(FieldType::Str)? else {
            return self.unexpected();
        };
        let pattern = String::from_utf8_lossy(&text).into_owned();
        match Regex::new(&pattern) {
            Ok(re) => Ok(Expr::Test(Test::Matches(def, re))),
            Err(e) => err(
                ErrorKind::Type,
                pos,
                format!("invalid regular expression: {}", e.0),
            ),
        }
    }

    fn set(&mut self, def: &'static FieldDef) -> Result<Expr, FilterError> {
        if !matches!(self.peek(), Some(Tok::LBrace)) {
            return self.unexpected();
        }
        self.i += 1;
        let mut items = Vec::new();
        loop {
            let pos = self.pos();
            // `lo..hi` is a single word; look at it before reading it as a literal.
            let range = match self.peek() {
                Some(Tok::Word(w)) if w.contains("..") && w.find("..").is_some_and(|k| k > 0) => w
                    .split_once("..")
                    .map(|(a, b)| (a.to_string(), b.to_string())),
                _ => None,
            };
            if let Some((lo, hi)) = range {
                self.i += 1;
                let lo = literal(def.ty, &lo, false, pos)?;
                let hi = literal(def.ty, &hi, false, pos)?;
                items.push(SetItem::Range(lo, hi));
            } else {
                items.push(SetItem::One(self.literal_operand(def.ty)?));
            }
            match self.peek() {
                Some(Tok::Comma) => self.i += 1,
                Some(Tok::RBrace) => {
                    self.i += 1;
                    break;
                }
                _ => return self.unexpected(),
            }
        }
        Ok(Expr::Test(Test::In(def, items)))
    }
}

fn literal(ty: FieldType, text: &str, quoted: bool, pos: usize) -> Result<Value, FilterError> {
    match parse_literal(ty, text, quoted) {
        Ok(v) => Ok(v),
        Err(LiteralError::Bad(m)) => err(ErrorKind::Type, pos, m),
        Err(LiteralError::Unsupported(m)) => err(ErrorKind::Unsupported, pos, m),
    }
}

fn describe(t: &Tok) -> String {
    let s = match t {
        Tok::LParen => "(",
        Tok::RParen => ")",
        Tok::LBrace => "{",
        Tok::RBrace => "}",
        Tok::Comma => ",",
        Tok::EqEq => "==",
        Tok::EqEqEq => "===",
        Tok::Ne => "!=",
        Tok::NeNe => "!==",
        Tok::Gt => ">",
        Tok::Ge => ">=",
        Tok::Lt => "<",
        Tok::Le => "<=",
        Tok::AndAnd => "&&",
        Tok::OrOr => "||",
        Tok::XorXor => "^^",
        Tok::Not => "!",
        Tok::Amp => "&",
        Tok::Tilde => "~",
        Tok::Word(w) | Tok::Str(w) => return format!("\"{w}\""),
        Tok::Char(c) => return format!("'{}'", *c as char),
    };
    format!("\"{s}\"")
}

/// Parses a display filter. The empty (or blank) filter matches every frame.
///
/// # Errors
///
/// [`FilterError`] for bad syntax, an unknown field, a type mismatch, or Wireshark syntax this
/// implementation does not support yet ([`ErrorKind::Unsupported`]).
pub fn parse(src: &str) -> Result<Expr, FilterError> {
    parse_as(src, oxishark_core::Compat::default(), CaptureFields::None)
}

pub(crate) fn parse_as(
    src: &str,
    compat: oxishark_core::Compat,
    capture: CaptureFields,
) -> Result<Expr, FilterError> {
    let toks = lex(src)?;
    if toks.is_empty() {
        return Ok(Expr::Always);
    }
    let mut p = Parser {
        capture,
        compat,
        toks,
        i: 0,
        end: src.len(),
        depth: 0,
        ops: 0,
        quant: None,
    };
    let e = p.expr()?;
    if p.i < p.toks.len() {
        return p.unexpected();
    }
    Ok(e)
}
