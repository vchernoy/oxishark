//! Lexer and parser: filter text to [`Expr`].
//!
//! Grammar (precedence from loosest): `or`/`||`, `xor`/`^^`, `and`/`&&`, `not`/`!`, then a
//! parenthesised expression, a bare protocol or operand, or a test
//! `operand (== != === !== > >= < <= eq ne gt ge lt le any_eq all_eq any_ne all_ne) operand`
//! (also chained, `1 < a < 5`), `operand contains operand`, `operand matches "regex"` (or `~`),
//! `field [not] in {a, b, lo..hi}`; `any` or `all` can stand in front of a test.
//!
//! An operand is a field or `len(..)`, `count(..)`, `upper(..)`, `lower(..)`, followed by any
//! number of slices `[0:3]`, and `& mask`. Literals take the type of the operand they are
//! compared with; what a word means differs between tshark releases (`literal_as`).
//!
//! Wireshark syntax that is valid but not implemented here (arithmetic, the bytes and the
//! occurrence of a protocol, negative numbers on unsigned fields, date strings) fails with
//! [`ErrorKind::Unsupported`], never silently.

use crate::ast::{CmpOp, Expr, Operand, Quant, SetItem, Test, Unit};
use crate::error::{ErrorKind, FilterError};
use crate::regex::Regex;
use crate::registry::{CaptureFields, FieldDef, PROTOCOLS, lookup_as};
use crate::slice::{self, SliceRange};
use crate::value::{FieldType, LiteralError, Value, is_number, literal_as, parse_bytes};
use oxishark_core::Compat;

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
    /// `..` between the ends of a range in a set.
    DotDot,
    /// `[0:3]`: brackets with everything between them.
    Slice(Vec<SliceRange>),
    Word(String),
    Str(Vec<u8>),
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
fn unescape(body: &str, at: usize) -> Result<Vec<u8>, FilterError> {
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
            _ => {
                return err(
                    ErrorKind::Syntax,
                    at,
                    format!(
                        "\\{e} is not a valid character escape sequence: write \\\\{e}, or r\"..\" for a text without escapes"
                    ),
                );
            }
        };
        bytes.push(b);
    }
    Ok(bytes)
}

/// The end of a quoted string that starts behind `start`: the index of the closing quote.
fn closing_quote(chars: &[(usize, char)], start: usize) -> Option<usize> {
    let mut j = start;
    loop {
        match chars.get(j)?.1 {
            '\\' => j += 2,
            '"' => return Some(j),
            _ => j += 1,
        }
    }
}

/// The slice that starts at character `i` (byte `pos`), and its length in characters.
fn brackets(
    src: &str,
    chars: &[(usize, char)],
    i: usize,
    pos: usize,
) -> Result<(Tok, usize), FilterError> {
    let Some(n) = src.get(pos + 1..).and_then(|rest| rest.find(']')) else {
        return err(
            ErrorKind::Syntax,
            pos,
            "The right bracket was missing from a slice.",
        );
    };
    let ranges = slice::parse(src.get(pos + 1..pos + 1 + n).unwrap_or(""));
    let ranges = ranges.map_err(|message| FilterError {
        kind: ErrorKind::Syntax,
        offset: pos,
        message,
    })?;
    let end = chars.partition_point(|&(p, _)| p <= pos + 1 + n);
    Ok((Tok::Slice(ranges), end - i))
}

/// The text in quotes, normal or raw (`r"..."`), that starts at character `i` (byte `pos`), and
/// its length in characters.
fn quoted(
    src: &str,
    chars: &[(usize, char)],
    i: usize,
    pos: usize,
) -> Result<(Tok, usize), FilterError> {
    let raw = chars.get(i).is_some_and(|&(_, c)| c != '"');
    let first = i + 1 + usize::from(raw);
    let Some(j) = closing_quote(chars, first) else {
        return err(
            ErrorKind::Syntax,
            pos,
            "The final quote was missing from a quoted string.",
        );
    };
    let start = chars.get(first).map_or(src.len(), |&(p, _)| p);
    let end = chars.get(j).map_or(src.len(), |&(p, _)| p);
    let body = src.get(start..end).unwrap_or("");
    let text = if raw {
        body.as_bytes().to_vec()
    } else {
        unescape(body, pos)?
    };
    Ok((Tok::Str(text), j + 1 - i))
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
            ('.', Some('.'), _) => (Tok::DotDot, 2),
            ('+' | '*' | '%', ..) => {
                return err(ErrorKind::Unsupported, pos, ARITHMETIC);
            }
            ('#' | '@', ..) => {
                return err(
                    ErrorKind::Unsupported,
                    pos,
                    "the occurrence of a protocol (`#`) and raw values (`@`) are not supported yet",
                );
            }
            ('[', ..) => brackets(src, &chars, i, pos)?,
            ('"', ..) | ('r' | 'R', Some('"'), _) => quoted(src, &chars, i, pos)?,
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
                match body.as_slice() {
                    [b] => (Tok::Char(*b), j + 1 - i),
                    _ => return err(ErrorKind::Syntax, pos, "invalid character constant"),
                }
            }
            (c, ..) if is_word_char(c) => {
                let mut j = i;
                while at(j).is_some_and(is_word_char)
                    && (at(j), at(j + 1)) != (Some('.'), Some('.'))
                {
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

/// Whether `a` is a field without a value (or with one that is not read yet).
fn no_value(a: &Operand) -> bool {
    matches!(a, Operand::Field(d) if d.has_no_value())
}

fn looks_like_name(word: &str) -> bool {
    !word.contains(':') && !word.starts_with(|c: char| c.is_ascii_digit())
}

/// Whether tshark from 4.4 on takes a word in the place of a field for a literal: a number, bytes
/// with colons, an address, or hexadecimal digits that start with 0 (`0a`, but not `1a` or `0a-00`).
fn is_plain_literal(word: &str) -> bool {
    let hex = |t: &str| t.bytes().all(|b| b.is_ascii_hexdigit());
    let address = word.split('/').next().unwrap_or(word);
    is_number(word)
        || word.contains(':')
        || word.starts_with('0') && hex(word)
        || address.parse::<std::net::Ipv4Addr>().is_ok()
        || word.split('-').count() == 6 && word.split('-').all(|t| t.len() == 2 && hex(t))
}

fn unknown_name<T>(word: &str, pos: usize) -> Result<T, FilterError> {
    err(
        ErrorKind::UnknownField,
        pos,
        format!("\"{word}\" is neither a field nor a protocol name (or not supported yet)."),
    )
}

struct Parser {
    capture: CaptureFields,
    compat: Compat,
    toks: Vec<(Tok, usize)>,
    i: usize,
    end: usize,
    depth: usize,
    /// Boolean operators built so far; a long chain makes a deep tree for the evaluator.
    ops: usize,
    /// Slices, functions and masks of the operand being parsed.
    nested: usize,
    /// The `any` / `all` in front of the test being parsed.
    quant: Option<Quant>,
}

const MAX_DEPTH: usize = 200;
const MAX_OPS: usize = 5000;
/// The most ranges of a slice, and of slices of slices: how much longer than the field it may get.
const MAX_RANGES: usize = 100;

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
                if let ("any" | "all", Some((Tok::Word(_) | Tok::Str(_) | Tok::Char(_), _))) =
                    (w.as_str(), self.toks.get(self.i + 1))
                {
                    return self.quantified(w == "all");
                }
                if self.starts_operand() {
                    return self.test();
                }
                if let Some(p) = PROTOCOLS.iter().find(|p| **p == w) {
                    self.i += 1;
                    // tshark reads the bytes of a protocol in all of these.
                    if matches!(self.peek(), Some(Tok::Slice(_)))
                        || self.word_is("contains")
                        || self.word_is("matches")
                        || self.cmp_op_token().is_some()
                    {
                        return err(ErrorKind::Unsupported, pos, PROTOCOL_BYTES);
                    }
                    return Ok(Expr::Proto(p));
                }
                // Accepted before tshark 4.6.4, where it is not a protocol any more.
                if w == crate::registry::PKCS_1
                    && !matches!(self.compat, Compat::V46 | Compat::V46Early)
                {
                    self.i += 1;
                    return Ok(Expr::Proto(crate::registry::PKCS_1));
                }
                self.literal_first()
            }
            Some(Tok::Str(_) | Tok::Char(_)) => self.literal_first(),
            Some(Tok::LBrace) => err(ErrorKind::Unsupported, pos, ARITHMETIC),
            _ => self.unexpected(),
        }
    }

    /// `80 == tcp.port`: a literal on the left (from tshark 4.2 on), or a word that is nothing.
    fn literal_first(&mut self) -> Result<Expr, FilterError> {
        let (at, pos) = (self.i, self.pos());
        let word = match self.peek() {
            Some(Tok::Word(w)) => Some(w.clone()),
            _ => None,
        };
        // Up to 4.2 every word can be a literal here, later one that no name looks like.
        let named = |w: &String| looks_like_name(w);
        let unknown = |w: &str| unknown_name(w, pos);
        self.i += 1;
        if matches!(self.peek(), Some(Tok::Amp)) {
            return err(
                ErrorKind::Unsupported,
                self.pos(),
                "a constant on the left side of & is not supported yet",
            );
        }
        let op = self.cmp_op();
        self.i += usize::from(op.is_some());
        let (Some(op), true) = (op, self.starts_operand()) else {
            return match &word {
                Some(w) if named(w) && !w.starts_with('-') => unknown(w),
                _ => err(ErrorKind::Syntax, pos, "Constant expression is invalid."),
            };
        };
        match &word {
            _ if self.compat == Compat::V40 => {
                return err(
                    ErrorKind::Syntax,
                    pos,
                    "Left side of a comparison must be a field or function.",
                );
            }
            Some(w) if self.compat != Compat::V42 && named(w) => return unknown(w),
            _ => {}
        }
        let (lhs, rhs) = self.literal_and_operand(at)?;
        self.chain(Expr::Test(Test::Cmp(lhs, op, rhs.clone())), rhs)
    }

    /// The literal at token `at` and the operand at the next one, whose type it takes.
    fn literal_and_operand(&mut self, at: usize) -> Result<(Operand, Operand), FilterError> {
        let pos = self.pos();
        let rhs = self.operand()?;
        if let Operand::Field(def) = rhs {
            if def.has_no_value() {
                return self.valueless(def, "this", pos);
            }
        }
        let end = std::mem::replace(&mut self.i, at);
        let lhs = Operand::Const(self.literal_for(&rhs)?);
        self.i = end;
        Ok((lhs, rhs))
    }

    /// `any <test>` and `all <test>`. `any` is the default meaning of `==`, `>` and the like, and
    /// makes `!=` mean "some value differs"; `all` makes `==` mean "every value is equal" and `!=`
    /// "no value is equal".
    fn quantified(&mut self, all: bool) -> Result<Expr, FilterError> {
        self.i += 1;
        self.quant = Some(if all { Quant::All } else { Quant::Any });
        let r = if self.starts_operand() {
            self.test()
        } else {
            self.literal_first()
        };
        self.quant = None;
        match r? {
            Expr::Test(Test::Present(_) | Test::NonZero(_)) | Expr::Proto(_) => err(
                ErrorKind::Syntax,
                self.end,
                "Unexpected end of filter expression.",
            ),
            e => Ok(e),
        }
    }

    fn quant(&self) -> Quant {
        self.quant.unwrap_or(Quant::Any)
    }

    fn cmp_op(&self) -> Option<CmpOp> {
        let op = self.cmp_op_token()?;
        Some(match (self.quant, op) {
            (Some(Quant::Any), CmpOp::AllNe) => CmpOp::AnyNe,
            (Some(Quant::Any), CmpOp::AllEq) => CmpOp::AnyEq,
            (Some(Quant::All), CmpOp::AnyEq) => CmpOp::AllEq,
            (Some(Quant::All), CmpOp::AnyNe) => CmpOp::AllNe,
            (Some(Quant::All), CmpOp::Gt) => CmpOp::AllGt,
            (Some(Quant::All), CmpOp::Ge) => CmpOp::AllGe,
            (Some(Quant::All), CmpOp::Lt) => CmpOp::AllLt,
            (Some(Quant::All), CmpOp::Le) => CmpOp::AllLe,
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

    /// The field at the next token.
    fn field(&self) -> Option<&'static FieldDef> {
        match self.peek() {
            Some(Tok::Word(w)) => lookup_as(w, self.compat, self.capture),
            _ => None,
        }
    }

    /// Whether a field or a function call comes next.
    fn starts_operand(&self) -> bool {
        self.field().is_some()
            || self.word_is("frame")
            || matches!(self.peek(), Some(Tok::Word(w)) if !PROTOCOLS.contains(&w.as_str()))
                && matches!(self.toks.get(self.i + 1), Some((Tok::LParen, _)))
    }

    /// One more slice, function or `&`: the evaluator walks them recursively.
    fn deeper(&mut self) -> Result<(), FilterError> {
        self.nested += 1;
        if self.nested > MAX_DEPTH {
            return err(
                ErrorKind::Syntax,
                self.pos(),
                "expression nested too deeply",
            );
        }
        Ok(())
    }

    /// A field or function call with its slices and masks.
    fn operand(&mut self) -> Result<Operand, FilterError> {
        self.nested = 0;
        self.masked()
    }

    fn masked(&mut self) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let mut a = self.sliced()?;
        while matches!(self.peek(), Some(Tok::Amp)) {
            self.i += 1;
            self.deeper()?;
            let ty = a.ty();
            if !matches!(
                ty,
                FieldType::Uint(_)
                    | FieldType::Ipv4
                    | FieldType::Ipv6
                    | FieldType::Mac
                    | FieldType::Bytes
            ) || no_value(&a)
                || matches!(a, Operand::Frame)
            {
                return err(
                    ErrorKind::Type,
                    pos,
                    format!("{} cannot participate in a bitwise AND", name(&a)),
                );
            }
            if self.starts_operand() {
                return err(
                    ErrorKind::Unsupported,
                    self.pos(),
                    "a field on the right side of & is not supported yet",
                );
            }
            // (the field's own width limits the mask, not what the result is compared with)
            let ty = match &a {
                Operand::And(b, _) => b.ty(),
                _ => ty,
            };
            a = Operand::And(Box::new(a), self.mask(ty)?);
        }
        Ok(a)
    }

    /// The literal on the right of `&`. Up to 4.2 it is a bare word, from 4.4 on it can be in quotes
    /// and a word is a name unless it cannot be one.
    fn mask(&mut self, ty: FieldType) -> Result<Value, FilterError> {
        match self.peek() {
            Some(Tok::Str(_) | Tok::Char(_)) if self.compat.is_40_or_42() => {
                return err(
                    ErrorKind::Type,
                    self.pos(),
                    "a text cannot participate in a bitwise AND",
                );
            }
            Some(Tok::Word(w)) if !self.compat.is_40_or_42() && !is_plain_literal(w) => {
                return unknown_name(w, self.pos());
            }
            _ => {}
        }
        self.literal_operand(ty)
    }

    fn sliced(&mut self) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let mut a = match self.field() {
            Some(def) => {
                self.i += 1;
                Operand::Field(def)
            }
            None if self.word_is("frame") => {
                self.i += 1;
                Operand::Frame
            }
            None => self.function()?,
        };
        while let Some(Tok::Slice(ranges)) = self.peek().cloned() {
            self.deeper()?;
            if !is_sequence(a.ty()) {
                return err(
                    ErrorKind::Type,
                    pos,
                    format!("{} cannot be sliced into a sequence of bytes.", name(&a)),
                );
            }
            if a.copies().saturating_mul(ranges.len()) > MAX_RANGES {
                return err(
                    ErrorKind::Syntax,
                    self.pos(),
                    "a slice with too many ranges",
                );
            }
            self.i += 1;
            a = Operand::Slice(Box::new(a), ranges, self.unit());
        }
        Ok(a)
    }

    /// tshark 4.0 measures a text in bytes.
    fn unit(&self) -> Unit {
        if self.compat == Compat::V40 {
            Unit::Bytes
        } else {
            Unit::Chars
        }
    }

    fn function(&mut self) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let Some(Tok::Word(f)) = self.peek().cloned() else {
            return self.unexpected();
        };
        if matches!(
            f.as_str(),
            "max" | "min" | "abs" | "string" | "float" | "double"
        ) {
            return err(
                ErrorKind::Unsupported,
                pos,
                format!("the function {f}() is not supported yet"),
            );
        }
        if !matches!(f.as_str(), "len" | "count" | "upper" | "lower") {
            return err(
                ErrorKind::Syntax,
                pos,
                format!("Function '{f}' does not exist"),
            );
        }
        self.i += 2;
        self.deeper()?;
        let apos = self.pos();
        if matches!(self.peek(), Some(Tok::RParen)) {
            return err(
                ErrorKind::Syntax,
                apos,
                format!("Function {f} needs at least 1 arguments."),
            );
        }
        let whole = self.word_is("frame") && f != "count";
        if matches!(self.peek(), Some(Tok::Word(w)) if !whole && PROTOCOLS.contains(&w.as_str())) {
            return err(
                ErrorKind::Unsupported,
                apos,
                format!("{f}() of a protocol is not supported yet"),
            );
        }
        // Up to 4.2 a function takes a field alone, `count` does in every release.
        let nested = f != "count" && !self.compat.is_40_or_42();
        let arg = if nested && self.starts_operand() {
            self.masked()?
        } else if let Some(def) = self.field() {
            self.i += 1;
            Operand::Field(def)
        } else if whole {
            self.i += 1;
            Operand::Frame
        } else {
            return match self.peek() {
                Some(Tok::Word(w)) if looks_like_name(w) => unknown_name(w, apos),
                _ => err(
                    ErrorKind::Type,
                    apos,
                    format!("Only fields can be used as parameter for {f}()"),
                ),
            };
        };
        if !matches!(self.peek(), Some(Tok::RParen)) {
            return match self.peek() {
                Some(Tok::Comma) => err(
                    ErrorKind::Syntax,
                    self.pos(),
                    format!("Function {f} can only accept 1 arguments."),
                ),
                Some(Tok::Slice(_) | Tok::Amp) => err(
                    ErrorKind::Type,
                    apos,
                    format!("Only fields can be used as parameter for {f}()"),
                ),
                _ => self.unexpected(),
            };
        }
        self.i += 1;
        let ty = arg.ty();
        if let (true, Operand::Field(def)) = (f != "count" && no_value(&arg), &arg) {
            return self.valueless(def, &format!("{f}()"), apos);
        }
        match (f.as_str(), arg) {
            ("count", Operand::Field(def)) => Ok(Operand::Count(def)),
            ("upper", arg) if ty == FieldType::Str => Ok(Operand::Upper(Box::new(arg))),
            ("lower", arg) if ty == FieldType::Str => Ok(Operand::Lower(Box::new(arg))),
            ("len", arg) if is_sequence(ty) => Ok(Operand::Len(Box::new(arg), self.unit())),
            // tshark 4.0 gives a number that has nothing to do with the value.
            ("len", arg) if self.compat == Compat::V40 => err(
                ErrorKind::Unsupported,
                apos,
                format!("len() of {} is not supported", name(&arg)),
            ),
            (_, arg) => err(
                ErrorKind::Type,
                apos,
                format!("{} does not support the {f}() function", name(&arg)),
            ),
        }
    }

    /// A field or something computed, on its own or in a test.
    fn test(&mut self) -> Result<Expr, FilterError> {
        let pos = self.pos();
        let lhs = self.operand()?;
        if let Operand::Field(def) = lhs {
            if def.has_no_value() {
                self.no_comparison(def, pos)?;
            }
        }
        if let Some(op) = self.cmp_op() {
            self.i += 1;
            let rhs = self.right(&lhs)?;
            return self.chain(Expr::Test(Test::Cmp(lhs, op, rhs.clone())), rhs);
        }
        let op_pos = self.pos();
        let next = self.toks.get(self.i + 1).map(|(t, _)| t);
        let in_next = matches!(next, Some(Tok::Word(w)) if w == "in");
        match self.peek().cloned() {
            Some(Tok::Word(w)) if w == "contains" => {
                self.i += 1;
                self.contains(lhs, op_pos)
            }
            Some(Tok::Word(w)) if w == "matches" => {
                self.i += 1;
                self.matches(lhs, op_pos)
            }
            Some(Tok::Tilde) => {
                self.i += 1;
                self.matches(lhs, op_pos)
            }
            Some(Tok::Word(w)) if w == "in" => {
                self.i += 1;
                self.set(&lhs, false)
            }
            Some(Tok::Word(w)) if w == "not" && in_next => {
                self.i += 2;
                self.set(&lhs, true)
            }
            Some(Tok::Not) if in_next => {
                self.i += 2;
                self.set(&lhs, true)
            }
            _ => self.alone(lhs, pos),
        }
    }

    /// An operand that no operator follows.
    fn alone(&self, a: Operand, pos: usize) -> Result<Expr, FilterError> {
        match a {
            Operand::Field(def) => Ok(Expr::Test(Test::Present(def))),
            Operand::Frame => Ok(Expr::Proto("frame")),
            Operand::Len(..) | Operand::Count(_) | Operand::Upper(_) | Operand::Lower(_)
                if self.compat.is_40_or_42() =>
            {
                err(
                    ErrorKind::Syntax,
                    pos,
                    "You cannot test whether a function is present: compare it with a value.",
                )
            }
            a => Ok(Expr::Test(Test::NonZero(a))),
        }
    }

    /// `a < b < c` is `a < b and b < c`.
    fn chain(&mut self, first: Expr, middle: Operand) -> Result<Expr, FilterError> {
        let (mut e, mut lhs) = (first, middle);
        while let Some(op) = self.cmp_op() {
            // (a literal is one token, the one before the operator)
            let literal = matches!(lhs, Operand::Const(_)).then(|| self.i.saturating_sub(1));
            self.i += 1;
            self.count_op()?;
            let rhs = match literal {
                None => self.right(&lhs)?,
                Some(at) if self.starts_operand() && self.compat != Compat::V40 => {
                    let rhs;
                    (lhs, rhs) = self.literal_and_operand(at)?;
                    rhs
                }
                Some(_) => {
                    return err(
                        ErrorKind::Syntax,
                        self.pos(),
                        "Constant expression is invalid.",
                    );
                }
            };
            let next = Expr::Test(Test::Cmp(lhs, op, rhs.clone()));
            e = Expr::And(Box::new(e), Box::new(next));
            lhs = rhs;
        }
        Ok(e)
    }

    /// The right side of a comparison with `lhs`: an operand, or a literal of its type.
    fn right(&mut self, lhs: &Operand) -> Result<Operand, FilterError> {
        if matches!(self.peek(), Some(Tok::LBrace)) {
            return err(ErrorKind::Unsupported, self.pos(), ARITHMETIC);
        }
        if !self.starts_operand() {
            return self.literal_for(lhs).map(Operand::Const);
        }
        let pos = self.pos();
        let rhs = self.operand()?;
        if !self.compatible(lhs, &rhs) || no_value(&rhs) {
            return err(
                ErrorKind::Type,
                pos,
                format!(
                    "{} and {} are not of compatible types.",
                    name(lhs),
                    name(&rhs)
                ),
            );
        }
        Ok(rhs)
    }

    /// Whether the operands can be compared. The bytes of the frame are not a byte string like those
    /// of a field: only a slice takes them, and on 4.0 they take a slice.
    fn compatible(&self, l: &Operand, r: &Operand) -> bool {
        let slice = |a: &Operand| matches!(a, Operand::Slice(..)) && a.ty() == FieldType::Bytes;
        match (l, r) {
            (Operand::Frame, Operand::Frame) => true,
            (Operand::Frame, r) => self.compat == Compat::V40 && slice(r),
            (l, Operand::Frame) => slice(l),
            _ => self.comparable(l.ty(), r.ty()),
        }
    }

    /// A literal to compare with `a`. From 4.4 on a number is a byte for a field, but not for the
    /// frame.
    fn literal_for(&mut self, a: &Operand) -> Result<Value, FilterError> {
        match self.peek() {
            Some(Tok::Word(w))
                if matches!(a, Operand::Frame) && !self.compat.is_40_or_42() && is_number(w) =>
            {
                err(
                    ErrorKind::Type,
                    self.pos(),
                    format!("{w} is a number: write the bytes as 47:45 or in quotes"),
                )
            }
            _ => self.literal_operand(a.ty()),
        }
    }

    /// Whether values of these types can be compared: bytes with an address made of bytes on the
    /// right, on 4.0 also with a text and on either side.
    fn comparable(&self, l: FieldType, r: FieldType) -> bool {
        use FieldType::{Bytes, Ipv4, Ipv6, Mac, Str, Uint};
        match (l, r) {
            (Uint(_), Uint(_)) | (Bytes | Mac, Bytes | Mac) | (Bytes, Ipv4 | Ipv6) => true,
            (Bytes, Str) | (Str | Ipv4 | Ipv6, Bytes) => self.compat == Compat::V40,
            _ => l == r,
        }
    }

    /// The error for an operator behind the field `def` at `pos`, which has no value (#1108).
    fn no_comparison(&self, def: &FieldDef, pos: usize) -> Result<(), FilterError> {
        let next = self.toks.get(self.i + 1).map(|(t, _)| t);
        let in_next = matches!(next, Some(Tok::Word(w)) if w == "in");
        let op = match self.peek() {
            Some(Tok::Word(w)) if matches!(w.as_str(), "in" | "contains" | "matches") => w.clone(),
            Some(Tok::Word(w)) if w == "not" && in_next => "not in".to_owned(),
            Some(Tok::Not) if in_next => "not in".to_owned(),
            Some(Tok::Word(w)) if self.cmp_op_token().is_some() => w.clone(),
            Some(Tok::Tilde) => "~".to_owned(),
            Some(t) if self.cmp_op_token().is_some() => describe(t).replace('"', ""),
            _ => return Ok(()),
        };
        self.valueless(def, &op, pos)
    }

    /// The error for a field without a value in a comparison.
    fn valueless<T>(&self, def: &FieldDef, op: &str, pos: usize) -> Result<T, FilterError> {
        let bytes = matches!(self.compat, Compat::V46 | Compat::V46Early);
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
        let value = match self.peek() {
            Some(Tok::Word(w))
                if PROTOCOLS.contains(&w.as_str())
                    || ty != FieldType::Bytes && HEX_PROTOCOLS.contains(&w.as_str()) =>
            {
                return if ty == FieldType::Bytes {
                    err(ErrorKind::Unsupported, pos, PROTOCOL_BYTES)
                } else {
                    err(
                        ErrorKind::Type,
                        pos,
                        format!("{w} is a protocol and not of a compatible type."),
                    )
                };
            }
            Some(Tok::Word(w)) if ty == FieldType::Bytes && HEX_PROTOCOLS.contains(&w.as_str()) => {
                let bytes = if w.len() == 2 {
                    format!("0x{w}")
                } else {
                    "\"\\x..\"".to_owned()
                };
                return err(
                    ErrorKind::Unsupported,
                    pos,
                    format!("{w} is the name of a protocol in tshark: write the bytes as {bytes}"),
                );
            }
            Some(Tok::Word(w)) => literal_as(self.compat, ty, w),
            Some(Tok::Str(s)) => match ty {
                FieldType::Str => Ok(Value::Str(s.clone())),
                FieldType::Bytes => Ok(Value::Bytes(s.clone())),
                _ => crate::value::parse_literal(ty, &String::from_utf8_lossy(s), true),
            },
            Some(Tok::Char(c)) => match ty {
                FieldType::Uint(_) => Ok(Value::Uint(u64::from(*c))),
                FieldType::Bool => Ok(Value::Bool(*c != 0)),
                FieldType::Str => Ok(Value::Str(vec![*c])),
                FieldType::Bytes => Ok(Value::Bytes(vec![*c])),
                _ => Err(LiteralError::Bad(
                    "a character constant does not fit this field".to_owned(),
                )),
            },
            _ => return self.unexpected(),
        };
        self.i += 1;
        match value {
            Ok(v) => Ok(v),
            Err(LiteralError::Bad(m)) => err(ErrorKind::Type, pos, m),
            Err(LiteralError::Unsupported(m)) => err(ErrorKind::Unsupported, pos, m),
        }
    }

    fn contains(&mut self, lhs: Operand, op_pos: usize) -> Result<Expr, FilterError> {
        let pos = self.pos();
        if !matches!(lhs.ty(), FieldType::Str | FieldType::Bytes | FieldType::Mac) {
            return err(
                ErrorKind::Type,
                op_pos,
                format!("{} cannot participate in contains comparison", name(&lhs)),
            );
        }
        let needle = match (lhs.ty(), self.peek()) {
            // Some bytes of the address, not a whole one.
            (FieldType::Mac, Some(Tok::Word(w))) if !self.starts_operand() => {
                let bytes = if !self.compat.is_40_or_42() && is_number(w) {
                    Err(format!("{w} cannot be converted to an Ethernet address"))
                } else {
                    parse_bytes(self.compat, w)
                };
                self.i += 1;
                match bytes {
                    Ok(b) => Operand::Const(Value::Bytes(b)),
                    Err(m) => return err(ErrorKind::Type, pos, m),
                }
            }
            (FieldType::Mac, Some(Tok::Str(_))) => {
                return err(
                    ErrorKind::Type,
                    pos,
                    "a text cannot be converted to an Ethernet address",
                );
            }
            _ => self.right(&lhs)?,
        };
        Ok(Expr::Test(Test::Contains(lhs, needle, self.quant())))
    }

    fn matches(&mut self, lhs: Operand, op_pos: usize) -> Result<Expr, FilterError> {
        if !matches!(lhs.ty(), FieldType::Str | FieldType::Bytes | FieldType::Mac) {
            return err(
                ErrorKind::Type,
                op_pos,
                format!("{} cannot participate in matches comparison", name(&lhs)),
            );
        }
        let pos = self.pos();
        let Some(Tok::Str(pattern)) = self.peek() else {
            return err(
                ErrorKind::Syntax,
                pos,
                "Matches requires a double quoted string on the right side.",
            );
        };
        let re = Regex::from_bytes(pattern);
        self.i += 1;
        match re {
            Ok(re) => Ok(Expr::Test(Test::Matches(lhs, re, self.quant()))),
            Err(e) => err(
                ErrorKind::Type,
                pos,
                format!("invalid regular expression: {}", e.0),
            ),
        }
    }

    /// A bound or a value of a set.
    fn element(&mut self, lhs: &Operand) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let a = self.right(lhs)?;
        match a {
            Operand::Slice(..) => err(
                ErrorKind::Syntax,
                pos,
                "A slice may not appear inside a set.",
            ),
            Operand::And(..) if self.compat == Compat::V40 => err(
                ErrorKind::Syntax,
                pos,
                "\"&\" was unexpected in this context.",
            ),
            a => Ok(a),
        }
    }

    /// `lhs in { items }`, or `not in`.
    fn set(&mut self, lhs: &Operand, negated: bool) -> Result<Expr, FilterError> {
        let there = match lhs {
            Operand::Field(def) => Expr::Test(Test::Present(def)),
            Operand::Frame => Expr::Always,
            _ => {
                return err(
                    ErrorKind::Syntax,
                    self.pos(),
                    "Only a field may be tested for membership in a set.",
                );
            }
        };
        if !matches!(self.peek(), Some(Tok::LBrace)) {
            return self.unexpected();
        }
        let mut items = Vec::new();
        loop {
            self.i += 1;
            let lo = self.element(lhs)?;
            items.push(if matches!(self.peek(), Some(Tok::DotDot)) {
                self.i += 1;
                SetItem::Range(lo, self.element(lhs)?)
            } else {
                SetItem::One(lo)
            });
            match self.peek() {
                Some(Tok::Comma) => {}
                Some(Tok::RBrace) => break,
                _ => return self.unexpected(),
            }
        }
        self.i += 1;
        // Up to 4.0 `not in` is true without the field, and `all f in {a, b}` asks whether every
        // value is `a` or every value is `b`.
        let old = self.compat == Compat::V40;
        let all = self.quant() == Quant::All;
        let test = |items, q| Expr::Test(Test::In(lhs.clone(), items, q));
        Ok(match (negated, old) {
            (true, true) => Expr::Not(Box::new(test(items, Quant::Any))),
            (true, false) => Expr::And(
                Box::new(there),
                Box::new(Expr::Not(Box::new(test(items, self.quant())))),
            ),
            (false, true) if all => {
                let mut each = items.into_iter().map(|item| test(vec![item], Quant::All));
                let first = each.next().unwrap_or(Expr::Always);
                each.try_fold(first, |a, b| {
                    self.count_op()?;
                    Ok(Expr::Or(Box::new(a), Box::new(b)))
                })?
            }
            (false, _) => test(items, self.quant()),
        })
    }
}

const ARITHMETIC: &str = "arithmetic is not supported yet";
const PROTOCOL_BYTES: &str = "the bytes of a protocol are not supported yet";

/// Protocol names of tshark that read like bytes. `eth.src[0] == ff` compares with the bytes of
/// that protocol there and finds nothing.
const HEX_PROTOCOLS: &[&str] = &[
    "a11", "a21", "a615a", "aaf", "acf", "adb", "bfd", "c1222", "c15", "dc", "dcc", "e100", "e164",
    "e212", "fc", "fc00", "fefd", "ff",
];

/// Whether values of the type are made of bytes or characters.
fn is_sequence(ty: FieldType) -> bool {
    use FieldType::{Bytes, Ipv4, Ipv6, Mac, Str};
    matches!(ty, Str | Bytes | Mac | Ipv4 | Ipv6)
}

/// What an error calls an operand.
fn name(a: &Operand) -> String {
    match a {
        Operand::Field(d) => d.name.to_owned(),
        Operand::Frame => "frame".to_owned(),
        Operand::Const(_) => "a constant".to_owned(),
        Operand::And(a, _) => format!("{} & ..", name(a)),
        Operand::Slice(a, ..) => format!("{}[..]", name(a)),
        Operand::Len(a, _) => format!("len({})", name(a)),
        Operand::Count(d) => format!("count({})", d.name),
        Operand::Upper(a) => format!("upper({})", name(a)),
        Operand::Lower(a) => format!("lower({})", name(a)),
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
        Tok::DotDot => "..",
        Tok::Slice(_) => "[",
        Tok::Word(w) => return format!("\"{w}\""),
        Tok::Str(s) => return format!("\"{}\"", String::from_utf8_lossy(s)),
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
    parse_as(src, Compat::default(), CaptureFields::None)
}

pub(crate) fn parse_as(
    src: &str,
    compat: Compat,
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
        nested: 0,
        quant: None,
    };
    let e = p.expr()?;
    if p.i < p.toks.len() {
        return p.unexpected();
    }
    Ok(e)
}
