//! Lexer and parser: filter text to [`Expr`].
//!
//! Grammar (precedence from loosest): `or`/`||`, `xor`/`^^`, `and`/`&&`, `not`/`!`, then a
//! parenthesised expression, a bare protocol or operand, or a test
//! `operand (== != === !== > >= < <= eq ne gt ge lt le any_eq all_eq any_ne all_ne) operand`
//! (also chained, `1 < a < 5`), `operand contains operand`, `operand matches "regex"` (or `~`),
//! `field [not] in {a, b, lo..hi}`; `any` or `all` can stand in front of a test.
//!
//! An operand is a field or `len(..)`, `count(..)`, `upper(..)`, `lower(..)`, followed by any
//! number of slices `[0:3]`. In a comparison and in a set it can be a calculation: `&`, then `+` and
//! `-`, then `*`, `/` and `%`, then a sign, with braces around a part (`{ip.ttl + 1} * 2`).
//! Literals take the type of the operand they are compared with; what a word means differs
//! between tshark releases (`literal_as`).
//!
//! Wireshark syntax that is valid but not implemented here (the bytes and the occurrence of a
//! protocol, products of times) fails with [`ErrorKind::Unsupported`], never silently.

mod functions;
mod named;
mod terms;

use self::terms::{Kind, Term};
use crate::Supplied;
use crate::ast::{Calc, CmpOp, Expr, Extreme, Operand, Quant, SetItem, Test, Unit, Written};
use crate::dates;
use crate::error::{ErrorKind, FilterError};
use crate::layers::FieldRef;
use crate::number::{is_46, is_number, takes_exponent};
use crate::regex::Regex;
use crate::registry::{FRAME, FieldDef, PROTOCOLS, data_of, lookup_as};
use crate::slice::{self, SliceRange};
use crate::value::{FieldType, LiteralError, Value, literal_as, parse_bytes, quoted_as};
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
    Plus,
    /// `-` in front of a word; inside of it, it is a part of the word (`02-00-..`).
    Minus,
    Star,
    Slash,
    Percent,
    Tilde,
    /// `..` between the ends of a range in a set.
    DotDot,
    /// `[0:3]`: brackets with everything between them.
    Slice(Vec<SliceRange>),
    /// `#2` or `#[1-2]`: some layers of a protocol.
    Layers(Vec<SliceRange>),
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

/// The number of a layer, `#2`, at character `i` (byte `pos`), and its length in characters.
fn layer(
    src: &str,
    chars: &[(usize, char)],
    i: usize,
    pos: usize,
) -> Result<(Tok, usize), FilterError> {
    let digits = chars.iter().skip(i + 1);
    let n = digits.take_while(|(_, c)| c.is_ascii_digit()).count();
    let syntax = |message| FilterError {
        kind: ErrorKind::Syntax,
        offset: pos,
        message,
    };
    if n == 0 {
        return Err(syntax(match chars.get(i + 1) {
            Some((_, c)) => format!("Expected digit or \"[\", not \"{c}\""),
            None => "Unexpected end of filter expression.".to_owned(),
        }));
    }
    let number = src.get(pos + 1..=pos + n).unwrap_or_default();
    let ranges = slice::parse(number).map_err(syntax)?;
    Ok((Tok::Layers(ranges), n + 1))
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

/// The length of the plus sign and the digits behind it in an exponent (`1.5e+2`), 0 without digits.
fn exponent(behind: &[(usize, char)]) -> usize {
    let digits = behind.iter().take_while(|(_, c)| c.is_ascii_digit());
    match digits.count() {
        0 => 0,
        n => n + 1,
    }
}

fn lex(src: &str, compat: Compat) -> Result<Vec<(Tok, usize)>, FilterError> {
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
            ('+', ..) => (Tok::Plus, 1),
            ('-', ..) => (Tok::Minus, 1),
            ('*', ..) => (Tok::Star, 1),
            ('/', ..) => (Tok::Slash, 1),
            ('%', ..) => (Tok::Percent, 1),
            ('#', Some('['), _) => match brackets(src, &chars, i + 1, pos + 1)? {
                (Tok::Slice(ranges), len) => (Tok::Layers(ranges), len + 1),
                other => other,
            },
            ('#', ..) => layer(src, &chars, i, pos)?,
            ('@', ..) => {
                return err(
                    ErrorKind::Unsupported,
                    pos,
                    "raw values (`@`) are not supported yet",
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
                let text = |j| {
                    let end = chars.get(j).map_or(src.len(), |&(p, _)| p);
                    src.get(pos..end).unwrap_or("")
                };
                // (4.0 does not know the plus sign of an exponent)
                if compat != Compat::V40 && at(j) == Some('+') && takes_exponent(text(j)) {
                    j += exponent(chars.get(j + 1..).unwrap_or_default());
                }
                (Tok::Word(text(j).to_string()), j - i)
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

/// Whether one side of a comparison can start with the token, other than with a field.
fn starts_side(t: &Tok) -> bool {
    matches!(
        t,
        Tok::Word(_) | Tok::Str(_) | Tok::Char(_) | Tok::LBrace | Tok::Plus | Tok::Minus
    )
}

fn looks_like_name(word: &str) -> bool {
    !word.contains(':') && !word.starts_with(|c: char| c.is_ascii_digit())
}

/// Whether tshark from 4.4 on takes a word in the place of a field for a literal: a number, bytes
/// with colons, an address, or hexadecimal digits that start with 0 (`0a`, but not `1a` or `0a-00`).
fn is_plain_literal(word: &str, compat: Compat) -> bool {
    let hex = |t: &str| t.bytes().all(|b| b.is_ascii_hexdigit());
    let address = word.split('/').next().unwrap_or(word);
    is_number(compat, word)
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

struct Parser<'z> {
    supplied: Supplied<'z>,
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

impl Parser<'_> {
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
                let next = self.toks.get(self.i + 1).map(|(t, _)| t);
                if matches!(w.as_str(), "any" | "all") && next.is_some_and(starts_side) {
                    return self.quantified(w == "all");
                }
                if self.starts_operand() {
                    return self.test();
                }
                if let Some(p) = PROTOCOLS.iter().find(|p| **p == w) {
                    self.i += 1;
                    if matches!(self.peek(), Some(Tok::Layers(_))) {
                        return layers_unknown(p, pos);
                    }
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
                self.test()
            }
            Some(t) if starts_side(&t) => self.test(),
            _ => self.unexpected(),
        }
    }

    /// `any <test>` and `all <test>`. `any` is the default meaning of `==`, `>` and the like, and
    /// makes `!=` mean "some value differs"; `all` makes `==` mean "every value is equal" and `!=`
    /// "no value is equal".
    fn quantified(&mut self, all: bool) -> Result<Expr, FilterError> {
        self.i += 1;
        self.quant = Some(if all { Quant::All } else { Quant::Any });
        let r = self.test();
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
            Some(Tok::Word(w)) => lookup_as(w, self.compat, &self.supplied),
            _ => None,
        }
    }

    /// The protocol at the next token, if a filter can read its bytes.
    fn protocol(&self) -> Option<&'static FieldDef> {
        match self.peek() {
            Some(Tok::Word(w)) => data_of(w),
            _ => None,
        }
    }

    /// Whether a field, a protocol with bytes or a function call comes next.
    fn starts_operand(&self) -> bool {
        self.field().is_some()
            || self.word_is("frame")
            || self.protocol().is_some()
            || matches!(self.peek(), Some(Tok::Word(w)) if !PROTOCOLS.contains(&w.as_str()))
                && matches!(self.toks.get(self.i + 1), Some((Tok::LParen, _)))
    }

    /// A field or a function call with its slices.
    fn sliced(&mut self) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let a = match self.part_of_frame()? {
            Some(a) => a,
            None => self.function()?,
        };
        self.slices(a, pos)
    }

    /// A field or the bytes of the frame or of a protocol, maybe in some of its layers alone, if
    /// that comes next.
    fn part_of_frame(&mut self) -> Result<Option<Operand>, FilterError> {
        let pos = self.pos();
        let (a, def) = match (self.field(), self.protocol()) {
            (Some(def), _) => (Operand::Field(def.into()), def),
            _ if self.word_is("frame") => (Operand::Frame, &FRAME),
            (_, Some(def)) => (Operand::Layer(def.into()), def),
            _ => return Ok(None),
        };
        self.i += 1;
        let Some(Tok::Layers(ranges)) = self.peek().cloned() else {
            return Ok(Some(a));
        };
        self.i += 1;
        let Some(part) = FieldRef::from(def).in_layers(ranges) else {
            return layers_unknown(def.name, pos);
        };
        Ok(Some(match a {
            Operand::Field(_) => Operand::Field(part),
            Operand::Frame if !part.has_layers() => Operand::Frame,
            _ => Operand::Layer(part),
        }))
    }

    /// The slices behind the operand `a`, which starts at `pos`.
    fn slices(&mut self, mut a: Operand, pos: usize) -> Result<Operand, FilterError> {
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

    /// A field or something computed, on its own or in a test.
    fn test(&mut self) -> Result<Expr, FilterError> {
        let pos = self.pos();
        let side = self.side()?;
        if let Kind::Value(Operand::Field(def)) = &side.bare().kind {
            if def.has_no_value() {
                self.no_comparison(def, pos)?;
            }
        }
        if let Some(op) = self.cmp_op() {
            return self.comparisons(side, op);
        }
        let lhs = match &side.kind {
            Kind::Value(_) | Kind::Call(..) => self.resolve(&side, None)?,
            _ => {
                let a = self.resolve(&side, None)?;
                return self.alone(a, pos);
            }
        };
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
            Operand::Layer(def) if def.has_layers() => Ok(Expr::Test(Test::Present(def))),
            Operand::Frame => Ok(Expr::Proto("frame")),
            Operand::Layer(def) => Ok(Expr::Proto(def.name)),
            Operand::Len(..)
            | Operand::Count(_)
            | Operand::Upper(_)
            | Operand::Lower(_)
            | Operand::Extreme(..)
            | Operand::Abs(..)
            | Operand::Written(..)
            | Operand::Name(..)
            | Operand::Address(..)
            | Operand::Float(..)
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

    /// The comparisons that start with `lhs <op>`: `a < b < c` is `a < b and b < c`.
    fn comparisons(&mut self, lhs: Term, op: CmpOp) -> Result<Expr, FilterError> {
        let mut middle = lhs;
        let mut found = None;
        let mut next = Some(op);
        while let Some(op) = next {
            self.i += 1;
            let rhs = self.side()?;
            let test = self.comparison(&middle, op, &rhs)?;
            found = Some(match found {
                None => test,
                Some(e) => {
                    self.count_op()?;
                    Expr::And(Box::new(e), Box::new(test))
                }
            });
            middle = rhs;
            next = self.cmp_op();
        }
        found.map_or_else(|| self.unexpected(), Ok)
    }

    fn comparison(&mut self, l: &Term, op: CmpOp, r: &Term) -> Result<Expr, FilterError> {
        self.check_left(l)?;
        let (lhs, rhs) = if l.is_constant() {
            self.constant_first(l, r)?;
            if let Some((lhs, rhs)) = self.named_sides((l, r), op, true)? {
                return Ok(Expr::Test(Test::Cmp(lhs, op, rhs)));
            }
            let rhs = self.resolve(r, None)?;
            if let Operand::Field(def) = &rhs {
                if def.has_no_value() {
                    return self.valueless(def, "this", self.offset(r.at));
                }
            }
            (self.resolve(l, Some(&rhs))?, rhs)
        } else {
            if let Some((lhs, rhs)) = self.named_sides((l, r), op, false)? {
                return Ok(Expr::Test(Test::Cmp(lhs, op, rhs)));
            }
            let lhs = self.resolve(l, None)?;
            let rhs = self.resolve(r, Some(&lhs))?;
            (lhs, rhs)
        };
        if !l.is_constant() && !r.is_constant() {
            self.check_sides(&lhs, &rhs, self.offset(r.at))?;
        }
        let ordered = !matches!(
            op,
            CmpOp::AnyEq | CmpOp::AllEq | CmpOp::AnyNe | CmpOp::AllNe
        );
        let nan = |a: &Operand| matches!(a, Operand::Const(Value::Double(x)) if x.get().is_nan());
        if ordered && is_46(self.compat) && (nan(&lhs) || nan(&rhs)) {
            return err(
                ErrorKind::Type,
                self.offset(if nan(&lhs) { l.at } else { r.at }),
                "NaN cannot be used in ordered comparisons",
            );
        }
        Ok(Expr::Test(Test::Cmp(lhs, op, rhs)))
    }

    /// Whether a comparison can start with the literals `l`: from tshark 4.2 on, before a field
    /// (`80 == tcp.port`).
    fn constant_first(&self, l: &Term, r: &Term) -> Result<(), FilterError> {
        let pos = self.offset(l.at);
        let word = match (&l.bare().kind, self.toks.get(l.bare().at)) {
            (Kind::Literal, Some((Tok::Word(w), _))) => Some(w),
            _ => None,
        };
        if r.is_constant() {
            return self.constant(l);
        }
        match word {
            _ if self.compat == Compat::V40 => err(
                ErrorKind::Syntax,
                pos,
                "Left side of a comparison must be a field or function.",
            ),
            // Up to 4.2 every word can be a literal here, later one that no name looks like.
            Some(w)
                if self.compat != Compat::V42
                    && looks_like_name(w)
                    && !is_number(self.compat, w) =>
            {
                unknown_name(w, pos)
            }
            _ if self.compat == Compat::V42 && !matches!(l.bare().kind, Kind::Literal) => err(
                ErrorKind::Syntax,
                pos,
                "Constant expression is invalid on the left side.",
            ),
            _ => Ok(()),
        }
    }

    /// What `lhs contains` looks for: a field, a function or a literal of its type.
    fn right(&mut self, lhs: &Operand) -> Result<Operand, FilterError> {
        if !self.starts_operand() {
            if matches!(self.peek(), Some(Tok::Word(w)) if terms::is_keyword(w, self.compat)) {
                return self.unexpected();
            }
            return self.literal_for(lhs).map(Operand::Const);
        }
        let pos = self.pos();
        self.nested = 0;
        let t = self.atom()?;
        let rhs = self.resolve(&t, Some(lhs))?;
        if !t.is_constant() {
            self.check_sides(lhs, &rhs, pos)?;
        }
        Ok(rhs)
    }

    /// The error for operands that cannot be compared; the right one is at `pos`.
    fn check_sides(&self, lhs: &Operand, rhs: &Operand, pos: usize) -> Result<(), FilterError> {
        if self.compatible(lhs, rhs) && !no_value(lhs) && !no_value(rhs) {
            return Ok(());
        }
        err(
            ErrorKind::Type,
            pos,
            format!(
                "{} and {} are not of compatible types.",
                name(lhs),
                name(rhs)
            ),
        )
    }

    /// Whether the operands can be compared. The bytes of the frame or of a protocol are not a byte
    /// string like those of a field: only a slice takes them, and on 4.0 they take a slice.
    fn compatible(&self, l: &Operand, r: &Operand) -> bool {
        let slice = |a: &Operand| matches!(a, Operand::Slice(..)) && a.ty() == FieldType::Bytes;
        match (l.is_protocol(), r.is_protocol()) {
            (true, true) => true,
            (true, false) => self.compat == Compat::V40 && slice(r),
            (false, true) => slice(l),
            _ if terms::date_and_duration(l, r, self.compat) => false,
            _ => self.comparable(l.ty(), r.ty()),
        }
    }

    /// A literal to compare with `a`. From 4.4 on a number is a byte for a field, but not for the
    /// frame or a protocol.
    fn literal_for(&mut self, a: &Operand) -> Result<Value, FilterError> {
        match self.peek() {
            Some(Tok::Word(w))
                if a.is_protocol() && !self.compat.is_40_or_42() && is_number(self.compat, w) =>
            {
                err(
                    ErrorKind::Type,
                    self.pos(),
                    format!("{w} is a number: write the bytes as 47:45 or in quotes"),
                )
            }
            _ => self.literal_operand(a),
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

    /// A word as a value to compare with `a`.
    fn word(&self, a: &Operand, word: &str) -> Result<Value, LiteralError> {
        if terms::is_absolute(a, self.compat) == Some(true) {
            // (4.0 ends a word at a colon, and no release starts one with a point)
            let whole = self.compat != Compat::V40 || !word.contains(':');
            return self.date(word, whole && !word.starts_with('.'));
        }
        literal_as(self.compat, a.ty(), word)
    }

    fn date(&self, text: &str, readable: bool) -> Result<Value, LiteralError> {
        let nanos = dates::parse(text, self.compat, self.supplied.zone).filter(|_| readable);
        nanos.map(Value::Time).ok_or_else(|| {
            LiteralError(format!(
                "\"{text}\" is not a valid absolute time. Example: \"Nov 12, 1999 08:55:44.123\" or \"2011-07-04 12:34:56\""
            ))
        })
    }

    /// Reads one literal token as a value to compare with `a`.
    fn literal_operand(&mut self, a: &Operand) -> Result<Value, FilterError> {
        let ty = a.ty();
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
            Some(Tok::Word(w)) => self.word(a, w),
            Some(Tok::Str(s)) => match ty {
                FieldType::Str => Ok(Value::Str(s.clone())),
                FieldType::Bytes => Ok(Value::Bytes(s.clone())),
                FieldType::Time if terms::is_absolute(a, self.compat) == Some(true) => {
                    self.date(&String::from_utf8_lossy(s), true)
                }
                _ => quoted_as(self.compat, ty, &String::from_utf8_lossy(s)),
            },
            Some(Tok::Char(c)) => match ty {
                FieldType::Uint(_) => Ok(Value::Uint(u64::from(*c))),
                FieldType::Bool => Ok(Value::Bool(*c != 0)),
                FieldType::Str => Ok(Value::Str(vec![*c])),
                FieldType::Bytes => Ok(Value::Bytes(vec![*c])),
                _ => Err(LiteralError(
                    "a character constant does not fit this field".to_owned(),
                )),
            },
            _ => return self.unexpected(),
        };
        self.i += 1;
        match value {
            Ok(v) => Ok(v),
            Err(LiteralError(m)) => err(ErrorKind::Type, pos, m),
        }
    }

    fn contains(&mut self, lhs: Operand, op_pos: usize) -> Result<Expr, FilterError> {
        let lhs = named::for_contains(lhs, self.compat);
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
                let bytes = if !self.compat.is_40_or_42() && is_number(self.compat, w) {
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
        let lhs = named::for_matches(lhs, self.compat);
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

    /// A bound or a value of a set; the name of several values as the `first` one changes `lhs`.
    fn element(&mut self, lhs: &mut Operand, first: bool) -> Result<Operand, FilterError> {
        let at = self.i;
        let t = self.side()?;
        if self.compat == Compat::V40 && !terms::is_plain(&t, &self.toks) {
            return err(
                ErrorKind::Syntax,
                self.offset(at),
                "A calculation may not appear inside a set.",
            );
        }
        if let Some(name) = self.named_element(&t, lhs, first)? {
            return Ok(name);
        }
        let a = self.resolve(&t, Some(lhs))?;
        if matches!(a, Operand::Slice(..)) {
            return err(
                ErrorKind::Syntax,
                self.offset(at),
                "A slice may not appear inside a set.",
            );
        }
        if !t.is_constant() {
            self.check_sides(lhs, &a, self.offset(at))?;
        }
        Ok(a)
    }

    /// `lhs in { items }`, or `not in`.
    fn set(&mut self, lhs: &Operand, negated: bool) -> Result<Expr, FilterError> {
        if !matches!(lhs, Operand::Field(_)) && !lhs.is_protocol() {
            return err(
                ErrorKind::Syntax,
                self.pos(),
                "Only a field may be tested for membership in a set.",
            );
        }
        let mut lhs = lhs.clone();
        if !matches!(self.peek(), Some(Tok::LBrace)) {
            return self.unexpected();
        }
        let mut items = Vec::new();
        loop {
            self.i += 1;
            let lo = self.element(&mut lhs, items.is_empty())?;
            items.push(if matches!(self.peek(), Some(Tok::DotDot)) {
                self.i += 1;
                SetItem::Range(lo, self.element(&mut lhs, false)?)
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
        let there = match &lhs {
            Operand::Field(def) => Expr::Test(Test::Present(def.clone())),
            Operand::Layer(def) if def.has_layers() => Expr::Test(Test::Present(def.clone())),
            Operand::Name(..) => Expr::Test(Test::NonZero(lhs.clone())),
            Operand::Layer(def) => Expr::Proto(def.name),
            _ => Expr::Always,
        };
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

/// The error for a `#` behind a name whose protocol has no known layers.
fn layers_unknown<T>(name: &str, pos: usize) -> Result<T, FilterError> {
    err(
        ErrorKind::Unsupported,
        pos,
        format!("the layers of {name} (`#`) are not supported yet"),
    )
}

const PROTOCOL_BYTES: &str = "the bytes of this protocol are not supported yet";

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
        Operand::Field(d) | Operand::Layer(d) => d.name.to_owned(),
        Operand::Frame => "frame".to_owned(),
        Operand::Const(_) => "a constant".to_owned(),
        Operand::Calc(op, a, b, _) => {
            let sign = match op {
                Calc::And => '&',
                Calc::Add => '+',
                Calc::Sub => '-',
                Calc::Mul => '*',
                Calc::Div => '/',
                Calc::Rem => '%',
            };
            format!("{} {sign} {}", name(a), name(b))
        }
        Operand::Neg(a) => format!("-{}", name(a)),
        Operand::Slice(a, ..) => format!("{}[..]", name(a)),
        Operand::Len(a, _) => format!("len({})", name(a)),
        Operand::Count(d) => format!("count({})", d.name),
        Operand::Upper(a) => format!("upper({})", name(a)),
        Operand::Lower(a) => format!("lower({})", name(a)),
        Operand::Abs(a, _) => format!("abs({})", name(a)),
        Operand::Name(d, _) => format!("the names of {}", d.name),
        Operand::Address(about, a) => format!("{}({})", about.name(), name(a)),
        Operand::Float(precision, a) => format!("{}({})", precision.name(), name(a)),
        Operand::Written(how, d) => {
            let f = match how {
                Written::Plain => "string",
                Written::Dec => "dec",
                Written::Hex => "hex",
            };
            format!("{f}({})", d.name)
        }
        Operand::Extreme(which, of, _) => {
            let f = match which {
                Extreme::Max => "max",
                Extreme::Min => "min",
            };
            let of: Vec<String> = of.iter().map(name).collect();
            format!("{f}({})", of.join(", "))
        }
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
        Tok::Plus => "+",
        Tok::Minus => "-",
        Tok::Star => "*",
        Tok::Slash => "/",
        Tok::Percent => "%",
        Tok::Tilde => "~",
        Tok::DotDot => "..",
        Tok::Slice(_) => "[",
        Tok::Layers(_) => "#",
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
    parse_as(src, Compat::default(), Supplied::default())
}

pub(crate) fn parse_as(
    src: &str,
    compat: Compat,
    supplied: Supplied<'_>,
) -> Result<Expr, FilterError> {
    let toks = lex(src, compat)?;
    if toks.is_empty() {
        return Ok(Expr::Always);
    }
    let mut p = Parser {
        supplied,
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
