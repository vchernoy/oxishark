//! Calculations in a filter: `ip.ttl + 1 == 65`, `frame.len - {ip.len + 14} > 0`.
//!
//! What a literal means depends on what it is compared or combined with, which can come after it
//! (`80 == tcp.port`). So both sides of a comparison are read into a [`Term`] first and get their
//! types in [`Parser::resolve`].

use super::functions::Function;
use super::{
    MAX_DEPTH, PROTOCOL_BYTES, Parser, Tok, err, is_plain_literal, name, no_value, unknown_name,
};
use crate::ast::{Calc, Operand};
use crate::calc::{self, Limits};
use crate::error::{ErrorKind, FilterError};
use crate::registry::PROTOCOLS;
use crate::value::{FieldType, LiteralError, Value};
use oxishark_core::Compat;

/// One side of a comparison.
#[derive(Debug, Clone)]
pub(super) struct Term {
    /// Its first token.
    pub(super) at: usize,
    pub(super) kind: Kind,
}

#[derive(Debug, Clone)]
pub(super) enum Kind {
    /// A field or a function, with its slices.
    Value(Operand),
    /// The literal at the first token.
    Literal,
    /// A function that takes literals, with its operands.
    Call(Function, Vec<Term>),
    /// `-a`.
    Neg(Box<Term>),
    /// `a + b` and the like.
    Calc(Calc, Box<Term>, Box<Term>),
    /// `{a}` or `+a`: the same value, but only a comparison can follow.
    Group(Box<Term>),
}

impl Term {
    /// Whether it consists of literals.
    pub(super) fn is_constant(&self) -> bool {
        match &self.kind {
            Kind::Value(_) => false,
            Kind::Literal => true,
            Kind::Call(_, of) => of.iter().all(Self::is_constant),
            Kind::Neg(a) | Kind::Group(a) => a.is_constant(),
            Kind::Calc(_, a, b) => a.is_constant() && b.is_constant(),
        }
    }

    /// The term without the braces and plus signs around it.
    pub(super) fn bare(&self) -> &Self {
        match &self.kind {
            Kind::Group(a) => a.bare(),
            _ => self,
        }
    }
}

/// The operators of a calculation, from the loosest to the tightest.
const LEVELS: [&[(Tok, Calc)]; 3] = [
    &[(Tok::Amp, Calc::And)],
    &[(Tok::Plus, Calc::Add), (Tok::Minus, Calc::Sub)],
    &[
        (Tok::Star, Calc::Mul),
        (Tok::Slash, Calc::Div),
        (Tok::Percent, Calc::Rem),
    ],
];

/// Whether a field is an absolute time; `None` for a literal, which can be either.
pub(super) fn is_absolute(a: &Operand, compat: Compat) -> Option<bool> {
    let absolute = |a| is_absolute(a, compat);
    match a {
        Operand::Field(d) => Some(match d.name {
            "frame.time" | "frame.time_utc" => true,
            // (4.0 has the epoch time as a duration)
            "frame.time_epoch" => compat != Compat::V40,
            name => crate::emitted::is_absolute(name),
        }),
        Operand::Calc(_, a, b, _) => absolute(a).or_else(|| absolute(b)),
        Operand::Neg(a) | Operand::Abs(a, _) => absolute(a),
        Operand::Extreme(_, of, _) => of.iter().find_map(absolute),
        _ => None,
    }
}

/// Whether one of the times is a date and the other a duration.
pub(super) fn date_and_duration(a: &Operand, b: &Operand, compat: Compat) -> bool {
    a.ty() == FieldType::Time
        && b.ty() == FieldType::Time
        && matches!(
            (is_absolute(a, compat), is_absolute(b, compat)),
            (Some(a), Some(b)) if a != b
        )
}

fn is_integer(ty: FieldType) -> bool {
    matches!(ty, FieldType::Uint(_) | FieldType::Int8)
}

/// Whether a word is an operator, which cannot be a value without quotes (`http.host == any`).
pub(super) fn is_keyword(word: &str, compat: Compat) -> bool {
    match word {
        "and" | "or" | "not" | "in" | "any" | "all" | "contains" | "matches" | "eq" | "ne"
        | "gt" | "ge" | "lt" | "le" | "any_eq" | "all_eq" | "any_ne" | "all_ne" | "bitwise_and" => {
            true
        }
        "xor" => compat != Compat::V40,
        "bitand" => !compat.is_40_or_42(),
        _ => false,
    }
}

impl Parser<'_> {
    /// One more slice, function, sign, brace or operator: the evaluator walks them recursively.
    pub(super) fn deeper(&mut self) -> Result<(), FilterError> {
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

    /// One side of a comparison.
    pub(super) fn side(&mut self) -> Result<Term, FilterError> {
        self.nested = 0;
        self.term()
    }

    pub(super) fn term(&mut self) -> Result<Term, FilterError> {
        self.binary(0)
    }

    fn binary(&mut self, level: usize) -> Result<Term, FilterError> {
        let Some(operators) = LEVELS.get(level) else {
            return self.signed();
        };
        let mut a = self.binary(level + 1)?;
        while let Some(&(_, op)) = operators.iter().find(|(t, _)| Some(t) == self.peek()) {
            self.i += 1;
            self.deeper()?;
            let b = self.binary(level + 1)?;
            a = Term {
                at: a.at,
                kind: Kind::Calc(op, Box::new(a), Box::new(b)),
            };
        }
        Ok(a)
    }

    fn signed(&mut self) -> Result<Term, FilterError> {
        let at = self.i;
        let sign: fn(Box<Term>) -> Kind = match self.peek() {
            Some(Tok::Minus) => Kind::Neg,
            Some(Tok::Plus) => Kind::Group,
            _ => return self.atom(),
        };
        self.i += 1;
        self.deeper()?;
        let next = matches!(self.peek(), Some(Tok::Minus | Tok::Plus | Tok::LBrace));
        if next && self.compat == Compat::V40 {
            return self.unexpected();
        }
        let kind = sign(Box::new(self.signed()?));
        Ok(Term { at, kind })
    }

    pub(super) fn atom(&mut self) -> Result<Term, FilterError> {
        let at = self.i;
        if let Some(kind) = self.call()? {
            let t = Term { at, kind };
            if !matches!(self.peek(), Some(Tok::Slice(_))) {
                return Ok(t);
            }
            let a = self.sliced_call(&t)?;
            let kind = Kind::Value(self.slices(a, self.offset(at))?);
            return Ok(Term { at, kind });
        }
        let kind = match self.peek() {
            Some(Tok::LBrace) => {
                self.i += 1;
                self.deeper()?;
                let a = self.term()?;
                if !matches!(self.peek(), Some(Tok::RBrace)) {
                    return self.unexpected();
                }
                self.i += 1;
                Kind::Group(Box::new(a))
            }
            _ if self.starts_operand() => Kind::Value(self.sliced()?),
            Some(Tok::Word(w)) if is_keyword(w, self.compat) => return self.unexpected(),
            Some(Tok::Word(_) | Tok::Str(_) | Tok::Char(_)) => {
                self.i += 1;
                Kind::Literal
            }
            _ => return self.unexpected(),
        };
        Ok(Term { at, kind })
    }

    /// The position of a token.
    pub(super) fn offset(&self, at: usize) -> usize {
        self.toks.get(at).map_or(self.end, |&(_, p)| p)
    }

    /// Calls `f` with the token `at` as the next one.
    fn with<T>(&mut self, at: usize, f: impl FnOnce(&mut Self) -> T) -> T {
        let i = std::mem::replace(&mut self.i, at);
        let r = f(self);
        self.i = i;
        r
    }

    /// The operand that a term is. Its literals get the type of `like`, which it is compared with,
    /// unless they are combined with something else before.
    pub(super) fn resolve(
        &mut self,
        t: &Term,
        like: Option<&Operand>,
    ) -> Result<Operand, FilterError> {
        match &t.kind {
            Kind::Value(a) => Ok(a.clone()),
            Kind::Group(a) => self.resolve(a, like),
            Kind::Literal => match like {
                Some(like) => self.with(t.at, |p| p.literal_for(like).map(Operand::Const)),
                None => self.constant(t),
            },
            Kind::Call(f, of) => self.called(t, (*f, of), like),
            Kind::Neg(a) => self.negated(t, a, like),
            Kind::Calc(op, a, b) => self.combined(t, *op, (a, b), like),
        }
    }

    /// The error for a term of literals that nothing gives a type to.
    pub(super) fn constant<T>(&self, t: &Term) -> Result<T, FilterError> {
        if let Kind::Call(_, of) = &t.bare().kind {
            if let Some(a) = of.first() {
                return self.constant(a);
            }
        }
        let pos = self.offset(t.at);
        match self.toks.get(t.bare().at) {
            Some((Tok::Word(w), p)) if PROTOCOLS.contains(&w.as_str()) => {
                err(ErrorKind::Unsupported, *p, PROTOCOL_BYTES)
            }
            Some((Tok::Word(w), p)) if super::looks_like_name(w) => unknown_name(w, *p),
            _ => err(ErrorKind::Syntax, pos, "Constant expression is invalid."),
        }
    }

    fn negated(
        &mut self,
        t: &Term,
        a: &Term,
        like: Option<&Operand>,
    ) -> Result<Operand, FilterError> {
        let pos = self.offset(t.at);
        let refused = |what: &str| err(ErrorKind::Type, pos, format!("{what} cannot be negated"));
        if let (Kind::Literal, Some(like)) = (&a.kind, like) {
            match self.toks.get(a.at) {
                Some((Tok::Word(_), _)) if matches!(like.ty(), FieldType::Uint(_)) => {}
                Some((Tok::Word(w), _)) => {
                    return match self.word(like, &format!("-{w}")) {
                        Ok(v) => Ok(Operand::Const(v)),
                        Err(LiteralError(m)) => err(ErrorKind::Type, pos, m),
                    };
                }
                Some((Tok::Char(_), _)) if !self.compat.is_40_or_42() => {}
                _ => return refused("a text"),
            }
        }
        let constant = a.is_constant();
        let a = self.resolve(a, like)?;
        let ty = like.filter(|_| constant).map_or(a.ty(), Operand::ty);
        if !(is_integer(ty) || matches!(ty, FieldType::Time | FieldType::Double)) || no_value(&a) {
            return refused(&name(&a));
        }
        let Operand::Const(v) = a else {
            return Ok(Operand::Neg(Box::new(a)));
        };
        match calc::negate(&v, Limits::new(self.compat, ty)) {
            Some(v) => Ok(Operand::Const(v)),
            None => refused("a number that is too large"),
        }
    }

    /// A literal next to an operator. Up to 4.2 it is a bare word, from 4.4 on it can be in quotes
    /// and a word is a name unless it cannot be one.
    fn part(&mut self, t: &Term, like: Option<&Operand>) -> Result<Operand, FilterError> {
        if !matches!(t.kind, Kind::Literal) {
            return self.resolve(t, like);
        }
        match self.toks.get(t.at) {
            Some((Tok::Str(_) | Tok::Char(_), p)) if self.compat.is_40_or_42() => err(
                ErrorKind::Type,
                *p,
                "a text is not a valid operand of a calculation",
            ),
            Some((Tok::Word(w), p))
                if !self.compat.is_40_or_42() && !is_plain_literal(w, self.compat) =>
            {
                unknown_name(w, *p)
            }
            _ => self.resolve(t, like),
        }
    }

    /// `left <op> right`, which is the term `whole`.
    fn combined(
        &mut self,
        whole: &Term,
        op: Calc,
        (left, right): (&Term, &Term),
        like: Option<&Operand>,
    ) -> Result<Operand, FilterError> {
        let (a, b) = match like {
            // `1 + ip.ttl`: from 4.4 on the field gives its type to the literal.
            None if left.is_constant() => {
                if right.is_constant() {
                    return self.constant(whole);
                }
                if self.compat.is_40_or_42() {
                    return err(
                        ErrorKind::Syntax,
                        self.offset(whole.at),
                        "Constant arithmetic expression on the left side is invalid.",
                    );
                }
                let b = self.part(right, None)?;
                self.check_part(op, &b, right.at)?;
                (self.part(left, Some(&b))?, b)
            }
            _ => {
                let a = self.part(left, like)?;
                self.check_part(op, &a, left.at)?;
                let typed = if left.is_constant() { like } else { Some(&a) };
                let b = self.part(right, typed)?;
                self.check_part(op, &b, right.at)?;
                (a, b)
            }
        };
        let ty = match (left.is_constant(), like) {
            (false, _) => a.ty(),
            (true, Some(like)) => like.ty(),
            (true, None) => b.ty(),
        };
        self.check_pair(op, &a, &b, whole.at)?;
        let limits = Limits::new(self.compat, ty);
        if let (Operand::Const(x), Operand::Const(y)) = (&a, &b) {
            let by_zero = matches!((op, y), (Calc::Div, Value::Double(y)) if y.get() == 0.0);
            let refused = by_zero && !self.compat.is_40_or_42();
            match calc::calculate(op, x, y, limits).filter(|_| !refused) {
                Some(v) => return Ok(Operand::Const(v)),
                None if !self.compat.is_40_or_42() => {
                    return err(
                        ErrorKind::Type,
                        self.offset(whole.at),
                        "a division by zero, or a number that is too large",
                    );
                }
                None => {}
            }
        }
        Ok(Operand::Calc(op, Box::new(a), Box::new(b), ty))
    }

    /// The error for an operand that no calculation or no `&` takes.
    fn check_part(&self, op: Calc, a: &Operand, at: usize) -> Result<(), FilterError> {
        use FieldType::{Bytes, Double, Ipv4, Ipv6, Mac, Time};
        let fits = match a.ty() {
            ty if is_integer(ty) => true,
            Double => !matches!(op, Calc::And | Calc::Rem),
            Time => {
                let date = is_absolute(a, self.compat) == Some(true);
                op != Calc::And && !(date && self.compat == Compat::V40)
            }
            Ipv4 | Ipv6 | Mac | Bytes => op == Calc::And && !a.is_protocol(),
            _ => false,
        };
        if fits && !no_value(a) {
            return Ok(());
        }
        err(
            ErrorKind::Type,
            self.offset(at),
            format!("{} cannot participate in a {}", name(a), what(op)),
        )
    }

    /// The error for operands that do not go together.
    fn check_pair(&self, op: Calc, a: &Operand, b: &Operand, at: usize) -> Result<(), FilterError> {
        use FieldType::{Bytes, Double, Ipv4, Ipv6, Mac, Time};
        let pos = self.offset(at);
        match (op, (a.ty(), b.ty())) {
            (_, (l, r)) if is_integer(l) && is_integer(r) => Ok(()),
            (_, (Double, Double))
            | (Calc::And, (Mac | Bytes, Mac | Bytes) | (Ipv4, Ipv4) | (Ipv6, Ipv6)) => Ok(()),
            (Calc::Add | Calc::Sub, (Time, Time))
                if self.compat != Compat::V42 || !date_and_duration(a, b, self.compat) =>
            {
                Ok(())
            }
            (Calc::Mul | Calc::Div, (Time, _))
                if !self.compat.is_40_or_42() && matches!(b, Operand::Const(_)) =>
            {
                err(
                    ErrorKind::Unsupported,
                    pos,
                    "multiplying and dividing a time is not supported yet",
                )
            }
            _ => err(
                ErrorKind::Type,
                pos,
                format!(
                    "{} and {} are not compatible in a {}",
                    name(a),
                    name(b),
                    what(op)
                ),
            ),
        }
    }
}

fn what(op: Calc) -> &'static str {
    match op {
        Calc::And => "bitwise AND",
        _ => "calculation",
    }
}

/// Whether an element of a set is one of those that tshark 4.0 reads: a field, a function or a
/// literal, with a sign or without.
pub(super) fn is_plain(t: &Term, toks: &[(Tok, usize)]) -> bool {
    match &t.kind {
        Kind::Value(_) | Kind::Literal | Kind::Call(..) => true,
        Kind::Neg(a) => is_plain(a, toks),
        Kind::Group(a) => !matches!(toks.get(t.at), Some((Tok::LBrace, _))) && is_plain(a, toks),
        Kind::Calc(..) => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::Filter;

    fn text(expr: &str) -> String {
        Filter::parse(expr).unwrap_err().to_string()
    }

    #[test]
    fn errors_name_the_operand() {
        assert!(text("ip.src + 1 == 1").contains("ip.src cannot participate in a calculation"));
        assert!(text("tcp.flags.syn & 1").contains("tcp.flags.syn cannot participate"));
        assert!(text("-http.host == \"a\"").contains("http.host cannot be negated"));
        assert!(text("ip.ttl == 1 / 0").contains("division by zero"));
        let one = Filter::parse("tcp or 1 + http.host == 5").unwrap_err();
        assert_eq!(one.offset, 11);
        assert!(one.to_string().contains("http.host cannot participate"));
    }
}
