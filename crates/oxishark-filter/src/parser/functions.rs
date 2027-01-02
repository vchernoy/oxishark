//! The functions of a filter: `len(http.host)`, `max(tcp.port, 1024)`, `string(ip.ttl)`.
//!
//! `max`, `min` and `abs` take literals, and what these mean can depend on what comes after the
//! function (`max(5, 64) == ip.ttl`). So they are a [`Term`] until a comparison gives the type.

use super::terms::{Kind, Term, date_and_duration};
use super::{
    PROTOCOL_BYTES, PROTOCOLS, Parser, Tok, err, is_sequence, looks_like_name, name, no_value,
    unknown_name,
};
use crate::addresses::About;
use crate::ast::{Extreme, Operand, Written};
use crate::error::{ErrorKind, FilterError};
use crate::layers::FieldRef;
use crate::number::Precision;
use crate::registry::FRAME;
use crate::value::{FieldType, Value};
use oxishark_core::Compat;

/// A function whose operands can be literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Function {
    Extreme(Extreme),
    Abs,
}

impl Function {
    fn of(word: &str) -> Option<Self> {
        Some(match word {
            "max" => Self::Extreme(Extreme::Max),
            "min" => Self::Extreme(Extreme::Min),
            "abs" => Self::Abs,
            _ => return None,
        })
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Extreme(Extreme::Max) => "max",
            Self::Extreme(Extreme::Min) => "min",
            Self::Abs => "abs",
        }
    }
}

fn only_fields<T>(function: &str, pos: usize) -> Result<T, FilterError> {
    err(
        ErrorKind::Type,
        pos,
        format!("Only fields can be used as parameter for {function}()"),
    )
}

/// Whether the value comes from `max()` or `min()`.
fn picks(a: &Operand) -> bool {
    match a {
        Operand::Extreme(..) => true,
        Operand::Slice(a, ..) | Operand::Upper(a) | Operand::Lower(a) => picks(a),
        _ => false,
    }
}

/// Whether a call in the term has a literal among its operands, not counting those of a
/// calculation (`max(ip.ttl, 2 + 3)`).
fn has_literal(t: &Term) -> bool {
    let literal = |a: &Term| match &a.bare().kind {
        Kind::Literal => true,
        Kind::Neg(a) => matches!(a.bare().kind, Kind::Literal),
        _ => false,
    };
    match &t.kind {
        Kind::Call(_, of) => of.iter().any(|a| literal(a) || has_literal(a)),
        Kind::Neg(a) | Kind::Group(a) => has_literal(a),
        Kind::Calc(_, a, b) => has_literal(a) || has_literal(b),
        Kind::Value(_) | Kind::Literal => false,
    }
}

/// The type of the first field or function in a term.
fn first_type(t: &Term) -> Option<FieldType> {
    match &t.kind {
        Kind::Value(a) => Some(a.ty()),
        Kind::Literal => None,
        Kind::Call(_, of) => of.iter().find_map(first_type),
        Kind::Neg(a) | Kind::Group(a) => first_type(a),
        Kind::Calc(_, a, b) => first_type(a).or_else(|| first_type(b)),
    }
}

impl Parser<'_> {
    /// The error for a function that the release does not have or oxishark does not know.
    fn known(&self, f: &str, pos: usize) -> Result<(), FilterError> {
        match f {
            "len" | "count" | "upper" | "lower" | "string" => return Ok(()),
            "dec" | "hex" | "vals" if !self.compat.is_40_or_42() => return Ok(()),
            f if !self.compat.is_40_or_42() && About::of(f).is_some() => return Ok(()),
            f if Precision::of(f, self.compat).is_some() => return Ok(()),
            _ => {}
        }
        err(
            ErrorKind::Syntax,
            pos,
            format!("Function '{f}' does not exist"),
        )
    }

    /// The closing bracket behind the one operand of the function `f`, which starts at `pos`.
    fn closed(&mut self, f: &str, pos: usize) -> Result<(), FilterError> {
        match self.peek() {
            Some(Tok::RParen) => {
                self.i += 1;
                Ok(())
            }
            Some(Tok::Comma) => err(
                ErrorKind::Syntax,
                self.pos(),
                format!("Function {f} can only accept 1 arguments."),
            ),
            Some(
                Tok::Slice(_)
                | Tok::Amp
                | Tok::Plus
                | Tok::Minus
                | Tok::Star
                | Tok::Slash
                | Tok::Percent,
            ) => only_fields(f, pos),
            _ => self.unexpected(),
        }
    }

    /// A function of one operand, `len(field)` and the like, or of a field alone.
    pub(super) fn function(&mut self) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let Some(Tok::Word(f)) = self.peek().cloned() else {
            return self.unexpected();
        };
        self.known(&f, pos)?;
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
        if let "string" | "dec" | "hex" | "vals" = f.as_str() {
            return self.written(&f);
        }
        if let Some(precision) = Precision::of(&f, self.compat) {
            return self.float(precision);
        }
        let whole = self.word_is("frame");
        let known = whole || self.protocol().is_some();
        if matches!(self.peek(), Some(Tok::Word(w)) if !known && PROTOCOLS.contains(&w.as_str())) {
            return err(
                ErrorKind::Unsupported,
                apos,
                format!("{f}() of a protocol is not supported yet"),
            );
        }
        // Up to 4.2 a function takes a field alone, `count` does in every release.
        let nested = f != "count" && !self.compat.is_40_or_42();
        let grouped = matches!(self.peek(), Some(Tok::LBrace | Tok::Plus));
        let arg = if grouped || nested && self.starts_operand() {
            self.argument(&f, nested)?
        } else if let Some(part) = self.part_of_frame()? {
            part
        } else {
            return match self.peek() {
                Some(Tok::Word(w)) if looks_like_name(w) && !self.starts_operand() => {
                    unknown_name(w, apos)
                }
                _ => err(
                    ErrorKind::Type,
                    apos,
                    format!("Only fields can be used as parameter for {f}()"),
                ),
            };
        };
        self.closed(&f, apos)?;
        let ty = arg.ty();
        if let Some(about) = About::of(&f) {
            return match about.refuses(ty) {
                None => Ok(Operand::Address(about, Box::new(arg))),
                Some(kind) => err(
                    ErrorKind::Type,
                    apos,
                    format!("Only {kind} fields can be used as a parameter for {f}()"),
                ),
            };
        }
        if f == "len" && picks(&arg) {
            return err(
                ErrorKind::Type,
                apos,
                "Arguments to max() and min() do not support the len() function",
            );
        }
        if let (true, Operand::Field(def)) = (f != "count" && no_value(&arg), &arg) {
            return self.valueless(def, &format!("{f}()"), apos);
        }
        match (f.as_str(), arg) {
            ("count", Operand::Field(def) | Operand::Layer(def)) => Ok(Operand::Count(def)),
            ("count", Operand::Frame) => Ok(Operand::Count(FieldRef::from(&FRAME))),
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

    /// What a function takes: a field, also in braces, or `nested`, everything else that has a value.
    fn argument(&mut self, function: &str, nested: bool) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let t = self.term()?;
        match &t.bare().kind {
            Kind::Value(a) if nested || matches!(a, Operand::Field(_)) => Ok(a.clone()),
            _ if nested => self.resolve(&t, None),
            _ => only_fields(function, pos),
        }
    }

    /// The rest of `float(a)` or `double(a)`. What it takes is calculated with the types that the
    /// fields have, but a literal in front of them is a floating-point number already:
    /// `double(ip.ttl + 1)`, not `double(1 + ip.ttl)` or `double(max(ip.ttl, 1))`.
    fn float(&mut self, precision: Precision) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let t = self.term()?;
        self.closed(precision.name(), pos)?;
        if t.is_constant() {
            return self.constant(&t);
        }
        let like = Operand::Const(Value::Double(0.0.into()));
        let a = self.resolve(&t, Some(&like))?;
        if Precision::takes(a.ty()) && !no_value(&a) {
            return Ok(Operand::Float(precision, Box::new(a)));
        }
        err(
            ErrorKind::Type,
            pos,
            format!(
                "{} does not support the {}() function",
                name(&a),
                precision.name()
            ),
        )
    }

    /// The rest of `string(field)`, `dec(field)`, `hex(field)` or `vals(field)`.
    fn written(&mut self, f: &str) -> Result<Operand, FilterError> {
        let pos = self.pos();
        let Operand::Field(def) = self.argument(f, false)? else {
            return only_fields(f, pos);
        };
        self.closed(f, pos)?;
        if f == "vals" {
            return self.vals(def, pos);
        }
        let (how, fits) = match (f, def.ty) {
            (_, _) if def.has_no_value() => (Written::Plain, false),
            ("hex", ty) => (Written::Hex, matches!(ty, FieldType::Uint(_))),
            ("dec", ty) => (Written::Dec, matches!(ty, FieldType::Uint(_))),
            (_, FieldType::Time | FieldType::Str | FieldType::Bool | FieldType::Bytes) => {
                (Written::Plain, false)
            }
            _ => (Written::Plain, true),
        };
        if fits {
            return Ok(Operand::Written(how, def));
        }
        err(
            ErrorKind::Type,
            pos,
            format!("{} does not support the {f}() function", def.name),
        )
    }

    /// `max(a, b)`, `min(a, b)` or `abs(a)`, if one comes next.
    pub(super) fn call(&mut self) -> Result<Option<Kind>, FilterError> {
        let function = match (self.peek(), self.toks.get(self.i + 1)) {
            (Some(Tok::Word(w)), Some((Tok::LParen, _))) => Function::of(w),
            _ => None,
        };
        let Some(function) = function else {
            return Ok(None);
        };
        self.i += 1;
        if matches!(self.toks.get(self.i + 1), Some((Tok::RParen, _))) {
            return err(
                ErrorKind::Syntax,
                self.pos(),
                format!("Function {} needs at least 1 arguments.", function.name()),
            );
        }
        let mut of = Vec::new();
        loop {
            self.i += 1;
            self.deeper()?;
            of.push(self.term()?);
            match self.peek() {
                Some(Tok::Comma) if function == Function::Abs => {
                    return err(
                        ErrorKind::Syntax,
                        self.pos(),
                        "Function abs can only accept 1 arguments.",
                    );
                }
                Some(Tok::Comma) => {}
                Some(Tok::RParen) => break,
                _ => return self.unexpected(),
            }
        }
        self.i += 1;
        Ok(Some(Kind::Call(function, of)))
    }

    /// The operand that the call `t` of `function` with the operands `of` is.
    pub(super) fn called(
        &mut self,
        t: &Term,
        (function, of): (Function, &[Term]),
        like: Option<&Operand>,
    ) -> Result<Operand, FilterError> {
        if t.is_constant() && like.is_none() {
            return self.constant(t);
        }
        match (function, of) {
            (Function::Extreme(which), of) => self.extreme(which, of, like),
            (Function::Abs, [a]) => self.absolute(a, like),
            (Function::Abs, _) => self.unexpected(),
        }
    }

    fn absolute(&mut self, a: &Term, like: Option<&Operand>) -> Result<Operand, FilterError> {
        let x = self.given(a, like)?;
        let ty = like.filter(|_| a.is_constant()).map_or(x.ty(), Operand::ty);
        let fits = match ty {
            FieldType::Uint(_) | FieldType::Int8 | FieldType::Double | FieldType::Time => true,
            FieldType::Bool => self.compat.is_40_or_42(),
            _ => false,
        };
        if fits && !no_value(&x) {
            return Ok(Operand::Abs(Box::new(x), ty));
        }
        err(
            ErrorKind::Type,
            self.offset(a.at),
            format!("{} is not a valid argument to abs()", name(&x)),
        )
    }

    /// `max` or `min` of `of`. From 4.2 on what the function is compared with gives the type, in
    /// front of an operator the first operand that is not a literal. On 4.0 it is always the
    /// first operand.
    fn extreme(
        &mut self,
        which: Extreme,
        of: &[Term],
        like: Option<&Operand>,
    ) -> Result<Operand, FilterError> {
        let old = self.compat == Compat::V40;
        let first = match (old, like) {
            (true, Some(_)) => Some(0),
            (true, None) => of.first().filter(|a| !a.is_constant()).map(|_| 0),
            (false, Some(_)) => None,
            (false, None) => of.iter().position(|a| !a.is_constant()),
        };
        let typed = match first.and_then(|i| of.get(i)) {
            Some(a) if a.is_constant() => like.cloned(),
            Some(a) => Some(self.given(a, like)?),
            None => like.cloned(),
        };
        let Some(typed) = typed else {
            return self.literal_first(of);
        };
        if like.is_none() && self.compat == Compat::V42 {
            let before = of.iter().take(first.unwrap_or(0));
            if before
                .clone()
                .any(|a| !matches!(a.bare().kind, Kind::Literal))
            {
                return self.literal_first(of);
            }
        }
        let mut all = Vec::with_capacity(of.len());
        let f = Function::Extreme(which).name();
        for (i, a) in of.iter().enumerate() {
            // (each operand is read once: calls in calls would take ages)
            let x = if Some(i) == first && !a.is_constant() {
                typed.clone()
            } else {
                self.given(a, Some(&typed))?
            };
            self.check_argument(f, &typed, &x, a)?;
            all.push(x);
        }
        Ok(Operand::Extreme(which, all, typed.ty()))
    }

    fn literal_first(&self, of: &[Term]) -> Result<Operand, FilterError> {
        err(
            ErrorKind::Syntax,
            of.first().map_or(self.end, |a| self.offset(a.at)),
            "The first argument of max() or min() must be a field or function here.",
        )
    }

    /// An operand of a function. Up to 4.2 a literal is a bare word.
    fn given(&mut self, a: &Term, like: Option<&Operand>) -> Result<Operand, FilterError> {
        let quoted = match (&a.bare().kind, self.toks.get(a.bare().at)) {
            (Kind::Literal, Some((Tok::Str(_) | Tok::Char(_), _))) => self.compat.is_40_or_42(),
            _ => false,
        };
        if quoted {
            return err(
                ErrorKind::Type,
                self.offset(a.at),
                "a text in quotes is not a valid argument of a function",
            );
        }
        self.resolve(a, like)
    }

    /// The error for an operand of `max` or `min` (`f`), which is the term `t`, that does not go
    /// with the type of `typed`.
    fn check_argument(
        &self,
        f: &str,
        typed: &Operand,
        given: &Operand,
        t: &Term,
    ) -> Result<(), FilterError> {
        use FieldType::{Bool, Bytes, Int8, Mac, Time, Uint};
        let pos = self.offset(t.at);
        if given.is_protocol() || typed.is_protocol() {
            return err(ErrorKind::Unsupported, pos, PROTOCOL_BYTES);
        }
        if let Operand::Field(def) = given {
            if def.has_no_value() {
                return self.valueless(def, &format!("{f}()"), pos);
            }
        }
        if self.compat.is_40_or_42() && matches!(given, Operand::Slice(..)) {
            return err(
                ErrorKind::Type,
                pos,
                format!("{} is not a valid argument of {f}()", name(given)),
            );
        }
        let old = self.compat == Compat::V40;
        let fits = match (typed.ty(), given.ty()) {
            _ if t.is_constant() => true,
            (Uint(8), Int8) | (Int8, Uint(8)) if old => true,
            (Time, Time) => !date_and_duration(typed, given, self.compat),
            (l, r) if old => l == r,
            (Uint(_) | Int8, Uint(_) | Int8) | (Mac | Bytes, Mac | Bytes) => true,
            (Bool, Uint(_) | Int8) => {
                return err(
                    ErrorKind::Unsupported,
                    pos,
                    "a flag and a number in one function are not supported yet",
                );
            }
            (l, r) => l == r,
        };
        if fits {
            return Ok(());
        }
        err(
            ErrorKind::Type,
            pos,
            format!(
                "Arguments to {f}() must be of compatible type: {} does not go with {}",
                name(given),
                name(typed)
            ),
        )
    }

    /// The operand that the call `t` is when a slice follows. From 4.4 on its operands are bytes,
    /// or texts if the first one is a text.
    pub(super) fn sliced_call(&mut self, t: &Term) -> Result<Operand, FilterError> {
        let like = match first_type(t) {
            _ if self.compat.is_40_or_42() => None,
            _ if matches!(t.kind, Kind::Call(Function::Abs, _)) => None,
            None => None,
            Some(FieldType::Str) => Some(Value::Str(Vec::new())),
            Some(_) => Some(Value::Bytes(Vec::new())),
        };
        self.resolve(t, like.map(Operand::Const).as_ref())
    }

    /// On 4.0 a calculation on the left of a comparison cannot start with a function that has a
    /// literal in it (`max(ip.ttl, 5) + 1 == 6`).
    pub(super) fn check_left(&self, l: &Term) -> Result<(), FilterError> {
        let start = match &l.bare().kind {
            Kind::Neg(a) | Kind::Calc(_, a, _) if self.compat == Compat::V40 => a,
            _ => return Ok(()),
        };
        if has_literal(start) {
            return err(
                ErrorKind::Syntax,
                self.offset(start.at),
                "A literal is not a valid argument of a function in a calculation here.",
            );
        }
        Ok(())
    }
}
