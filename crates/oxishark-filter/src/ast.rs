//! The parsed filter: a tree of boolean combinations of typed tests.

use crate::addresses::About;
use crate::layers::FieldRef;
use crate::names::Names;
use crate::number::Precision;
use crate::regex::Regex;
use crate::slice::SliceRange;
use crate::value::{FieldType, Value};
use std::cmp::Ordering;

/// Comparison operators between two operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    /// `==` / `eq` / `any_eq`: some pair of values is equal.
    AnyEq,
    /// `===` / `all_eq`: the field is present and every value is equal.
    AllEq,
    /// `!==` / `any_ne`: some pair of values differs.
    AnyNe,
    /// `!=` / `ne` / `all_ne`: the field is present and no value is equal.
    AllNe,
    /// `>` / `gt`: some pair of values is in that order.
    Gt,
    /// `>=` / `ge`.
    Ge,
    /// `<` / `lt`.
    Lt,
    /// `<=` / `le`.
    Le,
    /// `all a > b`: the values are present and every pair is in that order.
    AllGt,
    /// `all a >= b`.
    AllGe,
    /// `all a < b`.
    AllLt,
    /// `all a <= b`.
    AllLe,
}

impl CmpOp {
    /// Whether every pair of values has to pass, not just one.
    #[must_use]
    pub fn every(self) -> bool {
        matches!(
            self,
            Self::AllEq | Self::AllNe | Self::AllGt | Self::AllGe | Self::AllLt | Self::AllLe
        )
    }

    /// Whether one pair passes that is `equal` or not and has this order (`None`: values without
    /// an order, such as flags).
    pub(crate) fn passes(
        self,
        equal: impl FnOnce() -> bool,
        order: impl FnOnce() -> Option<Ordering>,
    ) -> bool {
        match self {
            Self::AnyEq | Self::AllEq => equal(),
            Self::AnyNe | Self::AllNe => !equal(),
            Self::Gt | Self::AllGt => order() == Some(Ordering::Greater),
            Self::Ge | Self::AllGe => order().is_some_and(|o| o != Ordering::Less),
            Self::Lt | Self::AllLt => order() == Some(Ordering::Less),
            Self::Le | Self::AllLe => order().is_some_and(|o| o != Ordering::Greater),
        }
    }
}

/// How many of the values on the two sides have to pass a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quant {
    /// One pair is enough (the default, and `any`).
    Any,
    /// Every pair, and there is one (`all`).
    All,
}

/// What a text is measured in. tshark 4.0 counts the bytes of its UTF-8 form, later releases
/// count characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// Bytes: a slice of a text is a byte string.
    Bytes,
    /// Characters: a slice of a text is a text.
    Chars,
}

/// How two values make one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Calc {
    /// `a & b`.
    And,
    /// `a + b`.
    Add,
    /// `a - b`.
    Sub,
    /// `a * b`.
    Mul,
    /// `a / b`, rounded towards zero.
    Div,
    /// `a % b`, with the sign of `a`.
    Rem,
}

/// Which value a function picks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extreme {
    /// The largest one.
    Max,
    /// The smallest one.
    Min,
}

/// How a function writes the value of a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// `string`: as it is shown, an integer always in decimal.
    Plain,
    /// `dec`: an integer in decimal.
    Dec,
    /// `hex`: an integer in hexadecimal, with a digit for every four bits of the field.
    Hex,
}

/// A value to test or to compare with: a field, a literal or something computed from them.
#[derive(Debug, Clone)]
pub enum Operand {
    /// A field (any of its values).
    Field(FieldRef),
    /// The captured bytes of the frame.
    Frame,
    /// The bytes of a protocol: `udp[0:2]`, `tcp contains "x"`.
    Layer(FieldRef),
    /// A literal.
    Const(Value),
    /// `a + b` and the like, with the type of the result.
    Calc(Calc, Box<Operand>, Box<Operand>, FieldType),
    /// `-a`.
    Neg(Box<Operand>),
    /// `a[0:3]`: the ranges one after the other.
    Slice(Box<Operand>, Vec<SliceRange>, Unit),
    /// `len(a)`.
    Len(Box<Operand>, Unit),
    /// `count(field)`: how many values the frame has.
    Count(FieldRef),
    /// `upper(a)`.
    Upper(Box<Operand>),
    /// `lower(a)`.
    Lower(Box<Operand>),
    /// `max(a, b)` or `min(a, b)` with the type of the result: one value of all that they have.
    Extreme(Extreme, Vec<Operand>, FieldType),
    /// `abs(a)`, with the type of the result.
    Abs(Box<Operand>, FieldType),
    /// `string(field)`, `dec(field)` or `hex(field)`.
    Written(Written, FieldRef),
    /// `vals(field)`: the names of its values, without those that have none.
    Name(FieldRef, Names),
    /// `ip_rfc1918(a)` and the other functions of an address.
    Address(About, Box<Operand>),
    /// `float(a)` and `double(a)`: the number or the time in seconds as a floating-point number.
    Float(Precision, Box<Operand>),
}

impl Operand {
    /// Whether these are the bytes of the frame or of a protocol.
    pub(crate) fn is_protocol(&self) -> bool {
        matches!(self, Self::Frame | Self::Layer(_))
    }

    /// The type of the values, which decides literals and operators.
    #[must_use]
    pub fn ty(&self) -> FieldType {
        match self {
            Self::Field(d) => d.ty,
            Self::Const(v) => v.ty(),
            Self::Calc(.., ty) | Self::Extreme(.., ty) | Self::Abs(_, ty) => *ty,
            Self::Neg(a) => a.ty(),
            Self::Slice(a, _, Unit::Chars) if a.ty() == FieldType::Str => FieldType::Str,
            Self::Frame | Self::Layer(_) | Self::Slice(..) => FieldType::Bytes,
            Self::Len(..) | Self::Count(_) => FieldType::Uint(32),
            Self::Upper(_) | Self::Lower(_) | Self::Written(..) | Self::Name(..) => FieldType::Str,
            Self::Address(about, _) => about.ty(),
            Self::Float(..) => FieldType::Double,
        }
    }

    /// How many times the bytes of a field may be in the value: slices of slices multiply.
    pub(crate) fn copies(&self) -> usize {
        match self {
            Self::Slice(a, ranges, _) => a.copies().saturating_mul(ranges.len()),
            Self::Calc(_, a, b, _) => a.copies().max(b.copies()),
            Self::Neg(a) | Self::Upper(a) | Self::Lower(a) => a.copies(),
            Self::Extreme(_, of, _) => of.iter().map(Self::copies).max().unwrap_or(1),
            Self::Field(_)
            | Self::Frame
            | Self::Layer(_)
            | Self::Const(_)
            | Self::Len(..)
            | Self::Count(_)
            | Self::Abs(..)
            | Self::Written(..)
            | Self::Name(..)
            | Self::Address(..)
            | Self::Float(..) => 1,
        }
    }

    /// Calls `f` on every field the operand reads.
    pub fn each_field(&self, f: &mut impl FnMut(&FieldRef)) {
        match self {
            Self::Field(d)
            | Self::Layer(d)
            | Self::Count(d)
            | Self::Written(_, d)
            | Self::Name(d, _) => f(d),
            Self::Frame | Self::Const(_) => {}
            Self::Calc(_, a, b, _) => {
                a.each_field(f);
                b.each_field(f);
            }
            Self::Extreme(_, of, _) => of.iter().for_each(|a| a.each_field(f)),
            Self::Neg(a)
            | Self::Abs(a, _)
            | Self::Slice(a, ..)
            | Self::Len(a, _)
            | Self::Upper(a)
            | Self::Lower(a)
            | Self::Address(_, a)
            | Self::Float(_, a) => a.each_field(f),
        }
    }

    /// Whether the operand reads the bytes of the frame.
    #[must_use]
    pub fn reads_frame(&self) -> bool {
        match self {
            Self::Frame => true,
            Self::Field(_)
            | Self::Layer(_)
            | Self::Count(_)
            | Self::Const(_)
            | Self::Written(..)
            | Self::Name(..) => false,
            Self::Calc(_, a, b, _) => a.reads_frame() || b.reads_frame(),
            Self::Extreme(_, of, _) => of.iter().any(Self::reads_frame),
            Self::Neg(a)
            | Self::Abs(a, _)
            | Self::Slice(a, ..)
            | Self::Len(a, _)
            | Self::Upper(a)
            | Self::Lower(a)
            | Self::Address(_, a)
            | Self::Float(_, a) => a.reads_frame(),
        }
    }
}

/// An element of an `in { }` set.
#[derive(Debug, Clone)]
pub enum SetItem {
    /// A single value.
    One(Operand),
    /// An inclusive range `lo..hi`.
    Range(Operand, Operand),
}

/// A leaf of the expression.
#[derive(Debug, Clone)]
pub enum Test {
    /// A field on its own: it is present in the frame.
    Present(FieldRef),
    /// Something computed on its own (`tcp.flags & 2`, `ip.ttl - 1`, `len(http.host)`): some
    /// value of it is not zero or, for a slice and a text, not empty.
    NonZero(Operand),
    /// `a <op> b`.
    Cmp(Operand, CmpOp, Operand),
    /// `a contains b`.
    Contains(Operand, Operand, Quant),
    /// `a matches "regex"`.
    Matches(Operand, Regex, Quant),
    /// `a in { items }`.
    In(Operand, Vec<SetItem>, Quant),
}

impl Test {
    /// Calls `f` on every operand of the test.
    fn each_operand(&self, f: &mut impl FnMut(&Operand)) {
        match self {
            Self::Present(_) => {}
            Self::NonZero(a) | Self::Matches(a, ..) => f(a),
            Self::Cmp(a, _, b) | Self::Contains(a, b, _) => {
                f(a);
                f(b);
            }
            Self::In(a, items, _) => {
                f(a);
                for item in items {
                    match item {
                        SetItem::One(x) => f(x),
                        SetItem::Range(lo, hi) => {
                            f(lo);
                            f(hi);
                        }
                    }
                }
            }
        }
    }

    /// Calls `f` on every field the test reads.
    pub fn each_field(&self, f: &mut impl FnMut(&FieldRef)) {
        if let Self::Present(d) = self {
            f(d);
        }
        self.each_operand(&mut |a| a.each_field(f));
    }

    /// Whether the test reads the bytes of the frame, which no field holds.
    #[must_use]
    pub fn reads_frame(&self) -> bool {
        let mut any = false;
        self.each_operand(&mut |a| any |= a.reads_frame());
        any
    }
}

/// A filter expression.
#[derive(Debug, Clone)]
pub enum Expr {
    /// The empty filter: every frame passes.
    Always,
    /// `not`.
    Not(Box<Expr>),
    /// `and`.
    And(Box<Expr>, Box<Expr>),
    /// `or`.
    Or(Box<Expr>, Box<Expr>),
    /// `xor`.
    Xor(Box<Expr>, Box<Expr>),
    /// A bare protocol name.
    Proto(&'static str),
    /// A field test.
    Test(Test),
}
