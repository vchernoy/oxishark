//! The parsed filter: a tree of boolean combinations of typed tests.

use crate::regex::Regex;
use crate::registry::FieldDef;
use crate::value::Value;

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
    /// `>` / `gt`.
    Gt,
    /// `>=` / `ge`.
    Ge,
    /// `<` / `lt`.
    Lt,
    /// `<=` / `le`.
    Le,
}

/// One side of a comparison.
#[derive(Debug, Clone)]
pub enum Operand {
    /// A field (any of its values).
    Field(&'static FieldDef),
    /// `field & mask`.
    Masked(&'static FieldDef, u64),
    /// A literal.
    Const(Value),
}

/// An element of an `in { }` set.
#[derive(Debug, Clone)]
pub enum SetItem {
    /// A single value.
    One(Value),
    /// An inclusive range `lo..hi`.
    Range(Value, Value),
}

/// A leaf of the expression.
#[derive(Debug, Clone)]
pub enum Test {
    /// A field on its own: it is present in the frame.
    Present(&'static FieldDef),
    /// `field & mask` on its own: some value has any of the bits set.
    BitAnd(&'static FieldDef, u64),
    /// `a <op> b`.
    Cmp(Operand, CmpOp, Operand),
    /// `field contains needle`.
    Contains(&'static FieldDef, Vec<u8>),
    /// `field matches "regex"`.
    Matches(&'static FieldDef, Regex),
    /// `field in { items }`.
    In(&'static FieldDef, Vec<SetItem>),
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
