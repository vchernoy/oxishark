//! The optimized evaluator (issue #35): the expression is lowered once into a [`Node`] tree and
//! then evaluated per frame without allocating.
//!
//! Lowering ([`Node::lower`]):
//! - folds constants (`Always`, `not`, empty groups) and flattens nested `and` / `or` chains;
//! - orders the operands of every `and` / `or` by estimated cost, cheapest first (a stable sort).
//!   Reordering is safe because no test has a side effect or can fail, so the answer does not
//!   depend on the order;
//! - turns the common shapes of leaf into specialized ones: a field against a literal compares
//!   borrowed values and stops at the first value that decides; a set of integers is searched in
//!   sorted order;
//! - leaves what is computed (slices, functions, arithmetic, `all`) to the reference evaluator.
//!
//! All other tests never build a `Vec<Value>` and never copy text. The reference evaluator
//! ([`crate::eval`]) stays the definition of correct: `tests/differential.rs` and the fuzz target
//! compare the two on random filters and frames.
//!
//! Two interchangeable back ends evaluate the same lowered tree: [`Node::eval`] (an `enum` and a
//! `match`) and [`crate::closures::Closure`] (a tree of boxed closures). `docs/benchmarks.md`
//! says which one is faster and so which one [`crate::Filter::matches`] uses.

use crate::ast::{Calc, CmpOp, Expr, Operand, Quant, SetItem, Test};
use crate::layers::FieldRef;
use crate::regex::Regex;
use crate::registry::{FieldDef, protocol_present};
use crate::value::{FieldType, Val, Value, val_cmp, val_eq};
use oxishark_core::{Compat, Fields};
use std::cmp::Ordering;

/// One frame as the evaluators see it.
#[derive(Clone, Copy)]
pub(crate) struct Ctx<'a> {
    pub(crate) number: u64,
    pub(crate) data: &'a [u8],
    pub(crate) fields: &'a Fields,
    pub(crate) compat: Compat,
}

/// A lowered expression.
#[derive(Debug, Clone)]
pub(crate) enum Node {
    /// Always this answer.
    Const(bool),
    /// `not`.
    Not(Box<Node>),
    /// All of these (at least two), cheapest first.
    And(Box<[Node]>),
    /// Any of these (at least two), cheapest first.
    Or(Box<[Node]>),
    /// `xor`.
    Xor(Box<(Node, Node)>),
    /// A leaf test.
    Leaf(Leaf),
}

/// A set of unsigned integers: sorted points and sorted, disjoint inclusive ranges.
#[derive(Debug, Clone)]
pub(crate) struct UintSet {
    points: Vec<u64>,
    ranges: Vec<(u64, u64)>,
}

impl UintSet {
    pub(crate) fn contains(&self, x: u64) -> bool {
        let i = self.ranges.partition_point(|&(_, hi)| hi < x);
        self.ranges.get(i).is_some_and(|&(lo, _)| lo <= x) || self.points.binary_search(&x).is_ok()
    }
}

/// A test on the frame.
#[derive(Debug, Clone)]
pub(crate) enum Leaf {
    /// A bare protocol name.
    Proto(&'static str),
    /// A bare field.
    Present(FieldRef),
    /// A bare `field & mask`.
    BitAnd(FieldRef, u64),
    /// `field [& mask] <op> literal`.
    CmpConst {
        def: FieldRef,
        mask: Option<u64>,
        op: CmpOp,
        rhs: Value,
    },
    /// A comparison of two whole fields, done as the reference does it, on borrowed values.
    CmpFields(&'static FieldDef, CmpOp, &'static FieldDef),
    /// `field contains bytes`.
    Contains(FieldRef, Vec<u8>),
    /// `field matches regex`.
    Matches(FieldRef, Regex),
    /// `frame contains bytes`.
    FrameContains(Vec<u8>),
    /// `frame matches regex`.
    FrameMatches(Regex),
    /// `field in { integers }`.
    InUint(FieldRef, UintSet),
    /// `field in { literals }`.
    In(FieldRef, Vec<SetItem>),
    /// Anything computed (slices, functions, `all`, a set of fields, bytes): the reference
    /// evaluator answers.
    Other(Box<Test>),
}

impl Node {
    /// Lowers a parsed expression.
    pub(crate) fn lower(e: &Expr) -> Node {
        match e {
            Expr::Always => Node::Const(true),
            Expr::Not(x) => match Node::lower(x) {
                Node::Const(b) => Node::Const(!b),
                Node::Not(inner) => *inner,
                n => Node::Not(Box::new(n)),
            },
            Expr::And(..) => group(e, true),
            Expr::Or(..) => group(e, false),
            Expr::Xor(l, r) => xor(Node::lower(l), Node::lower(r)),
            Expr::Proto(p) => Node::Leaf(Leaf::Proto(p)),
            Expr::Test(t) => Node::Leaf(Leaf::lower(t)),
        }
    }

    /// Rough cost of evaluating the node, for ordering the operands of `and` / `or`.
    pub(crate) fn cost(&self) -> u32 {
        match self {
            Node::Const(_) => 0,
            Node::Not(n) => n.cost(),
            Node::And(v) | Node::Or(v) => v.iter().map(Node::cost).sum(),
            Node::Xor(p) => p.0.cost() + p.1.cost(),
            Node::Leaf(l) => l.cost(),
        }
    }

    /// Evaluates the node on a frame.
    pub(crate) fn eval(&self, cx: &Ctx<'_>) -> bool {
        match self {
            Node::Const(b) => *b,
            Node::Not(n) => !n.eval(cx),
            Node::And(v) => v.iter().all(|n| n.eval(cx)),
            Node::Or(v) => v.iter().any(|n| n.eval(cx)),
            Node::Xor(p) => p.0.eval(cx) != p.1.eval(cx),
            Node::Leaf(l) => l.eval(cx),
        }
    }
}

/// `l xor r` with constants folded.
fn xor(left: Node, right: Node) -> Node {
    match (left, right) {
        (Node::Const(p), Node::Const(q)) => Node::Const(p != q),
        (Node::Const(false), n) | (n, Node::Const(false)) => n,
        (Node::Const(true), n) | (n, Node::Const(true)) => Node::Not(Box::new(n)),
        (l, r) => Node::Xor(Box::new((l, r))),
    }
}

/// Lowers a chain of `and` (`is_and`) or `or`, flattened, folded and ordered by cost.
fn group(e: &Expr, is_and: bool) -> Node {
    fn walk(e: &Expr, is_and: bool, out: &mut Vec<Node>) {
        match (e, is_and) {
            (Expr::And(a, b), true) | (Expr::Or(a, b), false) => {
                walk(a, is_and, out);
                walk(b, is_and, out);
            }
            _ => out.push(Node::lower(e)),
        }
    }
    let mut parts = Vec::new();
    walk(e, is_and, &mut parts);
    // A flattened child of the same kind (from `not not (a and b)`) joins the group.
    let mut flat = Vec::with_capacity(parts.len());
    for p in parts {
        match (p, is_and) {
            (Node::And(v), true) | (Node::Or(v), false) => flat.extend(v.into_vec()),
            (p, _) => flat.push(p),
        }
    }
    // `x and false` is false and `x or true` is true: every operand is pure, so dropping the rest
    // is invisible. Operands equal to the neutral element drop out.
    if flat
        .iter()
        .any(|n| matches!(n, Node::Const(b) if *b != is_and))
    {
        return Node::Const(!is_and);
    }
    flat.retain(|n| !matches!(n, Node::Const(_)));
    flat.sort_by_key(Node::cost);
    match flat.len() {
        0 => Node::Const(is_and),
        1 => flat.remove(0),
        _ if is_and => Node::And(flat.into_boxed_slice()),
        _ => Node::Or(flat.into_boxed_slice()),
    }
}

impl Leaf {
    fn lower(t: &Test) -> Leaf {
        let mut reference = false;
        t.each_field(&mut |d| reference |= matches!(d.ty, FieldType::Bytes | FieldType::Double));
        if reference {
            return Leaf::Other(Box::new(t.clone()));
        }
        match t {
            Test::Present(def) => Leaf::Present(def.clone()),
            Test::NonZero(a) => match masked(a) {
                Some((def, Some(mask))) => Leaf::BitAnd(def, mask),
                _ => Leaf::Other(Box::new(t.clone())),
            },
            Test::Cmp(lhs, op, rhs) => match (masked(lhs), rhs) {
                (Some((def, mask)), Operand::Const(v)) if v.borrowed().is_some() => {
                    Leaf::CmpConst {
                        def,
                        mask,
                        op: *op,
                        rhs: v.clone(),
                    }
                }
                (Some((left, None)), Operand::Field(right)) => {
                    match (left.whole(), right.whole()) {
                        (Some(left), Some(right)) => Leaf::CmpFields(left, *op, right),
                        _ => Leaf::Other(Box::new(t.clone())),
                    }
                }
                _ => Leaf::Other(Box::new(t.clone())),
            },
            // (an empty text is found nowhere)
            Test::Contains(
                Operand::Field(def),
                Operand::Const(Value::Str(text) | Value::Bytes(text)),
                Quant::Any,
            ) if !text.is_empty() => Leaf::Contains(def.clone(), text.clone()),
            Test::Contains(Operand::Frame, Operand::Const(Value::Bytes(bytes)), _)
                if !bytes.is_empty() =>
            {
                Leaf::FrameContains(bytes.clone())
            }
            Test::Matches(Operand::Frame, re, _) => Leaf::FrameMatches(re.clone()),
            Test::Matches(Operand::Field(def), re, Quant::Any) => {
                Leaf::Matches(def.clone(), re.clone())
            }
            Test::In(Operand::Field(def), items, Quant::Any) if items.iter().all(is_literal) => {
                match uint_set(def, items) {
                    Some(set) => Leaf::InUint(def.clone(), set),
                    None => Leaf::In(def.clone(), items.clone()),
                }
            }
            Test::Contains(..) | Test::Matches(..) | Test::In(..) => {
                Leaf::Other(Box::new(t.clone()))
            }
        }
    }

    fn cost(&self) -> u32 {
        match self {
            Leaf::Present(_) | Leaf::BitAnd(..) => 2,
            Leaf::CmpConst { def, .. } if def.name == "frame.number" => 1,
            Leaf::CmpConst { .. } | Leaf::InUint(..) => 3,
            Leaf::Proto(_) => 5,
            Leaf::CmpFields(..) | Leaf::In(..) => 6,
            Leaf::Contains(..) => 12,
            Leaf::Other(_) => 20,
            Leaf::Matches(..) => 40,
            Leaf::FrameContains(_) => 50,
            Leaf::FrameMatches(_) => 100,
        }
    }

    pub(crate) fn eval(&self, cx: &Ctx<'_>) -> bool {
        match self {
            Leaf::Proto(p) => protocol_present(p, cx.fields),
            Leaf::Present(d) => present(d, cx),
            Leaf::BitAnd(d, m) => bit_and(d, *m, cx),
            Leaf::CmpConst { def, mask, op, rhs } => cmp_const(def, *mask, *op, rhs, cx),
            Leaf::CmpFields(l, op, r) => cmp_fields(l, *op, r, cx),
            Leaf::Contains(d, n) => contains(d, n, cx),
            Leaf::Matches(d, re) => matches_re(d, re, cx),
            Leaf::FrameContains(n) => bytes_contain(cx.data, n),
            Leaf::FrameMatches(re) => frame_matches(re, cx),
            Leaf::InUint(d, s) => in_uint(d, s, cx),
            Leaf::In(d, items) => in_items(d, items, cx),
            Leaf::Other(t) => other(t, cx),
        }
    }
}

/// A field, or a field `&` an integer literal.
fn masked(a: &Operand) -> Option<(FieldRef, Option<u64>)> {
    match a {
        Operand::Field(d) => Some((d.clone(), None)),
        Operand::Calc(Calc::And, a, m, _) => match (&**a, &**m) {
            (Operand::Field(d), Operand::Const(Value::Uint(m))) => Some((d.clone(), Some(*m))),
            _ => None,
        },
        _ => None,
    }
}

fn is_literal(item: &SetItem) -> bool {
    let known = |a: &Operand| matches!(a, Operand::Const(v) if v.borrowed().is_some());
    match item {
        SetItem::One(x) => known(x),
        SetItem::Range(lo, hi) => known(lo) && known(hi),
    }
}

/// The items as integers, if the field only yields integers and every item is one.
fn uint_set(d: &FieldRef, items: &[SetItem]) -> Option<UintSet> {
    if !matches!(d.ty, FieldType::Uint(_)) {
        return None;
    }
    let mut set = UintSet {
        points: Vec::new(),
        ranges: Vec::new(),
    };
    for it in items {
        match it {
            SetItem::One(Operand::Const(Value::Uint(x))) => set.points.push(*x),
            SetItem::Range(Operand::Const(Value::Uint(lo)), Operand::Const(Value::Uint(hi))) => {
                set.ranges.push((*lo, *hi));
            }
            _ => return None,
        }
    }
    set.points.sort_unstable();
    set.points.dedup();
    // Reversed ranges never match. Coalesce overlaps so that both ends are monotone.
    set.ranges.retain(|&(lo, hi)| lo <= hi);
    set.ranges.sort_unstable();
    set.ranges.dedup_by(|next, prev| {
        if next.0 > prev.1 {
            return false;
        }
        prev.1 = prev.1.max(next.1);
        true
    });
    Some(set)
}

pub(crate) fn present(d: &FieldRef, cx: &Ctx<'_>) -> bool {
    d.any_value(cx.number, cx.fields, &mut |_| true)
}

pub(crate) fn bit_and(d: &FieldRef, mask: u64, cx: &Ctx<'_>) -> bool {
    d.any_value(
        cx.number,
        cx.fields,
        &mut |v| matches!(v, Val::Uint(x) if x & mask != 0),
    )
}

/// `field [& mask] <op> rhs`: the quantifiers of the reference, with early exit.
pub(crate) fn cmp_const(
    def: &FieldRef,
    mask: Option<u64>,
    op: CmpOp,
    rhs: &Value,
    cx: &Ctx<'_>,
) -> bool {
    let Some(r) = rhs.borrowed() else {
        return false;
    };
    // Feeds each (masked) value of the field to `g`; `g` returns true to stop.
    let each = |g: &mut dyn FnMut(Val<'_>) -> bool| {
        def.any_value(cx.number, cx.fields, &mut |v| match mask {
            None => g(v),
            Some(m) => match v {
                Val::Uint(x) => g(Val::Uint(x & m)),
                _ => false,
            },
        })
    };
    let pass = |l: Val<'_>| op.passes(|| val_eq(&l, &r), || val_cmp(&l, &r));
    if !op.every() {
        return each(&mut |l| pass(l));
    }
    let mut seen = false;
    let broken = each(&mut |l| {
        seen = true;
        !pass(l)
    });
    seen && !broken
}

/// The reference comparison of two fields on borrowed values.
pub(crate) fn cmp_fields(l: &FieldDef, op: CmpOp, r: &FieldDef, cx: &Ctx<'_>) -> bool {
    let values = |d: &FieldDef| {
        let mut out = Vec::new();
        d.any_value(cx.number, cx.fields, &mut |v| {
            out.push(v);
            false
        });
        out
    };
    let (lv, rv) = (values(l), values(r));
    if lv.is_empty() || rv.is_empty() {
        return false;
    }
    let pass = |a: &Val<'_>, b: &Val<'_>| op.passes(|| val_eq(a, b), || val_cmp(a, b));
    if op.every() {
        lv.iter().all(|a| rv.iter().all(|b| pass(a, b)))
    } else {
        lv.iter().any(|a| rv.iter().any(|b| pass(a, b)))
    }
}

/// What only the reference evaluator knows.
pub(crate) fn other(t: &Test, cx: &Ctx<'_>) -> bool {
    crate::eval::test(
        t,
        &crate::eval::Frame {
            number: cx.number,
            data: cx.data,
            fields: cx.fields,
            compat: cx.compat,
        },
    )
}

/// Whether `needle`, which is not empty, is in `hay`.
pub(crate) fn bytes_contain(hay: &[u8], needle: &[u8]) -> bool {
    let Some((first, rest)) = needle.split_first() else {
        return false;
    };
    let mut left = hay;
    while let Some(at) = left.iter().position(|b| b == first) {
        left = left.get(at + 1..).unwrap_or_default();
        if left.starts_with(rest) {
            return true;
        }
    }
    false
}

pub(crate) fn frame_matches(re: &Regex, cx: &Ctx<'_>) -> bool {
    !cx.data.is_empty() && re.is_match(cx.data)
}

pub(crate) fn contains(d: &FieldRef, needle: &[u8], cx: &Ctx<'_>) -> bool {
    d.any_value(cx.number, cx.fields, &mut |v| match v {
        Val::Str(s) => bytes_contain(s, needle),
        Val::Mac(m) => bytes_contain(&m, needle),
        _ => false,
    })
}

pub(crate) fn matches_re(d: &FieldRef, re: &Regex, cx: &Ctx<'_>) -> bool {
    d.any_value(cx.number, cx.fields, &mut |v| match v {
        Val::Str(s) => re.is_match(s),
        Val::Mac(m) => re.is_match(&m),
        _ => false,
    })
}

pub(crate) fn in_uint(d: &FieldRef, set: &UintSet, cx: &Ctx<'_>) -> bool {
    d.any_value(
        cx.number,
        cx.fields,
        &mut |v| matches!(v, Val::Uint(x) if set.contains(x)),
    )
}

pub(crate) fn in_items(d: &FieldRef, items: &[SetItem], cx: &Ctx<'_>) -> bool {
    d.any_value(cx.number, cx.fields, &mut |v| {
        items.iter().any(|it| match it {
            SetItem::One(Operand::Const(x)) => x.borrowed().is_some_and(|x| val_eq(&v, &x)),
            SetItem::Range(Operand::Const(lo), Operand::Const(hi)) => {
                let order = |bound: &Value| val_cmp(&v, &bound.borrowed()?);
                order(lo).is_some_and(|o| o != Ordering::Less)
                    && order(hi).is_some_and(|o| o != Ordering::Greater)
            }
            // (`Leaf::lower` leaves these to the reference)
            _ => false,
        })
    })
}
