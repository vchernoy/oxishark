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
//!   sorted order.
//!
//! Evaluation never builds a `Vec<Value>` and never copies text. The reference evaluator
//! ([`crate::eval`]) stays the definition of correct: `tests/differential.rs` and the fuzz target
//! compare the two on random filters and frames.
//!
//! Two interchangeable back ends evaluate the same lowered tree: [`Node::eval`] (an `enum` and a
//! `match`) and [`crate::closures::Closure`] (a tree of boxed closures). `docs/benchmarks.md`
//! says which one is faster and so which one [`crate::Filter::matches`] uses.

use crate::ast::{CmpOp, Expr, Operand, SetItem, Test};
use crate::regex::Regex;
use crate::registry::{FieldDef, protocol_present};
use crate::value::{Val, Value, val_cmp, val_eq};
use oxishark_core::Fields;
use std::cmp::Ordering;

/// One frame as the evaluators see it.
#[derive(Clone, Copy)]
pub(crate) struct Ctx<'a> {
    pub(crate) number: u64,
    pub(crate) fields: &'a Fields,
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
    Present(&'static FieldDef),
    /// A bare `field & mask`.
    BitAnd(&'static FieldDef, u64),
    /// `field [& mask] <op> literal`.
    CmpConst {
        def: &'static FieldDef,
        mask: Option<u64>,
        op: CmpOp,
        rhs: Value,
    },
    /// Any other comparison (two fields, literal on the left, ...), done as the reference does
    /// it, on borrowed values.
    CmpGeneric(Operand, CmpOp, Operand),
    /// `field contains bytes`.
    Contains(&'static FieldDef, Vec<u8>),
    /// `field matches regex`.
    Matches(&'static FieldDef, Regex),
    /// `field in { integers }`.
    InUint(&'static FieldDef, UintSet),
    /// `field in { items }`.
    In(&'static FieldDef, Vec<SetItem>),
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
        match t {
            Test::Present(d) => Leaf::Present(d),
            Test::BitAnd(d, m) => Leaf::BitAnd(d, *m),
            Test::Cmp(Operand::Field(d), op, Operand::Const(v)) => Leaf::CmpConst {
                def: d,
                mask: None,
                op: *op,
                rhs: v.clone(),
            },
            Test::Cmp(Operand::Masked(d, m), op, Operand::Const(v)) => Leaf::CmpConst {
                def: d,
                mask: Some(*m),
                op: *op,
                rhs: v.clone(),
            },
            Test::Cmp(l, op, r) => Leaf::CmpGeneric(l.clone(), *op, r.clone()),
            Test::Contains(d, n) => Leaf::Contains(d, n.clone()),
            Test::Matches(d, re) => Leaf::Matches(d, re.clone()),
            Test::In(d, items) => uint_set(d, items)
                .map_or_else(|| Leaf::In(d, items.clone()), |s| Leaf::InUint(d, s)),
        }
    }

    fn cost(&self) -> u32 {
        match self {
            Leaf::Present(_) | Leaf::BitAnd(..) => 2,
            Leaf::CmpConst { def, .. } if def.name == "frame.number" => 1,
            Leaf::CmpConst { .. } | Leaf::InUint(..) => 3,
            Leaf::Proto(_) => 5,
            Leaf::CmpGeneric(..) | Leaf::In(..) => 6,
            Leaf::Contains(..) => 12,
            Leaf::Matches(..) => 40,
        }
    }

    pub(crate) fn eval(&self, cx: &Ctx<'_>) -> bool {
        match self {
            Leaf::Proto(p) => protocol_present(p, cx.fields),
            Leaf::Present(d) => present(d, cx),
            Leaf::BitAnd(d, m) => bit_and(d, *m, cx),
            Leaf::CmpConst { def, mask, op, rhs } => cmp_const(def, *mask, *op, rhs, cx),
            Leaf::CmpGeneric(l, op, r) => cmp_generic(l, *op, r, cx),
            Leaf::Contains(d, n) => contains(d, n, cx),
            Leaf::Matches(d, re) => matches_re(d, re, cx),
            Leaf::InUint(d, s) => in_uint(d, s, cx),
            Leaf::In(d, items) => in_items(d, items, cx),
        }
    }
}

/// The items as integers, if the field only yields integers and every item is one.
fn uint_set(d: &FieldDef, items: &[SetItem]) -> Option<UintSet> {
    use crate::value::FieldType;
    if !matches!(d.ty, FieldType::Uint(_)) {
        return None;
    }
    let mut set = UintSet {
        points: Vec::new(),
        ranges: Vec::new(),
    };
    for it in items {
        match it {
            SetItem::One(Value::Uint(x)) => set.points.push(*x),
            SetItem::Range(Value::Uint(lo), Value::Uint(hi)) => set.ranges.push((*lo, *hi)),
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

pub(crate) fn present(d: &FieldDef, cx: &Ctx<'_>) -> bool {
    d.any_value(cx.number, cx.fields, &mut |_| true)
}

pub(crate) fn bit_and(d: &FieldDef, mask: u64, cx: &Ctx<'_>) -> bool {
    d.any_value(
        cx.number,
        cx.fields,
        &mut |v| matches!(v, Val::Uint(x) if x & mask != 0),
    )
}

fn holds(op: CmpOp, o: Ordering) -> bool {
    match op {
        CmpOp::Gt => o == Ordering::Greater,
        CmpOp::Ge => o != Ordering::Less,
        CmpOp::Lt => o == Ordering::Less,
        CmpOp::Le => o != Ordering::Greater,
        _ => false,
    }
}

/// `field [& mask] <op> rhs`: the quantifiers of the reference, with early exit.
pub(crate) fn cmp_const(
    def: &FieldDef,
    mask: Option<u64>,
    op: CmpOp,
    rhs: &Value,
    cx: &Ctx<'_>,
) -> bool {
    let r = Val::from(rhs);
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
    match op {
        CmpOp::AnyEq => each(&mut |l| val_eq(&l, &r)),
        CmpOp::AnyNe => each(&mut |l| !val_eq(&l, &r)),
        CmpOp::AllEq | CmpOp::AllNe => {
            let want_eq = op == CmpOp::AllEq;
            let mut seen = false;
            let broken = each(&mut |l| {
                seen = true;
                val_eq(&l, &r) != want_eq
            });
            seen && !broken
        }
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => {
            each(&mut |l| val_cmp(&l, &r).is_some_and(|o| holds(op, o)))
        }
    }
}

fn operand_vals<'a>(op: &'a Operand, cx: &Ctx<'a>, out: &mut Vec<Val<'a>>) {
    match op {
        Operand::Field(d) => {
            d.any_value(cx.number, cx.fields, &mut |v| {
                out.push(v);
                false
            });
        }
        Operand::Masked(d, m) => {
            d.any_value(cx.number, cx.fields, &mut |v| {
                if let Val::Uint(x) = v {
                    out.push(Val::Uint(x & m));
                }
                false
            });
        }
        Operand::Const(v) => out.push(Val::from(v)),
    }
}

/// The reference comparison on borrowed values (two fields, literal on the left, ...).
pub(crate) fn cmp_generic(l: &Operand, op: CmpOp, r: &Operand, cx: &Ctx<'_>) -> bool {
    let (mut lv, mut rv) = (Vec::new(), Vec::new());
    operand_vals(l, cx, &mut lv);
    operand_vals(r, cx, &mut rv);
    if lv.is_empty() || rv.is_empty() {
        return false;
    }
    let pairs = || lv.iter().flat_map(|a| rv.iter().map(move |b| (a, b)));
    match op {
        CmpOp::AnyEq => pairs().any(|(a, b)| val_eq(a, b)),
        CmpOp::AllEq => pairs().all(|(a, b)| val_eq(a, b)),
        CmpOp::AnyNe => pairs().any(|(a, b)| !val_eq(a, b)),
        CmpOp::AllNe => pairs().all(|(a, b)| !val_eq(a, b)),
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => {
            pairs().any(|(a, b)| val_cmp(a, b).is_some_and(|o| holds(op, o)))
        }
    }
}

fn bytes_contain(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

pub(crate) fn contains(d: &FieldDef, needle: &[u8], cx: &Ctx<'_>) -> bool {
    d.any_value(cx.number, cx.fields, &mut |v| match v {
        Val::Str(s) => bytes_contain(s, needle),
        Val::Mac(m) => bytes_contain(&m, needle),
        _ => false,
    })
}

pub(crate) fn matches_re(d: &FieldDef, re: &Regex, cx: &Ctx<'_>) -> bool {
    d.any_value(
        cx.number,
        cx.fields,
        &mut |v| matches!(v, Val::Str(s) if re.is_match(s)),
    )
}

pub(crate) fn in_uint(d: &FieldDef, set: &UintSet, cx: &Ctx<'_>) -> bool {
    d.any_value(
        cx.number,
        cx.fields,
        &mut |v| matches!(v, Val::Uint(x) if set.contains(x)),
    )
}

pub(crate) fn in_items(d: &FieldDef, items: &[SetItem], cx: &Ctx<'_>) -> bool {
    d.any_value(cx.number, cx.fields, &mut |v| {
        items.iter().any(|it| match it {
            SetItem::One(x) => val_eq(&v, &Val::from(x)),
            SetItem::Range(lo, hi) => {
                val_cmp(&v, &Val::from(lo)).is_some_and(|o| o != Ordering::Less)
                    && val_cmp(&v, &Val::from(hi)).is_some_and(|o| o != Ordering::Greater)
            }
        })
    })
}
