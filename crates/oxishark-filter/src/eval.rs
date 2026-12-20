//! The reference evaluator: a direct tree walk over a fully dissected frame.
//!
//! This is the specification of what a filter means. It allocates freely and dissects nothing
//! itself; any optimized evaluator must return the same answer (see `tests/differential.rs`).
//!
//! Semantics follow tshark 4.2.2 as checked by `make oracle`:
//! - a comparison on an absent field is false, `!=` included (`ip.ttl != 64` is false on an ARP
//!   frame), so `!=` means "present and no value equals";
//! - a field with several values (a repeated `ip.src` in an ICMP error, or `ip.addr`) matches
//!   `==` if any value does;
//! - a bare field is true if the frame has it, a bare protocol if the protocol was dissected.

use crate::ast::{CmpOp, Expr, Operand, SetItem, Test};
use crate::registry::{FieldDef, protocol_present};
use crate::value::{Value, values_cmp, values_eq};
use oxishark_core::Fields;
use std::cmp::Ordering;

/// What the evaluator knows about one frame.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    /// 1-based frame number.
    pub number: u64,
    /// Fully dissected fields.
    pub fields: &'a Fields,
}

fn operand_values(op: &Operand, fr: &Frame<'_>) -> Vec<Value> {
    match op {
        Operand::Field(d) => d.values(fr.number, fr.fields),
        Operand::Masked(d, mask) => d
            .values(fr.number, fr.fields)
            .into_iter()
            .filter_map(|v| match v {
                Value::Uint(x) => Some(Value::Uint(x & mask)),
                _ => None,
            })
            .collect(),
        Operand::Const(v) => vec![v.clone()],
    }
}

fn ordering_holds(op: CmpOp, o: Ordering) -> bool {
    match op {
        CmpOp::Gt => o == Ordering::Greater,
        CmpOp::Ge => o != Ordering::Less,
        CmpOp::Lt => o == Ordering::Less,
        CmpOp::Le => o != Ordering::Greater,
        _ => false,
    }
}

fn cmp(l: &Operand, op: CmpOp, r: &Operand, fr: &Frame<'_>) -> bool {
    let (lv, rv) = (operand_values(l, fr), operand_values(r, fr));
    if lv.is_empty() || rv.is_empty() {
        return false;
    }
    let pairs = || lv.iter().flat_map(|a| rv.iter().map(move |b| (a, b)));
    match op {
        CmpOp::AnyEq => pairs().any(|(a, b)| values_eq(a, b)),
        CmpOp::AllEq => pairs().all(|(a, b)| values_eq(a, b)),
        CmpOp::AnyNe => pairs().any(|(a, b)| !values_eq(a, b)),
        CmpOp::AllNe => pairs().all(|(a, b)| !values_eq(a, b)),
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => {
            pairs().any(|(a, b)| values_cmp(a, b).is_some_and(|o| ordering_holds(op, o)))
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

fn in_set(def: &FieldDef, items: &[SetItem], fr: &Frame<'_>) -> bool {
    def.values(fr.number, fr.fields).iter().any(|v| {
        items.iter().any(|it| match it {
            SetItem::One(x) => values_eq(v, x),
            SetItem::Range(lo, hi) => {
                values_cmp(v, lo).is_some_and(|o| o != Ordering::Less)
                    && values_cmp(v, hi).is_some_and(|o| o != Ordering::Greater)
            }
        })
    })
}

pub(crate) fn test(t: &Test, fr: &Frame<'_>) -> bool {
    match t {
        Test::Present(d) => !d.values(fr.number, fr.fields).is_empty(),
        Test::BitAnd(d, mask) => d
            .values(fr.number, fr.fields)
            .iter()
            .any(|v| matches!(v, Value::Uint(x) if x & mask != 0)),
        Test::Cmp(l, op, r) => cmp(l, *op, r, fr),
        Test::Contains(d, needle) => d.values(fr.number, fr.fields).iter().any(|v| match v {
            Value::Str(s) => contains(s, needle),
            Value::Mac(m) => contains(m, needle),
            _ => false,
        }),
        Test::Matches(d, re) => d
            .values(fr.number, fr.fields)
            .iter()
            .any(|v| matches!(v, Value::Str(s) if re.is_match(s))),
        Test::In(d, items) => in_set(d, items, fr),
    }
}

/// Evaluates `e` on a frame.
#[must_use]
pub fn eval(e: &Expr, fr: &Frame<'_>) -> bool {
    match e {
        Expr::Always => true,
        Expr::Not(x) => !eval(x, fr),
        Expr::And(a, b) => eval(a, fr) && eval(b, fr),
        Expr::Or(a, b) => eval(a, fr) || eval(b, fr),
        Expr::Xor(a, b) => eval(a, fr) != eval(b, fr),
        Expr::Proto(p) => protocol_present(p, fr.fields),
        Expr::Test(t) => test(t, fr),
    }
}
