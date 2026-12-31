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
//! - a bare field is true if the frame has it, a bare protocol if the protocol was dissected;
//! - what a filter computes (slices, `len`, `count`, `&`) is described in
//!   `docs/tshark-behaviour.md`, "Display filters".

use crate::ast::{CmpOp, Expr, Operand, Quant, SetItem, Test, Unit};
use crate::regex::Regex;
use crate::registry::protocol_present;
use crate::slice::SliceRange;
use crate::value::{Value, values_cmp, values_eq};
use oxishark_core::{Compat, Fields};
use std::borrow::Cow;
use std::cmp::Ordering;

/// What the evaluator knows about one frame.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    /// 1-based frame number.
    pub number: u64,
    /// The captured bytes.
    pub data: &'a [u8],
    /// Fully dissected fields.
    pub fields: &'a Fields,
    /// The release whose rules the filter follows.
    pub compat: Compat,
}

/// Every value of an operand.
pub(crate) fn operand_values(op: &Operand, fr: &Frame<'_>) -> Vec<Value> {
    let each = |a: &Operand, f: &dyn Fn(Value) -> Option<Value>| {
        operand_values(a, fr).into_iter().filter_map(f).collect()
    };
    match op {
        Operand::Field(d) => d.values(fr.number, fr.fields),
        Operand::Frame => vec![Value::Bytes(fr.data.to_vec())],
        Operand::Const(v) => vec![v.clone()],
        Operand::And(a, mask) => each(a, &|v| and(&v, mask)),
        // (without a copy of the whole frame)
        Operand::Slice(a, ranges, _) if matches!(**a, Operand::Frame) => {
            vec![Value::Bytes(pick(fr.data, ranges))]
        }
        Operand::Len(a, _) if matches!(**a, Operand::Frame) => {
            vec![Value::Uint(fr.data.len() as u64)]
        }
        Operand::Slice(a, ranges, unit) => each(a, &|v| slice(&v, ranges, *unit)),
        Operand::Len(a, unit) => each(a, &|v| length(&v, *unit).map(|n| Value::Uint(n as u64))),
        Operand::Count(d) => {
            let n = d.count(fr.number, fr.fields);
            // Up to 4.0 a field that is not there has no count, later it is 0.
            if n == 0 && fr.compat == Compat::V40 {
                Vec::new()
            } else {
                vec![Value::Uint(n as u64)]
            }
        }
        Operand::Upper(a) => each(a, &|v| text(&v).map(|s| Value::Str(s.to_ascii_uppercase()))),
        Operand::Lower(a) => each(a, &|v| text(&v).map(|s| Value::Str(s.to_ascii_lowercase()))),
    }
}

fn text(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Str(s) => Some(s),
        _ => None,
    }
}

/// `x & y`; byte strings of different lengths give the shorter one.
fn and(x: &Value, y: &Value) -> Option<Value> {
    match (x, y) {
        (Value::Uint(a), Value::Uint(b)) => Some(Value::Uint(a & b)),
        (Value::V4(a, _), Value::V4(b, _)) => Some(Value::V4(a & b, u32::MAX)),
        (Value::V6(a, _), Value::V6(b, _)) => Some(Value::V6(a & b, u128::MAX)),
        _ => {
            let (a, b) = (x.bytes()?, y.bytes()?);
            Some(Value::Bytes(a.iter().zip(&b).map(|(p, q)| p & q).collect()))
        }
    }
}

/// How long a value is, in bytes or, for a text, in `unit`.
fn length(v: &Value, unit: Unit) -> Option<usize> {
    match (v, unit) {
        (Value::Str(s), Unit::Chars) => Some(String::from_utf8_lossy(s).chars().count()),
        _ => v.bytes().map(|b| b.len()),
    }
}

/// The `ranges` of a sequence, one after the other.
fn pick<T: Copy>(all: &[T], ranges: &[SliceRange]) -> Vec<T> {
    let found = ranges.iter().filter_map(|r| all.get(r.resolve(all.len())?));
    found.flatten().copied().collect()
}

/// The `ranges` of a value, one after the other.
fn slice(v: &Value, ranges: &[SliceRange], unit: Unit) -> Option<Value> {
    if let (Value::Str(s), Unit::Chars) = (v, unit) {
        let all: Vec<char> = String::from_utf8_lossy(s).chars().collect();
        let part: String = pick(&all, ranges).into_iter().collect();
        return Some(Value::Str(part.into_bytes()));
    }
    Some(Value::Bytes(pick(&v.bytes()?, ranges)))
}

/// Whether the longer of two byte strings is the greater one, for values of `lhs` on the left:
/// always in tshark 4.0, and for the bytes of a whole frame in every release. Otherwise the first
/// byte that differs decides.
fn longer_first(lhs: &Operand, fr: &Frame<'_>) -> bool {
    fr.compat == Compat::V40 || matches!(lhs, Operand::Frame)
}

/// The order of two values, see [`longer_first`].
fn order(a: &Value, b: &Value, longer_first: bool) -> Option<Ordering> {
    let by_length = match (a, b) {
        (Value::Bytes(_), _) | (_, Value::Bytes(_)) if longer_first => {
            a.bytes()?.len().cmp(&b.bytes()?.len())
        }
        _ => Ordering::Equal,
    };
    values_cmp(a, b).map(|o| by_length.then(o))
}

/// The values of an operand for a test. `None` if a field it reads is not there, which makes every
/// test false. From tshark 4.2 on `upper(field)` and `lower(field)`, and what is computed from them,
/// are an empty list instead: a test of all values holds for it, one of any value does not.
fn present<'a>(op: &'a Operand, fr: &Frame<'_>) -> Option<Cow<'a, [Value]>> {
    fn needs_field(op: &Operand) -> bool {
        match op {
            Operand::Upper(a) | Operand::Lower(a) => {
                !matches!(**a, Operand::Field(_)) && needs_field(a)
            }
            Operand::And(a, _) | Operand::Slice(a, ..) | Operand::Len(a, _) => needs_field(a),
            Operand::Field(_) | Operand::Frame | Operand::Count(_) | Operand::Const(_) => true,
        }
    }
    if let Operand::Const(v) = op {
        return Some(Cow::Borrowed(std::slice::from_ref(v)));
    }
    let values = operand_values(op, fr);
    let missing = values.is_empty() && (fr.compat == Compat::V40 || needs_field(op));
    (!missing).then_some(Cow::Owned(values))
}

fn cmp(l: &Operand, op: CmpOp, r: &Operand, fr: &Frame<'_>) -> bool {
    let (Some(lv), Some(rv)) = (present(l, fr), present(r, fr)) else {
        return false;
    };
    let quant = if op.every() { Quant::All } else { Quant::Any };
    let longer = longer_first(l, fr);
    quantified(quant, &lv, |a| {
        quantified(quant, &rv, |b| {
            op.passes(|| values_eq(a, b), || order(a, b, longer))
        })
    })
}

/// `any` or `all` of the values.
fn quantified(q: Quant, values: &[Value], f: impl Fn(&Value) -> bool) -> bool {
    match q {
        Quant::Any => values.iter().any(f),
        Quant::All => values.iter().all(f),
    }
}

/// An empty text is found nowhere, an empty byte string in every value that is not empty.
fn contains(hay: &Value, needle: &Value) -> bool {
    if let (Value::Str(h), Value::Str(n)) = (hay, needle) {
        return !n.is_empty() && h.windows(n.len()).any(|w| w == n);
    }
    let (Some(h), Some(n)) = (hay.bytes(), needle.bytes()) else {
        return false;
    };
    if n.is_empty() {
        return matches!(needle, Value::Bytes(_)) && !h.is_empty();
    }
    h.windows(n.len()).any(|w| w == n)
}

/// Whether the operand is an empty literal.
fn nothing(op: &Operand) -> bool {
    matches!(op, Operand::Const(Value::Bytes(v)) if v.is_empty())
}

/// An empty byte string matches no pattern, an empty text can.
fn matches(v: &Value, re: &Regex) -> bool {
    match v {
        Value::Str(s) => re.is_match(s),
        _ => v.bytes().is_some_and(|b| !b.is_empty() && re.is_match(&b)),
    }
}

fn in_set(v: &Value, items: &[SetItem], longer: bool, fr: &Frame<'_>) -> bool {
    let any = |op: &Operand, f: &dyn Fn(&Value) -> bool| match op {
        Operand::Const(x) => f(x),
        _ => operand_values(op, fr).iter().any(f),
    };
    items.iter().any(|it| match it {
        SetItem::One(x) => any(x, &|x| values_eq(v, x)),
        SetItem::Range(lo, hi) => {
            let reaches = |bound: &Operand, wrong: Ordering| {
                any(bound, &|b| order(v, b, longer).is_some_and(|o| o != wrong))
            };
            reaches(lo, Ordering::Less) && reaches(hi, Ordering::Greater)
        }
    })
}

/// Whether something computed passes on its own.
fn non_zero(op: &Operand, v: &Value) -> bool {
    match v {
        Value::Uint(x) => *x != 0,
        Value::Str(s) => !s.is_empty(),
        _ => v.bytes().is_some_and(|b| match op {
            Operand::Slice(..) => !b.is_empty(),
            _ => b.iter().any(|&x| x != 0),
        }),
    }
}

pub(crate) fn test(t: &Test, fr: &Frame<'_>) -> bool {
    match t {
        Test::Present(d) => !d.values(fr.number, fr.fields).is_empty(),
        Test::NonZero(a) => operand_values(a, fr).iter().any(|v| non_zero(a, v)),
        Test::Cmp(l, op, r) => cmp(l, *op, r, fr),
        Test::Contains(a, b, q) => {
            let (Some(hays), Some(needles)) = (present(a, fr), present(b, fr)) else {
                return false;
            };
            // `frame contains ""` finds nothing, unlike `frame[0:3] contains ""`.
            if matches!(a, Operand::Frame) && nothing(b) {
                return false;
            }
            quantified(*q, &hays, |v| quantified(*q, &needles, |n| contains(v, n)))
        }
        Test::Matches(a, re, q) => {
            present(a, fr).is_some_and(|values| quantified(*q, &values, |v| matches(v, re)))
        }
        Test::In(a, items, q) => {
            let longer = longer_first(a, fr);
            present(a, fr)
                .is_some_and(|values| quantified(*q, &values, |v| in_set(v, items, longer, fr)))
        }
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
