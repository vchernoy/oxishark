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

use crate::ast::{CmpOp, Expr, Extreme, Operand, Quant, SetItem, Test, Unit, Written};
use crate::calc::{self, Limits};
use crate::number::is_46;
use crate::regex::Regex;
use crate::registry::protocol_present;
use crate::slice::SliceRange;
use crate::value::{FieldType, Layer, Value, values_cmp, values_eq};
use oxishark_core::stats::number_text;
use oxishark_core::{Compat, Fields, dissect};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;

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

/// The most values that a calculation gives for one frame (64 different values of a field with 64
/// of another); with more it has none. Calculations in calculations multiply, and a comparison of
/// two of them takes every value of one with every value of the other.
const MAX_PAIRS: usize = 1 << 12;

/// Whether `l` and `r` make more than [`MAX_PAIRS`] pairs, also without the values that are there
/// twice, which are then removed: no test asks how often a value is there.
fn too_many(l: &mut Cow<'_, [Value]>, r: &mut Cow<'_, [Value]>) -> bool {
    fn once(values: &mut Cow<'_, [Value]>) {
        let mut seen = HashSet::new();
        values.to_mut().retain(|v| seen.insert(v.clone()));
    }
    let many = |l: &[Value], r: &[Value]| l.len().saturating_mul(r.len()) > MAX_PAIRS;
    if many(l, r) {
        once(l);
        once(r);
    }
    many(l, r)
}

/// Every value of an operand.
pub(crate) fn operand_values(op: &Operand, fr: &Frame<'_>) -> Vec<Value> {
    let each = |a: &Operand, f: &dyn Fn(Value) -> Option<Value>| {
        operand_values(a, fr).into_iter().filter_map(f).collect()
    };
    match op {
        Operand::Field(d) | Operand::Layer(d) => d.values(fr.number, fr.fields),
        Operand::Frame => vec![Value::Layer(Layer {
            length: fr.data.len(),
            data: fr.data.to_vec(),
        })],
        Operand::Const(v) => vec![v.clone()],
        Operand::Calc(op, a, b, ty) => {
            let limits = Limits::new(fr.compat, *ty);
            if let Operand::Const(y) = &**b {
                return each(a, &|x| calc::calculate(*op, &x, y, limits));
            }
            let mut l = Cow::Owned(operand_values(a, fr));
            let mut r = Cow::Owned(operand_values(b, fr));
            if too_many(&mut l, &mut r) {
                return Vec::new();
            }
            let pairs = l.iter().flat_map(|x| r.iter().map(move |y| (x, y)));
            pairs
                .filter_map(|(x, y)| calc::calculate(*op, x, y, limits))
                .collect()
        }
        Operand::Neg(a) => {
            let limits = Limits::new(fr.compat, a.ty());
            each(a, &|v| calc::negate(&v, limits))
        }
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
        Operand::Extreme(which, of, _) => extreme(*which, of, fr).into_iter().collect(),
        Operand::Abs(a, ty) => {
            let limits = Limits::new(fr.compat, *ty);
            each(a, &|v| calc::absolute(&v, limits, fr.compat))
        }
        Operand::Written(how, d) => {
            let values = d.values(fr.number, fr.fields).into_iter();
            let texts = values.filter_map(|v| written(*how, &v, d.ty, fr.compat));
            texts.map(|s| Value::Str(s.into_bytes())).collect()
        }
        Operand::Address(about, a) => each(a, &|v| about.value(&v)),
        Operand::Float(precision, a) => each(a, &|v| precision.value(&v)),
        Operand::Name(d, names) => {
            let values = d.values(fr.number, fr.fields).into_iter();
            let texts = values.filter_map(|v| names.text(&v).map(|s| Value::Str(s.into_bytes())));
            texts.collect()
        }
    }
}

/// The largest or the smallest of all values of `of`. tshark starts with the last operand and
/// goes on only to a value that is better, which decides between an address and its network and
/// where it cannot compare two numbers.
fn extreme(which: Extreme, of: &[Operand], fr: &Frame<'_>) -> Option<Value> {
    let wanted = match which {
        Extreme::Max => Ordering::Greater,
        Extreme::Min => Ordering::Less,
    };
    let values = of.iter().rev().flat_map(|a| operand_values(a, fr));
    values.reduce(|best, v| {
        let better = match mixed(&v, &best, fr.compat) {
            Some(_) => fr.compat != Compat::V44,
            None => order(&v, &best, fr.compat == Compat::V40) == Some(wanted),
        };
        if better { v } else { best }
    })
}

/// A value of a field of type `ty` as a text.
fn written(how: Written, v: &Value, ty: FieldType, compat: Compat) -> Option<String> {
    Some(match (how, v) {
        (Written::Hex, Value::Uint(x)) => {
            let digits = match ty {
                FieldType::Uint(bits) => bits.div_ceil(4) as usize,
                _ => 0,
            };
            format!("0x{x:0digits$x}")
        }
        (_, Value::Uint(x)) => x.to_string(),
        (_, Value::Int8(x)) => x.to_string(),
        (_, Value::Double(x)) => number_text(x.get(), (!is_46(compat)).then_some(17)),
        (_, Value::V4(a, _)) => std::net::Ipv4Addr::from(*a).to_string(),
        (_, Value::V6(a, _)) => dissect::ipv6_addr(&a.to_be_bytes()),
        (_, Value::Mac(m)) => {
            let parts: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
            parts.join(":")
        }
        _ => return None,
    })
}

fn text(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Str(s) => Some(s),
        _ => None,
    }
}

/// How long a value is, in bytes or, for a text, in `unit`.
fn length(v: &Value, unit: Unit) -> Option<usize> {
    match (v, unit) {
        (Value::Str(s), Unit::Chars) => Some(String::from_utf8_lossy(s).chars().count()),
        (Value::Layer(l), _) => Some(l.length),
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
    if let Value::Layer(l) = v {
        let found = ranges.iter().filter_map(|r| l.part(r.resolve(l.length)?));
        return Some(Value::Bytes(found.flatten().copied().collect()));
    }
    Some(Value::Bytes(pick(&v.bytes()?, ranges)))
}

/// The order of two values. `longer_first`: the longer of two byte strings is the greater one, as
/// in tshark 4.0; from 4.2 on the first byte that differs decides.
fn order(a: &Value, b: &Value, longer_first: bool) -> Option<Ordering> {
    let by_length = match (a, b) {
        (Value::Layer(_), _) => Ordering::Equal,
        (Value::Bytes(_), _) | (_, Value::Bytes(_)) if longer_first => {
            a.bytes()?.len().cmp(&b.bytes()?.len())
        }
        _ => Ordering::Equal,
    };
    values_cmp(a, b).map(|o| by_length.then(o))
}

/// Whether a field that the operand needs is not there. From tshark 4.2 on `upper(field)`,
/// `lower(field)` and `string(field)`, and what is computed from them, do not need it. `max`, `min`
/// and `abs` need one value, wherever it comes from.
fn missing(op: &Operand, fr: &Frame<'_>) -> bool {
    match op {
        Operand::Calc(_, a, b, _) => missing(a, fr) || missing(b, fr),
        Operand::Upper(a) | Operand::Lower(a) => {
            (fr.compat == Compat::V40 || !matches!(**a, Operand::Field(_))) && missing(a, fr)
        }
        Operand::Neg(a) | Operand::Slice(a, ..) | Operand::Len(a, _) => missing(a, fr),
        Operand::Written(_, d) => {
            fr.compat == Compat::V40 && d.values(fr.number, fr.fields).is_empty()
        }
        Operand::Field(_)
        | Operand::Layer(_)
        | Operand::Count(_)
        | Operand::Extreme(..)
        | Operand::Abs(..)
        | Operand::Name(..)
        | Operand::Address(..)
        | Operand::Float(..) => operand_values(op, fr).is_empty(),
        Operand::Frame | Operand::Const(_) => false,
    }
}

/// The values of an operand for a test. `None` if a field it needs is not there, which makes every
/// test false. A calculation without a result (`ip.ttl / 0`) is an empty list instead: a test of
/// all values holds for it, one of any value does not.
fn present<'a>(op: &'a Operand, fr: &Frame<'_>) -> Option<Cow<'a, [Value]>> {
    if let Operand::Const(v) = op {
        return Some(Cow::Borrowed(std::slice::from_ref(v)));
    }
    let values = operand_values(op, fr);
    let known = !values.is_empty() || !missing(op, fr);
    known.then_some(Cow::Owned(values))
}

/// How an unsigned number on the left compares with a negative one. Before 4.6 tshark cannot tell: on
/// 4.2 every test of the two holds (`Some(true)`), on 4.0 and 4.4 none does. Neither does a signed
/// number compare on 4.4 with one that is too large for it.
fn mixed(a: &Value, b: &Value, compat: Compat) -> Option<bool> {
    const HALF: u64 = 1 << 63;
    let large = matches!(
        (a, b),
        (Value::Int(_) | Value::Int8(_), Value::Uint(HALF..))
    );
    let negative = matches!((a, b), (Value::Uint(_), Value::Int(..0) | Value::Int8(..0)));
    match compat {
        Compat::V42 if negative => Some(true),
        Compat::V40 | Compat::V44 if negative => Some(false),
        Compat::V44 if large => Some(false),
        _ => None,
    }
}

/// How two floating-point values compare of which one is not a number (`icmp.resptime / 0` for a time
/// of 0). Up to 4.4 it is equal to every other one (`Some(true)`). On 4.6 it is equal to its kind, and
/// no test holds with a number.
fn undefined(a: &Value, b: &Value, compat: Compat) -> Option<bool> {
    let (Value::Double(a), Value::Double(b)) = (a, b) else {
        return None;
    };
    match (a.get().is_nan(), b.get().is_nan()) {
        (false, false) => None,
        (a, b) => Some(a && b || !is_46(compat)),
    }
}

fn cmp(l: &Operand, op: CmpOp, r: &Operand, fr: &Frame<'_>) -> bool {
    let (Some(mut lv), Some(mut rv)) = (present(l, fr), present(r, fr)) else {
        return false;
    };
    // (fields can have more values than a calculation, and are compared all the same)
    too_many(&mut lv, &mut rv);
    // tshark 4.0 compares the bytes of the header with a slice: none if the capture cut it.
    if fr.compat == Compat::V40 && l.is_protocol() && matches!(r, Operand::Slice(..)) {
        for v in lv.to_mut() {
            if let Value::Layer(layer) = v {
                *v = Value::Bytes(layer.header().to_vec());
            }
        }
    }
    let quant = if op.every() { Quant::All } else { Quant::Any };
    let longer = fr.compat == Compat::V40;
    quantified(quant, &lv, |a| {
        quantified(quant, &rv, |b| {
            // (a test of every value asks whether the opposite holds for none)
            match (mixed(a, b, fr.compat), undefined(a, b, fr.compat)) {
                (Some(true), _) => true,
                (Some(false), _) | (_, Some(false)) => op.every(),
                (_, Some(true)) => op.passes(|| true, || Some(Ordering::Equal)),
                _ => op.passes(|| values_eq(a, b), || order(a, b, longer)),
            }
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

/// The bytes that `contains` and `matches` search and the ones to find: of a protocol all its data.
fn searched(v: &Value) -> Option<Cow<'_, [u8]>> {
    match v {
        Value::Layer(l) => Some(Cow::Borrowed(&l.data)),
        _ => v.bytes().map(Cow::Owned),
    }
}

/// An empty text is found nowhere, an empty byte string in every value that is not empty.
fn contains(hay: &Value, needle: &Value) -> bool {
    if let (Value::Str(h), Value::Str(n)) = (hay, needle) {
        return !n.is_empty() && h.windows(n.len()).any(|w| w == n);
    }
    let (Some(h), Some(n)) = (searched(hay), searched(needle)) else {
        return false;
    };
    if n.is_empty() {
        return matches!(needle, Value::Bytes(_) | Value::Layer(_)) && !h.is_empty();
    }
    h.windows(n.len()).any(|w| w == &*n)
}

/// Whether the operand is an empty literal.
fn nothing(op: &Operand) -> bool {
    matches!(op, Operand::Const(Value::Bytes(v)) if v.is_empty())
}

/// An empty byte string matches no pattern, an empty text can.
fn matches(v: &Value, re: &Regex) -> bool {
    match v {
        Value::Str(s) => re.is_match(s),
        _ => searched(v).is_some_and(|b| !b.is_empty() && re.is_match(&b)),
    }
}

/// The values of an item of a set; a range has two bounds.
type Members<'a> = (Cow<'a, [Value]>, Option<Cow<'a, [Value]>>);

/// The values of the items of a set, for all the values that are looked up in it.
fn members<'a>(items: &'a [SetItem], fr: &Frame<'_>) -> Vec<Members<'a>> {
    let all = |op: &'a Operand| match op {
        Operand::Const(x) => Cow::Borrowed(std::slice::from_ref(x)),
        _ => Cow::Owned(operand_values(op, fr)),
    };
    let item = |it: &'a SetItem| match it {
        SetItem::One(x) => (all(x), None),
        SetItem::Range(lo, hi) => (all(lo), Some(all(hi))),
    };
    items.iter().map(item).collect()
}

fn in_set(v: &Value, items: &[Members<'_>], (q, longer): (Quant, bool), fr: &Frame<'_>) -> bool {
    // (up to 4.0 a set is a comparison with each item, and these hold for every value)
    let mixed = |b: &Value| {
        mixed(v, b, fr.compat)
            .map(|m| m || fr.compat == Compat::V40 && q == Quant::All)
            .or_else(|| undefined(v, b, fr.compat))
    };
    items.iter().any(|(first, last)| match last {
        None => first
            .iter()
            .any(|x| mixed(x).unwrap_or_else(|| values_eq(v, x))),
        Some(last) => {
            let reaches = |bound: &[Value], wrong: Ordering| {
                bound.iter().any(|b| {
                    mixed(b).unwrap_or_else(|| order(v, b, longer).is_some_and(|o| o != wrong))
                })
            };
            reaches(first, Ordering::Less) && reaches(last, Ordering::Greater)
        }
    })
}

/// Whether something computed passes on its own.
fn non_zero(op: &Operand, v: &Value) -> bool {
    match v {
        Value::Uint(x) => *x != 0,
        Value::Int(x) => *x != 0,
        Value::Int8(x) => *x != 0,
        Value::Double(x) => x.get() != 0.0,
        Value::Bool(x) => *x,
        Value::Time(x) => *x != 0,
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
            if a.is_protocol() && nothing(b) {
                return false;
            }
            // tshark 4.0 looks for a slice in the header alone; later ones refuse the test.
            let header = a.is_protocol() && !b.is_protocol() && !matches!(b, Operand::Const(_));
            let found = |hay: &Value| quantified(*q, &needles, |needle| contains(hay, needle));
            quantified(*q, &hays, |hay| match hay {
                Value::Layer(layer) if header => found(&Value::Bytes(layer.header().to_vec())),
                _ => found(hay),
            })
        }
        Test::Matches(a, re, q) => {
            present(a, fr).is_some_and(|values| quantified(*q, &values, |v| matches(v, re)))
        }
        Test::In(a, items, q) => {
            let longer = fr.compat == Compat::V40;
            present(a, fr).is_some_and(|values| {
                let items = members(items, fr);
                quantified(*q, &values, |v| in_set(v, &items, (*q, longer), fr))
            })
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
