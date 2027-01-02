//! Calculations with the values of a frame: `ip.ttl + 1`, `frame.len - ip.len`, `-tcp.ack`.
//!
//! Integers are calculated as tshark does. The value on the left says how: an unsigned one takes
//! the bits of the other as an unsigned number and gives a signed result only where a subtraction
//! goes below zero, a signed one takes them as a signed number. Up to 4.2 an integer has 32 bits
//! unless the field has 64, from 4.4 on it always has 64. What does not fit, and a division by
//! zero, has no value: `ip.ttl / 0 == 1` is false, and `ip.ttl / 0 != 1` is true as for a field
//! whose values are all different from 1.
//!
//! Floating-point numbers are calculated in double precision, and there a division by zero has a
//! value: infinity, or for `0.0 / 0` one that is not a number.

use crate::ast::Calc;
use crate::value::{FieldType, Value};
use oxishark_core::Compat;

/// What the result of a calculation can hold.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Bits of an integer, 32 or 64.
    bits: u32,
}

impl Limits {
    /// For a result of type `ty`.
    pub(crate) fn new(compat: Compat, ty: FieldType) -> Self {
        let long = !compat.is_40_or_42() || matches!(ty, FieldType::Uint(33..));
        Self {
            bits: if long { 64 } else { 32 },
        }
    }

    fn unsigned(self, n: u64) -> Option<Value> {
        (n <= self.max()).then_some(Value::Uint(n))
    }

    fn signed(self, n: i64) -> Option<Value> {
        let min = i64::MIN >> (64 - self.bits);
        (min..=!min).contains(&n).then_some(Value::Int(n))
    }

    /// The largest unsigned integer.
    fn max(self) -> u64 {
        u64::MAX >> (64 - self.bits)
    }

    /// `n` as a signed integer, if it can hold `n`.
    fn half(self, n: u64) -> Option<i64> {
        i64::try_from(n).ok().filter(|_| n <= self.max() >> 1)
    }
}

/// An integer with or without a sign.
#[derive(Clone, Copy)]
enum Whole {
    Unsigned(u64),
    Signed(i64),
}

impl Whole {
    fn of(v: &Value) -> Option<Self> {
        match v {
            Value::Uint(x) => Some(Self::Unsigned(*x)),
            Value::Int(x) => Some(Self::Signed(*x)),
            Value::Int8(x) => Some(Self::Signed(i64::from(*x))),
            _ => None,
        }
    }

    /// The same bits as an unsigned integer.
    fn unsigned(self, limits: Limits) -> u64 {
        match self {
            Self::Unsigned(x) => x,
            Self::Signed(x) => u64::from_ne_bytes(x.to_ne_bytes()) & limits.max(),
        }
    }

    /// The same bits as a signed integer.
    fn signed(self, limits: Limits) -> i64 {
        match self {
            Self::Unsigned(x) => {
                let unused = 64 - limits.bits;
                i64::from_ne_bytes((x << unused).to_ne_bytes()) >> unused
            }
            Self::Signed(x) => x,
        }
    }
}

/// `x <op> y`.
pub(crate) fn calculate(op: Calc, x: &Value, y: &Value, limits: Limits) -> Option<Value> {
    match (op, x, y) {
        (Calc::Add, Value::Time(a), Value::Time(b)) => {
            return Some(Value::Time(a.checked_add(*b)?));
        }
        (Calc::Sub, Value::Time(a), Value::Time(b)) => {
            return Some(Value::Time(a.checked_sub(*b)?));
        }
        (_, Value::Double(a), Value::Double(b)) => {
            let (a, b) = (a.get(), b.get());
            let x = match op {
                Calc::Add => a + b,
                Calc::Sub => a - b,
                Calc::Mul => a * b,
                Calc::Div => a / b,
                Calc::And | Calc::Rem => return None,
            };
            return Some(Value::Double(x.into()));
        }
        _ => {}
    }
    match (Whole::of(x), Whole::of(y)) {
        (Some(Whole::Unsigned(l)), Some(r)) => {
            let r = r.unsigned(limits);
            limits.unsigned(match op {
                Calc::And => l & r,
                Calc::Add => l.checked_add(r)?,
                Calc::Sub if l < r => {
                    return limits.signed(i64::try_from(l).ok()?.checked_sub(limits.half(r)?)?);
                }
                Calc::Sub => l - r,
                Calc::Mul => l.checked_mul(r)?,
                Calc::Div => l.checked_div(r)?,
                Calc::Rem => l.checked_rem(r)?,
            })
        }
        (Some(Whole::Signed(l)), Some(r)) => {
            let r = r.signed(limits);
            limits.signed(match op {
                Calc::And => l & r,
                Calc::Add => l.checked_add(r)?,
                Calc::Sub => l.checked_sub(r)?,
                Calc::Mul => l.checked_mul(r)?,
                Calc::Div => l.checked_div(r)?,
                Calc::Rem => l.checked_rem(r)?,
            })
        }
        _ if op == Calc::And => and(x, y),
        _ => None,
    }
}

/// `x & y` of addresses and bytes; byte strings of different lengths give the shorter one.
fn and(x: &Value, y: &Value) -> Option<Value> {
    match (x, y) {
        (Value::V4(a, _), Value::V4(b, _)) => Some(Value::V4(a & b, u32::MAX)),
        (Value::V6(a, _), Value::V6(b, _)) => Some(Value::V6(a & b, u128::MAX)),
        _ => {
            let (a, b) = (x.bytes()?, y.bytes()?);
            Some(Value::Bytes(a.iter().zip(&b).map(|(p, q)| p & q).collect()))
        }
    }
}

/// `abs(v)`. Up to 4.2 a time between -1 second and 0 keeps its sign.
pub(crate) fn absolute(v: &Value, limits: Limits, compat: Compat) -> Option<Value> {
    const SECOND: i128 = 1_000_000_000;
    match (v, Whole::of(v)) {
        (Value::Time(t), _) if compat.is_40_or_42() && *t > -SECOND => Some(v.clone()),
        (Value::Time(t), _) => Some(Value::Time(t.checked_abs()?)),
        (Value::Double(x), _) => Some(Value::Double(x.get().abs().into())),
        (Value::Bool(_), _) | (_, Some(Whole::Unsigned(_))) => Some(v.clone()),
        (_, Some(Whole::Signed(x))) => limits.signed(x.checked_abs()?),
        _ => None,
    }
}

/// `-v`.
pub(crate) fn negate(v: &Value, limits: Limits) -> Option<Value> {
    match v {
        Value::Time(t) => return Some(Value::Time(t.checked_neg()?)),
        Value::Double(x) => return Some(Value::Double((-x.get()).into())),
        _ => {}
    }
    match Whole::of(v)? {
        Whole::Unsigned(x) => limits.signed(-limits.half(x)?),
        Whole::Signed(x) => limits.signed(x.checked_neg()?),
    }
}
