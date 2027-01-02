//! The numbers of a filter: how each release of tshark writes them (`0x40`, `0100`, `1.5e-3`,
//! `inf`), and `float(ip.ttl)` and `double(frame.time_delta)`, which make floating-point ones.

use crate::value::{FieldType, Value};
use oxishark_core::Compat;

/// How exact the result of `float()` and `double()` is. Both calculate on in double precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    /// `float`
    Single,
    /// `double`
    Double,
}

impl Precision {
    /// The function of this name, which tshark 4.6 was the first to have.
    pub(crate) fn of(function: &str, compat: Compat) -> Option<Self> {
        match function {
            _ if !is_46(compat) => None,
            "float" => Some(Self::Single),
            "double" => Some(Self::Double),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Single => "float",
            Self::Double => "double",
        }
    }

    /// Whether the function takes values of a type.
    pub(crate) fn takes(ty: FieldType) -> bool {
        use FieldType::{Bool, Double, Int8, Time, Uint};
        matches!(ty, Uint(_) | Int8 | Bool | Time | Double)
    }

    /// The value as a floating-point number.
    #[allow(clippy::cast_precision_loss)] // That is what the functions do.
    pub(crate) fn value(self, v: &Value) -> Option<Value> {
        let single = self == Self::Single;
        // (an integer is rounded once)
        let x = match v {
            Value::Uint(x) if single => f64::from(*x as f32),
            Value::Uint(x) => *x as f64,
            Value::Int(x) if single => f64::from(*x as f32),
            Value::Int(x) => *x as f64,
            Value::Int8(x) => f64::from(*x),
            Value::Bool(x) => f64::from(u8::from(*x)),
            Value::Time(x) => rounded(
                (x / 1_000_000_000) as f64 + (x % 1_000_000_000) as f64 / 1e9,
                single,
            ),
            Value::Double(x) => rounded(x.get(), single),
            _ => return None,
        };
        Some(Value::Double(x.into()))
    }
}

#[allow(clippy::cast_possible_truncation)]
fn rounded(x: f64, single: bool) -> f64 {
    if single { f64::from(x as f32) } else { x }
}

pub(crate) fn is_46(compat: Compat) -> bool {
    matches!(compat, Compat::V46 | Compat::V46Early)
}

/// Integer with tshark's notation: `0x` hex, leading-zero octal, decimal.
pub(crate) fn parse_uint_text(t: &str) -> Option<u64> {
    if let Some(h) = hexadecimal(t) {
        return u64::from_str_radix(h, 16).ok();
    }
    if t.len() > 1 && t.starts_with('0') {
        return u64::from_str_radix(t, 8).ok();
    }
    if is_digits(t) {
        return t.parse().ok();
    }
    None
}

/// An integer of a filter: decimal, hexadecimal, octal or binary (`0b101`).
pub(crate) fn parse_integer(t: &str) -> Option<u64> {
    parse_uint_text(t).or_else(|| {
        let digits = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B"))?;
        u64::from_str_radix(digits, 2).ok()
    })
}

fn hexadecimal(t: &str) -> Option<&str> {
    t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
}

fn is_digits(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())
}

/// Whether tshark 4.4 and later read a bare word as a number: decimal, `0x`, `0b`, octal with a
/// leading zero, with a point or an exponent, and on 4.6 `inf`, `infinity` and `nan`.
pub(crate) fn is_number(compat: Compat, t: &str) -> bool {
    let t = t.strip_prefix(['-', '+']).unwrap_or(t);
    parse_integer(t).is_some()
        || is_decimal(t)
        || hexadecimal(t).is_some_and(|h| parse_hexadecimal(h, true).is_some())
        || is_46(compat) && special(t).is_some()
}

/// Whether the word has a decimal point or an exponent, with digits on every side.
fn is_decimal(t: &str) -> bool {
    let (mantissa, exponent) = t
        .split_once(['e', 'E'])
        .map_or((t, None), |(m, e)| (m, Some(e)));
    match (mantissa.split_once('.'), exponent) {
        (None, None) => false,
        // (`0e1` is the two bytes 0e and 1, but `0e+1` a number)
        (None, Some(e)) if t.starts_with('0') && !e.starts_with(['-', '+']) => false,
        (None, Some(e)) => is_digits(mantissa) && is_exponent(e),
        (Some((whole, part)), e) => {
            is_digits(whole) && is_digits(part) && e.is_none_or(is_exponent)
        }
    }
}

fn is_exponent(t: &str) -> bool {
    is_digits(t.strip_prefix(['-', '+']).unwrap_or(t))
}

/// Whether the word goes on with an exponent that has a plus sign in front of it: `1.5e` and
/// `0x1.8p`, but not `0x1e`.
pub(crate) fn takes_exponent(word: &str) -> bool {
    match hexadecimal(word) {
        Some(h) => h
            .strip_suffix(['p', 'P'])
            .is_some_and(|m| parse_hexadecimal(m, false).is_some()),
        None => word.strip_suffix(['e', 'E']).is_some_and(|m| {
            is_digits(m)
                || m.split_once('.')
                    .is_some_and(|(w, p)| is_digits(w) && is_digits(p))
        }),
    }
}

/// Infinity or a value that is not a number, in any letter case.
fn special(t: &str) -> Option<f64> {
    match t.to_ascii_lowercase().as_str() {
        "inf" | "infinity" => Some(f64::INFINITY),
        "nan" => Some(f64::NAN),
        _ => None,
    }
}

/// A floating-point number behind `0x`: `1.8p3` is 12. `strict`: as from 4.4 on, with a digit on
/// both sides of a point, and with a point or an exponent (without one it is an integer).
fn parse_hexadecimal(t: &str, strict: bool) -> Option<f64> {
    let (mantissa, exponent) = t
        .split_once(['p', 'P'])
        .map_or((t, None), |(m, e)| (m, Some(e)));
    let (whole, part) = mantissa
        .split_once('.')
        .map_or((mantissa, None), |(w, p)| (w, Some(p)));
    let gap = whole.is_empty() || part.is_some_and(str::is_empty);
    if strict && (gap || part.is_none() && exponent.is_none()) {
        return None;
    }
    let part = part.unwrap_or_default();
    let digits = [whole, part].concat();
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // (up to 32 digits)
    let value = u128::from_str_radix(&digits, 16).ok()?;
    let exponent: i32 = match exponent {
        None => 0,
        Some(e) if is_exponent(e) => {
            let (far, near) = if e.starts_with('-') {
                (-9999, e)
            } else {
                (9999, e)
            };
            near.parse().unwrap_or(far)
        }
        Some(_) => return None,
    };
    let exponent = exponent.saturating_sub(4 * i32::try_from(part.len()).ok()?);
    Some(scaled(value, exponent))
}

/// `value` times 2 to the power of `exponent`, in two steps that are exact.
#[allow(clippy::cast_precision_loss)]
fn scaled(value: u128, exponent: i32) -> f64 {
    if value == 0 {
        return 0.0;
    }
    let half = exponent / 2;
    value as f64 * 2f64.powi(half) * 2f64.powi(exponent - half)
}

/// A floating-point literal as the release reads it; it can start with a minus.
pub(crate) fn parse(compat: Compat, text: &str) -> Result<f64, String> {
    let invalid = || format!("\"{text}\" is not a valid floating-point number");
    let t = text.strip_prefix('-').unwrap_or(text);
    let old = compat.is_40_or_42();
    let x = if let Some(x) = special(t) {
        // (`nan` is a protocol on 4.0)
        let known = is_46(compat) || old && !(compat == Compat::V40 && t == "nan");
        known.then_some(x).ok_or_else(invalid)?
    } else if let Some(h) = hexadecimal(t) {
        let x = parse_hexadecimal(h, !old).or_else(|| exact(t));
        let x = x.filter(|_| !t.ends_with('.'));
        in_range(x.ok_or_else(invalid)?, text)?
    } else if old && t.starts_with(|c: char| c.is_ascii_digit()) && !t.ends_with('.')
        || is_decimal(t)
    {
        let x: f64 = t.parse().map_err(|_| invalid())?;
        let mantissa = t.split(['e', 'E']).next().unwrap_or_default();
        let zero = !mantissa.contains(|c: char| matches!(c, '1'..='9'));
        if x.is_subnormal() || x == 0.0 && !zero {
            return Err(format!("\"{text}\" causes a floating-point underflow"));
        }
        in_range(x, text)?
    } else {
        exact(t).filter(|_| !old).ok_or_else(invalid)?
    };
    Ok(if text.starts_with('-') { -x } else { x })
}

/// Whether tshark takes the digits behind the point of a time: at least one, and up to 4.2 not more
/// than nine.
pub(crate) fn ends_well(compat: Compat, t: &str) -> bool {
    t.split_once('.')
        .is_none_or(|(_, part)| !part.is_empty() && (part.len() < 10 || !compat.is_40_or_42()))
}

/// The nanoseconds of a time that is a number without a point, as tshark reads it from 4.4 on
/// (`1e-3`, `0x10`). What the double has behind the nanosecond goes, so `12e-1` is 1.199999999
/// seconds. With a point (`1.5e-3`) tshark does not look at the exponent, which is no time here.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn nanoseconds(compat: Compat, t: &str) -> Option<i128> {
    if compat.is_40_or_42() || t.contains('.') {
        return None;
    }
    let x = parse(compat, t).ok().filter(|x| x.abs() < 9e18)?;
    Some(x.trunc() as i128 * 1_000_000_000 + (x.fract() * 1e9) as i128)
}

#[allow(clippy::cast_precision_loss)] // (rounded, as tshark does)
fn exact(t: &str) -> Option<f64> {
    parse_integer(t).map(|n| n as f64)
}

fn in_range(x: f64, text: &str) -> Result<f64, String> {
    if x.is_finite() {
        return Ok(x);
    }
    Err(format!("\"{text}\" causes a floating-point overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Compat; 5] = [
        Compat::V40,
        Compat::V42,
        Compat::V44,
        Compat::V46Early,
        Compat::V46,
    ];

    #[test]
    #[allow(clippy::float_cmp)]
    fn literals_of_every_release() {
        // tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10 (`icmp.resptime == ...`).
        const INF: f64 = f64::INFINITY;
        for (text, values) in [
            ("64", [Some(64.0); 4]),
            ("64.0", [Some(64.0); 4]),
            ("6.4e1", [Some(64.0); 4]),
            ("640E-1", [Some(64.0); 4]),
            ("0x40", [Some(64.0); 4]),
            ("0x1.8p3", [Some(12.0); 4]),
            ("0XA.8P-1", [Some(5.25); 4]),
            ("-1.5", [Some(-1.5); 4]),
            ("-0x1p1", [Some(-2.0); 4]),
            ("00.5", [Some(0.5); 4]),
            ("0.0e-400", [Some(0.0); 4]),
            ("0e-5", [Some(0.0); 4]),
            ("064", [Some(64.0), Some(64.0), Some(52.0), Some(52.0)]),
            ("08", [Some(8.0), Some(8.0), None, None]),
            ("0e5", [Some(0.0), Some(0.0), None, None]),
            ("01e1", [Some(10.0), Some(10.0), None, None]),
            ("1.e1", [Some(10.0), Some(10.0), None, None]),
            ("0x.8", [Some(0.5), Some(0.5), None, None]),
            ("0x1.p1", [Some(2.0), Some(2.0), None, None]),
            ("0b100", [None, None, Some(4.0), Some(4.0)]),
            (
                "18446744073709551615",
                [Some(18_446_744_073_709_551_616.0); 4],
            ),
            (
                "0x10000000000000000",
                [
                    Some(18_446_744_073_709_551_616.0),
                    Some(18_446_744_073_709_551_616.0),
                    None,
                    None,
                ],
            ),
            ("99999999999999999999", [Some(1e20), Some(1e20), None, None]),
            ("inf", [Some(INF), Some(INF), None, Some(INF)]),
            ("-Infinity", [Some(-INF), Some(-INF), None, Some(-INF)]),
            ("1e400", [None; 4]),
            ("1e-400", [None; 4]),
            ("1e-310", [None; 4]),
            ("0x1p1024", [None; 4]),
            ("0x", [None; 4]),
            ("0x1p", [None; 4]),
            ("0x1.g", [None; 4]),
            ("1e", [None; 4]),
            ("1.", [None; 4]),
            ("0x1.", [None; 4]),
            ("1e5.5", [None; 4]),
            ("1.5f", [None; 4]),
            ("1_0", [None; 4]),
            ("1/2", [None; 4]),
            ("1.5-1", [None; 4]),
            ("1.5.2", [None; 4]),
            ("GET", [None; 4]),
            ("", [None; 4]),
            ("-", [None; 4]),
            ("infinit", [None; 4]),
        ] {
            let [v40, v42, v44, v46] = values;
            for (compat, value) in ALL.into_iter().zip([v40, v42, v44, v46, v46]) {
                assert_eq!(parse(compat, text).ok(), value, "{text} on {compat:?}");
            }
        }
        let nan = |compat, text| parse(compat, text).is_ok_and(f64::is_nan);
        assert_eq!(ALL.map(|c| nan(c, "nan")), [false, true, false, true, true]);
        assert_eq!(ALL.map(|c| nan(c, "-NaN")), [true, true, false, true, true]);
    }

    #[test]
    fn times_with_an_exponent() {
        for (text, nanos) in [
            ("1e-3", Some(1_000_000)),
            ("-1e-3", Some(-1_000_000)),
            ("7e-9", Some(7)),
            ("9e-10", Some(0)),
            ("1e0", Some(1_000_000_000)),
            ("12e-1", Some(1_199_999_999)),
            ("157e-4", Some(15_699_999)),
            ("0x10", Some(16_000_000_000)),
            ("0x1p-1", Some(500_000_000)),
            ("1.5e-3", None),
            ("0e0", None),
            ("1e19", None),
            ("nan", None),
            ("inf", None),
        ] {
            for compat in [Compat::V44, Compat::V46Early, Compat::V46] {
                assert_eq!(nanoseconds(compat, text), nanos, "{text} on {compat:?}");
            }
            assert_eq!(nanoseconds(Compat::V42, text), None, "{text}");
        }
    }

    #[test]
    fn what_is_a_number() {
        for t in [
            "64", "0x40", "010", "0b1", "1.5", "1e5", "0e+5", "0x1p3", "-1", "+1.5e-3",
        ] {
            assert!(is_number(Compat::V44, t), "{t}");
        }
        for t in [
            "0e5", "01E1", "0x", "1.", ".5", "1e", "a", "", "08", "1.2.3", "inf", "nan",
        ] {
            assert!(!is_number(Compat::V44, t), "{t}");
        }
        assert!(is_number(Compat::V46, "-inf") && is_number(Compat::V46Early, "NaN"));
        for (t, goes_on) in [
            ("1e", true),
            ("1.5E", true),
            ("0x1.8p", true),
            ("0x1P", true),
            ("0x1e", false),
            ("1", false),
            ("e", false),
            (".5e", false),
            ("ip.e", false),
        ] {
            assert_eq!(takes_exponent(t), goes_on, "{t}");
        }
    }

    #[test]
    #[allow(clippy::float_cmp)]
    fn values_of_the_functions() {
        let of = |precision: Precision, v: Value| match precision.value(&v) {
            Some(Value::Double(x)) => x.get(),
            other => panic!("{other:?}"),
        };
        let (single, double) = (Precision::Single, Precision::Double);
        assert_eq!(of(double, Value::Uint(64)), 64.0);
        assert_eq!(of(double, Value::Int(-36)), -36.0);
        assert_eq!(of(double, Value::Bool(true)), 1.0);
        assert_eq!(of(double, Value::Time(-499_500_000)), -0.4995);
        assert_eq!(
            of(double, Value::Time(1_700_000_000_000_500_000)),
            1_700_000_000.000_5
        );
        assert_eq!(of(double, Value::Double(33.3.into())), 33.3);
        assert_eq!(
            of(single, Value::Double(33.3.into())),
            33.299_999_237_060_55
        );
        assert_eq!(
            of(single, Value::Time(1_700_000_000_000_500_000)),
            1_700_000_000.0
        );
        assert_eq!(single.value(&Value::Str(b"1".to_vec())), None);
    }
}
