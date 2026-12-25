//! Typed values: what a field yields for one frame and what a literal in an expression means.

use std::cmp::Ordering;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// The type of a field, which decides the literals and operators it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    /// Unsigned integer of this many bits (a literal above the maximum is an error, as in tshark).
    Uint(u32),
    /// Signed eight-bit integer.
    Int8,
    /// Single flag bit: `== 1`, `== 0`, `== true`, `== false`, or bare (present).
    Bool,
    /// Absolute time as seconds since the epoch, nanosecond resolution.
    Time,
    /// IPv4 address (literals may carry a `/prefix`).
    Ipv4,
    /// IPv6 address (literals may carry a `/prefix`).
    Ipv6,
    /// Ethernet address.
    Mac,
    /// Text.
    Str,
}

/// A value of a field or a literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Integer.
    Uint(u64),
    /// Signed eight-bit integer.
    Int8(i8),
    /// Flag.
    Bool(bool),
    /// Nanoseconds since the epoch.
    Time(i128),
    /// Address and netmask (all ones for a single address).
    V4(u32, u32),
    /// Address and netmask (all ones for a single address).
    V6(u128, u128),
    /// Ethernet address.
    Mac([u8; 6]),
    /// Text (bytes, usually UTF-8).
    Str(Vec<u8>),
}

/// Equality as `==` sees it: addresses compare under the common netmask.
#[must_use]
pub fn values_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::V4(x, mx), Value::V4(y, my)) => (x ^ y) & mx & my == 0,
        (Value::V6(x, mx), Value::V6(y, my)) => (x ^ y) & mx & my == 0,
        _ => a == b,
    }
}

/// Ordering for `<` `>` `<=` `>=`; `None` if the pair is not ordered (flags, mixed types).
#[must_use]
pub fn values_cmp(a: &Value, b: &Value) -> Option<Ordering> {
    match (a, b) {
        (Value::Uint(x), Value::Uint(y)) => Some(x.cmp(y)),
        (Value::Int8(x), Value::Int8(y)) => Some(x.cmp(y)),
        (Value::Time(x), Value::Time(y)) => Some(x.cmp(y)),
        (Value::V4(x, mx), Value::V4(y, my)) => Some((x & mx & my).cmp(&(y & mx & my))),
        (Value::V6(x, mx), Value::V6(y, my)) => Some((x & mx & my).cmp(&(y & mx & my))),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        (Value::Mac(x), Value::Mac(y)) => Some(x.cmp(y)),
        (Value::Str(x), Value::Str(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// A value borrowed from the frame's field text: [`Value`] without the allocation for text.
/// The optimized evaluators compare these; the comparison functions below mirror
/// [`values_eq`] and [`values_cmp`] exactly (the differential tests hold them to it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Val<'a> {
    Uint(u64),
    /// Signed eight-bit integer.
    Int8(i8),
    Bool(bool),
    Time(i128),
    V4(u32, u32),
    V6(u128, u128),
    Mac([u8; 6]),
    Str(&'a [u8]),
}

impl<'a> From<&'a Value> for Val<'a> {
    fn from(v: &'a Value) -> Self {
        match v {
            Value::Uint(x) => Val::Uint(*x),
            Value::Int8(x) => Val::Int8(*x),
            Value::Bool(x) => Val::Bool(*x),
            Value::Time(x) => Val::Time(*x),
            Value::V4(a, m) => Val::V4(*a, *m),
            Value::V6(a, m) => Val::V6(*a, *m),
            Value::Mac(m) => Val::Mac(*m),
            Value::Str(s) => Val::Str(s),
        }
    }
}

/// [`values_eq`] on borrowed values.
pub(crate) fn val_eq(a: &Val<'_>, b: &Val<'_>) -> bool {
    match (a, b) {
        (Val::V4(x, mx), Val::V4(y, my)) => (x ^ y) & mx & my == 0,
        (Val::V6(x, mx), Val::V6(y, my)) => (x ^ y) & mx & my == 0,
        _ => a == b,
    }
}

/// [`values_cmp`] on borrowed values.
pub(crate) fn val_cmp(a: &Val<'_>, b: &Val<'_>) -> Option<Ordering> {
    match (a, b) {
        (Val::Uint(x), Val::Uint(y)) => Some(x.cmp(y)),
        (Val::Int8(x), Val::Int8(y)) => Some(x.cmp(y)),
        (Val::Time(x), Val::Time(y)) => Some(x.cmp(y)),
        (Val::V4(x, mx), Val::V4(y, my)) => Some((x & mx & my).cmp(&(y & mx & my))),
        (Val::V6(x, mx), Val::V6(y, my)) => Some((x & mx & my).cmp(&(y & mx & my))),
        (Val::Bool(x), Val::Bool(y)) => Some(x.cmp(y)),
        (Val::Mac(x), Val::Mac(y)) => Some(x.cmp(y)),
        (Val::Str(x), Val::Str(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// Why a literal was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiteralError {
    /// Not a valid literal of that type.
    Bad(String),
    /// Valid in Wireshark but not implemented here.
    Unsupported(String),
}

fn bad<T>(m: impl Into<String>) -> Result<T, LiteralError> {
    Err(LiteralError::Bad(m.into()))
}

/// Integer with tshark's notation: `0x` hex, leading-zero octal, decimal.
fn parse_uint_text(t: &str) -> Option<u64> {
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok();
    }
    if t.len() > 1 && t.starts_with('0') {
        return u64::from_str_radix(t, 8).ok();
    }
    if t.bytes().all(|b| b.is_ascii_digit()) && !t.is_empty() {
        return t.parse().ok();
    }
    None
}

fn max_for(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn parse_net4(t: &str) -> Option<Value> {
    let (addr, len) = match t.split_once('/') {
        Some((a, l)) => (a, l.parse::<u32>().ok().filter(|&l| l <= 32)?),
        None => (t, 32),
    };
    let a = u32::from(Ipv4Addr::from_str(addr).ok()?);
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Some(Value::V4(a, mask))
}

fn parse_net6(t: &str) -> Option<Value> {
    let (addr, len) = match t.split_once('/') {
        Some((a, l)) => (a, l.parse::<u32>().ok().filter(|&l| l <= 128)?),
        None => (t, 128),
    };
    let a = u128::from(Ipv6Addr::from_str(addr).ok()?);
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    Some(Value::V6(a, mask))
}

/// Six hex pairs separated by `:` or `-`.
fn parse_mac(t: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = t.split([':', '-']);
    for slot in &mut out {
        let p = parts.next()?;
        if p.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Bytes written as hex groups of one or two digits (`00:0a`, `de-ad`), for `contains`.
#[must_use]
pub fn parse_hex_bytes(t: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for p in t.split([':', '-', '.']) {
        if p.is_empty() || p.len() > 2 {
            return None;
        }
        out.push(u8::from_str_radix(p, 16).ok()?);
    }
    Some(out)
}

fn parse_time(t: &str) -> Option<i128> {
    let negative = t.starts_with('-');
    let t = t.strip_prefix('-').unwrap_or(t);
    let (int, frac) = t.split_once('.').unwrap_or((t, ""));
    if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: i128 = int.parse().ok()?;
    let mut nanos = 0i128;
    for (i, b) in frac.bytes().take(9).enumerate() {
        nanos += i128::from(b - b'0') * 10i128.pow(8 - i as u32);
    }
    let value = secs.checked_mul(1_000_000_000)?.checked_add(nanos)?;
    Some(if negative { -value } else { value })
}

/// A literal for a flag as tshark 4.2.2 reads it: `true`/`false` in any letter case, or an
/// integer (zero is false, anything else up to `i64::MAX` is true); in quotes, any
/// case-insensitive prefix of `True` (including the empty string) or of `False`.
fn parse_bool_literal(text: &str, quoted: bool) -> Result<bool, LiteralError> {
    let lower = text.to_ascii_lowercase();
    if quoted {
        if "true".starts_with(&lower) {
            return Ok(true);
        }
        if "false".starts_with(&lower) {
            return Ok(false);
        }
        return bad(format!("expected \"True\" or \"False\", not \"{text}\""));
    }
    match lower.as_str() {
        "true" => return Ok(true),
        "false" => return Ok(false),
        _ => {}
    }
    if text.starts_with('-') {
        return bad("FT_BOOLEAN cannot be negated.");
    }
    match parse_uint_text(text.strip_prefix('+').unwrap_or(text)) {
        Some(n) if i64::try_from(n).is_ok() => Ok(n != 0),
        _ => bad(format!("\"{text}\" is not a valid boolean")),
    }
}

/// Reads a literal of type `ty` from its text. `quoted` is true for a `"string"` token.
///
/// # Errors
///
/// [`LiteralError`] if the text is not a valid literal of that type.
pub fn parse_literal(ty: FieldType, text: &str, quoted: bool) -> Result<Value, LiteralError> {
    match ty {
        FieldType::Int8 => {
            if quoted {
                return bad("signed integer cannot be converted from a string");
            }
            let magnitude = text.strip_prefix('-').unwrap_or(text);
            let Some(n) = parse_uint_text(magnitude) else {
                return bad(format!("invalid integer {text}"));
            };
            // TShark checks the magnitude before applying unary minus. A field can
            // contain -128 but a literal can only reach -127 (see tshark-behaviour.md).
            let Ok(n) = i8::try_from(n) else {
                return bad(format!(
                    "\"{magnitude}\" too big for this field, maximum 127"
                ));
            };
            Ok(Value::Int8(if text.starts_with('-') { -n } else { n }))
        }
        FieldType::Uint(bits) => {
            if quoted {
                return bad(format!(
                    "unsigned integer ({bits} bits) cannot be converted from a string (\"{text}\")"
                ));
            }
            if text.starts_with('-') {
                return Err(LiteralError::Unsupported(
                    "negative numbers are not supported yet".into(),
                ));
            }
            let Some(v) = parse_uint_text(text) else {
                return bad(format!("\"{text}\" is not a valid number"));
            };
            if v > max_for(bits) {
                return bad(format!(
                    "\"{text}\" too big for this field, maximum {}",
                    max_for(bits)
                ));
            }
            Ok(Value::Uint(v))
        }
        FieldType::Bool => parse_bool_literal(text, quoted).map(Value::Bool),
        FieldType::Time => {
            if quoted {
                return Err(LiteralError::Unsupported(
                    "date and time strings are not supported yet".into(),
                ));
            }
            parse_time(text)
                .map(Value::Time)
                .map_or_else(|| bad(format!("\"{text}\" is not a valid time")), Ok)
        }
        FieldType::Ipv4 => parse_net4(text).map_or_else(
            || bad(format!("\"{text}\" is not a valid IPv4 address")),
            Ok,
        ),
        FieldType::Ipv6 => parse_net6(text).map_or_else(
            || bad(format!("\"{text}\" is not a valid IPv6 address")),
            Ok,
        ),
        FieldType::Mac => parse_mac(text).map(Value::Mac).map_or_else(
            || bad(format!("\"{text}\" is not a valid Ethernet address")),
            Ok,
        ),
        FieldType::Str => Ok(Value::Str(text.as_bytes().to_vec())),
    }
}

/// Reads a field's text as `Fields` holds it (`0x0800`, `10.0.0.1`, `1700000000.000000123`).
/// `None` if it does not parse, which counts as the field being absent.
#[must_use]
pub fn parse_field_text(ty: FieldType, text: &str) -> Option<Value> {
    match ty {
        FieldType::Int8 => text.parse().ok().map(Value::Int8),
        FieldType::Uint(_) => {
            let t = text.strip_prefix("0x").map_or_else(
                || text.parse::<u64>().ok(),
                |h| u64::from_str_radix(h, 16).ok(),
            );
            t.map(Value::Uint)
        }
        FieldType::Bool => match text {
            "1" | "True" => Some(Value::Bool(true)),
            "0" | "False" => Some(Value::Bool(false)),
            _ => None,
        },
        FieldType::Time => parse_time(text).map(Value::Time),
        FieldType::Ipv4 => Ipv4Addr::from_str(text)
            .ok()
            .map(|a| Value::V4(u32::from(a), u32::MAX)),
        FieldType::Ipv6 => Ipv6Addr::from_str(text)
            .ok()
            .map(|a| Value::V6(u128::from(a), u128::MAX)),
        FieldType::Mac => parse_mac(text).map(Value::Mac),
        FieldType::Str => Some(Value::Str(text.as_bytes().to_vec())),
    }
}

/// [`parse_field_text`] without allocating: text stays borrowed from the frame.
pub(crate) fn parse_field_val(ty: FieldType, text: &str) -> Option<Val<'_>> {
    match ty {
        FieldType::Int8 => text.parse().ok().map(Val::Int8),
        FieldType::Uint(_) => text
            .strip_prefix("0x")
            .map_or_else(
                || text.parse::<u64>().ok(),
                |h| u64::from_str_radix(h, 16).ok(),
            )
            .map(Val::Uint),
        FieldType::Bool => match text {
            "1" | "True" => Some(Val::Bool(true)),
            "0" | "False" => Some(Val::Bool(false)),
            _ => None,
        },
        FieldType::Time => parse_time(text).map(Val::Time),
        FieldType::Ipv4 => Ipv4Addr::from_str(text)
            .ok()
            .map(|a| Val::V4(u32::from(a), u32::MAX)),
        FieldType::Ipv6 => Ipv6Addr::from_str(text)
            .ok()
            .map(|a| Val::V6(u128::from(a), u128::MAX)),
        FieldType::Mac => parse_mac(text).map(Val::Mac),
        FieldType::Str => Some(Val::Str(text.as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_byte_literals_and_field_limits() {
        let ty = FieldType::Int8;
        assert_eq!(parse_field_text(ty, "-128"), Some(Value::Int8(-128)));
        assert_eq!(parse_literal(ty, "-127", false), Ok(Value::Int8(-127)));
        assert_eq!(parse_literal(ty, "127", false), Ok(Value::Int8(127)));
        for text in ["128", "-128", "-129", "--1", "-"] {
            assert!(parse_literal(ty, text, false).is_err());
        }
    }

    #[test]
    fn literals() {
        assert_eq!(
            parse_literal(FieldType::Uint(8), "0x40", false),
            Ok(Value::Uint(64))
        );
        assert_eq!(
            parse_literal(FieldType::Uint(8), "0100", false),
            Ok(Value::Uint(64))
        );
        assert!(parse_literal(FieldType::Uint(8), "256", false).is_err());
        assert!(parse_literal(FieldType::Uint(8), "64.0", false).is_err());
        assert!(matches!(
            parse_literal(FieldType::Uint(8), "-1", false),
            Err(LiteralError::Unsupported(_))
        ));
        assert_eq!(
            parse_literal(FieldType::Ipv4, "10.0.0.0/8", false),
            Ok(Value::V4(0x0a00_0000, 0xff00_0000))
        );
        assert_eq!(
            parse_literal(FieldType::Time, "1.5", false),
            Ok(Value::Time(1_500_000_000))
        );
        assert!(parse_literal(FieldType::Mac, "aa:bb", false).is_err());
        assert_eq!(parse_hex_bytes("00:0"), Some(vec![0, 0]));
    }

    #[test]
    fn compare() {
        let net = Value::V4(0x0a00_0000, 0xff00_0000);
        assert!(values_eq(&Value::V4(0x0a01_0203, u32::MAX), &net));
        assert!(!values_eq(&Value::V4(0x0b01_0203, u32::MAX), &net));
        assert_eq!(
            values_cmp(&Value::Uint(1), &Value::Uint(2)),
            Some(Ordering::Less)
        );
        assert_eq!(values_cmp(&Value::Bool(true), &Value::Uint(1)), None);
    }

    #[test]
    fn field_text() {
        assert_eq!(
            parse_field_text(FieldType::Uint(16), "0x0800"),
            Some(Value::Uint(0x800))
        );
        assert_eq!(
            parse_field_text(FieldType::Uint(16), "53"),
            Some(Value::Uint(53))
        );
        assert_eq!(
            parse_field_text(FieldType::Time, "5.000000123"),
            Some(Value::Time(5_000_000_123))
        );
        assert_eq!(
            parse_field_text(FieldType::Ipv6, "::1"),
            Some(Value::V6(1, u128::MAX))
        );
    }
}
