//! Typed values: what a field yields for one frame and what a literal in an expression means.

use crate::number::{self, is_number, parse_integer};
use oxishark_core::Compat;
use std::borrow::Cow;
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
    /// Floating-point number, double precision.
    Double,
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
    /// Bytes: a field such as `eth.padding`, or a slice of an address (`eth.src[0:3]`).
    Bytes,
}

/// A value of a field or a literal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    /// Integer.
    Uint(u64),
    /// Signed integer: what a minus or a calculation gives (`-1`, `ip.ttl - 100`).
    Int(i64),
    /// Signed eight-bit integer.
    Int8(i8),
    /// Floating-point number.
    Double(Double),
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
    /// Bytes.
    Bytes(Vec<u8>),
    /// A frame or a protocol.
    Layer(Layer),
}

/// A floating-point number in a [`Value`]. `==` tells whether two of them have the same bits;
/// [`values_eq`] and [`values_cmp`] compare them as numbers.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Double(u64);

impl Double {
    /// The number.
    #[must_use]
    pub fn get(self) -> f64 {
        f64::from_bits(self.0)
    }
}

impl From<f64> for Double {
    fn from(x: f64) -> Self {
        Self(x.to_bits())
    }
}

impl std::fmt::Debug for Double {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.get().fmt(f)
    }
}

/// The bytes of a frame or a protocol.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Layer {
    /// How long it says it is, which for most protocols is the length of the header. The capture
    /// can have less.
    pub length: usize,
    /// What its dissector was given: it goes on behind the header.
    pub data: Vec<u8>,
}

impl Layer {
    /// The bytes in `range`, `None` if the capture does not have them all.
    pub(crate) fn part(&self, range: std::ops::Range<usize>) -> Option<&[u8]> {
        self.data.get(range)
    }

    /// The header, which is empty if the capture does not have all of it.
    pub(crate) fn header(&self) -> &[u8] {
        self.part(0..self.length).unwrap_or_default()
    }

    /// Compares with another value. The longer one is greater, and with the same length two values
    /// are equal if the capture lacks some of the bytes (observed on 4.0.17 to 4.6.10).
    fn cmp(&self, other: &Value) -> Option<Ordering> {
        let (length, bytes) = match other {
            Value::Layer(l) => (l.length, l.part(0..l.length).map(Cow::Borrowed)),
            _ => other.bytes().map(|b| (b.len(), Some(Cow::Owned(b))))?,
        };
        let same = match (self.part(0..self.length), bytes) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => Ordering::Equal,
        };
        Some(self.length.cmp(&length).then(same))
    }
}

impl Value {
    /// The type of the value.
    #[must_use]
    pub fn ty(&self) -> FieldType {
        match self {
            Value::Uint(_) | Value::Int(_) => FieldType::Uint(64),
            Value::Int8(_) => FieldType::Int8,
            Value::Double(_) => FieldType::Double,
            Value::Bool(_) => FieldType::Bool,
            Value::Time(_) => FieldType::Time,
            Value::V4(..) => FieldType::Ipv4,
            Value::V6(..) => FieldType::Ipv6,
            Value::Mac(_) => FieldType::Mac,
            Value::Str(_) => FieldType::Str,
            Value::Bytes(_) | Value::Layer(_) => FieldType::Bytes,
        }
    }

    /// The bytes of an address, a text or bytes; `None` for a value that is not made of bytes. A
    /// protocol that the capture does not have to its end gives no byte at all.
    #[must_use]
    pub fn bytes(&self) -> Option<Vec<u8>> {
        match self {
            Value::V4(a, _) => Some(a.to_be_bytes().to_vec()),
            Value::V6(a, _) => Some(a.to_be_bytes().to_vec()),
            Value::Mac(m) => Some(m.to_vec()),
            Value::Str(b) | Value::Bytes(b) => Some(b.clone()),
            Value::Layer(l) => Some(l.header().to_vec()),
            _ => None,
        }
    }
}

/// Bytes compared with an address or a text, or with other bytes.
fn as_bytes(a: &Value, b: &Value) -> Option<(Vec<u8>, Vec<u8>)> {
    matches!(
        (a, b),
        (Value::Bytes(_), _) | (_, Value::Bytes(_) | Value::Layer(_))
    )
    .then(|| Some((a.bytes()?, b.bytes()?)))?
}

/// An integer of any type.
fn whole(v: &Value) -> Option<i128> {
    match v {
        Value::Uint(x) => Some(i128::from(*x)),
        Value::Int(x) => Some(i128::from(*x)),
        Value::Int8(x) => Some(i128::from(*x)),
        _ => None,
    }
}

/// Integers of two kinds, of which one has a sign.
fn as_whole(a: &Value, b: &Value) -> Option<(i128, i128)> {
    use Value::{Int, Int8, Uint};
    matches!(
        (a, b),
        (Int(_), _) | (_, Int(_)) | (Int8(_), Uint(_)) | (Uint(_), Int8(_))
    )
    .then(|| Some((whole(a)?, whole(b)?)))?
}

/// Equality as `==` sees it: addresses compare under the common netmask.
#[must_use]
#[allow(clippy::float_cmp)] // (so does tshark)
pub fn values_eq(a: &Value, b: &Value) -> bool {
    if let Value::Layer(layer) = a {
        return layer.cmp(b) == Some(Ordering::Equal);
    }
    if let Some((x, y)) = as_whole(a, b) {
        return x == y;
    }
    match (a, b) {
        (Value::V4(x, mx), Value::V4(y, my)) => (x ^ y) & mx & my == 0,
        (Value::V6(x, mx), Value::V6(y, my)) => (x ^ y) & mx & my == 0,
        (Value::Double(x), Value::Double(y)) => x.get() == y.get(),
        _ => as_bytes(a, b).map_or_else(|| a == b, |(x, y)| x == y),
    }
}

/// Ordering for `<` `>` `<=` `>=`; `None` if the pair is not ordered (flags, mixed types).
#[must_use]
pub fn values_cmp(a: &Value, b: &Value) -> Option<Ordering> {
    if let Value::Layer(layer) = a {
        return layer.cmp(b);
    }
    if let Some((x, y)) = as_whole(a, b) {
        return Some(x.cmp(&y));
    }
    match (a, b) {
        (Value::Uint(x), Value::Uint(y)) => Some(x.cmp(y)),
        (Value::Int8(x), Value::Int8(y)) => Some(x.cmp(y)),
        (Value::Double(x), Value::Double(y)) => x.get().partial_cmp(&y.get()),
        (Value::Time(x), Value::Time(y)) => Some(x.cmp(y)),
        (Value::V4(x, mx), Value::V4(y, my)) => Some((x & mx & my).cmp(&(y & mx & my))),
        (Value::V6(x, mx), Value::V6(y, my)) => Some((x & mx & my).cmp(&(y & mx & my))),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        (Value::Mac(x), Value::Mac(y)) => Some(x.cmp(y)),
        (Value::Str(x), Value::Str(y)) => Some(x.cmp(y)),
        _ => as_bytes(a, b).map(|(x, y)| x.cmp(&y)),
    }
}

/// A value borrowed from the frame's field text: [`Value`] without the allocation for text.
/// Bytes, signed integers and floating-point numbers have no variant of their own: only the
/// reference evaluator reads them. The optimized evaluators compare these; the comparison functions below mirror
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

impl Value {
    /// The value for the optimized evaluators; `None` for one that only the reference reads.
    pub(crate) fn borrowed(&self) -> Option<Val<'_>> {
        Some(match self {
            Value::Uint(x) => Val::Uint(*x),
            Value::Int8(x) => Val::Int8(*x),
            Value::Bool(x) => Val::Bool(*x),
            Value::Time(x) => Val::Time(*x),
            Value::V4(a, m) => Val::V4(*a, *m),
            Value::V6(a, m) => Val::V6(*a, *m),
            Value::Mac(m) => Val::Mac(*m),
            Value::Str(s) | Value::Bytes(s) => Val::Str(s),
            Value::Int(_) | Value::Double(_) | Value::Layer(_) => return None,
        })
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

/// Why a literal was refused: it is not a valid one of that type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiteralError(pub String);

fn bad<T>(m: impl Into<String>) -> Result<T, LiteralError> {
    Err(LiteralError(m.into()))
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

/// A bare word as bytes: hexadecimal digits, optionally in groups separated by `:`, `-` or `.`
/// (`0a0b`, `0a:0b`, `0a0b.0c0d`, `a`). What releases disagree on (see `docs/tshark-behaviour.md`):
/// a word that is a number is one byte of that value from 4.4 on (`10` is `0a`) and hexadecimal
/// before (`10`), and an odd number of digits is an error from 4.4 on.
pub(crate) fn parse_bytes(compat: Compat, t: &str) -> Result<Vec<u8>, String> {
    let old = compat.is_40_or_42();
    let invalid = || format!("\"{t}\" is not a valid byte string.");
    if t.starts_with('-') {
        return Err("a byte string cannot be negated".to_owned());
    }
    if !old && is_number(compat, t) {
        return match parse_integer(t) {
            Some(n) => u8::try_from(n)
                .map(|b| vec![b])
                .map_err(|_| format!("{t} is too large for a byte value")),
            None => Err(format!("{t} cannot be converted to a byte string")),
        };
    }
    if let (true, Some(h)) = (old, t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))) {
        return match u8::from_str_radix(h, 16) {
            Ok(b) if h.len() == 2 => Ok(vec![b]),
            _ => Err(invalid()),
        };
    }
    let body = t.strip_prefix(':').unwrap_or(t);
    let body = if compat == Compat::V40 {
        body
    } else {
        body.strip_suffix(':').unwrap_or(body)
    };
    // 4.0 reads a colon only between pairs of digits.
    let pairs = compat == Compat::V40 && body.contains(':');
    let mut out = Vec::new();
    for group in body.split(|c| c == ':' || !pairs && matches!(c, '-' | '.')) {
        let hex = !group.is_empty() && group.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex || pairs && group.len() != 2 || !old && group.len() > 1 && group.len() % 2 == 1 {
            return Err(invalid());
        }
        for pair in group.as_bytes().chunks(2) {
            let byte = std::str::from_utf8(pair)
                .ok()
                .and_then(|p| u8::from_str_radix(p, 16).ok());
            out.push(byte.ok_or_else(invalid)?);
        }
    }
    Ok(out)
}

/// `2025-01-01T00:00:00.123456789+0000` (or `Z`), how the dissector writes a time of a certificate,
/// an OCSP response or a TLS handshake: nanoseconds since the epoch.
fn parse_iso_time(t: &str) -> Option<i128> {
    let t = t.strip_suffix("+0000").or_else(|| t.strip_suffix('Z'))?;
    let (date, clock) = t.split_once('T')?;
    let mut parts = date.split('-').map(|x| x.parse::<i64>().ok());
    let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
    if parts.next().is_some()
        || !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    let (hms, frac) = clock.split_once('.').unwrap_or((clock, ""));
    let mut clock_parts = hms.split(':').map(|x| x.parse::<i64>().ok());
    let (hour, minute, second) = (
        clock_parts.next()??,
        clock_parts.next()??,
        clock_parts.next()??,
    );
    if clock_parts.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // (days from civil, for the proleptic Gregorian calendar)
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = i128::from(days * 86_400 + hour * 3600 + minute * 60 + second);
    let nanos = if frac.is_empty() {
        0
    } else {
        parse_time(&format!("0.{frac}"))?
    };
    secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// `May 18, 2033 03:33:20.000000000 UTC`, the other way that a dissector writes a date.
fn parse_named_time(t: &str) -> Option<i128> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let t = t.strip_suffix(" UTC")?;
    let (month, rest) = t.split_once(' ')?;
    let (day, rest) = rest.trim_start().split_once(", ")?;
    let (year, clock) = rest.split_once(' ')?;
    let m = MONTHS.iter().position(|n| *n == month)? + 1;
    parse_iso_time(&format!("{year}-{m:02}-{day:0>2}T{clock}Z"))
}

/// The text of a field as the dissector recorded it: seconds, or one of the two dates. (A literal of
/// a filter is never a date for a relative time, so it is read by [`parse_time`] alone.)
fn parse_stored_time(t: &str) -> Option<i128> {
    if t.ends_with(" UTC") {
        parse_named_time(t)
    } else if t.contains('T') {
        parse_iso_time(t)
    } else {
        parse_time(t)
    }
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
    match parse_integer(text.strip_prefix('+').unwrap_or(text)) {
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
            let Some(n) = parse_integer(magnitude) else {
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
            let Some(v) = parse_integer(text) else {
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
        FieldType::Double if quoted => bad(format!(
            "a floating-point number cannot be converted from a string (\"{text}\")"
        )),
        FieldType::Double => number::parse(Compat::default(), text)
            .map(|x| Value::Double(x.into()))
            .map_err(LiteralError),
        FieldType::Bool => parse_bool_literal(text, quoted).map(Value::Bool),
        FieldType::Time => {
            if quoted {
                return bad(format!(
                    "Time offset cannot be converted from a string (\"{text}\")"
                ));
            }
            parse_time(text)
                .map(Value::Time)
                .map_or_else(|| bad(format!("\"{text}\" is not a valid time")), Ok)
        }
        FieldType::Ipv4 | FieldType::Ipv6 | FieldType::Mac if quoted => bad(format!(
            "an address cannot be converted from a string: write {text} without the quotes"
        )),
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
        FieldType::Bytes if quoted => Ok(Value::Bytes(text.as_bytes().to_vec())),
        FieldType::Bytes => parse_bytes(Compat::default(), text)
            .map(Value::Bytes)
            .map_err(LiteralError),
    }
}

/// Reads a text in quotes as a literal of type `ty`. For a flag that is no field's, only 4.2 and
/// 4.4 take one.
pub(crate) fn quoted_as(compat: Compat, ty: FieldType, text: &str) -> Result<Value, LiteralError> {
    if ty == FieldType::Bool && !matches!(compat, Compat::V42 | Compat::V44) {
        return bad("a boolean cannot be converted from a text");
    }
    parse_literal(ty, text, true)
}

/// Reads an unquoted word as a literal of type `ty`, as the release `compat` does: from 4.4 on a
/// number is no text, and see [`parse_bytes`].
pub(crate) fn literal_as(compat: Compat, ty: FieldType, word: &str) -> Result<Value, LiteralError> {
    match ty {
        // (4.0 knows `True` and `TRUE`, but not `true`)
        FieldType::Bool
            if compat == Compat::V40
                && ["true", "false"]
                    .iter()
                    .any(|t| word.eq_ignore_ascii_case(t))
                && !matches!(word, "True" | "TRUE" | "False" | "FALSE") =>
        {
            bad(format!("\"{word}\" is not a valid boolean"))
        }
        FieldType::Double => number::parse(compat, word)
            .map(|x| Value::Double(x.into()))
            .map_err(LiteralError),
        FieldType::Time => match (parse_time(word), number::nanoseconds(compat, word)) {
            (None, Some(t)) => Ok(Value::Time(t)),
            (Some(_), _) if !number::ends_well(compat, word) => {
                bad(format!("\"{word}\" is not a valid time"))
            }
            _ => parse_literal(ty, word, false),
        },
        FieldType::Bytes => parse_bytes(compat, word)
            .map(Value::Bytes)
            .map_err(LiteralError),
        FieldType::Str if word.starts_with('-') => bad("a text cannot be negated"),
        FieldType::Str if !compat.is_40_or_42() && is_number(compat, word) => bad(format!(
            "The number {word} cannot be converted to a text: write \"{word}\""
        )),
        FieldType::Mac if compat.is_40_or_42() || !is_number(compat, word) => {
            let mac = parse_bytes(compat, word).ok().map(<[u8; 6]>::try_from);
            mac.and_then(Result::ok).map(Value::Mac).map_or_else(
                || bad(format!("\"{word}\" is not a valid Ethernet address")),
                Ok,
            )
        }
        _ => parse_literal(ty, word, false),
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
        // (the two response times are the only fields of this type)
        FieldType::Double => text.parse().ok().map(|x: f64| Value::Double(x.into())),
        FieldType::Bool => match text {
            "1" | "True" => Some(Value::Bool(true)),
            "0" | "False" => Some(Value::Bool(false)),
            _ => None,
        },
        FieldType::Time => parse_stored_time(text).map(Value::Time),
        FieldType::Ipv4 => Ipv4Addr::from_str(text)
            .ok()
            .map(|a| Value::V4(u32::from(a), u32::MAX)),
        FieldType::Ipv6 => Ipv6Addr::from_str(text)
            .ok()
            .map(|a| Value::V6(u128::from(a), u128::MAX)),
        FieldType::Mac => parse_mac(text).map(Value::Mac),
        FieldType::Str => Some(Value::Str(text.as_bytes().to_vec())),
        FieldType::Bytes => bytes_of_hex(text).map(Value::Bytes),
    }
}

/// The bytes of a field, which the frame holds as hexadecimal digits (`<MISSING>` for none).
fn bytes_of_hex(text: &str) -> Option<Vec<u8>> {
    if text == "<MISSING>" {
        return Some(Vec::new());
    }
    // (some dissectors write an address with colons, `02:00:00:00:00:01`)
    let plain: String = text.chars().filter(|&c| c != ':').collect();
    plain
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// [`parse_field_text`] without allocating: text stays borrowed from the frame. `None` for bytes and
/// floating-point numbers, which the optimized evaluators leave to the reference.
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
        FieldType::Time => parse_stored_time(text).map(Val::Time),
        FieldType::Ipv4 => Ipv4Addr::from_str(text)
            .ok()
            .map(|a| Val::V4(u32::from(a), u32::MAX)),
        FieldType::Ipv6 => Ipv6Addr::from_str(text)
            .ok()
            .map(|a| Val::V6(u128::from(a), u128::MAX)),
        FieldType::Mac => parse_mac(text).map(Val::Mac),
        FieldType::Str => Some(Val::Str(text.as_bytes())),
        FieldType::Double | FieldType::Bytes => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_of_the_dissectors() {
        let want = Some(Value::Time(1_735_689_600_000_000_000));
        let text = |t| parse_field_text(FieldType::Time, t);
        assert_eq!(text("2025-01-01T00:00:00.000000000+0000"), want);
        assert_eq!(text("Jan  1, 2025 00:00:00.000000000 UTC"), want);
        assert_eq!(
            text("2023-11-14T22:13:20.123000000Z"),
            Some(Value::Time(1_700_000_000_123_000_000))
        );
        assert_eq!(text("1970-01-01T00:00:00Z"), Some(Value::Time(0)));
        assert_eq!(text("2025-13-01T00:00:00Z"), None);
        assert_eq!(text("nonsense UTC"), None);
    }

    #[test]
    fn extreme_dates_are_refused_not_computed() {
        let text = |t| parse_field_text(FieldType::Time, t);
        for bad in [
            "999999999999999999-01-01T00:00:00Z",
            "-5-01-01T00:00:00Z",
            "0-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
            "12345-06-07T08:09:10Z",
            "9223372036854775807-12-31T23:59:59.999999999Z",
            "2025-01-01T99999999999999999999:00:00Z",
            "2025-01-01T-1:00:00Z",
            "Jan 1, 99999999999999999999 00:00:00 UTC",
            "Jan 99999999999999999999, 2025 00:00:00 UTC",
        ] {
            assert_eq!(text(bad), None, "{bad}");
        }
        assert!(text("9999-12-31T23:59:59Z").is_some());
        assert!(text("0001-01-01T00:00:00Z").is_some());
        // (tshark: "is not a valid time" for a date in a relative time)
        for literal in ["2025-01-01T00:00:00Z", "999999999999999999-01-01T00:00:00Z"] {
            assert!(parse_literal(FieldType::Time, literal, false).is_err());
            assert!(crate::Filter::parse(&format!("udp.time_delta == {literal}")).is_err());
            assert!(crate::Filter::parse(&format!("frame.time_delta == {literal}")).is_err());
        }
    }

    #[test]
    fn time_texts_never_panic() {
        // A fixed pseudo-random walk over the characters that times are made of.
        let alphabet: Vec<char> = "0123456789-:.TZ +UTCJanMay,e".chars().collect();
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..20_000 {
            let len = next() % 40;
            let text: String = (0..len)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            let _ = parse_field_text(FieldType::Time, &text);
            let _ = parse_literal(FieldType::Time, &text, false);
            let _ = crate::Filter::parse(&format!("udp.time_delta == {text}"));
            let _ = crate::Filter::parse(&format!("x509ce.notBefore == \"{text}\""));
            let _ = crate::Filter::parse(&format!("frame.time == \"{text}\""));
        }
        for text in ["2025-01-01T00:00:00Z", "99999999999999999-01-01T00:00:00Z"] {
            let _ = crate::Filter::parse(&format!("x509ce.notBefore == \"{text}\""));
        }
    }

    #[test]
    fn bytes_with_colons() {
        assert_eq!(
            parse_field_text(FieldType::Bytes, "02:00:00:00:00:01"),
            Some(Value::Bytes(vec![2, 0, 0, 0, 0, 1]))
        );
        assert_eq!(
            parse_field_text(FieldType::Bytes, "0200"),
            Some(Value::Bytes(vec![2, 0]))
        );
        assert_eq!(parse_field_text(FieldType::Bytes, "zz"), None);
    }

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
        // (the parser reads the minus as an operator)
        assert!(parse_literal(FieldType::Uint(8), "-1", false).is_err());
        assert_eq!(
            parse_literal(FieldType::Ipv4, "10.0.0.0/8", false),
            Ok(Value::V4(0x0a00_0000, 0xff00_0000))
        );
        assert_eq!(
            parse_literal(FieldType::Time, "1.5", false),
            Ok(Value::Time(1_500_000_000))
        );
        assert!(parse_literal(FieldType::Mac, "aa:bb", false).is_err());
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
