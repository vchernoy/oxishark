//! X.509 certificates (RFC 5280) for `x509.log`, and the host names in them for `ssl.log`'s
//! `sni_matches_cert`.
//!
//! Zeek reads certificates with OpenSSL, so what counts as a certificate and how its fields are
//! written was observed on Zeek 9.0.2's output for `tools/corpus/gen_x509.py`'s certificates (see
//! `docs/oxiwatch.md`, section `x509.log`). [`Certificate::parse`] walks the structure once and
//! borrows from the handshake; [`Certificate::cells`] writes the columns.
use super::curves::CURVES;
use super::{oids, sha256};
use crate::analyzers::text;
use crate::writer::{EMPTY, UNSET};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::net::IpAddr;

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const ENUMERATED: u8 = 0x0a;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const UNIVERSAL_STRING: u8 = 0x1c;
const BMP_STRING: u8 = 0x1e;

const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// Zeek's `X509::default_max_field_container_elements` and `default_max_total_container_elements`:
/// how many names of one kind, and of all kinds, `x509.log` lists.
const MAX_NAMES: usize = 500;
const MAX_ALL_NAMES: usize = 1500;
/// Zeek's `Log::default_max_field_string_bytes`.
const MAX_STRING: usize = 4096;
/// Characters Zeek writes (observed: longer texts are cut here) of a subject or issuer, of a
/// serial number, of an unknown attribute's identifier and of an unknown key algorithm's.
const MAX_LINE: usize = 2047;
const MAX_SERIAL: usize = 2048;
const MAX_ATTRIBUTE: usize = 79;
const MAX_ALGORITHM: usize = 254;
/// Bytes of an object identifier that OpenSSL converts (observed: a longer one has no text).
const MAX_OID: usize = 586;
/// Bytes of an RSA exponent written in decimal, which takes quadratic time: no real one is longer.
const MAX_EXPONENT: usize = 2048;

/// One DER element.
#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    /// The element with its tag and length.
    raw: &'a [u8],
}

/// The elements of a DER value, one after the other.
#[derive(Debug, Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// The next element; `None` at the end and for one that does not decode. Lengths may have
    /// leading zero bytes, as OpenSSL accepts; indefinite lengths are not read.
    fn next(&mut self) -> Option<Tlv<'a>> {
        let data = self.0;
        let (&tag, rest) = data.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let len = rest
                .get(..n)?
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            (len, rest.get(n..)?)
        };
        let body = rest.get(..len)?;
        self.0 = rest.get(len..)?;
        let raw = data.get(..data.len() - self.0.len())?;
        // The one-byte tags are all X.509 uses.
        (tag & 0x1f != 0x1f).then_some(Tlv { tag, body, raw })
    }

    /// The next element, which must have this tag.
    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let mut after = *self;
        let e = after.next().filter(|e| e.tag == tag)?;
        *self = after;
        Some(e.body)
    }

    fn integer(&mut self) -> Option<&'a [u8]> {
        self.take(INTEGER).filter(|b| is_integer(b))
    }

    /// An integer of a public key, which OpenSSL reads with redundant leading bytes too, and
    /// as 0 when it is empty.
    fn key_integer(&mut self) -> Option<&'a [u8]> {
        self.take(INTEGER)
    }

    fn oid(&mut self) -> Option<&'a [u8]> {
        self.take(OID).filter(|b| is_oid(b))
    }

    /// A bit string as its bytes, the unused bits of the last one cleared, and their number.
    fn bits(&mut self) -> Option<(Cow<'a, [u8]>, u8)> {
        let (&unused, bytes) = self.take(BIT_STRING)?.split_first()?;
        if unused > 7 {
            return None;
        }
        let keep = 0xffu8 << unused;
        let clean = bytes.last().is_none_or(|b| b & !keep == 0);
        let mut bytes = Cow::Borrowed(bytes);
        if !clean {
            if let Some(b) = bytes.to_mut().last_mut() {
                *b &= keep;
            }
        }
        Some((bytes, unused))
    }

    fn boolean(&mut self) -> Option<bool> {
        match self.take(BOOLEAN)? {
            [b] => Some(*b != 0),
            _ => None,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

fn is_oid(b: &[u8]) -> bool {
    // Every number ends (no high bit) and none starts with a zero digit.
    let mut start = true;
    for &d in b {
        if start && d == 0x80 {
            return false;
        }
        start = d & 0x80 == 0;
    }
    !b.is_empty() && start
}

/// An object identifier in dotted form; empty for one that is too long.
fn dotted(b: &[u8]) -> String {
    let mut out = String::new();
    if b.len() > MAX_OID {
        return out;
    }
    let mut digits: Vec<u8> = Vec::new();
    for &d in b {
        digits.push(d & 0x7f);
        if d & 0x80 != 0 {
            continue;
        }
        if out.is_empty() {
            // The first number joins two: 40 * (0, 1 or 2) + the second.
            let (first, less) = match digits.as_slice() {
                [d] if *d < 40 => (0, 0),
                [d] if *d < 80 => (1, 40),
                _ => (2, 80),
            };
            let _ = write!(out, "{first}.{}", decimal(&digits, 7, less));
        } else {
            let _ = write!(out, ".{}", decimal(&digits, 7, 0));
        }
        digits.clear();
    }
    out
}

/// The number written with these digits of `width` bits, less `less`, in decimal.
fn decimal(digits: &[u8], width: u32, less: u64) -> String {
    const BASE: u64 = 1_000_000_000;
    let mut limbs: Vec<u64> = vec![0]; // least significant first, base 10^9
    for &d in digits {
        let mut carry = u64::from(d);
        for l in &mut limbs {
            let v = (*l << width) + carry;
            *l = v % BASE;
            carry = v / BASE;
        }
        if carry > 0 {
            limbs.push(carry);
        }
    }
    let mut borrow = less;
    for l in &mut limbs {
        if *l >= borrow {
            *l -= borrow;
            break;
        }
        *l += BASE - borrow;
        borrow = 1;
    }
    while limbs.len() > 1 && limbs.last() == Some(&0) {
        limbs.pop();
    }
    let mut out = String::new();
    for (i, l) in limbs.iter().rev().enumerate() {
        let _ = if i == 0 {
            write!(out, "{l}")
        } else {
            write!(out, "{l:09}")
        };
    }
    out
}

fn name_of(table: &[(&str, &'static str)], oid: &str) -> Option<&'static str> {
    let i = table.binary_search_by_key(&oid, |(o, _)| *o).ok()?;
    table.get(i).map(|(_, n)| *n)
}

/// The text of a name attribute, or `None` for a string that does not decode or a type that is
/// not allowed there (the certificate is then not read at all).
fn string_value(e: Tlv<'_>) -> Option<Value> {
    let Tlv { tag, body: b, .. } = e;
    let latin1 = || Some(Value::Text(b.iter().map(|&c| char::from(c)).collect()));
    let wide = |size: usize| -> Option<Value> {
        if b.len() % size != 0 {
            return None;
        }
        b.chunks_exact(size)
            .map(|c| char::from_u32(c.iter().fold(0, |acc, &x| (acc << 8) | u32::from(x))))
            .collect::<Option<String>>()
            .map(Value::Text)
    };
    match tag {
        0x0c => std::str::from_utf8(b)
            .ok()
            .map(|s| Value::Text(s.to_string())),
        // Numeric, printable, T61 and IA5 strings.
        0x12..=0x14 | 0x16 => latin1(),
        UNIVERSAL_STRING => wide(4),
        BMP_STRING => wide(2),
        BIT_STRING if is_value(e) => Some(Value::Other),
        0x07..=0x09 | 0x0b | 0x0d..=0x0f | 0x1d | SEQUENCE => Some(Value::Other),
        _ => None,
    }
}

#[derive(Debug)]
enum Value {
    Text(String),
    /// Not text: written as `#` and the element's bytes in hexadecimal.
    Other,
}

/// An element as OpenSSL writes it again: the same but for a bit string, whose unused bits are
/// cleared.
fn rewritten<'a>(e: &Tlv<'a>) -> Cow<'a, [u8]> {
    match Der(e.raw).bits() {
        Some((bytes, unused)) => {
            let unused = if bytes.is_empty() { 0 } else { unused };
            Cow::Owned(element(BIT_STRING, &[&[unused], &*bytes].concat()))
        }
        None => Cow::Borrowed(e.raw),
    }
}

/// An element with its length in the shortest form.
fn element(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if let Some(n) = u8::try_from(body.len()).ok().filter(|n| *n < 0x80) {
        out.push(n);
    } else {
        let bytes = body.len().to_be_bytes();
        let bytes = trim(&bytes);
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(body);
    out
}

/// Whether an element's length is written in the shortest form.
fn is_shortest(e: &Tlv<'_>) -> bool {
    let n = e.body.len();
    let long = trim(&n.to_be_bytes()).len();
    e.raw.len() - n == if n < 0x80 { 2 } else { 2 + long }
}

/// Whether an element of any type holds a value OpenSSL reads (the types it knows are checked).
fn is_value(e: Tlv<'_>) -> bool {
    match e.tag {
        BOOLEAN => e.body.len() == 1,
        INTEGER | ENUMERATED => is_integer(e.body),
        BIT_STRING => Der(e.raw).bits().is_some(),
        NULL => e.body.is_empty(),
        OID => is_oid(e.body),
        UTC_TIME => e.body.len() >= 13,
        GENERALIZED_TIME => e.body.len() >= 15,
        UNIVERSAL_STRING => e.body.len() % 4 == 0,
        BMP_STRING => e.body.len() % 2 == 0,
        // SEQUENCE and SET without their constructed bit.
        0 | 0x10 | 0x11 => false,
        _ => true,
    }
}

/// An integer that is not empty and has no byte that only repeats the sign.
fn is_integer(b: &[u8]) -> bool {
    !matches!(b, [] | [0, 0..=0x7f, ..] | [0xff, 0x80..=0xff, ..])
}

/// One attribute of a distinguished name.
#[derive(Debug)]
struct Attribute<'a> {
    oid: &'a [u8],
    value: Value,
    raw: Cow<'a, [u8]>,
}

/// A distinguished name's attributes; `true` marks the first of each relative name.
#[derive(Debug, Default)]
struct Dn<'a>(Vec<(bool, Attribute<'a>)>);

impl<'a> Dn<'a> {
    fn parse(body: &'a [u8]) -> Option<Self> {
        let mut out = Vec::new();
        let mut rdns = Der(body);
        while rdns.end().is_none() {
            let mut attributes = Der(rdns.take(SET)?);
            let mut first = true;
            while attributes.end().is_none() {
                let mut a = Der(attributes.take(SEQUENCE)?);
                let oid = a.oid()?;
                let e = a.next()?;
                a.end()?;
                let value = string_value(e)?;
                let raw = rewritten(&e);
                out.push((first, Attribute { oid, value, raw }));
                first = false;
            }
        }
        Some(Dn(out))
    }

    /// The name as OpenSSL writes it for RFC 2253: last relative name first.
    fn text(&self) -> String {
        let mut out = String::new();
        let mut joint = "";
        for (first, a) in self.0.iter().rev() {
            out.push_str(joint);
            let oid = dotted(a.oid);
            let name = name_of(oids::ATTRIBUTES, &oid);
            if let (Some(name), Value::Text(s)) = (name, &a.value) {
                let _ = write!(out, "{name}=");
                escape_2253(&mut out, s);
            } else {
                let name = name.unwrap_or(oid.get(..MAX_ATTRIBUTE).unwrap_or(&oid));
                let _ = write!(out, "{name}=#{}", hex(&a.raw));
            }
            joint = if *first { "," } else { "+" };
        }
        out.truncate(MAX_LINE); // ASCII only: everything else is escaped
        out
    }
}

/// A string escaped as in RFC 2253, control and non-ASCII characters byte by byte.
fn escape_2253(out: &mut String, s: &str) {
    let last = s.len().saturating_sub(1);
    for (i, b) in s.bytes().enumerate() {
        match b {
            b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';' => {
                out.push('\\');
                out.push(char::from(b));
            }
            // Observed: a string that is only `#` is not escaped.
            b'#' if i == 0 && last > 0 => out.push_str("\\#"),
            b' ' if i == 0 || i == last => out.push_str("\\ "),
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                let _ = write!(out, "\\{b:02X}");
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(out, "{x:02X}");
    }
    out
}

/// A serial number as OpenSSL prints an integer: hexadecimal, broken after every 35 bytes.
fn serial(b: &[u8]) -> String {
    let negative = b.first().is_some_and(|x| x & 0x80 != 0);
    let mut magnitude = b.to_vec();
    if negative {
        let mut carry = true;
        for x in magnitude.iter_mut().rev() {
            let (v, c) = (!*x).overflowing_add(u8::from(carry));
            *x = v;
            carry = c;
        }
    }
    let zeros = magnitude.iter().take_while(|x| **x == 0).count();
    let digits = magnitude
        .get(zeros.min(magnitude.len().saturating_sub(1))..)
        .unwrap_or_default();
    let lines: Vec<String> = digits
        .chunks(35)
        .take(MAX_SERIAL / 70 + 1)
        .map(hex)
        .collect();
    let sign = if negative { "-" } else { "" };
    let mut out = format!("{sign}{}", lines.join("\\\n"));
    out.truncate(MAX_SERIAL);
    out
}

/// An integer as C's `long`, -1 when it does not fit (OpenSSL's `ASN1_INTEGER_get`).
fn long(b: &[u8]) -> i64 {
    if b.len() > 8 {
        return -1;
    }
    let negative = b.first().is_some_and(|x| x & 0x80 != 0);
    b.iter().fold(if negative { -1 } else { 0 }, |acc, &x| {
        (acc << 8) | i64::from(x)
    })
}

/// A `count` column of a number that may be negative: Zeek writes it as unsigned.
fn count(n: i64) -> String {
    u64::from_ne_bytes(n.to_ne_bytes()).to_string()
}

/// A validity date as Zeek converts it, in Unix seconds: 0 for one it does not understand.
/// Observed: the digits are not checked, a year up to 1900 counts from 1900, and a time zone
/// `+HHMM` moves the date by HHMM read as minutes and seconds, the first digit counting ten.
fn unix_time(tag: u8, b: &[u8]) -> i64 {
    let mut full = Vec::with_capacity(b.len() + 2);
    if tag == UTC_TIME {
        if b.last() != Some(&b'Z') {
            return 0;
        }
        let century = if b.first().is_some_and(|c| *c < b'5') {
            b"20"
        } else {
            b"19"
        };
        full.extend_from_slice(century);
    }
    full.extend_from_slice(b);
    let digit = |i: usize| -> i64 { full.get(i).map_or(0, |c| i64::from(*c) - i64::from(b'0')) };
    let two = |i: usize| digit(i) * 10 + digit(i + 1);
    let mut rest = full.get(14..).unwrap_or_default();
    if let Some(fraction) = rest.strip_prefix(b".") {
        let n = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
        rest = fraction.get(n..).unwrap_or_default();
    }
    let zone = |z: &[u8]| -> i64 {
        z.iter()
            .zip([10, 60, 10, 1])
            .map(|(c, unit)| (i64::from(*c) - i64::from(b'0')) * unit)
            .sum()
    };
    let offset = match rest {
        [] | [b'Z', ..] => 0,
        [b'+', z @ ..] if z.len() >= 4 => zone(z),
        [b'-', z @ ..] if z.len() >= 4 => -zone(z),
        _ => return 0,
    };
    let year = digit(0) * 1000 + digit(1) * 100 + digit(2) * 10 + digit(3);
    let year = if year > 1900 { year } else { year + 1900 };
    let month = two(4) - 1;
    days(
        year + month.div_euclid(12),
        month.rem_euclid(12) + 1,
        two(6),
    ) * 86_400
        + two(8) * 3600
        + two(10) * 60
        + two(12)
        + offset
}

/// Days from 1970-01-01 to a proleptic Gregorian date; `day` may lie outside the month.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// `certificate.key_type`, `key_length`, `exponent` and `curve`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Key {
    kind: Option<&'static str>,
    bits: usize,
    exponent: Option<String>,
    curve: Option<&'static str>,
}

/// Keys that are only bytes, by algorithm: the bytes of the public key and its `key_length`.
const RAW_KEYS: &[(&str, usize, usize)] = &[
    ("1.3.101.110", 32, 253),
    ("1.3.101.111", 56, 448),
    ("1.3.101.112", 32, 256),
    ("1.3.101.113", 57, 456),
    ("2.16.840.1.101.3.4.3.17", 1312, 10496),
    ("2.16.840.1.101.3.4.3.18", 1952, 15616),
    ("2.16.840.1.101.3.4.3.19", 2592, 20736),
    ("2.16.840.1.101.3.4.3.20", 32, 256),
    ("2.16.840.1.101.3.4.4.2", 1184, 768),
];

const SM2: &str = "1.2.156.10197.1.301";

/// Curves OpenSSL recognises when a key spells out their parameters: SHA-256 of the prime, both
/// coefficients, the generator and the order (each without leading zero bytes and with a `|`
/// after it). Any other generator leaves the curve unnamed (CVE-2020-0601).
const EXPLICIT: &[(&str, &str)] = &[
    (
        "secp224r1",
        "9e1233acb19694ea1d22f656b72415c4b8459c0d1644f5f2182db0278450f08c",
    ),
    (
        "prime256v1",
        "ee86394582b9a4eaf6d240762143176816964252429c54af720f0d8c567a9955",
    ),
    (
        "secp384r1",
        "a2227da6b74cf4b327ad8a843456e624c6c6317411a0cbb48e9d851c76990f2f",
    ),
    (
        "secp521r1",
        "817414ced62e6f96c1f7f8bf4a2cf87c70faf5de10754fa6bd454c6019038fc9",
    ),
    (
        "secp256k1",
        "3b8f8ab88dc0c5705c49495b8793bfc7b112c6e3647078617424b393293876d9",
    ),
];

fn trim(b: &[u8]) -> &[u8] {
    let zeros = b.iter().take_while(|x| **x == 0).count();
    b.get(zeros..).unwrap_or_default()
}

fn bit_length(b: &[u8]) -> usize {
    let b = trim(b);
    b.first()
        .map_or(0, |f| b.len() * 8 - f.leading_zeros() as usize)
}

/// Whether a public key's bytes have the form of a point with coordinates of `size` bytes.
fn is_point(b: &[u8], size: usize) -> bool {
    match b.first() {
        Some(0) => b.len() == 1,
        Some(2 | 3) => b.len() == 1 + size,
        Some(4 | 6 | 7) => b.len() == 1 + 2 * size,
        _ => false,
    }
}

impl Key {
    /// The public key of a `SubjectPublicKeyInfo`; `None` when OpenSSL cannot read it.
    fn parse(algorithm: &str, parameters: Option<Tlv<'_>>, key: &[u8], unused: u8) -> Option<Key> {
        let mut out = Key::default();
        let numbers = parameters.filter(|p| p.tag == SEQUENCE).map(|p| p.body);
        match algorithm {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                let mut k = Der(Der(key).take(SEQUENCE)?);
                let (n, e) = (k.key_integer()?, k.key_integer()?);
                k.end()?;
                out.bits = bit_length(n);
                if algorithm.ends_with("10") {
                    // Parameters are a sequence or absent, not NULL as for plain RSA.
                    if parameters.is_some_and(|p| p.tag != SEQUENCE) {
                        return None;
                    }
                    out.kind = Some("RSA-PSS");
                } else {
                    out.kind = Some("rsa");
                    out.exponent = Some(trim(e)).filter(|e| e.len() <= MAX_EXPONENT).map(|e| {
                        let mut text = decimal(e, 8, 0);
                        text.truncate(MAX_STRING);
                        text
                    });
                }
            }
            "1.2.840.10040.4.1" => {
                let mut p = Der(numbers?);
                out.bits = bit_length(p.key_integer()?);
                p.key_integer()?;
                p.key_integer()?;
                Der(key).integer()?;
                out.kind = Some("dsa");
            }
            "1.2.840.113549.1.3.1" => {
                let mut p = Der(numbers?);
                out.bits = bit_length(p.key_integer()?);
                p.key_integer()?;
                Der(key).integer()?;
                out.kind = Some("DH");
            }
            "1.2.840.10045.2.1" => {
                if unused != 0 {
                    return None;
                }
                let p = parameters?;
                if p.tag == SEQUENCE {
                    explicit_curve(&mut out, p.body, key)?;
                } else {
                    let oid = dotted(Der(p.raw).oid()?);
                    if oid == SM2 {
                        out.kind = is_point(key, 32).then_some("SM2");
                        out.bits = 256;
                    } else {
                        let i = CURVES.binary_search_by_key(&oid.as_str(), |c| c.oid).ok()?;
                        let c = CURVES.get(i).filter(|c| is_point(key, c.size))?;
                        out.kind = Some("ecdsa");
                        out.bits = c.bits;
                        out.curve = Some(c.name);
                    }
                }
            }
            _ => {
                let (oid, _, bits) = RAW_KEYS
                    .iter()
                    .find(|(o, size, _)| *o == algorithm && *size == key.len())?;
                if parameters.is_some() {
                    return None;
                }
                out.kind = name_of(oids::ALGORITHMS, oid);
                out.bits = *bits;
            }
        }
        Some(out)
    }
}

/// A key whose curve is written out (RFC 3279, `ECParameters`).
fn explicit_curve(out: &mut Key, parameters: &[u8], key: &[u8]) -> Option<()> {
    let mut p = Der(parameters);
    p.integer()?;
    let mut field = Der(p.take(SEQUENCE)?);
    field.oid()?;
    let prime = field.next()?;
    let mut curve = Der(p.take(SEQUENCE)?);
    let (a, b) = (curve.take(OCTET_STRING)?, curve.take(OCTET_STRING)?);
    let generator = p.take(OCTET_STRING)?;
    let order = p.integer()?;
    if !is_point(key, a.len()) {
        return None;
    }
    let mut all = Vec::new();
    for part in [prime.body, a, b, generator, order] {
        all.extend_from_slice(trim(part));
        all.push(b'|');
    }
    let digest = sha256::hex(&all);
    out.kind = Some("ecdsa");
    out.bits = bit_length(order);
    out.curve = EXPLICIT
        .iter()
        .find(|(_, d)| *d == digest)
        .map(|(name, _)| *name);
    Some(())
}

/// The names of a `subjectAltName` extension that `x509.log` lists.
#[derive(Debug, Default)]
struct AltNames<'a> {
    dns: Vec<&'a [u8]>,
    uri: Vec<&'a [u8]>,
    email: Vec<&'a [u8]>,
    ip: Vec<IpAddr>,
    /// There was an address, perhaps one of a wrong length, which is left out.
    any_ip: bool,
}

impl<'a> AltNames<'a> {
    fn parse(value: &'a [u8]) -> Option<Self> {
        let mut out = AltNames::default();
        let mut names = Der(Der(value).take(SEQUENCE)?);
        while names.end().is_none() {
            let e = names.next()?;
            match e.tag {
                0x81 => out.email.push(e.body),
                0x82 => out.dns.push(e.body),
                0x86 => out.uri.push(e.body),
                0x87 => {
                    out.any_ip = true;
                    if let Ok(v4) = <[u8; 4]>::try_from(e.body) {
                        out.ip.push(IpAddr::from(v4));
                    } else if let Ok(v6) = <[u8; 16]>::try_from(e.body) {
                        out.ip.push(IpAddr::from(v6));
                    }
                }
                0x88 if is_oid(e.body) => {}
                0xa0 => {
                    let mut o = Der(e.body);
                    o.oid()?;
                    o.take(0xa0)?;
                    o.end()?;
                }
                0xa3 => {}
                0xa4 => {
                    let mut d = Der(e.body);
                    Dn::parse(d.take(SEQUENCE)?)?;
                    d.end()?;
                }
                0xa5 if !e.body.is_empty() => {}
                _ => return None,
            }
        }
        Some(out)
    }

    /// `san.dns`, `san.uri`, `san.email` and `san.ip`, within Zeek's limits.
    fn cells(&self) -> [String; 4] {
        let mut left = MAX_ALL_NAMES;
        let mut list = |values: Vec<String>| -> String {
            let n = values.len().min(MAX_NAMES).min(left);
            left -= n;
            match values.get(..n) {
                _ if values.is_empty() => UNSET.to_string(),
                None | Some([]) => EMPTY.to_string(),
                Some(v) => v.join(","),
            }
        };
        let strings = |v: &[&[u8]]| -> Vec<String> {
            v.iter()
                .map(|s| text::string(s.get(..MAX_STRING).unwrap_or(s), true))
                .collect()
        };
        [
            list(strings(&self.dns)),
            list(strings(&self.uri)),
            list(strings(&self.email)),
            if self.any_ip && self.ip.is_empty() {
                EMPTY.to_string()
            } else {
                list(self.ip.iter().map(ToString::to_string).collect())
            },
        ]
    }
}

/// `basicConstraints`: `ca` and the path length.
fn basic_constraints(value: &[u8]) -> Option<(bool, Option<i64>)> {
    let mut b = Der(Der(value).take(SEQUENCE)?);
    let ca = b.peek() == Some(BOOLEAN) && b.boolean()?;
    let length = if b.peek() == Some(INTEGER) {
        Some(long(b.integer()?))
    } else {
        None
    };
    b.end()?;
    Some((ca, length))
}

/// Host names a certificate names.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Names {
    /// The subject's common names.
    pub(super) common: Vec<String>,
    /// The DNS names of the `subjectAltName` extension.
    pub(super) dns: Vec<String>,
}

/// A certificate, its parts still encoded.
#[derive(Debug)]
pub(super) struct Certificate<'a> {
    /// The certificate itself, without what follows it, its length in the shortest form.
    der: Cow<'a, [u8]>,
    version: i64,
    serial: &'a [u8],
    signature: &'a [u8],
    issuer: Dn<'a>,
    validity: [Tlv<'a>; 2],
    subject: Dn<'a>,
    key_algorithm: &'a [u8],
    key_parameters: Option<Tlv<'a>>,
    key: Cow<'a, [u8]>,
    key_unused: u8,
    /// Object identifier and value of each extension.
    extensions: Vec<(&'a [u8], &'a [u8])>,
}

/// An `AlgorithmIdentifier`: its identifier and parameters.
fn algorithm<'a>(d: &mut Der<'a>) -> Option<(&'a [u8], Option<Tlv<'a>>)> {
    let mut a = Der(d.take(SEQUENCE)?);
    let oid = a.oid()?;
    let parameters = if a.0.is_empty() {
        None
    } else {
        Some(a.next().filter(|p| is_value(*p))?)
    };
    a.end()?;
    Some((oid, parameters))
}

/// The dates of a certificate: only their length is checked, as OpenSSL does.
fn date<'a>(d: &mut Der<'a>) -> Option<Tlv<'a>> {
    d.next().filter(|t| match t.tag {
        UTC_TIME => t.body.len() >= 13,
        GENERALIZED_TIME => t.body.len() >= 15,
        _ => false,
    })
}

impl<'a> Certificate<'a> {
    /// Reads a certificate; `None` when the bytes do not hold one.
    pub(super) fn parse(data: &'a [u8]) -> Option<Self> {
        let whole = Der(data).next().filter(|e| e.tag == SEQUENCE)?;
        let mut cert = Der(whole.body);
        let mut tbs = Der(cert.take(SEQUENCE)?);
        // Zeek shows the outer signature algorithm, not the one that is signed.
        let signed = whole.body.get(..whole.body.len() - cert.0.len())?;
        let mut outer = cert;
        let (signature, _) = algorithm(&mut cert)?;
        let outer_algorithm = outer.next()?.raw;
        let value = outer.next()?;
        cert.bits()?;
        cert.end()?;

        let version = if tbs.peek() == Some(0xa0) {
            let mut v = Der(tbs.take(0xa0)?);
            let n = long(v.integer()?);
            v.end()?;
            n
        } else {
            0
        };
        let serial = tbs.integer()?;
        algorithm(&mut tbs)?;
        let issuer = Dn::parse(tbs.take(SEQUENCE)?)?;
        let mut v = Der(tbs.take(SEQUENCE)?);
        let validity = [date(&mut v)?, date(&mut v)?];
        v.end()?;
        let subject = Dn::parse(tbs.take(SEQUENCE)?)?;
        let mut info = Der(tbs.take(SEQUENCE)?);
        let (key_algorithm, key_parameters) = algorithm(&mut info)?;
        if key_algorithm.len() > MAX_OID {
            return None;
        }
        let (key, key_unused) = info.bits()?;
        info.end()?;
        // Issuer and subject unique identifiers.
        for tag in [0x81, 0x82] {
            if tbs.peek() == Some(tag) {
                tbs.next()?;
            }
        }
        let mut extensions = Vec::new();
        if tbs.peek() == Some(0xa3) {
            let mut outer = Der(tbs.take(0xa3)?);
            let mut list = Der(outer.take(SEQUENCE)?);
            outer.end()?;
            while list.end().is_none() {
                let mut e = Der(list.take(SEQUENCE)?);
                let oid = e.oid()?;
                if e.peek() == Some(BOOLEAN) {
                    e.boolean()?;
                }
                extensions.push((oid, e.take(OCTET_STRING)?));
                e.end()?;
            }
        }
        tbs.end()?;
        Some(Certificate {
            // Zeek hashes the certificate as OpenSSL writes it again.
            der: match rewritten(&value) {
                Cow::Owned(v) if v != value.raw => Cow::Owned(element(
                    SEQUENCE,
                    &[signed, outer_algorithm, v.as_slice()].concat(),
                )),
                _ if is_shortest(&whole) => Cow::Borrowed(whole.raw),
                _ => Cow::Owned(element(SEQUENCE, whole.body)),
            },
            version,
            serial,
            signature,
            issuer,
            validity,
            subject,
            key_algorithm,
            key_parameters,
            key,
            key_unused,
            extensions,
        })
    }

    /// The last extension of this kind that decodes.
    fn extension<T>(&self, oid: &[u8], decode: impl Fn(&'a [u8]) -> Option<T>) -> Option<T> {
        self.extensions
            .iter()
            .rev()
            .filter(|(o, _)| *o == oid)
            .find_map(|(_, v)| decode(v))
    }

    /// The SHA-256 of the certificate.
    pub(super) fn fingerprint(&self) -> String {
        sha256::hex(&self.der)
    }

    pub(super) fn names(&self) -> Names {
        let common = self
            .subject
            .0
            .iter()
            .filter(|(_, a)| a.oid == [0x55, 0x04, 0x03])
            .filter_map(|(_, a)| match &a.value {
                Value::Text(s) => Some(s.clone()),
                Value::Other => None,
            })
            .collect();
        let dns = self
            .extension(SUBJECT_ALT_NAME, AltNames::parse)
            .map(|s| {
                s.dns
                    .iter()
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .collect()
            })
            .unwrap_or_default();
        Names { common, dns }
    }

    /// The columns `certificate.version` to `basic_constraints.path_len` of `x509.log`.
    pub(super) fn cells(&self) -> Vec<String> {
        let string = |s: &str| text::string(s.as_bytes(), false);
        let algorithm = dotted(self.key_algorithm);
        let key = Key::parse(&algorithm, self.key_parameters, &self.key, self.key_unused)
            .unwrap_or_default();
        let time = |t: &Tlv<'_>| unix_time(t.tag, t.body).to_string();
        let mut out = vec![
            count(self.version.wrapping_add(1)),
            string(&serial(self.serial)),
            string(&self.subject.text()),
            string(&self.issuer.text()),
            time(&self.validity[0]),
            time(&self.validity[1]),
            string(
                name_of(oids::ALGORITHMS, &algorithm)
                    .unwrap_or(algorithm.get(..MAX_ALGORITHM).unwrap_or(&algorithm)),
            ),
            string(name_of(oids::ALGORITHMS, &dotted(self.signature)).unwrap_or_default()),
            key.kind.unwrap_or(UNSET).to_string(),
            if key.bits == 0 {
                UNSET.to_string()
            } else {
                key.bits.to_string()
            },
            key.exponent.unwrap_or_else(|| UNSET.to_string()),
            key.curve.unwrap_or(UNSET).to_string(),
        ];
        out.extend(
            self.extension(SUBJECT_ALT_NAME, AltNames::parse)
                .unwrap_or_default()
                .cells(),
        );
        match self.extension(BASIC_CONSTRAINTS, basic_constraints) {
            Some((ca, length)) => {
                out.push(text::flag(ca));
                // Observed: the length passes through a 32-bit signed integer.
                #[allow(clippy::cast_possible_truncation)]
                out.push(length.map_or_else(|| UNSET.to_string(), |n| count(i64::from(n as i32))));
            }
            None => out.extend([UNSET.to_string(), UNSET.to_string()]),
        }
        out
    }
}

/// Whether `pattern` from a certificate covers `host`: equal, or a wildcard `*` as the whole
/// left-most label standing for exactly one label (RFC 6125, section 6.4.3). Observed with Zeek
/// 9.0.2: the comparison is case-sensitive (`WWW.Example.com` does not match `www.example.com`).
fn covers(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    match host.split_once('.') {
        Some((label, rest)) => !label.is_empty() && suffix.contains('.') && rest == suffix,
        None => false,
    }
}

/// Whether the certificate names `host`: its DNS names when it has any, else its common names.
pub(super) fn matches(names: &Names, host: &str) -> bool {
    let list = if names.dns.is_empty() {
        &names.common
    } else {
        &names.dns
    };
    list.iter().any(|p| covers(p, host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(covers("example.com", "example.com"));
        assert!(!covers("example.com", "EXAMPLE.com"));
        assert!(covers("*.example.com", "www.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.com", "example.com"));
        let n = Names {
            common: vec!["example.com".into()],
            dns: vec!["other.example".into()],
        };
        assert!(!matches(&n, "example.com"));
        assert!(matches(&n, "other.example"));
    }

    #[test]
    fn name_tables_are_sorted() {
        for table in [oids::ATTRIBUTES, oids::ALGORITHMS] {
            assert!(table.windows(2).all(|w| w[0].0 < w[1].0));
        }
        assert!(CURVES.windows(2).all(|w| w[0].oid < w[1].oid));
    }

    /// Values Zeek 9.0.2 printed for the same bytes.
    #[test]
    fn values_like_zeek() {
        assert_eq!(dotted(&[0x88, 0x37, 1]), "2.999.1");
        assert_eq!(dotted(&[0x2a, 0x03, 0x04]), "1.2.3.4");
        assert_eq!(serial(&[0]), "00");
        assert_eq!(serial(&[0, 0x80]), "80");
        assert_eq!(serial(&[0xf0, 0]), "-1000");
        assert_eq!(serial(&[0x80]), "-80");
        let time = |tag, s: &str| unix_time(tag, s.as_bytes());
        assert_eq!(time(UTC_TIME, "491231235959Z"), 2_524_607_999);
        assert_eq!(time(UTC_TIME, "500101000000Z"), -631_152_000);
        assert_eq!(time(UTC_TIME, "250101000000+0130"), 0);
        assert_eq!(time(UTC_TIME, "250230020304Z"), 1_740_880_984);
        assert_eq!(time(UTC_TIME, " 50301020304Z"), 56_018_743_384);
        assert_eq!(time(GENERALIZED_TIME, "00000301000000Z"), -2_203_891_200);
        assert_eq!(time(GENERALIZED_TIME, "19000301000000Z"), 57_754_339_200);
        assert_eq!(
            time(GENERALIZED_TIME, "20250301020304.5+0130"),
            1_740_794_674
        );
        assert_eq!(time(GENERALIZED_TIME, "20250301020304-0800"), 1_740_794_104);
        assert_eq!(time(GENERALIZED_TIME, "20250301020304+2500"), 1_740_794_904);
        assert_eq!(
            decimal(&[1, 0, 0, 0, 0, 0, 0, 0, 1], 8, 0),
            "18446744073709551617"
        );
        assert_eq!(decimal(&[], 8, 0), "0");
    }
}
