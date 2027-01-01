//! Numbers and short strings as text without the formatting machinery.
//!
//! Every shown field becomes a `String`. `format!` and `to_string` copy each piece through
//! `memcpy`, which for a few bytes costs more than the bytes: a lot more with the C library of the
//! static Linux build (#767). These write the characters one by one.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

/// A value as `-T fields` shows it, the same text as `to_string`.
pub(crate) trait Text {
    fn text(self) -> String;
}

macro_rules! unsigned {
    ($($t:ty),*) => {$(
        impl Text for $t {
            fn text(self) -> String {
                #[allow(clippy::cast_lossless)] // the same line for every width
                decimal(self as u64)
            }
        }
    )*};
}
unsigned!(u8, u16, u32, u64, usize);

impl Text for i32 {
    fn text(self) -> String {
        u32::try_from(self).map_or_else(|_| self.to_string(), Text::text)
    }
}

impl Text for i8 {
    fn text(self) -> String {
        i32::from(self).text()
    }
}

macro_rules! displayed {
    ($($t:ty),*) => {$(
        impl Text for $t {
            fn text(self) -> String {
                self.to_string()
            }
        }
    )*};
}
displayed!(
    i16,
    i64,
    bool,
    char,
    Ipv4Addr,
    Ipv6Addr,
    std::fmt::Arguments<'_>
);

impl Text for Cow<'_, str> {
    fn text(self) -> String {
        self.into_owned()
    }
}

impl Text for String {
    fn text(self) -> String {
        self
    }
}

impl Text for &String {
    fn text(self) -> String {
        self.clone()
    }
}

impl Text for &str {
    fn text(self) -> String {
        self.to_owned()
    }
}

/// Appends `text`, by words of eight bytes when it is short.
pub(crate) fn push(out: &mut String, text: &str) {
    if text.len() > 32 || !text.is_ascii() {
        out.push_str(text);
        return;
    }
    out.reserve(text.len());
    let mut rest = text;
    while let Some((word, behind)) = rest.split_at_checked(8) {
        out.push_str(word);
        rest = behind;
    }
    for byte in rest.bytes() {
        out.push(char::from(byte));
    }
}

/// Appends `value` in decimal, with leading zeros up to `width` digits (at most 20).
pub(crate) fn push_decimal(out: &mut String, mut value: u64, width: usize) {
    let mut digits = [b'0'; 20];
    let mut used = 0;
    for slot in digits.iter_mut().rev() {
        // One digit: always below 10.
        *slot = b'0' + (value % 10) as u8;
        value /= 10;
        used += 1;
        if value == 0 {
            break;
        }
    }
    for &digit in digits.iter().skip(20 - used.max(width).min(20)) {
        out.push(char::from(digit));
    }
}

thread_local! {
    /// Strings of an earlier frame's values, empty and with their room, for the next frame's.
    static SPARE: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// An empty string with room for `cap` bytes, from the ones that [`recycle`] kept when there are any.
pub(crate) fn take_string(cap: usize) -> String {
    match SPARE.with(|s| s.borrow_mut().pop()) {
        Some(mut spare) => {
            spare.reserve(cap);
            spare
        }
        None => String::with_capacity(cap),
    }
}

/// Keeps the room of a value that is no longer needed (the shown values of the last frame).
pub(crate) fn recycle(mut value: String) {
    const KEEP: usize = 256;
    if value.capacity() == 0 || value.capacity() > KEEP {
        return;
    }
    value.clear();
    let _ = SPARE.try_with(|s| {
        let mut spare = s.borrow_mut();
        if spare.len() < KEEP {
            spare.push(value);
        }
    });
}

fn decimal(value: u64) -> String {
    let mut out = take_string(value.checked_ilog10().map_or(1, |n| n as usize + 1));
    push_decimal(&mut out, value, 1);
    out
}

/// `0x` and at least `width` lowercase hexadecimal digits.
pub(crate) fn hex_number(value: impl Into<u32>, width: u32) -> String {
    let value = value.into();
    let width = width.max(8 - value.leading_zeros() / 4);
    let mut out = take_string(2 + width as usize);
    out.push('0');
    out.push('x');
    for place in (0..width).rev() {
        let nibble = value.checked_shr(place * 4).unwrap_or(0) & 15;
        out.push(char::from_digit(nibble, 16).unwrap_or('0'));
    }
    out
}

/// Seconds and nanoseconds since the epoch, `1700000000.000000001`.
pub(crate) fn seconds(secs: u64, nanos: u32) -> String {
    // Ten digits of seconds, the point and nine digits.
    let mut out = take_string(20);
    push_decimal(&mut out, secs, 1);
    out.push('.');
    push_decimal(&mut out, u64::from(nanos), 9);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recycled_strings_come_back_empty_and_big_ones_are_dropped() {
        let mut shown = String::from("10.0.0.1");
        shown.reserve(64);
        recycle(shown);
        let again = take_string(4);
        assert!(again.is_empty() && again.capacity() >= 64);
        recycle(String::with_capacity(4096));
        assert!(take_string(1).capacity() < 4096);
        // The pool keeps 256 strings, not more.
        for _ in 0..300 {
            recycle(String::with_capacity(8));
        }
        let kept = (0..300).filter(|_| take_string(1).capacity() >= 8).count();
        assert_eq!(kept, 256);
        assert_eq!(decimal(0), "0");
        assert_eq!(decimal(1234), "1234");
    }

    #[test]
    fn appended_text_is_the_same_at_every_length() {
        let long = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH";
        for text in (0..=long.len()).filter_map(|end| long.get(..end)) {
            let mut out = "x".to_owned();
            push(&mut out, text);
            assert_eq!(out, format!("x{text}"));
        }
        let mut out = String::new();
        push(&mut out, "1234567→é");
        assert_eq!(out, "1234567→é");
    }

    #[test]
    #[allow(clippy::cast_possible_wrap)] // negative numbers are wanted
    fn same_text_as_the_standard_library() {
        let mut values = vec![0u64, 9, 10, 99, 100, 65_535, u64::from(u32::MAX), u64::MAX];
        values.extend((0..64).flat_map(|n| [1u64 << n, (1u64 << n) - 1]));
        values.extend((0..20).flat_map(|n| [10u64.pow(n), 10u64.pow(n) - 1]));
        for v in values {
            assert_eq!(v.text(), v.to_string());
            assert_eq!((v as usize).text(), (v as usize).to_string());
            let v = v as u32;
            assert_eq!(
                (v.text(), (v as u16).text()),
                (v.to_string(), (v as u16).to_string())
            );
            assert_eq!((v as u8).text(), (v as u8).to_string());
            for n in [v as i32, (v as i32).wrapping_neg()] {
                assert_eq!(n.text(), n.to_string());
                assert_eq!((n as i8).text(), (n as i8).to_string());
            }
            assert_eq!(hex_number(v, 4), format!("0x{v:04x}"));
            assert_eq!(hex_number(v, 2), format!("0x{v:02x}"));
            assert_eq!(hex_number(v, 8), format!("0x{v:08x}"));
            for secs in [0, 1, 1_700_000_000, u64::MAX] {
                assert_eq!(seconds(secs, v), format!("{secs}.{v:09}"));
            }
        }
        assert_eq!(
            ("a".text(), "b".to_owned().text()),
            ("a".to_owned(), "b".to_owned())
        );
    }
}
