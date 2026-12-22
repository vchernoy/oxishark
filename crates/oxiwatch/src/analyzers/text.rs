//! Helpers shared by the smaller logs (`ssh.log`, `dhcp.log`, `ntp.log`): string cells written
//! as Zeek's ASCII writer writes them, and doubles as Zeek prints `time` and `interval` values.
use crate::writer::{EMPTY, UNSET};
use std::fmt::Write as _;

/// A string cell (observed with Zeek 9.0.2): an empty string is `(empty)`, a lone `-` is `\x2d`,
/// `(empty)` itself gets its first character escaped; a backslash is doubled; text that is valid
/// UTF-8 without control characters is written as it is, any other text byte by byte with every
/// byte outside printable ASCII as `\xNN`. Inside a set or vector (`in_list`) the separator `,`
/// is written `\x2c`.
pub(super) fn string(b: &[u8], in_list: bool) -> String {
    if b.is_empty() {
        return EMPTY.to_string();
    }
    if b == UNSET.as_bytes() {
        return "\\x2d".to_string();
    }
    let mut out = String::with_capacity(b.len());
    let mut rest = b;
    if rest == EMPTY.as_bytes() {
        out.push_str("\\x28");
        rest = rest.get(1..).unwrap_or_default();
    }
    if let Some(text) = std::str::from_utf8(rest)
        .ok()
        .filter(|t| !t.chars().any(char::is_control))
    {
        for c in text.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                ',' if in_list => out.push_str("\\x2c"),
                c => out.push(c),
            }
        }
        return out;
    }
    for &byte in rest {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b',' if in_list => out.push_str("\\x2c"),
            0x20..=0x7e => out.push(char::from(byte)),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    out
}

/// An optional string cell: unset is `-`.
pub(super) fn opt_string(b: Option<&[u8]>) -> String {
    b.map_or_else(|| UNSET.to_string(), |b| string(b, false))
}

/// A `time` or `interval` value as Zeek writes it: six decimals, never in exponent form.
pub(super) fn double(v: f64) -> String {
    format!("{v:.6}")
}

/// A `bool` cell.
pub(super) fn flag(b: bool) -> String {
    if b { "T" } else { "F" }.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_like_zeek() {
        assert_eq!(string(b"", false), "(empty)");
        assert_eq!(string(b"-", false), "\\x2d");
        assert_eq!(string(b"(empty)", false), "\\x28empty)");
        assert_eq!(string(b"\\x41", false), "\\\\x41");
        assert_eq!(string(b"A\tB\n", false), "A\\x09B\\x0a");
        assert_eq!(string(b"\xff\xfe\x80A", false), "\\xff\\xfe\\x80A");
        assert_eq!(string("café".as_bytes(), false), "café");
        assert_eq!(string(b"a,b", true), "a\\x2cb");
        assert_eq!(string("B\rď".as_bytes(), false), "B\\x0d\\xc4\\x8f");
        assert_eq!(opt_string(None), "-");
    }

    #[test]
    fn doubles_like_zeek() {
        assert_eq!(
            double(2f64.powi(127)),
            "170141183460469231731687303715884105728.000000"
        );
        assert_eq!(double(2f64.powi(-20)), "0.000001");
        assert_eq!(double(-1.5), "-1.500000");
    }
}
