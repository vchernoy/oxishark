//! `DNS` resource record data of the less common types: `NAPTR`, `HINFO`, `WKS`, `MINFO`, `NULL`
//! and `CAA`. Like the rest of the dissector, the readers go by what tshark shows: a field is
//! added when it is read, a read that leaves the message ends the dissection (`None`), and most
//! fields do not look at the data length at all.

use std::fmt::Write;

use crate::dissect::{Fields, be16, byte, slice};
use crate::dns::{name_labels, push_char};

/// Bytes of a string field as tshark shows them: the text ends at a NUL and every byte from 0x80
/// up is U+FFFD of its own. Controls stay as they are (the output escapes some of them).
pub(crate) fn text(raw: &[u8]) -> String {
    raw.iter()
        .take_while(|&&b| b != 0)
        .map(|&b| if b >= 0x80 { '\u{fffd}' } else { char::from(b) })
        .collect()
}

/// The value of a `CAA` record: like [`text`] but a NUL is a character, controls are escaped as in a
/// name, and the text is cut after as many bytes as the value has once every byte from 0x80 up
/// has become the three bytes of U+FFFD (a character cut in the middle shows as one U+FFFD).
fn caa_text(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut room = raw.len();
    for &b in raw {
        if room == 0 {
            break;
        }
        if b >= 0x80 {
            out.push('\u{fffd}');
            room = room.saturating_sub(3);
        } else {
            push_char(char::from(b), &mut out);
            room -= 1;
        }
    }
    out
}

/// Lower case hex without separators, the way `-T fields` shows a byte string.
pub(crate) fn hex(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Bytes after the last record are shown as extraneous data; a message cut short by the capture
/// shows its exception instead.
pub(crate) fn extraneous(d: &[u8], pos: usize, f: &mut Fields) {
    if let Some(rest) = d.get(pos..).filter(|r| !r.is_empty() && d.len() >= f.12) {
        f.set("dns.extraneous.data", hex(rest));
        f.set("dns.extraneous.length", rest.len());
        f.set("dns.extraneous", 1);
    }
}

/// A length byte and that many characters, shown as two fields; returns the offset after them.
fn lstring(
    d: &[u8],
    pos: usize,
    (len_field, field): (&'static str, &'static str),
    f: &mut Fields,
) -> Option<usize> {
    let len = usize::from(byte(d, pos)?);
    f.set(len_field, len);
    let raw = slice(d, pos + 1, len)?;
    f.set(field, text(raw));
    Some(pos + 1 + len)
}

/// One domain name at `pos`, shown as `field`; returns the offset after it.
fn domain(d: &[u8], pos: usize, field: &'static str, f: &mut Fields) -> Option<usize> {
    let (text, after, _, _) = name_labels(d, pos)?;
    f.set(field, text);
    Some(after)
}

/// `strncmp(tag, expected, tag.len()) == 0`: the tag is a prefix of the expected word, and may
/// end in a NUL.
fn tag_is(tag: &[u8], expected: &str) -> bool {
    for (i, &c) in tag.iter().enumerate() {
        let want = expected.as_bytes().get(i).copied().unwrap_or(0);
        if c != want {
            return false;
        }
        if c == 0 {
            return true;
        }
    }
    true
}

/// The data of a record of type `rtype`, when this module reads it: `Some(false)` when the
/// dissection ends inside it.
pub(crate) fn rdata(
    d: &[u8],
    rtype: u16,
    (at, rdlen): (usize, usize),
    f: &mut Fields,
) -> Option<bool> {
    Some(match rtype {
        35 => naptr(d, at, f).is_some(),
        13 => hinfo(d, at, f).is_some(),
        11 => wks(d, (at, rdlen), f),
        14 => domain(d, at, "dns.minfo.r", f)
            .and_then(|p| domain(d, p, "dns.minfo.e", f))
            .is_some(),
        10 => null(d, (at, rdlen), f),
        257 => caa(d, (at, rdlen), f),
        _ => return None,
    })
}

fn naptr(d: &[u8], at: usize, f: &mut Fields) -> Option<()> {
    f.set("dns.naptr.order", be16(d, at)?);
    f.set("dns.naptr.preference", be16(d, at + 2)?);
    let pos = lstring(d, at + 4, ("dns.naptr.flags_length", "dns.naptr.flags"), f)?;
    let pos = lstring(d, pos, ("dns.naptr.service_length", "dns.naptr.service"), f)?;
    let pos = lstring(d, pos, ("dns.naptr.regex_length", "dns.naptr.regex"), f)?;
    let (name, _, _, raw) = name_labels(d, pos)?;
    f.set("dns.naptr.replacement_length", raw);
    f.set("dns.naptr.replacement", name);
    Some(())
}

/// `HINFO`: two strings, shown only when both are in the message.
fn hinfo(d: &[u8], at: usize, f: &mut Fields) -> Option<()> {
    let cpu = usize::from(byte(d, at)?);
    let cpu_text = slice(d, at + 1, cpu)?;
    let os = usize::from(byte(d, at + 1 + cpu)?);
    let os_text = slice(d, at + 2 + cpu, os)?;
    f.set("dns.hinfo.cpu_length", cpu);
    f.set("dns.hinfo.cpu", text(cpu_text));
    f.set("dns.hinfo.os_length", os);
    f.set("dns.hinfo.os", text(os_text));
    Some(())
}

/// `WKS`: an address, a protocol and a bit map of ports whose non-zero bytes are listed. A data
/// length under five takes the bytes that follow in the message and then ends the dissection.
fn wks(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some(addr) = slice(d, at, 4).and_then(|a| <[u8; 4]>::try_from(a).ok()) else {
        return false;
    };
    f.set("dns.wks.address", std::net::Ipv4Addr::from(addr));
    let Some(protocol) = byte(d, at + 4) else {
        return false;
    };
    f.set("dns.wks.protocol", protocol);
    let end = if rdlen < 5 { d.len() } else { at + rdlen };
    for &b in d.get(at + 5..end.min(d.len())).unwrap_or(&[]) {
        if b != 0 {
            f.set("dns.wks.bits", format!("0x{b:02x}"));
        }
    }
    if rdlen < 5 {
        f.exception(false);
        return false;
    }
    end <= d.len()
}

fn null(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some(data) = slice(d, at, rdlen) else {
        return false;
    };
    f.set("dns.null", hex(data));
    true
}

/// `CAA`: flags, a tag and a value that runs to the end of the data. A data length too short for
/// the tag is malformed before the tag is shown.
fn caa(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some(flags) = byte(d, at) else {
        return false;
    };
    f.set("dns.caa.flags", format!("0x{flags:02x}"));
    let Some(tag_len) = byte(d, at + 1).map(usize::from) else {
        return false;
    };
    let Some(value_len) = rdlen.checked_sub(2 + tag_len) else {
        f.exception(false);
        return false;
    };
    let (Some(tag), Some(value)) = (
        slice(d, at + 2, tag_len),
        slice(d, at + 2 + tag_len, value_len),
    ) else {
        return false;
    };
    f.set("dns.caa.tag_length", tag_len);
    let field = if tag_is(tag, "issue") {
        "dns.caa.issue"
    } else if tag_is(tag, "issuewild") {
        "dns.caa.issuewild"
    } else if tag_is(tag, "iodef") {
        "dns.caa.iodef"
    } else {
        "dns.caa.unknown"
    };
    f.set(field, caa_text(value));
    f.set("dns.caa.tag", text(tag));
    f.set("dns.caa.value", caa_text(value));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caa_tag_is_a_prefix_of_the_word() {
        assert!(tag_is(b"", "issue"));
        assert!(tag_is(b"iss", "issue"));
        assert!(tag_is(b"issue\0", "issue"));
        assert!(!tag_is(b"issuew", "issue"));
        assert!(tag_is(b"issuew", "issuewild"));
        assert!(!tag_is(b"ISSUE", "issue"));
    }

    #[test]
    fn strings_follow_the_two_encodings() {
        assert_eq!(text(b"a\0b"), "a");
        assert_eq!(text(b"\xc3\xa9"), "\u{fffd}\u{fffd}");
        assert_eq!(caa_text(b"a\0b"), "a\\000b");
        // Four bytes of value keep 'a' and one character of the three that follow.
        assert_eq!(caa_text(b"a\xc3\xa9b"), "a\u{fffd}");
    }
}
