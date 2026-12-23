//! The MIME type of a body from its first bytes, for the `*_mime_types` columns.
//!
//! Zeek finds a file's type with its own signature set (`base/frameworks/files/magic/*.sig`, the
//! highest strength wins). The documentation does not list the signatures, so these checks were
//! written after reading the rules for the types below in Zeek 9.0.2's signature files (see
//! `docs/oxiwatch.md`); Zeek has hundreds more (fonts, archives, office files, ...), which are not
//! recognised here.

/// How many bytes of a body are kept for [`mime`].
pub(in crate::analyzers) const HEAD: usize = 4096;

/// The MIME type of a body that starts with `b` (and is `complete` when `b` is the whole body),
/// or `None` when no known type matches.
pub(in crate::analyzers) fn mime(b: &[u8], complete: bool) -> Option<&'static str> {
    // (strength, type): the strongest match wins, as in Zeek.
    let mut best: Option<(i32, &'static str)> = None;
    let mut offer = |strength: i32, kind: &'static str| {
        if best.is_none_or(|(s, _)| strength > s) {
            best = Some((strength, kind));
        }
    };
    let starts = |p: &[u8]| b.starts_with(p);
    if starts(b"\x89PNG") {
        offer(110, "image/png");
    }
    if starts(b"\x1f\x8b") {
        offer(100, "application/x-gzip");
    }
    if starts(b"%PDF-") {
        offer(80, "application/pdf");
    }
    if starts(b"GIF8") {
        offer(70, "image/gif");
    }
    if starts(b"RIFF") && b.get(8..12) == Some(b"WEBP") {
        offer(70, "image/webp");
    }
    if starts(b"\xff\xd8") {
        offer(52, "image/jpeg");
    }
    if starts(b"MZ") {
        offer(51, "application/x-dosexec");
    }
    if starts(b"PK\x03\x04") && b.len() >= 6 {
        offer(10, "application/zip");
    }
    if let Some(strength) = html(b) {
        offer(strength, "text/html");
    }
    if ini(b) {
        offer(20, "text/ini");
    }
    if xml(b) {
        offer(10, "application/xml");
    }
    if json_object(b) || json_array(b) {
        offer(1, "text/json");
    }
    if complete && json_empty(b) {
        offer(0, "text/json");
    }
    if plain(b) {
        offer(-20, "text/plain");
    }
    best.map(|(_, kind)| kind)
}

/// Line breaks, spaces and tabs.
fn is_ws(c: u8) -> bool {
    matches!(c, b'\r' | b'\n' | b' ' | b'\t')
}

fn skip_ws(b: &[u8]) -> &[u8] {
    let n = b.iter().take_while(|c| is_ws(**c)).count();
    b.get(n..).unwrap_or_default()
}

/// A byte-order mark of UTF-8 or UTF-16.
fn skip_bom(b: &[u8]) -> &[u8] {
    for bom in [&b"\xef\xbb\xbf"[..], b"\xff\xfe", b"\xfe\xff"] {
        if let Some(rest) = b.strip_prefix(bom) {
            return rest;
        }
    }
    b
}

/// Whitespace and `<!-- ... -->` comments, any number of times.
fn skip_ws_comments(mut b: &[u8]) -> &[u8] {
    loop {
        b = skip_ws(b);
        let Some(rest) = b.strip_prefix(b"<!--") else {
            return b;
        };
        let Some(end) = find(rest, b"-->") else {
            return b;
        };
        b = rest.get(end + 3..).unwrap_or_default();
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn starts_ci(b: &[u8], word: &[u8]) -> bool {
    b.get(..word.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(word))
}

/// After a word, one or more spaces and then `next` (case-insensitive).
fn spaced(b: &[u8], word: &[u8], next: &[u8]) -> bool {
    if !starts_ci(b, word) {
        return false;
    }
    let rest = b.get(word.len()..).unwrap_or_default();
    let n = rest.iter().take_while(|c| **c == b' ').count();
    n > 0 && starts_ci(rest.get(n..).unwrap_or_default(), next)
}

/// An HTML document: its strength when the first tag (after comments and an XML declaration)
/// is a doctype, `<html`, `<meta http-equiv` (100) or `<head`, `<title`, `<body` (20).
fn html(b: &[u8]) -> Option<i32> {
    let mut b = skip_ws_comments(skip_bom(b));
    if b.starts_with(b"<?xml ") {
        if let Some(end) = find(b, b"?>") {
            b = skip_ws_comments(b.get(end + 2..).unwrap_or_default());
        }
    }
    let tag = b.strip_prefix(b"<")?;
    if spaced(tag, b"!doctype", b"html")
        || starts_ci(tag, b"html")
        || spaced(tag, b"meta", b"http-equiv")
    {
        Some(100)
    } else if [&b"head"[..], b"title", b"body"]
        .iter()
        .any(|w| starts_ci(tag, w))
    {
        Some(20)
    } else {
        None
    }
}

/// An INI section line: `[name]`, then spaces and a line break.
fn ini(b: &[u8]) -> bool {
    let b = skip_bom(b);
    let n = b
        .iter()
        .take_while(|c| matches!(c, 0 | b'\r' | b'\n' | b' ' | b'\t'))
        .count();
    let Some(rest) = b.get(n..).and_then(|r| r.strip_prefix(b"[")) else {
        return false;
    };
    // The line must end with a line break; before it, `]` after at least one character, then
    // only blanks.
    let Some(end) = rest.iter().position(|c| matches!(c, b'\r' | b'\n')) else {
        return false;
    };
    let line = rest.get(..end).unwrap_or_default();
    let blanks = line
        .iter()
        .rev()
        .take_while(|c| matches!(c, b' ' | b'\t' | 0))
        .count();
    let line = line.get(..line.len() - blanks).unwrap_or_default();
    line.len() >= 2 && line.ends_with(b"]")
}

/// An XML declaration (also in UTF-16, with a zero byte beside each character).
fn xml(b: &[u8]) -> bool {
    let mut b = skip_ws_comments(skip_bom(b));
    for c in b"<?xml " {
        if let Some(rest) = b.strip_prefix(b"\0") {
            b = rest;
        }
        match b.strip_prefix(&[*c][..]) {
            Some(rest) => b = rest,
            None => return false,
        }
    }
    true
}

/// A JSON object: `{`, a key (quoted, or a plain identifier), `:` and the start of a value.
fn json_object(b: &[u8]) -> bool {
    let Some(b) = skip_ws(skip_bom(b)).strip_prefix(b"{") else {
        return false;
    };
    let b = skip_ws(b);
    let rest = if let Some(q) = b.strip_prefix(b"\"") {
        match q.iter().position(|c| *c == b'"') {
            Some(n) if n > 0 => q.get(n + 1..).unwrap_or_default(),
            _ => return false,
        }
    } else if b.first().is_some_and(u8::is_ascii_alphabetic) {
        let n = b
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || **c == b'\\' || **c == b'_')
            .count();
        b.get(n..).unwrap_or_default()
    } else {
        return false;
    };
    let Some(v) = skip_ws(rest).strip_prefix(b":") else {
        return false;
    };
    let v = skip_ws(v);
    v.first()
        .is_some_and(|c| matches!(c, b'"' | b'[' | b'{') || c.is_ascii_digit())
        || v.starts_with(b"true")
        || v.starts_with(b"false")
}

/// A JSON array: `[` then a nested array or object, or a first scalar followed by a comma.
fn json_array(b: &[u8]) -> bool {
    let Some(b) = skip_ws(skip_bom(b)).strip_prefix(b"[") else {
        return false;
    };
    let b = skip_ws(b);
    if b.starts_with(b"{") || b.starts_with(b"[") {
        return true;
    }
    let rest = if let Some(q) = b.strip_prefix(b"\"") {
        match q.iter().position(|c| *c == b'"') {
            Some(n) if n > 0 => q.get(n + 1..).unwrap_or_default(),
            _ => return false,
        }
    } else if let Some(r) = b.strip_prefix(b"true") {
        r
    } else if let Some(r) = b.strip_prefix(b"false") {
        r
    } else {
        let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
        let n = digits(b);
        if n == 0 {
            return false;
        }
        let r = b.get(n..).unwrap_or_default();
        match r.strip_prefix(b".") {
            Some(f) if digits(f) > 0 => f.get(digits(f)..).unwrap_or_default(),
            _ => r,
        }
    };
    skip_ws(rest).starts_with(b",")
}

/// A whole body that is only `[]` or `{}`.
fn json_empty(b: &[u8]) -> bool {
    let b = skip_ws(skip_bom(b));
    (b.starts_with(b"[]") || b.starts_with(b"{}"))
        && skip_ws(b.get(2..).unwrap_or_default()).is_empty()
}

/// Ten printable ASCII characters or white space at the start (after a byte-order mark).
fn plain(b: &[u8]) -> bool {
    let mut b = b;
    for bom in [
        &b"\xef\xbb\xbf"[..],
        b"\0\0\xfe\xff",
        b"\xfe\xff",
        b"\xff\xfe\0\0",
        b"\xff\xfe",
    ] {
        if let Some(rest) = b.strip_prefix(bom) {
            b = rest;
            break;
        }
    }
    b.len() >= 10
        && b.iter()
            .take(10)
            .all(|c| (0x20..=0x7e).contains(c) || matches!(c, b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
}

#[cfg(test)]
mod tests {
    use super::mime;

    #[test]
    fn types() {
        assert_eq!(mime(b"<!DOCTYPE HTML>\n<html>", false), Some("text/html"));
        assert_eq!(
            mime(b"<html><body>hello</body></html>", true),
            Some("text/html")
        );
        assert_eq!(
            mime(b"<?xml version=\"1.0\"?><a/>", true),
            Some("application/xml")
        );
        assert_eq!(mime(b"{\"received\": 23}", true), Some("text/json"));
        assert_eq!(mime(b"[1, 2]", true), Some("text/json"));
        assert_eq!(mime(b"[]", true), Some("text/json"));
        assert_eq!(mime(b"not found\n", true), Some("text/plain"));
        assert_eq!(mime(b"not found", true), None);
        assert_eq!(mime(b"\x89PNG\r\n\x1a\n", true), Some("image/png"));
        assert_eq!(mime(b"\x00\x01\x02", true), None);
    }
}
