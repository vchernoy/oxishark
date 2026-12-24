//! File names of exported objects, as `tshark --export-objects` makes them (observed on tshark
//! 4.2.2, see "Export objects" in `docs/tshark-behaviour.md`).
//!
//! A name is built from the request URI (or, without one, from the frame number and the content
//! type), then made safe: every byte below 0x20 and each of `/ \ : * ? " < > |` becomes `%xx`
//! (two lowercase hex digits), every byte above 0x7f becomes U+FFFD, and the result is cut to 255
//! bytes keeping the extension. A name that is taken gets `(1)`, `(2)`, ... before its last dot, up
//! to `(999)`: every later object of that name takes the place of that one.
//!
//! Names are bytes, not strings: the cut at 255 bytes can split a U+FFFD in two, as tshark's does.
//! No name ever holds `/`, `\` or NUL, so it always stays inside the output directory; `.` and
//! `..` are always taken, so they are numbered like any other name that exists.

use std::collections::HashMap;

/// The longest name, in bytes (a usual file system limit).
pub const MAX_NAME: usize = 255;

/// The highest number a name gets.
const LAST: u32 = 999;

/// Bytes that are written as `%xx` besides the control characters.
const ESCAPED: &[u8] = b"/\\:*?\"<>|";

/// The bytes of U+FFFD in UTF-8.
const REPLACEMENT: &[u8] = "\u{fffd}".as_bytes();

fn escape(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for &c in raw {
        if c < 0x20 || ESCAPED.contains(&c) {
            out.extend_from_slice(format!("%{c:02x}").as_bytes());
        } else if c >= 0x80 {
            out.extend_from_slice(REPLACEMENT);
        } else {
            out.push(c);
        }
    }
    out
}

/// The last component of a URI, like a path's base name: trailing slashes are dropped, a URI of
/// slashes only gives `/` and an empty one `.`. The query string is not treated apart, so
/// `/a?b=/c` gives `c`.
fn basename(uri: &[u8]) -> &[u8] {
    if uri.is_empty() {
        return b".";
    }
    let end = uri.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1);
    if end == 0 {
        return b"/";
    }
    let trimmed = uri.get(..end).unwrap_or(uri);
    let start = trimmed
        .iter()
        .rposition(|&c| c == b'/')
        .map_or(0, |i| i + 1);
    trimmed.get(start..).unwrap_or(trimmed)
}

/// The name of an object whose request URI is known: its last component, made safe.
#[must_use]
pub fn from_uri(uri: &[u8]) -> Vec<u8> {
    compose(&escape(basename(uri)), None)
}

/// The name of an object with no request: `object<frame>`, and `.<type>` when the message has a
/// `Content-Type` (lowercased, without parameters, made safe: `text/html` gives `text%2fhtml`).
#[must_use]
pub fn from_frame(frame: u64, content_type: Option<&[u8]>) -> Vec<u8> {
    let mut raw = format!("object{frame}").into_bytes();
    if let Some(kind) = content_type.map(media_type).filter(|t| !t.is_empty()) {
        raw.push(b'.');
        raw.extend_from_slice(&kind);
    }
    compose(&escape(&raw), None)
}

/// The media type of a `Content-Type` value: before the first `;`, trimmed, lowercased.
fn media_type(value: &[u8]) -> Vec<u8> {
    let head = value.split(|&c| c == b';').next().unwrap_or_default();
    head.trim_ascii().to_ascii_lowercase()
}

/// `name` with the counter `(n)` before its last dot, cut to [`MAX_NAME`] bytes: the part before
/// the dot is shortened, so the counter and the extension stay. An extension too long for that
/// counts as part of the name (observed: the whole name is cut, the counter goes at the end).
fn compose(name: &[u8], n: Option<u32>) -> Vec<u8> {
    let counter = n.map(|n| format!("({n})")).unwrap_or_default();
    let dot = name.iter().rposition(|&c| c == b'.');
    let (base, ext) = match dot {
        Some(i) if name.len() - i + counter.len() < MAX_NAME => (
            name.get(..i).unwrap_or(name),
            name.get(i..).unwrap_or_default(),
        ),
        _ => (name, &[][..]),
    };
    let room = MAX_NAME.saturating_sub(counter.len() + ext.len());
    let mut out = Vec::with_capacity(MAX_NAME);
    out.extend_from_slice(base.get(..room.min(base.len())).unwrap_or(base));
    out.extend_from_slice(counter.as_bytes());
    out.extend_from_slice(ext);
    out
}

/// Whether a name can be used as a file name inside the output directory as it is: not empty,
/// no separator, no NUL, not `.` or `..`. Every name this module makes passes, except `.` and
/// `..`, which [`Names::unique`] never hands out.
#[must_use]
pub fn is_safe(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.iter().any(|&c| c == b'/' || c == b'\\' || c == 0)
        && name.len() <= MAX_NAME
}

/// The names handed out so far, to number the ones that repeat.
#[derive(Debug, Default, Clone)]
pub struct Names {
    taken: HashMap<Vec<u8>, Taken>,
}

/// What is known of a name that is not free.
#[derive(Debug, Default, Clone, Copy)]
struct Taken {
    /// The first number that may still be free for another object of this name.
    next: u32,
    /// It was handed out (and not only found to exist).
    ours: bool,
}

/// The name of an object (see [`Names::unique`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unique {
    /// The name.
    pub name: Vec<u8>,
    /// It was handed out before: the object takes the place of the one that had it.
    pub again: bool,
}

impl Names {
    /// An empty set of names.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The name to use for an object proposed as `name` (from [`from_uri`] or [`from_frame`]):
    /// `name` itself if it is free, else the first free one of `name(1)`, `name(2)`, ... (the
    /// counter before the last dot). A name is taken when it was handed out before, when it is
    /// `.` or `..`, or when `exists` says so (a file already in the output directory). When none is
    /// free up to `name(999)`, that one is used (again), as tshark does (observed on 4.2.2, 4.4.7
    /// and 4.6.4), even when `exists` says it is there.
    pub fn unique(&mut self, name: &[u8], mut exists: impl FnMut(&[u8]) -> bool) -> Unique {
        let first = self.taken.get(name).map_or(0, |t| t.next);
        for n in first..=LAST {
            let candidate = if n == 0 {
                name.to_vec()
            } else {
                compose(name, Some(n))
            };
            let known = self.taken.get(&candidate).is_some_and(|t| t.ours);
            let free = is_safe(&candidate) && !known && !exists(&candidate);
            if free || n == LAST {
                if free {
                    self.taken.entry(candidate.clone()).or_default().ours = true;
                }
                // (the numbers up to this one are taken for good)
                self.taken.entry(name.to_vec()).or_default().next = (n + 1).min(LAST);
                return Unique {
                    name: candidate,
                    again: known,
                };
            }
        }
        // (the loop ends at the last number)
        Unique {
            name: compose(name, Some(LAST)),
            again: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }

    #[test]
    fn uri_names() {
        // Observed with tshark 4.2.2 --export-objects http (docs/tshark-behaviour.md).
        for (uri, name) in [
            (&b"/"[..], "%2f"),
            (b"/a/b/", "b"),
            (b"/a/b/c.txt", "c.txt"),
            (b"/a/b/c.txt?x=1&y=/z", "z"),
            (b"/a/b/c.txt#frag", "c.txt#frag"),
            (b"/q?name=1", "q%3fname=1"),
            (b"/?x", "%3fx"),
            (b"/dir/.hidden", ".hidden"),
            (b"/a%20b.txt", "a%20b.txt"),
            (b"/x\\y.txt", "x%5cy.txt"),
            (b"/x:y.txt", "x%3ay.txt"),
            (b"/x*y?z.txt", "x%2ay%3fz.txt"),
            (b"/x\"y.txt", "x%22y.txt"),
            (b"/x<y>z.txt", "x%3cy%3ez.txt"),
            (b"/x|y.txt", "x%7cy.txt"),
            (b"/../../etc/passwd", "passwd"),
            (b"http://other.example/abs/path.js", "path.js"),
            (b"http://other.example", "other.example"),
            (b"*", "%2a"),
            (b"/tab\tx.txt", "tab%09x.txt"),
            (b"/c\x01d.txt", "c%01d.txt"),
            (b"/c\x7fd.txt", "c\x7fd.txt"),
            (b"/c\x80d.txt", "c\u{fffd}d.txt"),
            (b"/na\xc3\xafve.txt", "na\u{fffd}\u{fffd}ve.txt"),
            (b"/a;b=c", "a;b=c"),
            (b"", "."),
        ] {
            assert_eq!(s(&from_uri(uri)), name, "{}", s(uri));
        }
    }

    #[test]
    fn frame_names() {
        assert_eq!(
            s(&from_frame(8, Some(b"text/plain"))),
            "object8.text%2fplain"
        );
        assert_eq!(s(&from_frame(41, None)), "object41");
        assert_eq!(
            s(&from_frame(14, Some(b"Text/HTML ; charset=x"))),
            "object14.text%2fhtml"
        );
        assert_eq!(
            s(&from_frame(22, Some(b" image/svg+xml"))),
            "object22.image%2fsvg+xml"
        );
        assert_eq!(
            s(&from_frame(30, Some(b"a\\b:c*d"))),
            "object30.a%5cb%3ac%2ad"
        );
        assert_eq!(s(&from_frame(3, Some(b""))), "object3");
    }

    #[test]
    fn long_names_keep_the_extension() {
        let long = [b"/".as_slice(), &b"0123456789".repeat(30), b".txt"].concat();
        let name = from_uri(&long);
        assert_eq!(name.len(), MAX_NAME);
        assert!(name.ends_with(b"0.txt"));
        // Escapes are cut like any other bytes.
        let stars = [b"/".as_slice(), &b"*".repeat(100), b".txt"].concat();
        let name = from_uri(&stars);
        assert_eq!(name.len(), MAX_NAME);
        assert!(name.ends_with(b"%2a%2.txt"));
        // A replacement character can be split.
        let wide = [b"/".as_slice(), &"\u{e9}".repeat(200).into_bytes(), b".txt"].concat();
        let name = from_uri(&wide);
        assert_eq!(name.len(), MAX_NAME);
        assert!(name.ends_with(b"\xef\xbf.txt"));
        // An extension of 255 bytes or more is part of the name.
        let ext = [b"/x.".as_slice(), &b"e".repeat(300)].concat();
        let name = from_uri(&ext);
        assert_eq!(name.len(), MAX_NAME);
        assert!(name.starts_with(b"x.eee"));
        let mut names = Names::new();
        assert_eq!(names.unique(&name, |_| false).name, name);
        let second = names.unique(&name, |_| false).name;
        assert_eq!(second.len(), MAX_NAME);
        assert!(second.ends_with(b"eee(1)"));
    }

    #[test]
    fn repeated_names_are_numbered() {
        let mut names = Names::new();
        let mut next = |n: &[u8]| s(&names.unique(n, |_| false).name);
        assert_eq!(next(b"big.html"), "big.html");
        assert_eq!(next(b"big.html"), "big(1).html");
        assert_eq!(next(b"big.html"), "big(2).html");
        assert_eq!(next(b"a.tar.gz"), "a.tar.gz");
        assert_eq!(next(b"a.tar.gz"), "a.tar(1).gz");
        assert_eq!(next(b".hidden"), ".hidden");
        assert_eq!(next(b".hidden"), "(1).hidden");
        assert_eq!(next(b"x(1)"), "x(1)");
        assert_eq!(next(b"x"), "x");
        assert_eq!(next(b"x"), "x(2)");
        // `.` and `..` always exist.
        assert_eq!(next(b".."), ".(1).");
        assert_eq!(next(b"."), "(1).");
        assert_eq!(next(b".."), ".(2).");
        let long = [b"q".repeat(251), b".txt".to_vec()].concat();
        assert_eq!(next(&long).len(), MAX_NAME);
        let again = next(&long);
        assert_eq!(again.len(), MAX_NAME);
        assert!(again.ends_with("q(1).txt"));
    }

    /// Observed on 4.2.2, 4.4.7 and 4.6.4: 1000 files, then the last one is written over.
    #[test]
    fn numbers_end_at_999() {
        let mut names = Names::new();
        let mut asked = 0;
        for n in 0..200_000 {
            let got = names.unique(b"a.txt", |_| {
                asked += 1;
                false
            });
            let want = match n {
                0 => "a.txt".to_string(),
                _ => format!("a({}).txt", n.min(999)),
            };
            assert_eq!((s(&got.name), got.again), (want, n > 999), "{n}");
        }
        assert_eq!(asked, 1000, "each name is looked for once");
        // The last name exists, but was not handed out.
        let mut names = Names::new();
        for _ in 0..2 {
            let got = names.unique(b"b", |_| true);
            assert_eq!((s(&got.name), got.again), ("b(999)".into(), false));
        }
        assert_eq!(
            names.unique(b"b(999)", |n| n == b"b(999)").name,
            b"b(999)(1)"
        );
    }

    #[test]
    fn files_already_there_are_skipped() {
        let mut names = Names::new();
        let there = [b"c".to_vec(), b"c(1)".to_vec()];
        assert_eq!(
            names.unique(b"c", |n| there.iter().any(|t| t == n)).name,
            b"c(2)"
        );
    }

    #[test]
    fn names_stay_inside_the_directory() {
        for uri in [
            &b"/../../etc/passwd"[..],
            b"/..",
            b"/.",
            b"..\\..\\x",
            b"/a/..%2f..%2fb",
            b"C:\\Windows\\x",
            b"/a\0b",
            b"//",
            b"/x/../",
        ] {
            let mut names = Names::new();
            let name = names.unique(&from_uri(uri), |_| false).name;
            assert!(is_safe(&name), "{}", s(&name));
            assert!(!name.contains(&b'/'));
        }
    }
}
