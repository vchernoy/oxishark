//! What the body of an HTTP message adds to its line, as far as its first bytes show.
//!
//! The type in the headers names the dissector of the body, but that one, or another that knows the
//! bytes, may write a text of its own. So the start of the body is looked at, also of a packed one
//! and of one that came in several segments.

use crate::Fields;

/// This much of a body that comes in several segments is kept to be looked at.
const START: usize = 1024;
/// This much of a packed body is unpacked.
#[cfg(feature = "compression")]
const UNPACKED: u64 = 1 << 16;

/// How a body is packed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Packed {
    #[default]
    No,
    Gzip,
    Other,
}

/// What the headers of a message say of its body.
#[derive(Debug, Clone, Default)]
pub(crate) struct Kind {
    /// The type in lower case, if there is such a header.
    pub(crate) name: Option<String>,
    pub(crate) chunked: bool,
    pub(crate) packed: Packed,
}

/// The body of a message whose end has not come yet.
#[derive(Debug, Clone, Default)]
pub(crate) struct Start {
    kind: Kind,
    /// Its offset in the message.
    at: usize,
    /// The first bytes (the chunks as they are).
    bytes: Vec<u8>,
    /// Bytes came that do not go on where the last ones ended.
    gap: bool,
}

impl Start {
    pub(crate) fn new(kind: Kind, at: usize, bytes: &[u8]) -> Self {
        let bytes = bytes.get(..START.min(bytes.len())).unwrap_or_default();
        Self {
            kind,
            at,
            bytes: bytes.to_vec(),
            gap: false,
        }
    }

    /// Takes a segment that starts at this offset of the message.
    pub(crate) fn add(&mut self, off: usize, data: &[u8]) {
        let have = self.at + self.bytes.len();
        if self.bytes.len() >= START || off + data.len() <= have {
            return;
        }
        let Some(new) = have.checked_sub(off).and_then(|from| data.get(from..)) else {
            self.gap = true;
            return;
        };
        let room = START - self.bytes.len();
        self.bytes
            .extend_from_slice(new.get(..room.min(new.len())).unwrap_or_default());
    }

    /// The message ends at this offset.
    pub(crate) fn notes(&self, end: usize) -> Vec<(&'static str, String)> {
        let len = end.saturating_sub(self.at);
        let bytes = self.bytes.get(..len).unwrap_or(&self.bytes);
        let mut notes = self.kind.notes(bytes, len <= self.bytes.len());
        if self.gap {
            notes.push(("(http.odd)", String::new()));
        }
        notes
    }
}

impl Kind {
    /// The notes for a body that starts with `raw`, or is that (`whole`).
    pub(crate) fn notes(&self, raw: &[u8], whole: bool) -> Vec<(&'static str, String)> {
        let odd = ("(http.odd)", String::new());
        let empty = if self.chunked {
            crate::http::first_chunk_is_empty(raw)
        } else {
            Some(raw.is_empty())
        };
        match empty {
            Some(true) if self.chunked => return vec![("(http.last)", String::new())],
            Some(true) => return Vec::new(),
            Some(false) => {}
            None => return vec![odd],
        }
        let joined = self.chunked.then(|| crate::http::dechunk(raw));
        let data = joined.as_deref().unwrap_or(raw);
        let plain = match self.packed {
            Packed::No => Some((data.to_vec(), whole)),
            Packed::Gzip => unpack(data, whole),
            Packed::Other => None,
        };
        let known = plain.is_some_and(|(data, whole)| self.is_plain(&data, whole));
        let mut notes = Vec::new();
        if let Some(name) = &self.name {
            notes.push(("(http.type)", name.clone()));
        }
        if !known {
            notes.push(odd);
        }
        notes
    }

    /// Whether nothing in the unpacked bytes changes what the type says.
    fn is_plain(&self, data: &[u8], whole: bool) -> bool {
        let name = self.name.as_deref().unwrap_or("-");
        if name.is_empty() || data.is_empty() || !whole && data.len() < 16 {
            return false;
        }
        if name.ends_with("xml") {
            return data.len() > 1 && data.starts_with(b"<");
        }
        let text = data.trim_ascii_start();
        let picture = [
            &b"\xff\xd8\xff"[..],
            b"\x89PNG",
            b"GIF8",
            b"\x7fELF",
            b"RIFF",
        ];
        !text.starts_with(b"<?xml")
            && !picture.iter().any(|magic| data.starts_with(magic))
            && data.get(4..8) != Some(b"ftyp")
    }
}

/// The start of a gzip body, and whether that is all of it. Nothing if it is empty or broken.
#[cfg(feature = "compression")]
fn unpack(data: &[u8], whole: bool) -> Option<(Vec<u8>, bool)> {
    use std::io::Read as _;
    let mut out = Vec::new();
    let mut reader = flate2::read::GzDecoder::new(data).take(UNPACKED);
    let done = reader.read_to_end(&mut out).is_ok();
    let all = done && reader.limit() > 0;
    (!out.is_empty() && (done || !whole)).then_some((out, all))
}

#[cfg(not(feature = "compression"))]
fn unpack(_: &[u8], _: bool) -> Option<(Vec<u8>, bool)> {
    None
}

/// Adds the notes to the fields of a message.
pub(crate) fn add(notes: Vec<(&'static str, String)>, fields: &mut Fields) {
    for (name, value) in notes {
        fields.note_line(name, || value);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn kind(name: &str, chunked: bool) -> Kind {
        Kind {
            name: Some(name.to_owned()),
            chunked,
            packed: Packed::No,
        }
    }

    fn names(notes: &[(&'static str, String)]) -> Vec<&'static str> {
        notes.iter().map(|(name, _)| *name).collect()
    }

    #[test]
    fn the_first_bytes_can_contradict_the_type() {
        let html = kind("text/html", false);
        for (body, want) in [
            (&b""[..], &[][..]),
            (b"<html></html>", &["(http.type)"]),
            (
                b"\n <?xml version='1.0'?><html/>",
                &["(http.type)", "(http.odd)"],
            ),
            (b"\xff\xd8\xff\xe0 JFIF", &["(http.type)", "(http.odd)"]),
            (b"\0\0\0\x18ftypmp42", &["(http.type)", "(http.odd)"]),
        ] {
            assert_eq!(names(&html.notes(body, true)), want, "{body:?}");
        }
        assert_eq!(
            names(&kind("", false).notes(b"x", true)),
            ["(http.type)", "(http.odd)"]
        );
        assert_eq!(
            names(&kind("a/xml", false).notes(b"<", true)),
            ["(http.type)", "(http.odd)"]
        );
        assert_eq!(
            names(&kind("a/b", true).notes(b"0\r\n\r\n", true)),
            ["(http.last)"]
        );
    }

    #[test]
    fn a_body_in_several_segments_is_joined_or_not_certain() {
        let mut start = Start::new(kind("text/html", false), 100, b"<!");
        start.add(101, b"!DOCTYPE "); // one byte came before
        start.add(110, b"html>");
        assert_eq!(start.bytes, b"<!DOCTYPE html>");
        assert_eq!(names(&start.notes(115)), ["(http.type)"]);
        start.add(200, b"more");
        assert!(names(&start.notes(204)).contains(&"(http.odd)"));
        // The start is kept, not all of it.
        let mut start = Start::new(kind("text/html", false), 0, &[b'a'; 5000]);
        start.add(5000, &[b'a'; 5000]);
        assert_eq!(start.bytes.len(), START);
        assert_eq!(names(&start.notes(10_000)), ["(http.type)"]);
    }
}
