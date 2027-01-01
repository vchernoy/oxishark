//! What a message body is, as far as the HTTP dissector has to know: which dissector tshark gives
//! it by its `Content-Type` (`Media`, with the list of the types whose dissector takes any body in
//! `media_types.txt`), and which pictures end the packet as malformed when they are cut or broken
//! (`body_throws`, `gif_throws`, `png_throws`).
//!
//! All of it is pure over the bytes of the header value or the body and the compat level.

use crate::dissect::Compat;

/// Which dissector gets a body, by its `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Media {
    /// None, or one that leaves it when it is no picture of its kind: the first bytes decide
    /// (HTTP/2, PNG).
    Open,
    Xml,
    /// One that takes any body.
    Taken,
}

/// The types whose dissector takes any body, in order, one per line: found by sending the HTTP/2
/// preface as a body of each type tshark lists (`-G decodes`), on 4.2.2, 4.4.7 and 4.6.4.
pub(super) const TAKEN: &[u8] = include_bytes!("../media_types.txt");

/// The type in a `Content-Type` header, without what follows it.
pub(super) fn media_name(value: &[u8]) -> &[u8] {
    let value = value.trim_ascii();
    let end = value.iter().position(|b| matches!(b, b';' | b' ' | b'\t'));
    value.get(..end.unwrap_or(value.len())).unwrap_or(value)
}

impl Media {
    /// (observed: the type ends at a semicolon or a space, not at a comma)
    pub(super) fn of(value: &[u8], compat: Compat) -> Self {
        let name = media_name(value);
        let is = |names: &[&str]| {
            names
                .iter()
                .any(|n| name.eq_ignore_ascii_case(n.as_bytes()))
        };
        if is(&["text/xml", "application/xml", "image/svg+xml"]) {
            return Self::Xml;
        }
        if listed(name) {
            return Self::Taken;
        }
        let all_of_them = name
            .get(..10)
            .is_some_and(|f| f.eq_ignore_ascii_case(b"multipart/"));
        let by_release = if is(&["application/senml+cbor", "application/sensml+cbor"]) {
            !compat.is_46()
        } else if is(&["application/x-protobuf"]) {
            !compat.is_40_or_42()
        } else {
            compat.is_46()
                && is(&[
                    "application/cid-edhoc+cbor-seq",
                    "application/cwt",
                    "application/edhoc+cbor-seq",
                    "application/pem-certificate-chain",
                    "application/pkcs8",
                    "application/vnd.3gpp.lpp",
                    "message/bhttp",
                ])
        };
        if all_of_them || by_release {
            Self::Taken
        } else {
            Self::Open
        }
    }
}

/// Where the lines of [`TAKEN`] begin, plus one, each at its [`slot`] or the next free one behind it.
static LINES: [u16; SLOTS] = lines();
const SLOTS: usize = 1024;

/// A number below [`SLOTS`] for the name in `d` from `from` to `end`, the same in any case. Some of its
/// bytes tell the names well enough apart.
#[allow(clippy::indexing_slicing)] // (from + len / 2 and end - back are in the name)
const fn slot(d: &[u8], from: usize, end: usize) -> usize {
    let len = end - from;
    let mut sum = len * 37 + if len > 0 { d[from + len / 2] | 0x20 } else { 0 } as usize;
    let backs = [1, 2, 4, 7, 11];
    let mut n = 0;
    while n < backs.len() && backs[n] <= len {
        // (the bit that tells the case of a letter is always set)
        sum = (sum * 37 + (d[end - backs[n]] | 0x20) as usize) % (1 << 24);
        n += 1;
    }
    sum % SLOTS
}

#[allow(clippy::indexing_slicing)] // evaluated by the compiler
const fn lines() -> [u16; SLOTS] {
    let mut lines = [0; SLOTS];
    let (mut from, mut at) = (0, 0);
    while at < TAKEN.len() {
        if TAKEN[at] == b'\n' {
            let mut slot = slot(TAKEN, from, at);
            while lines[slot] != 0 {
                slot = (slot + 1) % SLOTS;
            }
            lines[slot] = from as u16 + 1;
            from = at + 1;
        }
        at += 1;
    }
    lines
}

/// Whether `name`, in any case, is a line of [`TAKEN`].
pub(super) fn listed(name: &[u8]) -> bool {
    let mut slot = slot(name, 0, name.len());
    while let Some(at) = LINES.get(slot).and_then(|n| n.checked_sub(1)) {
        let line = TAKEN.get(usize::from(at)..).unwrap_or_default();
        let same = line
            .split_at_checked(name.len())
            .is_some_and(|(l, rest)| rest.first() == Some(&b'\n') && l.eq_ignore_ascii_case(name));
        if same {
            return true;
        }
        slot = (slot + 1) % SLOTS;
    }
    false
}

/// Whether tshark takes the packet for malformed when it dissects this body, so that nothing behind
/// the message is read (observed on 4.2.2, 4.4.7 and 4.6.4, #719; the GIF on 4.4.19): XML of one byte, a PNG with a
/// chunk that is not all there or too short for its type, and a GIF cut inside a block.
pub(super) fn body_throws(media: Media, body: &[u8]) -> bool {
    match media {
        Media::Xml => body.len() == 1,
        Media::Open => png_throws(body) || gif_throws(body),
        Media::Taken => false,
    }
}

pub(super) const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Whether `d` starts as one of the pictures whose cut or broken files end the packet.
pub(super) fn is_picture(d: &[u8]) -> bool {
    d.starts_with(PNG) || d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a")
}

/// A GIF (the signature `GIF87a` or `GIF89a`, 20 bytes or more) that ends inside a block: the
/// screen descriptor and its palette, an extension or an image with its palette, or the sub-blocks
/// of either. Observed on 4.2.2, 4.4.19 and 4.6.4 by cutting valid files at every length: only a cut
/// at the start of a block (or the whole file) is read. A byte that starts no block is skipped, the
/// trailer ends the file, and what is behind it is not looked at.
pub(super) fn gif_throws(d: &[u8]) -> bool {
    if d.len() < 20 || !(d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a")) {
        return false;
    }
    let palette = |flags: u8| 3usize << (usize::from(flags & 7) + 1);
    // The sub-blocks (a length and that many bytes each) up to the one with length 0.
    let sub_blocks = |mut at: usize| -> Option<usize> {
        loop {
            let size = usize::from(*d.get(at)?);
            at += 1 + size;
            if size == 0 {
                return Some(at);
            }
            if at > d.len() {
                return None;
            }
        }
    };
    let screen = d.get(10).copied().unwrap_or(0);
    let mut at = 13
        + if screen & 0x80 != 0 {
            palette(screen)
        } else {
            0
        };
    if at > d.len() {
        return true;
    }
    while let Some(&block) = d.get(at) {
        let next = match block {
            0x3b => return false,
            // An extension: its label, then sub-blocks.
            0x21 => sub_blocks(at + 2),
            // An image: the descriptor with its flags, a local palette, the code size, then sub-blocks.
            0x2c => d.get(at + 9).and_then(|&flags| {
                let local = if flags & 0x80 != 0 { palette(flags) } else { 0 };
                sub_blocks(at + 11 + local)
            }),
            _ => Some(at + 1),
        };
        match next {
            Some(n) if n <= d.len() => at = n,
            _ => return true,
        }
    }
    false
}

pub(super) fn png_throws(d: &[u8]) -> bool {
    // (a shorter one is not taken for a PNG)
    if d.len() < 20 {
        return false;
    }
    let Some(mut rest) = d.strip_prefix(PNG) else {
        return false;
    };
    while !rest.is_empty() {
        // The length of the data, the type, the data and a checksum of four bytes.
        let Some((length, after)) = rest.split_first_chunk() else {
            return true;
        };
        let Some((kind, behind)) = after.split_first_chunk::<4>() else {
            return true;
        };
        let length = u32::from_be_bytes(*length);
        if length > 1 << 31 {
            return false; // not the same on all releases, and no PNG
        }
        let length = length as usize;
        let least = match kind {
            b"IHDR" => 13,
            b"tIME" => 7,
            b"pHYs" => 9,
            b"sRGB" => 1,
            b"gAMA" => 4,
            b"cHRM" => 32,
            _ => 0,
        };
        let Some(next) = behind.get(length.saturating_add(4)..) else {
            return true;
        };
        if length < least {
            return true;
        }
        rest = next;
    }
    false
}
