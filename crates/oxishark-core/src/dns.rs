//! `DNS` (also `mDNS`): header counts, question names and types, `A` record addresses.

use std::fmt::Write;

use crate::dissect::{Fields, be16, byte, slice};

impl Fields {
    /// Return type and name for a single plain UDP Internet A or AAAA question.
    #[must_use]
    pub fn simple_dns_question(&self, data: &[u8]) -> Option<(&'static str, &str)> {
        // One uncompressed Internet question, no resource records or extensions.
        if !matches!(self.get("dns.flags")?, "0x0100" | "0x0000")
            || data.get(4..12)? != [0, 1, 0, 0, 0, 0, 0, 0]
            || !data.ends_with(&[0, 1])
        {
            return None;
        }
        let name = self.get("dns.qry.name")?;
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            || data.len() != name.len() + 18
        {
            return None;
        }
        let kind = match self.get("dns.qry.type")? {
            "1" => "A",
            "28" => "AAAA",
            _ => return None,
        };
        Some((kind, name))
    }
}

/// Appends `text` to a name under construction: a piece that does not fit in the remaining room
/// switches all further output off (as tshark's output shows).
fn put(out: &mut Vec<u8>, room: &mut usize, text: &[u8]) {
    if *room > 0 {
        if text.len() <= *room {
            out.extend_from_slice(text);
            *room -= text.len();
        } else {
            *room = 0;
        }
    }
}

/// Reads a (possibly compressed) domain name at `start` as tshark prints it; returns its text and
/// the offset just after the name in the record it was read from. `None` is a thrown exception (the dissection ends there).
fn name(d: &[u8], start: usize) -> Option<(String, usize)> {
    const BUDGET: usize = 255;
    const MAX_POINTERS: usize = 255;
    let mut text: Vec<u8> = Vec::new();
    let mut room = BUDGET;
    // Bytes of ordinary labels and dots that made it into `text`.
    let mut shown = 0usize;
    let mut pieces = 0usize;
    let mut pos = start;
    // Fixed by the first pointer: how far the name reaches where it was read.
    let mut used: Option<usize> = None;
    let mut pointers = 0usize;
    let mut special: Option<&'static str> = None;
    loop {
        let b = *d.get(pos)?;
        match b {
            0 => {
                used.get_or_insert_with(|| pos + 1 - start);
                break;
            }
            0x01..=0x3f => {
                let len = usize::from(b);
                let label = d.get(pos + 1..pos + 1 + len)?;
                if pieces == 0 {
                    // The first label pays for a separator that is never shown.
                    room = room.saturating_sub(1);
                } else if room > 0 {
                    text.push(b'.');
                    room -= 1;
                    shown += 1;
                }
                for &c in label {
                    if room == 0 {
                        break;
                    }
                    text.push(c);
                    room -= 1;
                    shown += 1;
                }
                pieces += 1;
                pos += 1 + len;
            }
            0x41 => {
                let bits = usize::from(*d.get(pos + 1)?);
                let n = if bits == 0 { 1 } else { (bits - 1) / 8 + 1 };
                let raw = d.get(pos + 2..pos + 2 + n)?;
                let mut piece = String::from("\\[x");
                for c in raw {
                    let _ = write!(piece, "{c:02x}");
                }
                let _ = write!(piece, "/{bits}]");
                put(&mut text, &mut room, piece.as_bytes());
                pieces += 1;
                pos += 2 + n;
            }
            0x40..=0x7f => {
                // Observed: reached through a pointer, such a label ends the dissection.
                if used.is_some() {
                    return None;
                }
                used = Some(pos + 1 - start);
                special = Some("<Unknown extended label>");
                break;
            }
            0x80..=0xbf => return None,
            _ => {
                let low = *d.get(pos + 1)?;
                let target = usize::from(b & 0x3f) << 8 | usize::from(low);
                used.get_or_insert_with(|| pos + 2 - start);
                pointers += 1;
                if target == pos + 4 || pointers > MAX_POINTERS {
                    special = Some("<Name contains a pointer that loops>");
                    break;
                }
                pos = target;
            }
        }
    }
    let used = used.unwrap_or(0);
    if special.is_none() && room == 0 {
        special = Some("<Name too long>");
    }
    if let Some(s) = special {
        if used < 2 {
            return None;
        }
        return Some((s.to_string(), start + used));
    }
    if text.is_empty() && used <= 2 {
        return Some(("<Root>".to_string(), start + used));
    }
    if used < 2 || (used > 2 && shown == 0) {
        return None;
    }
    let shown = text.get(..shown.min(text.len())).unwrap_or(&[]);
    Some((render(shown), start + used))
}

/// Characters tshark shows as `\uXXXX` instead of themselves (`GLib`'s "not printable"): C1
/// controls, format characters, line/paragraph separators, private use and noncharacters.
fn hidden(c: char) -> bool {
    let u = u32::from(c);
    c.is_control()
        || matches!(
            u,
            0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x180e | 0x200b..=0x200f
                | 0x2028..=0x202e | 0x2060..=0x2064 | 0x2066..=0x206f | 0xe000..=0xf8ff
                | 0xfdd0..=0xfdef | 0xfeff | 0xfff9..=0xfffb | 0x000f_0000..=0x0010_ffff
        )
        || u & 0xfffe == 0xfffe
}

/// Name bytes as tshark prints them: control bytes as C escapes or `\ooo`, other hidden
/// characters as `\uXXXX`, malformed UTF-8 as U+FFFD.
fn render(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while !rest.is_empty() {
        let (valid, bad) = match std::str::from_utf8(rest) {
            Ok(v) => (v, 0),
            Err(e) => {
                let upto = e.valid_up_to();
                let v = rest.get(..upto).and_then(|b| std::str::from_utf8(b).ok());
                let mut bad = e.error_len().unwrap_or(rest.len() - upto);
                // Leads 0xf5..=0xfd (4, 5 and 6 byte forms beyond Unicode) are still one unit for tshark.
                if let Some(&lead) = rest.get(upto).filter(|b| (0xf5..=0xfd).contains(*b)) {
                    let more = match lead {
                        0xfc.. => 5,
                        0xf8.. => 4,
                        _ => 3,
                    };
                    bad += rest
                        .get(upto + bad..)
                        .unwrap_or(&[])
                        .iter()
                        .take(more)
                        .take_while(|b| (0x80..0xc0).contains(*b))
                        .count();
                }
                (v.unwrap_or(""), bad)
            }
        };
        for c in valid.chars() {
            push_char(c, &mut out);
        }
        rest = rest.get(valid.len()..).unwrap_or(&[]);
        if bad > 0 {
            out.push('\u{fffd}');
            rest = rest.get(bad..).unwrap_or(&[]);
        }
    }
    out
}

pub(crate) fn push_char(c: char, out: &mut String) {
    match c {
        '\x07' => out.push_str("\\a"),
        '\x08' => out.push_str("\\b"),
        '\t' => out.push_str("\\t"),
        '\n' => out.push_str("\\n"),
        '\x0b' => out.push_str("\\v"),
        '\x0c' => out.push_str("\\f"),
        '\r' => out.push_str("\\r"),
        '\0'..='\x1f' | '\x7f' => {
            let _ = write!(out, "\\{:03o}", u32::from(c));
        }
        c if hidden(c) && u32::from(c) > 0xffff => {
            let _ = write!(out, "\\U{:08X}", u32::from(c));
        }
        c if hidden(c) => {
            let _ = write!(out, "\\u{:04X}", u32::from(c));
        }
        c => out.push(c),
    }
}

/// Record types whose data holds domain names: tshark parses them and a name that runs off
/// the message ends the dissection ("Malformed Packet"); the data length does not bound it.
fn rdata_parses(d: &[u8], rtype: u16, at: usize, rdlen: usize, fits: bool, f: &mut Fields) -> bool {
    let after_names = |skip: usize, names: usize| {
        let mut pos = at + skip;
        for _ in 0..names {
            match name(d, pos) {
                Some((_, end)) => pos = end,
                None => return None,
            }
        }
        Some(pos)
    };
    match rtype {
        2 | 5 | 7..=9 | 12 | 39 => after_names(0, 1).is_some(),
        6 => after_names(0, 2).is_some_and(|p| slice(d, p, 20).is_some()),
        15 => after_names(2, 1).is_some(),
        33 => after_names(6, 1).is_some(),
        16 => txt_fits(d, at, rdlen, f),
        28 => f.check((d.len(), f.12), at + 16),
        41 => opt_options_fit(d, at, rdlen),
        _ => fits || known_type(rtype) || f.check((d.len(), f.12), at + rdlen),
    }
}

/// `TXT` data is a list of length-prefixed strings. tshark counts the data length down to
/// exactly zero, so strings that do not add up to it run on until they leave the message.
fn txt_fits(d: &[u8], at: usize, rdlen: usize, f: &mut Fields) -> bool {
    let (mut pos, mut left) = (at, rdlen);
    while left != 0 {
        let Some(n) = byte(d, pos).map(usize::from) else {
            return false;
        };
        if !f.check((d.len(), f.12), pos + 1 + n) || left < 1 + n {
            return false;
        }
        pos += 1 + n;
        left -= 1 + n;
    }
    true
}

/// Record types tshark has code for; any other one has its data added as one block.
fn known_type(t: u16) -> bool {
    matches!(
        t,
        1..=30 | 33 | 35..=39 | 41..=52 | 55 | 59..=65 | 99 | 104..=109 | 249 | 250 | 256 | 257
            | 65281 | 65282
    )
}

/// `OPT` data is a list of (code, length, value) options. tshark reads them until the data length
/// is used up, and an option that runs off the message ends the dissection.
fn opt_options_fit(d: &[u8], at: usize, rdlen: usize) -> bool {
    let mut used = 0usize;
    while used < rdlen {
        let Some(olen) = be16(d, at + used + 2) else {
            return false;
        };
        if slice(d, at + used + 4, usize::from(olen)).is_none() {
            return false;
        }
        used += 4 + usize::from(olen);
    }
    true
}

/// tshark's DNS heuristic for datagrams on ports nobody owns.
pub(crate) fn heuristic(d: &[u8], reported: usize) -> bool {
    let (Some(flags), Some(qd), Some(an), Some(ns), Some(ar)) =
        (be16(d, 2), be16(d, 4), be16(d, 6), be16(d, 8), be16(d, 10))
    else {
        return false;
    };
    if reported <= 12 || flags & 0x7800 != 0 {
        return false;
    }
    let (qd, an, ns, ar) = (
        usize::from(qd),
        usize::from(an),
        usize::from(ns),
        usize::from(ar),
    );
    let shape = if flags & 0x8000 == 0 {
        qd == 1 && an == 0 && ns == 0
    } else {
        qd <= 1 && an <= 100 && ns <= 10
    };
    shape && ar <= 10 && qd + an != 0 && qd * 6 + (an + ns + ar) * 11 <= reported - 12
}

pub(crate) fn dissect(d: &[u8], mdns: bool, f: &mut Fields) {
    f.proto("dns");
    if !parse(d, mdns, f) {
        // Ran off the message: the capture ended first, or the message did.
        f.exception(f.12 > d.len());
    }
}

// A reserved or unknown initial label is malformed even when the
// capture also cuts the tail of the message.
fn owner(d: &[u8], pos: usize, f: &mut Fields) -> Option<(String, usize)> {
    if matches!(byte(d, pos), Some(0x40 | 0x42..=0xbf)) {
        f.exception(false);
        return None;
    }
    name(d, pos)
}

/// Address owners from one standard DNS response, in wire order. Only
/// complete Internet A and AAAA records are returned. The caller decides
/// which packets to trust and how long to retain these unverified names.
#[must_use]
pub fn dns_addresses(d: &[u8]) -> Vec<(std::net::IpAddr, String)> {
    let mut records = Vec::new();
    let _ = address_records(d, &mut records);
    records
}

fn address_records(d: &[u8], records: &mut Vec<(std::net::IpAddr, String)>) -> Option<()> {
    use std::net::IpAddr;
    if be16(d, 2)? & 0xf800 != 0x8000 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..be16(d, 4)? {
        pos = name(d, pos)?.1 + 4;
    }
    let count = u32::from(be16(d, 6)?) + u32::from(be16(d, 8)?) + u32::from(be16(d, 10)?);
    for _ in 0..count {
        let (owner, end) = name(d, pos)?;
        let size = usize::from(be16(d, end + 8)?);
        let data = slice(d, end + 10, size)?;
        pos = end + 10 + size;
        if be16(d, end + 2)? != 1 || owner.is_empty() {
            continue;
        }
        let addr = match (be16(d, end)?, size) {
            (1, 4) => IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
            (28, 16) => IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
            _ => continue,
        };
        records.push((addr, owner));
    }
    Some(())
}

/// Adds the fields; false when the message ends before its records do.
fn parse(d: &[u8], mdns: bool, f: &mut Fields) -> bool {
    // id and flags are added together, and only once both are present.
    if let (Some(id), Some(flags)) = (be16(d, 0), be16(d, 2)) {
        f.set("dns.id", format!("0x{id:04x}"));
        f.set("dns.flags", format!("0x{flags:04x}"));
    }
    // A dynamic update (opcode 5) calls the counts zones/prerequisites/updates instead.
    let opcode = be16(d, 2).map(|flags| (flags >> 11) & 0xf);
    let update = opcode == Some(5);
    let qd = be16(d, 4);
    if let Some(v) = qd.filter(|_| !update) {
        f.set("dns.count.queries", v);
    }
    let (an, ns, ar) = (be16(d, 6), be16(d, 8), be16(d, 10));
    if let Some(v) = an.filter(|_| !update) {
        f.set("dns.count.answers", v);
    }
    let (Some(qd), Some(an), Some(ns), Some(ar)) = (qd, an, ns, ar) else {
        return false;
    };
    // A header-only DNS Stateful Operations message is malformed.
    if opcode == Some(6) && d.len() == 12 {
        return false;
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        let Some((n, after)) = owner(d, pos, f) else {
            return false;
        };
        // Name, type and class are added as one unit: a question cut anywhere inside gives nothing.
        let (Some(t), Some(_class)) = (be16(d, after), be16(d, after + 2)) else {
            return false;
        };
        f.set("dns.qry.name", n);
        f.set("dns.qry.type", t);
        pos = after + 4;
    }
    for _ in 0..(u32::from(an) + u32::from(ns) + u32::from(ar)) {
        let Some((_, after)) = owner(d, pos, f) else {
            return false;
        };
        let (Some(t), Some(class), Some(rdlen)) =
            (be16(d, after), be16(d, after + 2), be16(d, after + 8))
        else {
            return false;
        };
        // mDNS keeps the cache-flush flag in the top bit of the class; plain DNS does not.
        let class = if mdns { class & 0x7fff } else { class };
        let rdata = after + 10;
        let rdlen = usize::from(rdlen);
        // 4.2 builds the record's subtree over name + 10 + rdlen bytes, which throws when they
        // are not all there (4.0 and 4.2.x); 4.4 and 4.6 clip it and let the type-specific code
        // decide.
        let fits = slice(d, rdata, rdlen).is_some();
        if !fits && f.compat().is_40_or_42() {
            f.check((d.len(), f.12), rdata + rdlen);
            return false;
        }
        // A record without data has nothing more to read.
        if rdlen > 0 {
            // tshark reads the address from the first four bytes whatever the data length says.
            // 4.0 shows an A address regardless of the resource record class.
            if t == 1 && (class == 1 || f.compat() == crate::Compat::V40) {
                let Some(addr) = slice(d, rdata, 4) else {
                    f.check((d.len(), f.12), rdata + 4);
                    return false;
                };
                f.set(
                    "dns.a",
                    addr.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("."),
                );
            }
            if !rdata_parses(d, t, rdata, rdlen, fits, f) {
                return false;
            }
        }
        pos = rdata + rdlen;
    }
    // Any remaining bytes are also read, even after the last declared record.
    pos >= f.12 || d.len() >= f.12
}

/// `DNS` over TCP: each message is preceded by its two byte length, and a segment may hold
/// several. The first `skip` bytes are the end of a message that began in an earlier segment of
/// the same direction (they show nothing). A message whose length runs past the end of the
/// segment is dissected as far as it goes. Returns the bytes of such a message that are still
/// to come in the following segments (0 when the segment ends between messages or with a lone
/// byte, which is dropped).
pub(crate) fn dissect_tcp(d: &[u8], skip: usize, mdns: bool, f: &mut Fields) -> usize {
    if skip >= d.len() {
        return skip - d.len();
    }
    let mut pos = skip;
    while let Some(len) = be16(d, pos) {
        let start = pos + 2;
        let end = start + usize::from(len);
        if let Some(msg) = d.get(start..end.min(d.len())) {
            f.12 = usize::from(len);
            dissect(msg, mdns, f);
        }
        if end > d.len() {
            return end - d.len();
        }
        pos = end;
    }
    0
}

/// Dissects every complete length-prefixed message at the start of `d` (a message of length 0
/// shows nothing) and returns where the unconsumed rest begins: an incomplete message, or a single
/// byte that could be the start of a length.
pub(crate) fn dissect_pdus(d: &[u8], mdns: bool, f: &mut Fields) -> usize {
    let mut pos = 0usize;
    while let Some(len) = be16(d, pos) {
        let end = pos + 2 + usize::from(len);
        let Some(msg) = d.get(pos + 2..end) else {
            break;
        };
        f.12 = msg.len();
        dissect(msg, mdns, f);
        pos = end;
    }
    pos
}

/// `d` starts with a message that was waiting for its end. If `d` completes it, dissects it and
/// the whole messages after it and returns the length of the first message with its two byte
/// length, and where the unconsumed rest begins.
pub(crate) fn dissect_completed(d: &[u8], mdns: bool, f: &mut Fields) -> Option<(usize, usize)> {
    let need = 2 + usize::from(be16(d, 0)?);
    f.12 = need - 2;
    dissect(d.get(2..need)?, mdns, f);
    let more = dissect_pdus(d.get(need..)?, mdns, f);
    Some((need, need + more))
}
