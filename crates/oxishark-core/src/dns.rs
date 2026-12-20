//! `DNS` (also `mDNS`): header counts, question names and types, `A` record addresses.

use std::fmt::Write;

use crate::dissect::{Compat, Fields, be16, byte, slice};

/// Appends `text` to a name under construction the way tshark's `snprintf` calls do: a piece
/// that does not fit switches all further output off.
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

/// Reads a (possibly compressed) domain name at `start` the way tshark's `expand_dns_name` and
/// `get_dns_name` do; returns its text and the offset just after the name in the record it was
/// read from. `None` is a thrown exception (the dissection ends there).
fn name(d: &[u8], start: usize) -> Option<(String, usize)> {
    const MAX_NAME: usize = 255;
    let mut out: Vec<u8> = Vec::new();
    let mut room = MAX_NAME;
    // Only label bytes and dots count towards the length tshark prints; the text of a bitstring
    // label sits in the buffer but is not counted (so it is cut off, or the name looks empty).
    let mut counted = 0usize;
    let (mut pos, mut len, mut pointers) = (start, None::<i64>, 0u32);
    let distance =
        |from: usize, to: usize| i64::try_from(to).unwrap_or(0) - i64::try_from(from).unwrap_or(0);
    let replaced: Option<&str> = loop {
        let component = usize::from(byte(d, pos)?);
        pos += 1;
        if component == 0 {
            break None;
        }
        match component & 0xc0 {
            0 => {
                if out.is_empty() {
                    room = room.saturating_sub(1);
                } else if room > 0 {
                    out.push(b'.');
                    counted += 1;
                    room -= 1;
                }
                for &b in slice(d, pos, component)? {
                    if room > 0 {
                        out.push(b);
                        counted += 1;
                        room -= 1;
                    }
                }
                pos += component;
            }
            0x40 if component & 0x3f == 1 => {
                // Bitstring label (RFC 2673).
                let bits = usize::from(byte(d, pos)?);
                pos += 1;
                let bytes = bits.saturating_sub(1) / 8 + 1;
                put(&mut out, &mut room, b"\\[x");
                for &b in slice(d, pos, bytes)? {
                    put(&mut out, &mut room, format!("{b:02x}").as_bytes());
                }
                pos += bytes;
                put(&mut out, &mut room, format!("/{bits}]").as_bytes());
            }
            0x40 => {
                // The label length is unknown, so the name ends here (and what follows is garbage).
                len = Some(distance(start, pos));
                break Some("<Unknown extended label>");
            }
            0x80 => return None,
            _ => {
                let target = (component & 0x3f) << 8 | usize::from(byte(d, pos)?);
                pos += 1;
                pointers += 1;
                let here = *len.get_or_insert(distance(start, pos));
                if target == pos + 2 || pointers > 255 {
                    len = Some(here);
                    break Some("<Name contains a pointer that loops>");
                }
                pos = target;
            }
        }
    };
    let len = len.unwrap_or_else(|| distance(start, pos));
    let text = match replaced {
        Some(t) => t.to_string(),
        None if room == 0 => "<Name too long>".to_string(),
        None => render(out.get(..counted).unwrap_or(&out)),
    };
    // `get_dns_name`: an empty name of up to two bytes is the root; other short ones are errors.
    if replaced.is_none() && out.is_empty() && room > 0 && len <= 2 {
        return Some(("<Root>".to_string(), usize::try_from(len).ok()? + start));
    }
    if len < 2 || (len > 2 && counted == 0 && replaced.is_none()) {
        return None;
    }
    Some((text, usize::try_from(len).ok()? + start))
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
fn rdata_parses(d: &[u8], rtype: u16, at: usize, rdlen: usize, fits: bool) -> bool {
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
        16 => txt_fits(d, at, rdlen),
        28 => slice(d, at, 16).is_some(),
        41 => opt_options_fit(d, at, rdlen),
        _ => fits || known_type(rtype),
    }
}

/// `TXT` data is a list of length-prefixed strings. tshark counts the data length down to
/// exactly zero, so strings that do not add up to it run on until they leave the message.
fn txt_fits(d: &[u8], at: usize, rdlen: usize) -> bool {
    let (mut pos, mut left) = (at, rdlen);
    while left != 0 {
        let Some(n) = byte(d, pos).map(usize::from) else {
            return false;
        };
        if slice(d, pos + 1, n).is_none() || left < 1 + n {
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

/// tshark's DNS heuristic for datagrams on ports nobody owns (`dissect_dns_heur`).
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
    // id and flags are added together, and only once both are present.
    if let (Some(id), Some(flags)) = (be16(d, 0), be16(d, 2)) {
        f.set("dns.id", format!("0x{id:04x}"));
        f.set("dns.flags", format!("0x{flags:04x}"));
    }
    // A dynamic update (opcode 5) calls the counts zones/prerequisites/updates instead.
    let update = be16(d, 2).is_some_and(|flags| (flags >> 11) & 0xf == 5);
    let qd = be16(d, 4);
    if let Some(v) = qd.filter(|_| !update) {
        f.set("dns.count.queries", v);
    }
    let (an, ns, ar) = (be16(d, 6), be16(d, 8), be16(d, 10));
    if let Some(v) = an.filter(|_| !update) {
        f.set("dns.count.answers", v);
    }
    let (Some(qd), Some(an), Some(ns), Some(ar)) = (qd, an, ns, ar) else {
        return;
    };
    let mut pos = 12usize;
    for _ in 0..qd {
        let Some((n, after)) = name(d, pos) else {
            return;
        };
        // Name, type and class are added as one unit: a question cut anywhere inside gives nothing.
        let (Some(t), Some(_class)) = (be16(d, after), be16(d, after + 2)) else {
            return;
        };
        f.set("dns.qry.name", n);
        f.set("dns.qry.type", t);
        pos = after + 4;
    }
    for _ in 0..(u32::from(an) + u32::from(ns) + u32::from(ar)) {
        let Some((_, after)) = name(d, pos) else {
            return;
        };
        let (Some(t), Some(class), Some(rdlen)) =
            (be16(d, after), be16(d, after + 2), be16(d, after + 8))
        else {
            return;
        };
        // mDNS keeps the cache-flush flag in the top bit of the class; plain DNS does not.
        let class = if mdns { class & 0x7fff } else { class };
        let rdata = after + 10;
        let rdlen = usize::from(rdlen);
        // 4.2 builds the record's subtree over name + 10 + rdlen bytes, which throws when they
        // are not all there (4.0 and 4.2.x); 4.4 and 4.6 clip it and let the type-specific code
        // decide.
        let fits = slice(d, rdata, rdlen).is_some();
        if !fits && f.compat() == Compat::V42 {
            return;
        }
        // A record without data has nothing more to read.
        if rdlen > 0 {
            // tshark reads the address from the first four bytes whatever the data length says.
            if let Some(addr) = slice(d, rdata, 4).filter(|_| t == 1 && class == 1) {
                f.set(
                    "dns.a",
                    addr.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("."),
                );
            }
            if !rdata_parses(d, t, rdata, rdlen, fits) {
                return;
            }
        }
        pos = rdata + rdlen;
    }
}

/// `DNS` over TCP: each message is preceded by its two byte length, and a segment may hold
/// several (or a length that cuts one short: the rest is then read as the next message).
pub(crate) fn dissect_tcp(d: &[u8], mdns: bool, f: &mut Fields) {
    let mut pos = 0usize;
    while let Some(len) = be16(d, pos) {
        let start = pos + 2;
        let end = (start + usize::from(len)).min(d.len());
        if let Some(msg) = d.get(start..end) {
            dissect(msg, mdns, f);
        }
        pos = start + usize::from(len);
    }
}
