//! `DNS` (also `mDNS`): header counts, question names and types, `A` record addresses.

use std::fmt::Write;

use crate::dissect::{Fields, be16, byte, slice};

/// Reads a (possibly compressed) domain name at `start`; returns it and the offset just after
/// the name in the record it was read from.
fn name(d: &[u8], start: usize) -> Option<(String, usize)> {
    let mut out: Vec<u8> = Vec::new();
    let (mut pos, mut end, mut jumps) = (start, None, 0u32);
    loop {
        let len = usize::from(byte(d, pos)?);
        match len & 0xc0 {
            0 if len == 0 => {
                let text = if out.is_empty() {
                    "<Root>".to_string()
                } else {
                    render(&out)
                };
                return Some((text, end.unwrap_or(pos + 1)));
            }
            0 => {
                let label = slice(d, pos + 1, len)?;
                if !out.is_empty() {
                    out.push(b'.');
                }
                out.extend_from_slice(label);
                pos += 1 + len;
            }
            0xc0 => {
                let target = (len & 0x3f) << 8 | usize::from(byte(d, pos + 1)?);
                end.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > 64 {
                    return None;
                }
                pos = target;
            }
            _ => return None,
        }
    }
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
                // 5 and 6 byte forms (leads 0xf8..=0xfd) are still one unit for tshark.
                if let Some(&lead) = rest.get(upto).filter(|b| (0xf8..=0xfd).contains(*b)) {
                    let more = if lead >= 0xfc { 5 } else { 4 };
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
fn rdata_parses(d: &[u8], rtype: u16, at: usize, rdlen: usize) -> bool {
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
        41 => opt_options_fit(d, at, rdlen),
        _ => true,
    }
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
        if slice(d, rdata, rdlen).is_none() {
            return;
        }
        // tshark reads the address from the first four bytes whatever the data length says.
        if let Some(addr) = slice(d, rdata, 4).filter(|_| t == 1 && class == 1 && rdlen > 0) {
            f.set(
                "dns.a",
                addr.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
            );
        }
        if !rdata_parses(d, t, rdata, rdlen) {
            return;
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
