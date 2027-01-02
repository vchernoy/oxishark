//! `DNS` (also `mDNS`): header counts, question names and types, `A` record addresses.

use std::fmt::Write;

use crate::dissect::{Fields, be16, be32, byte, slice};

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
fn name(d: &[u8], start: usize, f: &mut Fields) -> Option<(String, usize)> {
    owner(d, start, f).map(|n| (n.0, n.1))
}

/// Like [`name`], and also the number of labels the name was made of.
pub(crate) fn name_labels(d: &[u8], start: usize) -> Option<(String, usize, usize, usize)> {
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
        return Some((s.to_string(), start + used, 1, s.len()));
    }
    if text.is_empty() && used <= 2 {
        return Some(("<Root>".to_string(), start + used, 1, 6));
    }
    if used < 2 || (used > 2 && shown == 0) {
        return None;
    }
    let raw = shown;
    let shown = text.get(..shown.min(text.len())).unwrap_or(&[]);
    // tshark counts the dots of the text, so a dot inside a label makes one more.
    let labels = shown.split(|&b| b == b'.').count();
    let _ = pieces;
    Some((render(shown), start + used, labels, raw))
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
                | 0xfdd0..=0xfdef | 0xfeff | 0xfff9..=0xfffb | 0x4_0000..=0xd_ffff
                | 0x000f_0000..=0x0010_ffff
        )
        || u & 0xfffe == 0xfffe
}

/// Name bytes as tshark prints them: control bytes as C escapes or `\ooo`, other hidden
/// characters as `\uXXXX`, malformed UTF-8 as U+FFFD. `GLib` decodes a lead byte with all its
/// continuation bytes as one unit without checking for overlong forms (`c0 af` is `/`), and a
/// unit that is cut short, beyond U+10FFFF or a surrogate gives one U+FFFD.
fn render(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while let Some(&b) = raw.get(i) {
        if b < 0x80 {
            push_char(char::from(b), &mut out);
            i += 1;
            continue;
        }
        let more = match b {
            0xc0..=0xdf => 1,
            0xe0..=0xef => 2,
            0xf0..=0xf7 => 3,
            0xf8..=0xfb => 4,
            0xfc..=0xfd => 5,
            _ => {
                out.push('\u{fffd}');
                i += 1;
                continue;
            }
        };
        let conts = raw
            .get(i + 1..)
            .unwrap_or(&[])
            .iter()
            .take(more)
            .take_while(|c| (0x80..0xc0).contains(*c))
            .count();
        let unit = raw.get(i..i + 1 + conts).unwrap_or(&[]);
        i += 1 + conts;
        let value = (conts == more)
            .then(|| {
                let lead = u32::from(b) & (0x7f >> (more + 1));
                unit.iter()
                    .skip(1)
                    .fold(lead, |v, c| v << 6 | (u32::from(*c) & 0x3f))
            })
            .and_then(char::from_u32);
        match value {
            Some(c) if u32::from(c) < 0x80 && (c.is_control()) => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            Some(c) => push_char(c, &mut out),
            None => out.push('\u{fffd}'),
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
/// (`owner`: how many bytes the name in front of the record takes)
fn rdata_parses(
    d: &[u8],
    (rtype, owner): (u16, usize),
    (at, rdlen): (usize, usize),
    fits: bool,
    f: &mut Fields,
) -> bool {
    // One domain name that fills the data: shown under `field`.
    let single = |f: &mut Fields, field: &'static str| single_at(d, at, f, field);
    if let Some(ok) = crate::dns_rr::rdata(d, rtype, (at, rdlen), f)
        .or_else(|| crate::dns_sec::rdata(d, rtype, (at, rdlen), f))
        .or_else(|| crate::dns_svcb::rdata(d, rtype, (at, rdlen), f))
        .or_else(|| crate::dns_data::rdata(d, rtype, (at, rdlen), f))
    {
        return ok;
    }
    match rtype {
        2 => single(f, "dns.ns"),
        5 => single(f, "dns.cname"),
        7 => single(f, "dns.mb"),
        8 => single(f, "dns.mg"),
        9 => single(f, "dns.mr"),
        12 => single(f, "dns.ptr.domain_name"),
        39 => single(f, "dns.dname"),
        6 => soa(d, at, f),
        15 => match (be16(d, at), name(d, at + 2, f)) {
            (Some(pref), Some((text, _))) => {
                f.set("dns.mx.preference", pref);
                f.set("dns.mx.mail_exchange", text);
                true
            }
            _ => false,
        },
        33 => {
            for (i, field) in ["dns.srv.priority", "dns.srv.weight", "dns.srv.port"]
                .into_iter()
                .enumerate()
            {
                let Some(v) = be16(d, at + 2 * i) else {
                    return false;
                };
                f.set(field, v);
            }
            single_at(d, at + 6, f, "dns.srv.target")
        }
        256 if f.compat() != crate::Compat::V40 => uri(d, (at, rdlen), owner, f),
        16 | 99 => txt_fits(d, at, rdlen, f, rtype == 99),
        28 => {
            let ok = f.check((d.len(), f.12), at + 16);
            if let Some(a) = slice(d, at, 16) {
                f.set_text("dns.aaaa", || crate::dissect::ipv6_addr(a));
            }
            ok
        }
        41 => crate::dns_opt::options(d, (at, rdlen), f),
        _ => fits || known_type(rtype) || f.check((d.len(), f.12), at + rdlen),
    }
}

/// `URI` data: priority, weight and the target, which shows only when it is plain printable ASCII.
/// tshark needs so many more bytes of the message after the weight as the name in front of the
/// record has, and four, whatever the target is.
fn uri(d: &[u8], (at, rdlen): (usize, usize), owner: usize, f: &mut Fields) -> bool {
    for (i, field) in ["dns.srv.priority", "dns.srv.weight"]
        .into_iter()
        .enumerate()
    {
        let Some(v) = be16(d, at + 2 * i) else {
            return false;
        };
        f.set(field, v);
    }
    if !f.check((d.len(), f.12), at + 8 + owner) {
        return false;
    }
    // The target takes what is left of the data after the four bytes: a negative size is an error.
    let Some(left) = rdlen.checked_sub(4) else {
        f.exception(false);
        return false;
    };
    let Some(target) = slice(d, at + 4, left) else {
        return f.check((d.len(), f.12), at + rdlen);
    };
    if target.iter().all(|b| (0x20..0x7f).contains(b)) {
        f.set("dns.srv.target", String::from_utf8_lossy(target));
    }
    true
}

/// One domain name at `at`, shown under `field`.
fn single_at(d: &[u8], at: usize, f: &mut Fields, field: &'static str) -> bool {
    match name(d, at, f) {
        Some((text, _)) => {
            f.set(field, text);
            true
        }
        None => false,
    }
}

/// The owner name of a `SRV` record, taken apart: `[instance.]service.proto.name`; the instance
/// is there when the third label starts with an underscore (4.0 has no instance).
fn srv_owner(owner: &str, f: &mut Fields) {
    let instance = f.compat() != crate::Compat::V40;
    let parts: Vec<&str> = owner.split('.').collect();
    let rest = if instance && parts.get(2).is_some_and(|p| p.starts_with('_')) {
        f.set("dns.srv.instance", parts.first().copied().unwrap_or(""));
        parts.get(1..).unwrap_or(&[])
    } else {
        &parts[..]
    };
    f.set("dns.srv.service", rest.first().copied().unwrap_or(""));
    if let Some(proto) = rest.get(1) {
        f.set("dns.srv.proto", *proto);
    }
    if let Some(tail) = rest.get(2..).filter(|t| !t.is_empty()) {
        f.set("dns.srv.name", tail.join("."));
    }
}

/// `SOA` data: two names and five numbers.
fn soa(d: &[u8], at: usize, f: &mut Fields) -> bool {
    let Some((mname, p)) = name(d, at, f) else {
        return false;
    };
    f.set("dns.soa.mname", mname);
    let Some((rname, p)) = name(d, p, f) else {
        return false;
    };
    f.set("dns.soa.rname", rname);
    let names = [
        "dns.soa.serial_number",
        "dns.soa.refresh_interval",
        "dns.soa.retry_interval",
        "dns.soa.expire_limit",
        "dns.soa.minimum_ttl",
    ];
    for (i, n) in names.into_iter().enumerate() {
        let Some(v) = be32(d, p + i * 4) else {
            return false;
        };
        f.set(n, v);
    }
    true
}

/// A `TXT` string as tshark shows it: it ends at a NUL, every byte from 0x80 up is U+FFFD of its
/// own, and controls stay as they are.
fn txt_text(raw: &[u8]) -> String {
    let mut out = String::new();
    for &b in raw.iter().take_while(|&&b| b != 0) {
        match b {
            0x80.. => out.push('\u{fffd}'),
            _ => out.push(char::from(b)),
        }
    }
    out
}

/// `TXT` data is a list of length-prefixed strings. tshark counts the data length down to
/// exactly zero, so strings that do not add up to it run on until they leave the message.
fn txt_fits(d: &[u8], at: usize, rdlen: usize, f: &mut Fields, spf: bool) -> bool {
    let (text, length) = if spf {
        ("dns.spf", "dns.spf.length")
    } else {
        ("dns.txt", "dns.txt.length")
    };
    let (mut pos, mut left) = (at, rdlen);
    while left != 0 {
        let Some(n) = byte(d, pos).map(usize::from) else {
            return false;
        };
        f.set(length, n);
        if !f.check((d.len(), f.12), pos + 1 + n) {
            return false;
        }
        f.set(text, txt_text(d.get(pos + 1..pos + 1 + n).unwrap_or(&[])));
        pos += 1 + n;
        left = left.wrapping_sub(1 + n);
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

/// tshark's DNS heuristic for datagrams on ports nobody owns.
pub(crate) fn heuristic(d: &[u8], reported: usize, compat: crate::Compat) -> bool {
    let (Some(flags), Some(qd), Some(an), Some(ns), Some(ar)) =
        (be16(d, 2), be16(d, 4), be16(d, 6), be16(d, 8), be16(d, 10))
    else {
        return false;
    };
    if reported <= 12 || flags & 0x7800 != 0 {
        return false;
    }
    let shape = counts_fit(flags, [qd, an, ns]);
    let (qd, an, ns, ar) = (
        usize::from(qd),
        usize::from(an),
        usize::from(ns),
        usize::from(ar),
    );
    if compat == crate::Compat::V40 {
        // 4.0.17 (observed, #1030) asks only for the counts: no room for the records and no
        // question or answer is needed (a response with every count 0 is taken).
        return shape && ar <= 10;
    }
    shape && ar <= 10 && qd + an != 0 && qd * 6 + (an + ns + ar) * 11 <= reported - 12
}

/// Whether a message can have these numbers of questions, answers and authority records.
fn counts_fit(flags: u16, [qd, an, ns]: [u16; 3]) -> bool {
    if flags & 0x8000 == 0 {
        qd == 1 && an == 0 && ns == 0
    } else {
        qd <= 1 && an <= 100 && ns <= 10
    }
}

/// How many bytes [`heuristic`] reads of a payload of `reported` bytes that begins with `d`: the
/// first three counts together, the last one if they fit (#1355).
pub(crate) fn heuristic_need(d: &[u8], reported: usize) -> usize {
    if reported <= 12 || d.get(2).is_some_and(|b| b & 0x78 != 0) {
        return 0;
    }
    let counts = be16(d, 4).zip(be16(d, 6)).zip(be16(d, 8));
    match be16(d, 2).zip(counts) {
        Some((flags, ((qd, an), ns))) if counts_fit(flags, [qd, an, ns]) => 12,
        _ => 10,
    }
}

pub(crate) fn dissect(d: &[u8], mdns: bool, f: &mut Fields) {
    dissect_in(d, mdns, false, f);
}

/// `tcp`: the message came in a TCP segment (which shows no mDNS-only formatting).
fn dissect_in(d: &[u8], mdns: bool, tcp: bool, f: &mut Fields) {
    f.proto("dns");
    if !parse(d, (mdns, tcp), f) {
        // Ran off the message: the capture ended first, or the message did, or the segment the
        // message starts in. The header is read two bytes at a time.
        let need = if d.len() >= f.12 {
            f.12 + 1
        } else if d.len() < 12 {
            d.len() / 2 * 2 + 2
        } else {
            d.len() + 1
        };
        f.check((d.len(), f.12), need);
    }
}

// A reserved or unknown initial label is malformed even when the
// capture also cuts the tail of the message.
pub(crate) fn owner(d: &[u8], pos: usize, f: &mut Fields) -> Option<(String, usize, usize, usize)> {
    // (a record can claim more data than the message has: the next one is behind its end)
    if !f.check((d.len(), f.12), pos + 1) {
        return None;
    }
    if matches!(byte(d, pos), Some(0x40 | 0x42..=0xbf)) {
        f.exception(false);
        return None;
    }
    let name = name_labels(d, pos);
    if name.is_none() && bad_label(d, pos, f.12) {
        f.exception(false);
    }
    name
}

/// Whether the name at `pos` reaches, in the captured bytes, a label of a reserved kind or a pointer
/// past the end of the message (`reported` bytes long).
fn bad_label(d: &[u8], mut pos: usize, reported: usize) -> bool {
    for _ in 0..128 {
        let Some(b) = byte(d, pos) else { return false };
        pos = match b {
            0 | 0x41 => return false,
            1..=0x3f => pos + 1 + usize::from(b),
            0x40..=0xbf => return true,
            _ => {
                let Some(word) = be16(d, pos) else {
                    return false;
                };
                let to = usize::from(word & 0x3fff);
                if to >= reported {
                    return true;
                }
                to
            }
        };
    }
    false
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
        pos = name_labels(d, pos)?.1 + 4;
    }
    let count = u32::from(be16(d, 6)?) + u32::from(be16(d, 8)?) + u32::from(be16(d, 10)?);
    for _ in 0..count {
        let (owner, end, _, _) = name_labels(d, pos)?;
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

fn set_opt(f: &mut Fields, name: &'static str, value: Option<u16>) {
    if let Some(v) = value {
        f.set(name, v);
    }
}

/// A flag as `-T fields` prints it: 4.0 writes 1 and 0.
fn flag(on: bool, compat: crate::Compat) -> &'static str {
    match (compat == crate::Compat::V40, on) {
        (true, true) => "1",
        (true, false) => "0",
        (false, true) => "True",
        (false, false) => "False",
    }
}

/// mDNS keeps a flag in the top bit of the class (`field`: the unicast-response bit of a question
/// or the cache-flush bit of a record): the flag is set as a field and the class without it
/// returned. Plain DNS keeps the whole class.
fn class_bit(field: &'static str, class: u16, mdns: bool, f: &mut Fields) -> u16 {
    if !mdns {
        return class;
    }
    f.set(field, flag(class & 0x8000 != 0, f.compat()));
    class & 0x7fff
}

/// The fields every resource record has; an `OPT` record shows its class and TTL as EDNS fields.
fn record_fields(
    d: &[u8],
    after: usize,
    (owner_name, t, class, rdlen): (String, u16, u16, usize),
    (mdns, tcp): (bool, bool),
    f: &mut Fields,
) {
    if t == 33 {
        srv_owner(&owner_name, f);
    } else {
        f.set("dns.resp.name", owner_name);
    }
    f.set("dns.resp.type", t);
    let ttl = be32(d, after + 4).unwrap_or(0);
    if t == 41 {
        if mdns && !tcp {
            f.set(
                "dns.rr.udp_payload_size",
                format!("0x{:04x}", class & 0x7fff),
            );
        } else {
            f.set("dns.rr.udp_payload_size", class);
        }
        f.set("dns.resp.ext_rcode", format!("0x{:02x}", ttl >> 24));
        f.set("dns.resp.edns0_version", (ttl >> 16) & 0xff);
        f.set("dns.resp.z", format!("0x{:04x}", ttl & 0xffff));
        f.set("dns.resp.z.reserved", format!("0x{:04x}", ttl & 0x7fff));
    } else {
        f.set("dns.resp.class", format!("0x{class:04x}"));
        f.set("dns.resp.ttl", ttl);
    }
    f.set("dns.resp.len", rdlen);
}

/// The data of an `A` record: false when the dissection ends inside it.
fn a_record(d: &[u8], (at, rdlen): (usize, usize), class: u16, f: &mut Fields) -> bool {
    match class {
        1 => {}
        _ if f.compat() == crate::Compat::V40 => {}
        3 => {
            let Some((domain, after)) = name(d, at, f) else {
                return false;
            };
            f.set("dns.a.ch.domain", domain);
            let Some(addr) = be16(d, after) else {
                f.check((d.len(), f.12), after + 2);
                return false;
            };
            f.set("dns.a.ch.addr", addr);
            return true;
        }
        _ => {
            f.set("dns.a.class.undecoded", 1);
            return f.check((d.len(), f.12), at + rdlen);
        }
    }
    let Some(addr) = slice(d, at, 4) else {
        f.check((d.len(), f.12), at + 4);
        return false;
    };
    f.set(
        "dns.a",
        addr.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("."),
    );
    true
}

/// `dns.length` (over TCP), `dns.id` and `dns.flags`, and the note for the request matching.
fn header_fields(d: &[u8], tcp: bool, f: &mut Fields) {
    if let (Some(id), Some(flags)) = (be16(d, 0), be16(d, 2)) {
        if tcp {
            f.set("dns.length", f.12);
        }
        f.set("dns.id", format!("0x{id:04x}"));
        f.set("dns.flags", format!("0x{flags:04x}"));
        f.5.dns.push(crate::dns_match::Tx {
            id,
            response: flags & 0x8000 != 0,
            shown: false,
        });
    }
}

/// The four counts of the header, under the names of a dynamic update (opcode 5) when it is one.
fn count_fields(d: &[u8], update: bool, f: &mut Fields) -> [Option<u16>; 4] {
    let counts = [be16(d, 4), be16(d, 6), be16(d, 8), be16(d, 10)];
    let names = if update {
        [
            "dns.count.zones",
            "dns.count.prerequisites",
            "dns.count.updates",
            "dns.count.add_rr",
        ]
    } else {
        [
            "dns.count.queries",
            "dns.count.answers",
            "dns.count.auth_rr",
            "dns.count.add_rr",
        ]
    };
    for (name, count) in names.into_iter().zip(counts) {
        set_opt(f, name, count);
    }
    counts
}

/// Adds the fields; false when the message ends before its records do.
fn parse(d: &[u8], (mdns, tcp): (bool, bool), f: &mut Fields) -> bool {
    // id and flags are added together, and only once both are present.
    header_fields(d, tcp, f);
    let opcode = be16(d, 2).map(|flags| (flags >> 11) & 0xf);
    let [qd, an, ns, ar] = count_fields(d, opcode == Some(5), f);
    let (Some(qd), Some(an), Some(ns), Some(ar)) = (qd, an, ns, ar) else {
        return false;
    };
    // A header-only DNS Stateful Operations message is malformed.
    if opcode == Some(6) && d.len() == 12 {
        return false;
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        let Some((n, after, labels, raw)) = owner(d, pos, f) else {
            return false;
        };
        // Name, type and class are added as one unit: a question cut anywhere inside gives nothing.
        let (Some(t), Some(class)) = (be16(d, after), be16(d, after + 2)) else {
            return false;
        };
        // A one character name counts as no name at all, the root as its own six characters.
        let (len, labels) = if raw == 1 { (0, 0) } else { (raw, labels) };
        f.set("dns.qry.name", n);
        f.set("dns.qry.name.len", len);
        f.set("dns.count.labels", labels);
        f.set("dns.qry.type", t);
        let class = class_bit("dns.qry.qu", class, mdns && !tcp, f);
        f.set("dns.qry.class", format!("0x{class:04x}"));
        pos = after + 4;
    }
    for _ in 0..(u32::from(an) + u32::from(ns) + u32::from(ar)) {
        let Some((owner_name, after, _, _)) = owner(d, pos, f) else {
            return false;
        };
        let (Some(t), Some(class), Some(rdlen)) =
            (be16(d, after), be16(d, after + 2), be16(d, after + 8))
        else {
            return false;
        };
        // mDNS keeps the cache-flush flag in the top bit of the class; plain DNS does not.
        let cache_flush = class & 0x8000 != 0;
        let class = if mdns && !tcp { class & 0x7fff } else { class };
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
        record_fields(d, after, (owner_name, t, class, rdlen), (mdns, tcp), f);
        if mdns && !tcp {
            f.set("dns.resp.cache_flush", flag(cache_flush, f.compat()));
        }
        // A record without data has nothing more to read.
        if rdlen > 0 {
            // tshark reads the address from the first four bytes whatever the data length says.
            // 4.0 shows an A address regardless of the resource record class; later versions know
            // the Internet class (an address) and CHAOS (a domain and an octal address), and
            // mark the data of any other class as undecoded.
            if t == 1 && !a_record(d, (rdata, rdlen), class, f) {
                return false;
            }
            if !rdata_parses(d, (t, after - pos), (rdata, rdlen), fits, f) {
                return false;
            }
        }
        pos = rdata + rdlen;
    }
    // The fields of the pairing are shown for a message whose records were all read: a length
    // over TCP that is more than the segment holds ends the message, but only after them.
    if let Some(tx) = f.5.dns.last_mut() {
        tx.shown = true;
    }
    crate::dns_rr::extraneous(d, pos, f);
    // (nothing looks at bytes behind the records when the capture ends before them)
    pos >= f.12 || d.len() >= f.12 || pos > d.len()
}

/// `DNS` over TCP: each message is preceded by its two byte length, and a segment may hold
/// several. The first `skip` bytes are the end of a message that began in an earlier segment of
/// the same direction (they show nothing). A message whose length runs past the end of the
/// segment is dissected as far as it goes. `wire`: the segment's length, which is more than `d`
/// when the capture cut it. Returns where such a message starts and where it ends (`None` when
/// the segment ends between messages or with a lone byte, which is dropped).
pub(crate) fn dissect_tcp(
    d: &[u8],
    skip: usize,
    wire: usize,
    mdns: bool,
    f: &mut Fields,
) -> Option<(usize, usize)> {
    if skip >= d.len() {
        return None;
    }
    let mut pos = skip;
    let before = f.0.len();
    while let Some(len) = be16(d, pos) {
        let (start, len) = (pos + 2, usize::from(len));
        pos = start + len;
        if let Some(msg) = d.get(start..pos.min(d.len())) {
            f.16 = Some(wire.saturating_sub(start));
            framed(msg, len, mdns, f);
            f.16 = None;
        }
        if pos > d.len() {
            // The conversation puts the message together and then replaces the `dns.*` fields of
            // the segment: what else the records gave has to go here.
            let mut i = 0;
            f.0.retain(|(name, _)| {
                i += 1;
                i <= before || !(crate::tls::is_field(name) || *name == crate::http::MALFORMED)
            });
            return Some((start - 2, pos));
        }
    }
    // The next length does not fit in the segment, or in what was captured of it.
    if pos < wire {
        on_its_own(f, |f| {
            if pos + 2 > wire && pos < d.len() {
                f.unreassembled();
            } else {
                f.exception(true);
            }
        });
    }
    None
}

/// One message over TCP: `d` is what is there of its `len` bytes.
fn framed(d: &[u8], len: usize, mdns: bool, f: &mut Fields) {
    f.12 = len;
    on_its_own(f, |f| {
        // As over UDP, the identifier and the flags are read before the protocol is there.
        if f.check((d.len(), len), 2) && f.check((d.len(), len), 4) {
            if f.reads_layers() || f.reads_later() {
                f.note_dns_over_tcp(d, len);
            }
            dissect_in(d, mdns, true, f);
        }
    });
}

/// An exception in one message does not stop the next one of the same segment.
fn on_its_own(f: &mut Fields, dissect: impl FnOnce(&mut Fields)) {
    if !f.thrown() {
        return dissect(f);
    }
    let mut before = std::mem::take(&mut f.11);
    dissect(f);
    before.append(&mut f.11);
    f.11 = before;
}

/// Dissects every complete length-prefixed message at the start of `d` and returns where the
/// unconsumed rest begins: an incomplete message, or a single byte that could be the start of a
/// length.
pub(crate) fn dissect_pdus(d: &[u8], mdns: bool, f: &mut Fields) -> usize {
    let mut pos = 0usize;
    while let Some(len) = be16(d, pos) {
        let end = pos + 2 + usize::from(len);
        let Some(msg) = d.get(pos + 2..end) else {
            break;
        };
        framed(msg, msg.len(), mdns, f);
        pos = end;
    }
    pos
}

#[cfg(test)]
mod tests {
    #[test]
    fn heuristic_on_4_0_ignores_the_room_for_the_records() {
        // #1030: a response header with one question and a lone label length, observed on 4.0.17.
        let d = [0x4b, 0xd0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'w'];
        assert!(heuristic(&d, 14, crate::Compat::V40));
        assert!(heuristic(&d, 23, crate::Compat::V40));
        assert!(!heuristic(&d, 14, crate::Compat::V42));
        // An empty response passes on 4.0.17 only; a 13th byte is still needed.
        let mut empty = [0u8; 13];
        empty[2] = 0x81;
        assert!(heuristic(&empty, 13, crate::Compat::V40));
        assert!(!heuristic(&empty, 13, crate::Compat::V44));
        assert!(!heuristic(&empty[..12], 12, crate::Compat::V40));
    }

    use super::*;

    #[test]
    fn render_follows_glib_units() {
        assert_eq!(render(b"\xc0\xaf"), "/");
        assert_eq!(render(b"\xc0\x80"), "\\u0000");
        assert_eq!(render(b"\xf4\xad"), "\u{fffd}");
        assert_eq!(render(b"\xf4\x90\x80\x80"), "\u{fffd}");
        assert_eq!(render(b"\xe0\x80"), "\u{fffd}");
        assert_eq!(render(b"\xe2(\xa1"), "\u{fffd}(\u{fffd}");
        assert_eq!(render(b"caf\xc3\xa9"), "caf\u{e9}");
    }

    /// Overlapping SVCB records whose `ipv4hint` lists all run to the end of the message: the
    /// fields stop at tshark's limit of a million tree items and the message ends malformed.
    #[test]
    fn overlapping_hint_lists_stop_at_the_item_limit() {
        let (count, size) = (2900usize, 60_000usize);
        let mut d = vec![0u8; 12];
        d[0..2].copy_from_slice(&1u16.to_be_bytes());
        d[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        d[6..8].copy_from_slice(&(count as u16).to_be_bytes());
        for _ in 0..count {
            d.extend_from_slice(&[0, 0, 64, 0, 1, 0, 0, 0, 0, 0, 7, 0, 1, 0, 0, 4, 0, 0]);
        }
        d.resize(size, 0);
        for i in 0..count {
            let value = 12 + i * 18 + 18;
            let len = ((size - value) / 4 * 4) as u16;
            d[value - 2..value].copy_from_slice(&len.to_be_bytes());
        }
        let mut f = Fields::scratch(crate::Compat::V46);
        f.12 = d.len();
        assert!(!parse(&d, (false, false), &mut f));
        assert!(f.0.len() < 1_000_100, "{} fields", f.0.len());
        assert!(f.0.len() > 900_000);
        assert_eq!(f.11.last(), Some(&"_ws.malformed"));

        // The limit does not depend on the fields asked for.
        let plan = crate::dissect::FieldPlan::new(["dns.id"].into_iter());
        let mut few = Fields::scratch_for(crate::Compat::V46, &plan);
        few.12 = d.len();
        assert!(!parse(&d, (false, false), &mut few));
        assert_eq!(few.0, [("dns.id", "0x0001".to_string())]);
        assert_eq!(few.11.last(), Some(&"_ws.malformed"));
    }

    /// The data of an `A` record by class: an address, a CHAOS domain and number, or nothing.
    #[test]
    fn a_record_data_follows_the_class() {
        let host = b"\x04host\x05local\x00";
        let run = |compat, class, data: &[u8]| {
            let mut d = host.to_vec();
            d.extend_from_slice(data);
            let mut f = Fields::scratch(compat);
            f.12 = d.len();
            let more = a_record(&d, (host.len(), 2), class, &mut f);
            (more, f.0.clone())
        };
        let v = crate::Compat::V46;
        let (more, got) = run(v, 1, &[1, 2, 3, 4]);
        assert!(more);
        assert_eq!(got, [("dns.a", "1.2.3.4".to_string())]);

        let mut chaos = host.to_vec();
        chaos.extend_from_slice(&[1, 2]);
        let (more, got) = run(v, 3, &chaos);
        assert!(more);
        assert_eq!(got[0], ("dns.a.ch.domain", "host.local".to_string()));
        assert_eq!(got[1].0, "dns.a.ch.addr");

        // The name without its two bytes: the domain shows and the message ends malformed.
        let (more, got) = run(v, 3, host);
        assert!(!more);
        assert_eq!(got, [("dns.a.ch.domain", "host.local".to_string())]);

        let (more, got) = run(v, 4, &[1, 2, 3, 4]);
        assert!(more);
        assert_eq!(got, [("dns.a.class.undecoded", "1".to_string())]);

        // 4.0 shows an address whatever the class.
        let (more, got) = run(crate::Compat::V40, 3, &[1, 2, 3, 4]);
        assert!(more);
        assert_eq!(got, [("dns.a", "1.2.3.4".to_string())]);
    }

    #[test]
    fn txt_text_stops_at_nul() {
        assert_eq!(txt_text(b"a\0b"), "a");
        assert_eq!(txt_text(b"\x08\xc3"), "\u{8}\u{fffd}");
    }

    #[test]
    fn aaaa_formats_ipv4_compatible_addresses_with_dotted_tail() {
        let cases = [
            (
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 173, 0, 0, 1],
                "::173.0.0.1",
            ),
            (
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 173, 0, 0, 1],
                "::ffff:173.0.0.1",
            ),
            ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], "::1"),
            ([0; 16], "::"),
            (
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                "2001:db8::1",
            ),
        ];
        for (addr, expected) in cases {
            let mut f = Fields::scratch(crate::Compat::V46);
            f.12 = addr.len();
            assert!(rdata_parses(&addr, (28, 1), (0, addr.len()), true, &mut f));
            assert_eq!(f.0, [("dns.aaaa", expected.to_string())]);
        }
    }
}
