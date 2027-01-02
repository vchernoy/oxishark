//! Fields of ICMP messages beyond the type and code: RFC 792, 950, 1256 and 4884 (extensions).
//!
//! A field is shown once every byte it covers is captured, in the order of the message, whatever
//! the reported length says; behaviour observed on tshark 4.2.2 (see `docs/tshark-behaviour.md`).

use super::{Compat, Fields, HeaderPresence, be16, be32, byte, ipv4_addr, ipv6_addr, mac, slice};

/// Lowercase hexadecimal digits of `bytes`, as `-T fields` prints a byte string.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Whether the Internet checksum over `data` (its own checksum field included) verifies.
fn checksum_holds(data: &[u8]) -> bool {
    let mut sum = data.chunks(2).fold(0u32, |sum, pair| {
        let high = u32::from(pair.first().copied().unwrap_or(0));
        sum + (high << 8 | u32::from(pair.get(1).copied().unwrap_or(0)))
    });
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// A checksum status: 0 bad, 1 good, 2 unverified (some of the covered bytes are not captured).
fn checksum_status(data: &[u8], reported: usize) -> u8 {
    if data.len() == reported {
        u8::from(checksum_holds(data))
    } else {
        2
    }
}

/// The fields of an ICMP message, after `icmp.type` and `icmp.code`. `d` is what is captured of
/// the message and `reported` its length on the wire.
pub(super) fn message(d: &[u8], reported: usize, context: (bool, bool), f: &mut Fields) {
    let (quoted, fragmented) = context;
    let Some(kind) = byte(d, 0) else { return };
    let code = byte(d, 1).unwrap_or(0);
    if let Some(sum) = be16(d, 2) {
        f.set_text("icmp.checksum", || format!("0x{sum:04x}"));
        // A message quoted inside an error or split in fragments is never verified.
        let status = if quoted || fragmented {
            2
        } else {
            checksum_status(d, reported)
        };
        f.set("icmp.checksum.status", status);
        if status == 0 {
            f.set("icmp.checksum_bad", 1);
        }
    }
    match kind {
        0 | 8 | 13..=18 => {
            identifiers(d, f);
            if !quoted {
                f.note_echo(d.get(8..).unwrap_or_default());
            }
            if kind < 9 && d.len() > 8 {
                f.listed_layer("data");
            }
        }
        _ => {}
    }
    match kind {
        13 | 14 => {
            for (at, name) in [
                (8, "icmp.originate_timestamp"),
                (12, "icmp.receive_timestamp"),
                (16, "icmp.transmit_timestamp"),
            ] {
                if let Some(v) = be32(d, at) {
                    f.set(name, v);
                }
            }
        }
        17 | 18 => {
            if let Some(a) = slice(d, 8, 4) {
                f.set_text("icmp.address_mask", || ipv4_addr(a));
            }
        }
        5 => {
            if let Some(a) = slice(d, 4, 4) {
                f.set_text("icmp.redir_gw", || ipv4_addr(a));
            }
        }
        9 => router_advertisement(d, reported, quoted, f),
        3 | 11 | 12 => error_header(d, kind, code, f),
        _ => {}
    }
}

/// RFC 4884: where the extension structure of an error starts, from the start of the message: at the
/// length in its sixth byte (in words, a redirect has its gateway there), or at 128 bytes when that
/// is zero, from 4.4 on also when it is less. tshark looks for one only when the message reports more
/// than 128 bytes after its header and the quoted packet at most 128 in its third and fourth byte
/// (the IPv4 total length, read whatever the version is).
fn extension_start(d: &[u8], reported: usize, compat: Compat) -> Option<usize> {
    if !matches!(byte(d, 0)?, 3..=5 | 11 | 12)
        || reported.saturating_sub(8) <= 128
        || be16(d, 10)? > 128
    {
        return None;
    }
    let length = 4 * usize::from(byte(d, 5)?);
    Some(if length == 0 || !compat.is_40_or_42() {
        8 + length.max(128)
    } else {
        8 + length
    })
}

/// Whether the length of the original datagram points past the end of an error message, which tshark
/// calls malformed (#1242). `ICMPv6` counts units of eight bytes, and tshark reads the byte as a signed
/// number: a negative one counts back from the end of the message.
pub(super) fn length_past_end(d: &[u8], reported: usize, v6: bool, compat: Compat) -> bool {
    if !v6 {
        return extension_start(d, reported, compat).is_some_and(|start| start > reported);
    }
    let (Some(1 | 3), Some(units @ 1..)) = (byte(d, 0), byte(d, 4)) else {
        return false;
    };
    let start = 8 + 8 * i32::from(i8::from_be_bytes([units]));
    start.unsigned_abs() as usize > reported
}

/// Whether all of the packet an error quotes is captured, by the length in its header. `false` too
/// for an ICMP error that quotes IPv6 and when the header gives no length.
pub(super) fn quote_is_whole(quote: &[u8], v6: bool) -> bool {
    let end = match (v6, quote.first().map(|b| b >> 4)) {
        (false, Some(4)) => be16(quote, 2).filter(|&n| n >= 20).map(usize::from),
        (true, Some(6)) => be16(quote, 4)
            .filter(|&n| n > 0)
            .map(|n| 40 + usize::from(n)),
        _ => None,
    };
    end.is_some_and(|end| quote.len() >= end)
}

fn identifiers(d: &[u8], f: &mut Fields) {
    if let Some(id) = be16(d, 4) {
        f.set("icmp.ident", id);
        f.set("icmp.ident_le", id.swap_bytes());
    }
    if let Some(seq) = be16(d, 6) {
        f.set("icmp.seq", seq);
        f.set("icmp.seq_le", seq.swap_bytes());
    }
}

/// RFC 1256: the count, entry size and lifetime, then (for two-word entries) address and preference.
fn router_advertisement(d: &[u8], reported: usize, quoted: bool, f: &mut Fields) {
    if let Some(n) = byte(d, 4) {
        f.set("icmp.num_addrs", n);
    }
    let size = byte(d, 5);
    if let Some(n) = size {
        f.set("icmp.addr_entry_size", n);
    }
    if let Some(v) = be16(d, 6) {
        f.set("icmp.lifetime", v);
    }
    if size != Some(2) {
        return;
    }
    for i in 0..usize::from(byte(d, 4).unwrap_or(0)) {
        let at = 8 + 8 * i;
        if let Some(a) = slice(d, at, 4) {
            f.set_text("icmp.router_address", || ipv4_addr(a));
        }
        if let Some(v) = be32(d, at + 4) {
            f.set("icmp.pref_level", i32::from_be_bytes(v.to_be_bytes()));
        }
        if d.len() < at + 8 {
            // The address and the preference are read one after the other.
            let sizes = (d.len(), reported);
            if !quoted && !f.thrown() && f.check(sizes, at + 4) {
                f.check(sizes, at + 8);
            }
            break;
        }
    }
}

/// The word after the checksum of an error message: unused bytes, a pointer or an MTU, and the
/// RFC 4884 length of the original datagram (in words) when it is not zero.
fn error_header(d: &[u8], kind: u8, code: u8, f: &mut Fields) {
    let words = byte(d, 5).unwrap_or(0);
    let unused = |f: &mut Fields, at: usize, n: usize| {
        if let Some(b) = slice(d, at, n) {
            f.set_text("icmp.unused", || hex(b));
        }
    };
    let length = |f: &mut Fields| {
        if words != 0 && d.len() >= 6 {
            f.set("icmp.length", words);
            f.set("icmp.length.original_datagram", u16::from(words) * 4);
        }
    };
    match (kind, code) {
        (12, _) => {
            if let Some(p) = byte(d, 4) {
                f.set("icmp.pointer", p);
            }
            if words == 0 {
                unused(f, 5, 3);
            } else {
                length(f);
                unused(f, 6, 2);
            }
        }
        (3, 4) => {
            if words == 0 {
                unused(f, 4, 2);
            } else {
                unused(f, 4, 1);
                length(f);
            }
            if let Some(mtu) = be16(d, 6) {
                f.set("icmp.mtu", mtu);
            }
        }
        _ => {
            if words == 0 {
                unused(f, 4, 4);
            } else {
                unused(f, 4, 1);
                length(f);
                unused(f, 6, 2);
            }
        }
    }
}

/// RFC 4884: the extension structure after the original datagram of an error message, if there is
/// one (see [`extension_start`]). A capture that ends before all that tshark reads of it is short.
pub(super) fn extension(d: &[u8], reported: usize, f: &mut Fields) {
    let Some(start) = extension_start(d, reported, f.compat()).filter(|&start| start <= reported)
    else {
        return;
    };
    if start > d.len() {
        f.exception(true);
        return;
    }
    f.set("icmp.ext", 1);
    if reported - start < 4 {
        return;
    }
    let version = byte(d, start).map(|first| first >> 4);
    if let Some(version) = version {
        f.set("icmp.ext.version", version);
    }
    if let Some(word) = be16(d, start) {
        f.set_text("icmp.ext.res", || format!("0x{:04x}", word & 0x0fff));
    }
    // The checksum covers the whole structure: without the end of it there is no item, but a zero
    // is not verified.
    let sum = be16(d, start + 2).filter(|&sum| sum == 0 || d.len() >= reported);
    let Some(sum) = sum else {
        f.exception(true);
        return;
    };
    f.set_text("icmp.ext.checksum", || format!("0x{sum:04x}"));
    let status = if sum == 0 {
        3
    } else {
        checksum_status(d.get(start..).unwrap_or_default(), reported - start)
    };
    f.set("icmp.ext.checksum.status", status);
    if status == 0 {
        f.set("icmp.ext.checksum_bad", 1);
    }
    // The objects of an unknown version are not read.
    if matches!(version, Some(1 | 2)) {
        if let Err(stop) = extension_objects(d, start + 4, reported, f) {
            f.exception(matches!(stop, Stop::Short));
        }
    }
}

/// Why tshark stops reading the objects of an extension structure.
#[derive(Clone, Copy)]
enum Stop {
    /// The capture ends inside a field.
    Short,
    /// The message does, or a value makes no sense.
    Malformed,
}

/// The fields of an object in their order. They may go on behind the end of the object: only the
/// message ends them.
struct Reader<'a> {
    d: &'a [u8],
    reported: usize,
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Stop> {
        if self.at + n > self.reported {
            return Err(Stop::Malformed);
        }
        let bytes = slice(self.d, self.at, n).ok_or(Stop::Short)?;
        self.at += n;
        Ok(bytes)
    }

    fn number(&mut self, n: usize) -> Result<u32, Stop> {
        Ok(self.take(n)?.iter().fold(0, |v, &b| v << 8 | u32::from(b)))
    }
}

/// The objects of an extension structure from `at` on. Up to 4.2 one is shown when all of it is
/// captured, later on each of its fields.
fn extension_objects(d: &[u8], mut at: usize, reported: usize, f: &mut Fields) -> Result<(), Stop> {
    let whole_objects = f.compat().is_40_or_42();
    while at + 4 <= reported {
        if whole_objects {
            Reader { d, reported, at }.take(4)?;
            let length = be16(d, at).map_or(0, usize::from);
            Reader { d, reported, at }.take(length.min(reported - at))?;
        }
        let mut object = Reader { d, reported, at };
        let length = object.number(2)? as usize;
        f.set("icmp.ext.length", length);
        let class = object.number(1)?;
        f.set("icmp.ext.class", class);
        let ctype = object.number(1)?;
        // A length that leaves out the header, or does not fit, is an expert item on 4.6.10.
        if (length < 4 || at + length > reported) && !f.compat().follows_nested_errors() {
            f.9.mark(HeaderPresence::MALFORMED);
        }
        if length < 4 {
            return Ok(());
        }
        f.set("icmp.ext.ctype", ctype);
        // An unknown type of the first two classes shows the type a second time.
        if class < 2 && ctype != 1 {
            f.set("icmp.ext.ctype", ctype);
        }
        let size = (length - 4).min(reported - object.at);
        match class {
            1 if ctype == 1 => mpls_stack(object, size, f)?,
            2 => interface_information(ctype, object, (at + length).min(reported), f)?,
            3 => interface_identification(ctype, object, length - 4, f)?,
            _ if size > 0 => {
                let data = object.take(size)?;
                f.set_text("icmp.ext.data", || hex(data));
            }
            _ => {}
        }
        at += length;
        // The capture ends in a part of the object that no field needed: it is not short.
        if at > d.len() {
            return Ok(());
        }
    }
    Ok(())
}

/// RFC 4950: label stack entries of four bytes, and a rest shorter than that as data.
fn mpls_stack(mut data: Reader<'_>, size: usize, f: &mut Fields) -> Result<(), Stop> {
    for _ in 0..size / 4 {
        let word = data.number(3)?;
        f.set("icmp.mpls.label", word >> 4);
        f.set("icmp.mpls.exp", (word >> 1) & 7);
        f.set("icmp.mpls.s", boolean(f, word & 1 != 0));
        f.set("icmp.mpls.ttl", data.number(1)?);
    }
    if size % 4 != 0 {
        let rest = data.take(size % 4)?;
        f.set_text("icmp.mpls.data", || hex(rest));
    }
    Ok(())
}

/// A name as tshark shows it: up to the first NUL, with a replacement character for each byte that
/// is not ASCII.
fn text(bytes: &[u8]) -> String {
    let name = bytes.iter().take_while(|&&b| b != 0);
    name.map(|&b| {
        if b < 0x80 {
            char::from(b)
        } else {
            char::REPLACEMENT_CHARACTER
        }
    })
    .collect()
}

/// RFC 5837 interface information: the type byte holds the role and four presence flags, the data
/// the index, address, name and MTU that they announce, in this order. `end`: of the object, or of
/// the message if that is first.
fn interface_information(
    ctype: u32,
    mut data: Reader<'_>,
    end: usize,
    f: &mut Fields,
) -> Result<(), Stop> {
    f.set("icmp.int_info.role", ctype >> 6);
    f.set("icmp.int_info.reserved", (ctype >> 4) & 3);
    f.set("icmp.int_info.ifindex", boolean(f, ctype & 8 != 0));
    f.set("icmp.int_info.ipaddr", boolean(f, ctype & 4 != 0));
    f.set("icmp.int_info.name_present", boolean(f, ctype & 2 != 0));
    f.set("icmp.int_info.mtu_present", boolean(f, ctype & 1 != 0));
    let whole_fields = f.compat().is_40_or_42();
    if ctype & 8 != 0 {
        f.set("icmp.int_info.index", data.number(4)?);
    }
    if ctype & 4 != 0 && data.at + 2 <= end {
        if whole_fields {
            let size = if be16(data.d, data.at) == Some(1) {
                4
            } else {
                16
            };
            Reader { ..data }.take(4 + size)?;
        }
        let afi = data.number(2)?;
        f.set("icmp.int_info.afi", afi);
        match afi {
            1 => {
                data.take(2)?; // (reserved)
                let address = data.take(4)?;
                f.set_text("icmp.int_info.ipv4", || ipv4_addr(address));
            }
            2 => {
                data.take(2)?;
                let address = data.take(16)?;
                f.set_text("icmp.int_info.ipv6", || ipv6_addr(address));
            }
            _ => {
                data.take(2)?;
                return unknown_family(data, end, f);
            }
        }
    }
    if ctype & 2 != 0 && !interface_name(&mut data, end, f)? {
        return Ok(());
    }
    if ctype & 1 != 0 {
        f.set("icmp.int_info.mtu", data.number(4)?);
    }
    Ok(())
}

/// What tshark reads of an interface information object behind the header of an address whose family
/// is not known. Nothing of it is shown.
fn unknown_family(mut data: Reader<'_>, end: usize, f: &Fields) -> Result<(), Stop> {
    // One byte too many or too few is read behind the header, two are malformed: up to 4.6.9 when the
    // object goes on, later when it ended before.
    let rest = end.abs_diff(data.at);
    if rest > 1 && f.compat().follows_nested_errors() == (end > data.at) {
        return Err(Stop::Malformed);
    }
    data.take(rest).map(|_| ())
}

/// The name in an interface information object: a length that counts itself, and the name padded
/// with zeros. False when the rest of the object is not read.
fn interface_name(data: &mut Reader<'_>, end: usize, f: &mut Fields) -> Result<bool, Stop> {
    let start = data.at;
    let length = data.number(1)? as usize;
    if start >= end {
        // (what follows is read from the last byte of the object on)
        data.at = if start == end { start - 1 } else { start };
        return Ok(true);
    }
    if length == 0 && !f.compat().follows_nested_errors() {
        // (an expert item, and the end of the object)
        f.9.mark(HeaderPresence::MALFORMED);
        return Ok(false);
    }
    if f.compat().is_40_or_42() {
        Reader { at: start, ..*data }.take(length)?;
    }
    f.set("icmp.int_info.name_length", length);
    // Without a length it is all that is left of the message, and is read again as what follows.
    // A length that leaves no byte of the object behind the name shows no name.
    let size = match length {
        0 => data.d.len().saturating_sub(data.at).max(1),
        _ if start + length < end => length - 1,
        _ => return Ok(true),
    };
    f.set("icmp.int_info.name", text(data.take(size)?));
    if length == 0 {
        data.at = start;
    }
    Ok(true)
}

/// RFC 5837 interface identification: a name, an index or an address with its family.
fn interface_identification(
    ctype: u32,
    mut data: Reader<'_>,
    size: usize,
    f: &mut Fields,
) -> Result<(), Stop> {
    if data.at >= data.reported {
        return Ok(());
    }
    match ctype {
        1 => {
            f.set("icmp.int_ident.name", text(data.take(size)?));
        }
        2 => f.set("icmp.int_ident.index", data.number(4)?),
        3 => {
            let afi = data.number(2)?;
            f.set("icmp.int_ident.afi", afi);
            let length = data.number(1)? as usize;
            f.set("icmp.int_ident.addr_length", length);
            let reserved = data.take(1)?;
            f.set_text("icmp.int_ident.reserved", || hex(reserved));
            // As many addresses as the length holds, and the message.
            let rest = data.reported - data.at;
            match afi {
                1 => {
                    for _ in 0..length.min(rest) / 4 {
                        let address = data.take(4)?;
                        f.set_text("icmp.int_ident.ipv4", || ipv4_addr(address));
                    }
                }
                2 => {
                    for _ in 0..length.min(rest) / 16 {
                        let address = data.take(16)?;
                        f.set_text("icmp.int_ident.ipv6", || ipv6_addr(address));
                    }
                }
                _ => {
                    // (all the rest of the message)
                    let address = data.take(rest)?;
                    f.set_text("icmp.int_ident.address", || match address {
                        [] => "<MISSING>".to_string(),
                        _ => hex(address),
                    });
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// `ICMPv6` (RFC 4443): the checksum, which covers a pseudo-header of the addresses, and the
/// identifier and sequence number of echo messages.
pub(super) fn message_v6(d: &[u8], reported: usize, context: (bool, bool), f: &mut Fields) {
    let (quoted, fragmented) = context;
    let Some(kind) = byte(d, 0) else { return };
    if let Some(sum) = be16(d, 2) {
        f.set_text("icmpv6.checksum", || format!("0x{sum:04x}"));
        let status = match f.ip_addresses() {
            Some((src, dst)) if !quoted && !fragmented && d.len() == reported => {
                u8::from(v6_checksum_holds(src, dst, d))
            }
            _ => 2,
        };
        f.set("icmpv6.checksum.status", status);
        if status == 0 {
            f.set("icmpv6.checksum_bad.expert", 1);
        }
    }
    if matches!(kind, 128 | 129) {
        if !quoted {
            f.note_echo(d.get(8..).unwrap_or_default());
        }
        if d.len() > 8 {
            f.listed_layer("data");
        }
        if let Some(id) = be16(d, 4) {
            f.set_text("icmpv6.echo.identifier", || format!("0x{id:04x}"));
        }
        if let Some(seq) = be16(d, 6) {
            f.set("icmpv6.echo.sequence_number", seq);
        }
    }
    neighbor_message(kind, d, f);
    error_word(kind, d, f);
    let need = multicast_listener(kind, d, reported, f);
    if !quoted {
        f.check((d.len(), reported), need);
    }
}

/// Multicast Listener Discovery: version 1 queries, reports and done messages (RFC 2710), version 2
/// queries and reports (RFC 3810). A query of 28 bytes or more is version 2. Returns how many bytes
/// its reads need, as far as they get.
fn multicast_listener(kind: u8, d: &[u8], reported: usize, f: &mut Fields) -> usize {
    let mut need = 0;
    let v2_query = kind == 130 && d.len() >= 28;
    match kind {
        130..=132 => {
            if let Some(v) = be16(d, 4) {
                if v2_query {
                    // RFC 3810 section 5.1.3: a code from 0x8000 is a floating-point delay.
                    let delay = if v < 0x8000 {
                        u32::from(v)
                    } else {
                        (u32::from(v & 0xfff) | 0x1000) << (((v >> 12) & 7) + 3)
                    };
                    f.set("icmpv6.mld.maximum_response_code", delay);
                } else {
                    f.set("icmpv6.mld.maximum_response_delay", v);
                }
            }
            if let Some(r) = slice(d, 6, 2) {
                f.set_text("icmpv6.reserved", || hex(r));
            }
            if let Some(a) = ipv6_at(d, 8) {
                f.set("icmpv6.mld.multicast_address", a);
            }
        }
        143 => {
            if let Some(r) = slice(d, 4, 2) {
                f.set_text("icmpv6.reserved", || hex(r));
            }
            if let Some(n) = be16(d, 6) {
                f.set("icmpv6.mldr.nb_mcast_records", n);
                need = address_records(d, reported, f);
            }
        }
        _ => {}
    }
    if v2_query {
        need = query_v2(d, f);
    }
    need
}

fn query_v2(d: &[u8], f: &mut Fields) -> usize {
    if let Some(v) = byte(d, 24) {
        f.set_text("icmpv6.mld.flag", || format!("0x{v:02x}"));
        f.set("icmpv6.mld.flag.s", boolean(f, v & 8 != 0));
        f.set("icmpv6.mld.flag.qrv", v & 7);
        f.set("icmpv6.mld.flag.reserved", v >> 4);
    }
    if let Some(v) = byte(d, 25) {
        // RFC 3810 section 5.1.9: a code from 128 is a floating-point interval.
        let interval = if v < 128 {
            u32::from(v)
        } else {
            (u32::from(v & 0xf) | 0x10) << (((v >> 4) & 7) + 3)
        };
        f.set("icmpv6.mld.qqi", interval);
    }
    if let Some(n) = be16(d, 26) {
        f.set("icmpv6.mld.nb_sources", n);
        for i in 0..usize::from(n) {
            let Some(a) = ipv6_at(d, 28 + 16 * i) else {
                return 44 + 16 * i;
            };
            f.set("icmpv6.mld.source_address", a);
        }
    }
    0
}

/// The multicast address records of an `MLDv2` report: up to the end of the message, whatever
/// number of records it announces (observed on tshark 4.2.2). Returns the end of the first read that
/// does not fit, or 0.
fn address_records(d: &[u8], reported: usize, f: &mut Fields) -> usize {
    let mut at = 8;
    while at < reported {
        let Some(record_type) = byte(d, at) else {
            return at + 1;
        };
        f.set("icmpv6.mldr.mar", 1);
        f.set("icmpv6.mldr.mar.record_type", record_type);
        let Some(aux) = byte(d, at + 1) else {
            return at + 2;
        };
        f.set("icmpv6.mldr.mar.aux_data_len", aux);
        let Some(sources) = be16(d, at + 2) else {
            return at + 4;
        };
        f.set("icmpv6.mldr.mar.nb_sources", sources);
        let Some(group) = ipv6_at(d, at + 4) else {
            return at + 20;
        };
        f.set("icmpv6.mldr.mar.multicast_address", group);
        at += 20;
        for _ in 0..sources {
            let Some(a) = ipv6_at(d, at) else {
                return at + 16;
            };
            f.set("icmpv6.mldr.mar.source_address", a);
            at += 16;
        }
        let aux = usize::from(aux) * 4;
        if aux > 0 {
            let Some(data) = slice(d, at, aux) else {
                return at + aux;
            };
            f.set_text("icmpv6.mldr.mar.auxiliary_data", || hex(data));
        }
        at += aux;
    }
    0
}

/// The word after the checksum of an `ICMPv6` error: the path MTU, the pointer, or reserved bytes.
fn error_word(kind: u8, d: &[u8], f: &mut Fields) {
    match kind {
        1 | 3 => {
            // RFC 4884: the first byte is the length of the original datagram when it is not zero.
            let length = usize::from(byte(d, 4).is_some_and(|units| units != 0));
            if let Some(r) = slice(d, 4 + length, 4 - length) {
                f.set_text("icmpv6.reserved", || hex(r));
            }
        }
        2 => {
            if let Some(v) = be32(d, 4) {
                f.set("icmpv6.mtu", v);
            }
        }
        4 => {
            if let Some(v) = be32(d, 4) {
                f.set("icmpv6.pointer", v);
            }
        }
        _ => {}
    }
}

fn ipv6_at(d: &[u8], at: usize) -> Option<String> {
    slice(d, at, 16).map(ipv6_addr)
}

fn boolean(f: &Fields, set: bool) -> &'static str {
    super::bool_text(set, f.compat())
}

/// Neighbor discovery (RFC 4861): the fixed part of router solicitation, router advertisement,
/// neighbor solicitation and advertisement, and redirect, in message order.
fn neighbor_message(kind: u8, d: &[u8], f: &mut Fields) {
    match kind {
        133 | 135 | 137 => {
            if let Some(r) = slice(d, 4, 4) {
                f.set_text("icmpv6.reserved", || hex(r));
            }
        }
        _ => {}
    }
    match kind {
        134 => {
            if let Some(hops) = byte(d, 4) {
                f.set("icmpv6.nd.ra.cur_hop_limit", hops);
            }
            if let Some(v) = byte(d, 5) {
                f.set_text("icmpv6.nd.ra.flag", || format!("0x{v:02x}"));
                f.set("icmpv6.nd.ra.flag.m", boolean(f, v & 0x80 != 0));
                f.set("icmpv6.nd.ra.flag.o", boolean(f, v & 0x40 != 0));
                f.set("icmpv6.nd.ra.flag.h", boolean(f, v & 0x20 != 0));
                f.set("icmpv6.nd.ra.flag.prf", (v >> 3) & 3);
                f.set("icmpv6.nd.ra.flag.p", boolean(f, v & 4 != 0));
                if f.compat().is_46() {
                    f.set("icmpv6.nd.ra.flag.s", boolean(f, v & 2 != 0));
                    f.set("icmpv6.nd.ra.flag.rsv", v & 1);
                } else {
                    f.set("icmpv6.nd.ra.flag.rsv", v & 3);
                }
            }
            if let Some(v) = be16(d, 6) {
                f.set("icmpv6.nd.ra.router_lifetime", v);
            }
            if let Some(v) = be32(d, 8) {
                f.set("icmpv6.nd.ra.reachable_time", v);
            }
            if let Some(v) = be32(d, 12) {
                f.set("icmpv6.nd.ra.retrans_timer", v);
            }
        }
        135 => {
            if let Some(a) = ipv6_at(d, 8) {
                f.set("icmpv6.nd.ns.target_address", a);
            }
        }
        136 => {
            if let Some(v) = be32(d, 4) {
                f.set_text("icmpv6.nd.na.flag", || format!("0x{v:08x}"));
                f.set("icmpv6.nd.na.flag.r", boolean(f, v & 0x8000_0000 != 0));
                f.set("icmpv6.nd.na.flag.s", boolean(f, v & 0x4000_0000 != 0));
                f.set("icmpv6.nd.na.flag.o", boolean(f, v & 0x2000_0000 != 0));
                f.set("icmpv6.nd.na.flag.rsv", v & 0x1fff_ffff);
            }
            if let Some(a) = ipv6_at(d, 8) {
                f.set("icmpv6.nd.na.target_address", a);
            }
        }
        137 => {
            if let Some(a) = ipv6_at(d, 8) {
                f.set("icmpv6.nd.rd.target_address", a);
            }
            if let Some(a) = ipv6_at(d, 24) {
                f.set("icmpv6.rd.na.destination_address", a);
            }
        }
        _ => {}
    }
}

/// Where the options of a neighbor discovery message start.
pub(super) fn options_start(kind: u8) -> Option<usize> {
    match kind {
        133 => Some(8),
        134 => Some(16),
        135 | 136 => Some(24),
        137 => Some(40),
        _ => None,
    }
}

/// The options of a neighbor discovery message (RFC 4861 section 4.6, RFC 8106, RFC 4191), shown
/// as far as captured. A zero length cannot advance to the next option.
pub(super) fn neighbor_options(d: &[u8], reported: usize, kind: u8, f: &mut Fields) {
    let Some(start) = options_start(kind) else {
        return;
    };
    let sizes = (d.len(), reported);
    let mut at = start;
    if !f.check(sizes, at) {
        return;
    }
    // The option before is a DNS server list whose length leaves half an address (an even number
    // of units): a zero-length option that ends the message right behind it is not shown.
    let mut misfit = false;
    while at < reported && f.check(sizes, at + 2) {
        let (Some(ty), Some(units)) = (byte(d, at), byte(d, at + 1)) else {
            return;
        };
        if units == 0 {
            f.9.mark(super::HeaderPresence::MALFORMED);
        }
        // An option of length zero is shown as far as its two bytes are captured.
        if units == 0 && d.len() < at + 8 && misfit {
            return;
        }
        f.set("icmpv6.opt", 1);
        f.set("icmpv6.opt.type", ty);
        f.set("icmpv6.opt.length", units);
        if units == 0 {
            return;
        }
        let end = at + usize::from(units) * 8;
        option_fields(ty, units, d.get(at..).unwrap_or_default(), f);
        if ty == 31 {
            // The fixed part is read whole; the names are read as far as they go, and the end of
            // the option is not checked against the message.
            if !f.check(sizes, at + 8) || !dnssl_names(d, at, end, sizes, f) {
                return;
            }
            misfit = false;
            at = end;
            continue;
        }
        // The dissector of these options reads its fixed layout whatever the announced length is:
        // past the end of the message that is an exception, and nothing after the option is listed.
        // What the option has beyond it is an expert item, "Unknown Data" or "Invalid Option
        // Length" (#726).
        let length = usize::from(units) * 8;
        let (read, most) = match ty {
            3 => (32, 32),
            5 | 7 | 8 | 26 | 36 => (0, 8),
            6 => (0, 0),
            // The certificate path reads past every length a message shows here.
            11 => (length + 8, usize::MAX),
            // Lists of addresses behind the first eight bytes.
            9 | 10 | 25 => (
                8 + length.saturating_sub(8).next_multiple_of(16),
                usize::MAX,
            ),
            12 | 32 => (24, usize::MAX),
            13 | 33 => (16, 16),
            17 | 18 | 23 | 35 => (24, 24),
            24 | 34 => (0, 24),
            38 => {
                let read = 4 + byte(d, at + 3).map_or(0, |b| pref64_bytes(b & 7));
                (read, read)
            }
            _ => (0, usize::MAX),
        };
        if read > 0 && d.len() < reported && d.len() < at + read {
            return f.exception(true);
        }
        if read > 0 && !f.check(sizes, at + read) {
            return;
        }
        if length > most && d.len() >= reported.min(end) {
            f.9.mark(super::HeaderPresence::MALFORMED);
        }
        misfit = ty == 25 && units % 2 == 0;
        at = end;
        if !f.check(sizes, at) {
            return;
        }
    }
}

/// The search list of a DNSSL option (RFC 8106): domain names one after the other from the
/// eighth byte on. The names are read like those of DNS and are not cut at the end of the option
/// (the last one may run on into the next bytes of the message); a name that leaves the message
/// ends the dissection. A zero byte where a name should start (the padding) ends the list.
/// Returns false when the dissection ended.
fn dnssl_names(d: &[u8], at: usize, end: usize, sizes: (usize, usize), f: &mut Fields) -> bool {
    let mut pos = at + 8;
    while pos < end {
        if byte(d, pos) == Some(0) {
            break;
        }
        // A label byte of 0x80 to 0xbf is malformed as soon as it is captured, also in a message
        // cut by the snapshot length (#1103).
        if bad_label(d, pos) {
            f.exception(false);
            return false;
        }
        let Some((name, next, _, _)) = crate::dns::name_labels(d, pos) else {
            return f.check(sizes, d.len() + 1);
        };
        f.set_text("icmpv6.opt.dnssl", || name.clone());
        pos = next;
    }
    true
}

/// Whether the name at `pos` reaches a label byte of 0x80 to 0xbf in the captured bytes, before
/// its end or a pointer. Bytes from 0x40 up to 0x7f are extended labels, which the name reader
/// knows.
fn bad_label(d: &[u8], mut pos: usize) -> bool {
    loop {
        match byte(d, pos) {
            Some(len @ 0x01..=0x3f) => pos += 1 + usize::from(len),
            Some(0x41) => match byte(d, pos + 1) {
                Some(bits) => pos += 2 + (usize::from(bits).max(1) - 1) / 8 + 1,
                None => return false,
            },
            Some(0x80..=0xbf) => return true,
            _ => return false,
        }
    }
}

/// Prefix information (type 3): the fields at fixed offsets, whatever the option's length.
fn prefix_information(o: &[u8], f: &mut Fields) {
    if let Some(v) = byte(o, 2) {
        f.set("icmpv6.opt.prefix.length", v);
    }
    if let Some(v) = byte(o, 3) {
        f.set_text("icmpv6.opt.prefix.flag", || format!("0x{v:02x}"));
        f.set("icmpv6.opt.prefix.flag.l", boolean(f, v & 0x80 != 0));
        f.set("icmpv6.opt.prefix.flag.a", boolean(f, v & 0x40 != 0));
        f.set("icmpv6.opt.prefix.flag.r", boolean(f, v & 0x20 != 0));
        if f.compat().is_46() {
            f.set("icmpv6.opt.prefix.flag.p", boolean(f, v & 0x10 != 0));
            f.set("icmpv6.opt.prefix.flag.reserved", v & 0xf);
        } else {
            f.set("icmpv6.opt.prefix.flag.reserved", v & 0x1f);
        }
    }
    if let Some(v) = be32(o, 4) {
        f.set("icmpv6.opt.prefix.valid_lifetime", v);
    }
    if let Some(v) = be32(o, 8) {
        f.set("icmpv6.opt.prefix.preferred_lifetime", v);
    }
    if o.len() >= 12 {
        f.set("icmpv6.opt.reserved", 1);
    }
    if let Some(a) = ipv6_at(o, 16) {
        f.set("icmpv6.opt.prefix", a);
    }
}

/// The fields of one option. `o` is the message from the start of the option to the end of what
/// is captured: fields sit at fixed offsets, and a field is shown when its bytes are captured,
/// also past the length the option announces (observed on tshark 4.2.2).
#[allow(clippy::too_many_lines)] // one arm per option type
fn option_fields(ty: u8, units: u8, o: &[u8], f: &mut Fields) {
    let length = usize::from(units) * 8;
    // What the dissector understood of the option; the rest is "unknown data".
    let consumed = match ty {
        3 => 32,
        5 | 7 | 8 => 8,
        6 => 7,
        13 | 38 => 16,
        24 => 8 + if units <= 3 { (length - 8).min(16) } else { 0 },
        1 | 2 | 25 | 31 | 37 => length,
        _ => 0,
    };
    // A reserved field is shown once the bytes before it are captured, even if it is not.
    let reserved = |f: &mut Fields, start: usize| {
        if o.len() >= start {
            f.set("icmpv6.opt.reserved", 1);
        }
    };
    match ty {
        1 | 2 => {
            let name = if ty == 1 {
                "icmpv6.opt.src_linkaddr"
            } else {
                "icmpv6.opt.target_linkaddr"
            };
            if let Some(a) = slice(o, 2, length - 2) {
                // Only the usual six bytes are shown as a MAC address. Two units show the first
                // eight bytes when the last six are zero.
                let a = match a.split_last_chunk::<6>() {
                    Some((head, [0, 0, 0, 0, 0, 0])) if units == 2 => head,
                    _ => a,
                };
                let text = |a: &[u8]| if units == 1 { mac(a) } else { hex(a) };
                f.set_text("icmpv6.opt.linkaddr", || text(a));
                f.set_text(name, || text(a));
            }
        }
        3 => prefix_information(o, f),
        5 | 7 => {
            reserved(f, 2);
            if let Some(v) = be32(o, 4) {
                f.set(
                    if ty == 5 {
                        "icmpv6.opt.mtu"
                    } else {
                        "icmpv6.opt.advertisement_interval"
                    },
                    v,
                );
            }
        }
        24 => {
            if let Some(v) = byte(o, 2) {
                f.set("icmpv6.opt.prefix.length", v);
            }
            if let Some(v) = byte(o, 3) {
                f.set_text("icmpv6.opt.route_info.flag", || format!("0x{v:02x}"));
                f.set("icmpv6.opt.route_info.flag.route_preference", (v >> 3) & 3);
                f.set("icmpv6.opt.route_info.flag.reserved", v & 0xe7);
            }
            if let Some(v) = be32(o, 4) {
                f.set("icmpv6.opt.route_lifetime", v);
            }
            let size = consumed - 8;
            if size > 0 {
                if let Some(p) = slice(o, 8, size) {
                    let mut full = [0u8; 16];
                    if let Some(head) = full.get_mut(..size) {
                        head.copy_from_slice(p);
                    }
                    f.set("icmpv6.opt.prefix", ipv6_addr(&full));
                }
            }
        }
        8 => {
            reserved(f, 2);
            if let Some(v) = be16(o, 4) {
                f.set("icmpv6.opt.home_agent_preference", v);
            }
            if let Some(v) = be16(o, 6) {
                f.set("icmpv6.opt.home_agent_lifetime", v);
            }
        }
        37 => {
            let end = length.min(o.len());
            let text = o.get(2..end).unwrap_or_default();
            if end >= length {
                f.set_text("icmpv6.opt.captive_portal", || crate::dns_rr::text(text));
            }
        }
        38 => pref64(o, f),
        31 => {
            reserved(f, 2);
            if let Some(v) = be32(o, 4) {
                f.set("icmpv6.opt.dnssl.lifetime", v);
            }
        }
        25 => {
            reserved(f, 2);
            if let Some(v) = be32(o, 4) {
                f.set("icmpv6.opt.rdnss.lifetime", v);
            }
            for at in (8..length).step_by(16) {
                let Some(a) = ipv6_at(o, at) else { break };
                f.set("icmpv6.opt.rdnss", a);
            }
        }
        // Options whose layout tshark shows only as reserved bytes (from where they start).
        4 | 9 | 10 | 12 | 13 => reserved(f, 2),
        11 | 16 => reserved(f, 3),
        17 | 18 => reserved(f, 4),
        6 if o.len() >= 3 => {
            // The shortcut limit, then two reserved items.
            f.set("icmpv6.opt.reserved", 1);
            f.set("icmpv6.opt.reserved", 1);
        }
        _ => {}
    }
    let decoded = matches!(ty, 1..=3 | 5..=8 | 13 | 24 | 25 | 31 | 37 | 38);
    if !decoded && undecoded(ty, f.compat()) {
        f.set("icmpv6.undecoded.option", 1);
    } else if decoded && length > consumed && o.len() >= length && ty != 25 {
        f.set("icmpv6.unknown_data.expert", 1);
    }
}

/// The bytes of the prefix that a PREF64 prefix length code (RFC 8781) announces; 0 for the codes
/// that are not defined.
fn pref64_bytes(plc: u8) -> usize {
    match plc {
        0 => 12,
        1 => 8,
        2 => 7,
        3 => 6,
        4 => 5,
        5 => 4,
        _ => 0,
    }
}

/// RFC 8781: the scaled lifetime, the prefix length code and the prefix of a NAT64 option.
fn pref64(o: &[u8], f: &mut Fields) {
    let Some(word) = be16(o, 2) else { return };
    f.set("icmpv6.opt.pref64.scaled_lifetime", word >> 3);
    f.set_text("icmpv6.opt.pref64.plc", || format!("0x{:04x}", word & 7));
    let bytes = pref64_bytes(u8::try_from(word & 7).unwrap_or(7));
    if bytes == 0 {
        return;
    }
    if let Some(p) = slice(o, 4, bytes) {
        let mut full = [0u8; 16];
        if let Some(head) = full.get_mut(..bytes) {
            head.copy_from_slice(p);
        }
        f.set("icmpv6.opt.pref64.prefix", ipv6_addr(&full));
    }
}

/// Option types that tshark leaves undecoded (21 is decoded from 4.4 on).
fn undecoded(ty: u8, compat: super::Compat) -> bool {
    matches!(ty, 0 | 22 | 39..)
        || (ty == 21 && matches!(compat, super::Compat::V40 | super::Compat::V42))
}

fn v6_checksum_holds(src: &[u8], dst: &[u8], d: &[u8]) -> bool {
    let mut pseudo = Vec::with_capacity(40 + d.len());
    pseudo.extend_from_slice(src);
    pseudo.extend_from_slice(dst);
    pseudo.extend_from_slice(&(d.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(d);
    checksum_holds(&pseudo)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dissect::Compat;

    /// The option types listed for a router advertisement with `options` behind its 16 bytes.
    fn listed(options: &[u8]) -> Vec<String> {
        let mut d = vec![134, 0, 0, 0];
        d.extend_from_slice(&[0; 12]);
        d.extend_from_slice(options);
        let mut f = Fields::scratch(Compat::V42);
        neighbor_options(&d, d.len(), 134, &mut f);
        f.get_all("icmpv6.opt.type")
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn a_zero_length_option_is_shown_with_fewer_than_eight_bytes_left() {
        assert_eq!(listed(&[1, 0]), ["1"]);
        assert_eq!(listed(&[99, 0, 0, 0, 0]), ["99"]);
    }

    #[test]
    fn a_zero_length_option_behind_a_misfit_dns_server_list_is_not_shown() {
        let mut rdnss = vec![25, 2, 0, 0, 0, 0, 0, 5];
        rdnss.extend_from_slice(&[0; 8]);
        assert_eq!(listed(&rdnss), ["25"]);
        rdnss.extend_from_slice(&[99, 0]);
        assert_eq!(listed(&rdnss), ["25"]);
        let mut fits = vec![25, 3, 0, 0, 0, 0, 0, 5];
        fits.extend_from_slice(&[0; 16]);
        fits.extend_from_slice(&[99, 0]);
        assert_eq!(listed(&fits), ["25", "99"]);
    }

    #[test]
    fn the_list_stops_after_an_option_whose_layout_runs_past_the_message() {
        // Prefix information reads 32 bytes: a one-unit option followed by 8 bytes is too short.
        let mut short = vec![3, 1];
        short.extend_from_slice(&[0; 6]);
        short.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(listed(&short), ["3"]);
        // Three units followed by a whole option reach 32 bytes, so the list goes on.
        let mut fits = vec![3, 3];
        fits.extend_from_slice(&[0; 22]);
        fits.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(listed(&fits), ["3", "1"]);
    }

    #[test]
    fn a_search_list_shows_its_names_up_to_the_padding() {
        let search = |options: &[u8]| {
            let mut d = vec![134, 0, 0, 0];
            d.extend_from_slice(&[0; 12]);
            d.extend_from_slice(options);
            let mut f = Fields::scratch(Compat::V42);
            neighbor_options(&d, d.len(), 134, &mut f);
            f.get_all("icmpv6.opt.dnssl")
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        let mut two = vec![31, 3, 0, 0, 0, 0, 0, 60];
        two.extend_from_slice(&[1, b'a', 1, b'b', 0, 3, b'c', b'o', b'm', 0]);
        two.resize(24, 0);
        assert_eq!(search(&two), ["a.b", "com"]);
        // A zero byte where a name starts ends the list, whatever follows.
        let padded = [31, 2, 0, 0, 0, 0, 0, 60, 0, 1, b'x', 0, 0, 0, 0, 0];
        assert_eq!(search(&padded), Vec::<String>::new());
        // A name may run on past the end of the option into the next bytes.
        let mut over = vec![31, 1, 0, 0, 0, 0, 0, 60];
        over.extend_from_slice(&[
            1, b'a', 1, b'b', 3, b'c', b'd', b'e', 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        assert_eq!(search(&over), Vec::<String>::new());
        over[1] = 2;
        over.truncate(16);
        over.extend_from_slice(&[0; 2]);
        assert_eq!(search(&over), ["a.b.cde"]);
    }

    #[test]
    fn options_that_show_reserved_bytes_list_one_item_per_reserved_field() {
        // (type, captured bytes from which `icmpv6.opt.reserved` is shown, items shown)
        for (ty, from, items) in [
            (4u8, 2usize, 1usize),
            (6, 3, 2),
            (9, 2, 1),
            (10, 2, 1),
            (11, 3, 1),
            (12, 2, 1),
            (13, 2, 1),
            (14, 0, 0),
            (15, 0, 0),
            (16, 3, 1),
            (17, 4, 1),
            (18, 4, 1),
        ] {
            let option = [ty, 1, 0, 0, 0, 0, 0, 0];
            for have in 2..=8 {
                let mut f = Fields::scratch(Compat::V42);
                let mut d = vec![134, 0, 0, 0];
                d.extend_from_slice(&[0; 12]);
                d.extend_from_slice(&option[..have]);
                neighbor_options(&d, d.len(), 134, &mut f);
                let shown = f.get_all("icmpv6.opt.reserved").count();
                assert_eq!(shown, if have >= from { items } else { 0 }, "{ty} {have}");
            }
        }
    }

    #[test]
    fn a_pref64_option_reads_sixteen_bytes_and_the_rest_is_unknown_data() {
        let unknown = |units: u8| {
            let mut d = vec![134, 0, 0, 0];
            d.extend_from_slice(&[0; 12]);
            d.extend_from_slice(&[38, units, 0, 0]);
            d.resize(16 + usize::from(units) * 8, 0);
            let mut f = Fields::scratch(Compat::V42);
            neighbor_options(&d, d.len(), 134, &mut f);
            f.get_all("icmpv6.unknown_data.expert").count()
        };
        assert_eq!(
            [unknown(1), unknown(2), unknown(3), unknown(4)],
            [0, 0, 1, 1]
        );
    }

    #[test]
    fn a_search_list_label_byte_of_0x80_is_malformed_in_a_cut_message() {
        let mut d = vec![134, 0, 0, 0];
        d.extend_from_slice(&[0; 12]);
        d.extend_from_slice(&[31, 3, 0, 0, 0, 0, 0x0e, 0x10, 0x80, b'a', b'b', b'c']);
        let mut f = Fields::scratch(Compat::V42);
        // 24 bytes announced and captured up to the label byte: malformed, not short.
        neighbor_options(&d, d.len() + 12, 134, &mut f);
        assert_eq!(f.11.last(), Some(&"_ws.malformed"));
    }

    #[test]
    fn extension_object_booleans_print_as_one_and_zero_on_4_0() {
        let flags = |compat| {
            let mut f = Fields::scratch(compat);
            let data = Reader {
                d: &[0; 16],
                reported: 16,
                at: 0,
            };
            assert!(interface_information(0b0100_1010, data, 16, &mut f).is_ok());
            f.get_all("icmp.int_info.ifindex")
                .chain(f.get_all("icmp.int_info.ipaddr"))
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(flags(Compat::V40), ["1", "0"]);
        assert_eq!(flags(Compat::V42), ["True", "False"]);
    }
}
