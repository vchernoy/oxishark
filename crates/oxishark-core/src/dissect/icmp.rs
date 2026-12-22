//! Fields of ICMP messages beyond the type and code: RFC 792, 950, 1256 and 4884 (extensions).
//!
//! A field is shown once every byte it covers is captured, in the order of the message, whatever
//! the reported length says; behaviour observed on tshark 4.2.2 (see `docs/tshark-behaviour.md`).

use super::{Fields, be16, be32, byte, ipv4_addr, ipv6_addr, slice};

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
        0 | 8 | 13..=18 => identifiers(d, f),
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
        9 => router_advertisement(d, f),
        3 | 11 | 12 => {
            error_header(d, kind, code, f);
            if !quoted {
                extension(d, reported, f);
            }
        }
        _ => {}
    }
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
fn router_advertisement(d: &[u8], f: &mut Fields) {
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

/// RFC 4884: an extension structure after the original datagram of an error message. It starts
/// at the length given in the header (128 bytes when that is zero) and only exists when the
/// message reports more than 128 bytes after its header.
fn extension(d: &[u8], reported: usize, f: &mut Fields) {
    if reported.saturating_sub(8) <= 128 {
        return;
    }
    let words = usize::from(byte(d, 5).unwrap_or(0));
    let start = 8 + if words == 0 { 128 } else { 4 * words };
    if d.len() < start {
        return;
    }
    f.set("icmp.ext", 1);
    if reported - start < 4 {
        return;
    }
    if let Some(first) = byte(d, start) {
        f.set("icmp.ext.version", first >> 4);
    }
    if let Some(word) = be16(d, start) {
        f.set_text("icmp.ext.res", || format!("0x{:04x}", word & 0x0fff));
    }
    // The checksum covers the whole structure: without the end of it there is no item.
    let (Some(sum), true) = (be16(d, start + 2), d.len() == reported) else {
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
    let mut at = start + 4;
    while let Some(object) = slice(d, at, 4) {
        let &[l1, l2, class, ctype] = object else {
            break;
        };
        let length = usize::from(u16::from_be_bytes([l1, l2]));
        f.set("icmp.ext.length", length);
        f.set("icmp.ext.class", class);
        if length < 4 {
            return;
        }
        f.set("icmp.ext.ctype", ctype);
        // An unknown type of the first two classes shows the type a second time.
        if class < 2 && ctype != 1 {
            f.set("icmp.ext.ctype", ctype);
        }
        let end = (at + length).min(d.len());
        let data = d.get(at + 4..end).unwrap_or_default();
        if class == 1 && ctype == 1 {
            mpls_stack(data, f);
        } else if class == 2 {
            interface_information(ctype, data, f);
        } else if class == 3 {
            interface_identification(ctype, data, f);
        } else if !data.is_empty() {
            f.set_text("icmp.ext.data", || hex(data));
        }
        at += length;
    }
}

/// RFC 4950: label stack entries of four bytes, and a rest shorter than that as data.
fn mpls_stack(data: &[u8], f: &mut Fields) {
    for entry in data.chunks_exact(4) {
        let Ok(entry) = <[u8; 4]>::try_from(entry) else {
            continue;
        };
        let word = u32::from_be_bytes(entry);
        f.set("icmp.mpls.label", word >> 12);
        f.set("icmp.mpls.exp", (word >> 9) & 7);
        f.set_text("icmp.mpls.s", || {
            if word & 0x100 != 0 { "True" } else { "False" }.to_string()
        });
        f.set("icmp.mpls.ttl", word & 0xff);
    }
    let rest = data.chunks_exact(4).remainder();
    if !rest.is_empty() {
        f.set_text("icmp.mpls.data", || hex(rest));
    }
}

/// A name as `-T fields` prints it: the bytes up to the first NUL (nothing at all if they are not ASCII).
fn text(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let bytes = bytes.get(..end).unwrap_or_default();
    (bytes.is_ascii() && !bytes.is_empty())
        .then(|| bytes.iter().map(|&b| char::from(b)).collect::<String>())
}

fn flag(set: bool) -> &'static str {
    if set { "True" } else { "False" }
}

/// RFC 5837 interface information: the type byte holds the role and four presence flags, the data
/// the index, address, name and MTU that they announce, in this order.
fn interface_information(ctype: u8, data: &[u8], f: &mut Fields) {
    f.set("icmp.int_info.role", ctype >> 6);
    f.set("icmp.int_info.reserved", (ctype >> 4) & 3);
    f.set("icmp.int_info.ifindex", flag(ctype & 8 != 0));
    f.set("icmp.int_info.ipaddr", flag(ctype & 4 != 0));
    f.set("icmp.int_info.name_present", flag(ctype & 2 != 0));
    f.set("icmp.int_info.mtu_present", flag(ctype & 1 != 0));
    let mut at = 0;
    if ctype & 8 != 0 {
        let Some(index) = be32(data, at) else { return };
        f.set("icmp.int_info.index", index);
        at += 4;
    }
    if ctype & 4 != 0 {
        let size = match be16(data, at) {
            Some(1) => 4,
            Some(2) => 16,
            _ => return,
        };
        let Some(address) = slice(data, at + 4, size) else {
            return;
        };
        f.set("icmp.int_info.afi", if size == 4 { 1 } else { 2 });
        if size == 4 {
            f.set_text("icmp.int_info.ipv4", || ipv4_addr(address));
        } else {
            f.set_text("icmp.int_info.ipv6", || ipv6_addr(address));
        }
        at += 4 + size;
    }
    if ctype & 2 != 0 {
        let Some(length) = byte(data, at) else { return };
        f.set("icmp.int_info.name_length", length);
        let length = usize::from(length);
        // The name is shown once the whole padded field (the length byte excluded) is there.
        let Some(name) = slice(data, at + 1, length) else {
            return;
        };
        let name = if length == 0 {
            data.get(at + 1..).unwrap_or_default()
        } else {
            name.get(..length - 1).unwrap_or_default()
        };
        if let Some(name) = text(name) {
            f.set("icmp.int_info.name", name);
        }
        if length == 0 {
            return;
        }
        at += length;
    }
    if ctype & 1 != 0 {
        if let Some(mtu) = be32(data, at) {
            f.set("icmp.int_info.mtu", mtu);
        }
    }
}

/// RFC 5837 interface identification: a name, an index or an address with its family.
fn interface_identification(ctype: u8, data: &[u8], f: &mut Fields) {
    match ctype {
        1 => {
            if let Some(name) = text(data) {
                f.set("icmp.int_ident.name", name);
            }
        }
        2 => {
            if let Some(index) = be32(data, 0) {
                f.set("icmp.int_ident.index", index);
            }
        }
        3 => {
            let (Some(afi), Some(length), Some(reserved)) =
                (be16(data, 0), byte(data, 2), byte(data, 3))
            else {
                return;
            };
            f.set("icmp.int_ident.afi", afi);
            f.set("icmp.int_ident.addr_length", length);
            f.set_text("icmp.int_ident.reserved", || hex(&[reserved]));
            match afi {
                1 => {
                    if let Some(a) = slice(data, 4, 4) {
                        f.set_text("icmp.int_ident.ipv4", || ipv4_addr(a));
                    }
                }
                2 => {
                    if let Some(a) = slice(data, 4, 16) {
                        f.set_text("icmp.int_ident.ipv6", || ipv6_addr(a));
                    }
                }
                _ => {
                    if let Some(a) = slice(data, 4, usize::from(length)) {
                        f.set_text("icmp.int_ident.address", || hex(a));
                    }
                }
            }
        }
        _ => {}
    }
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
        if let Some(id) = be16(d, 4) {
            f.set_text("icmpv6.echo.identifier", || format!("0x{id:04x}"));
        }
        if let Some(seq) = be16(d, 6) {
            f.set("icmpv6.echo.sequence_number", seq);
        }
    }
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
