//! The link layer: Ethernet II and 802.3 headers, VLAN and 802.1ad tags, the payload dispatch on
//! an `EtherType`, the null/loopback, PPP and Linux cooked headers, and the small L2 protocols
//! LLDP and MPLS. The trailer behind an Ethernet payload is in `trailer`, WLAN in `wlan` and
//! ARP in `arp`.
//!
//! Every function takes the captured bytes, the reported length and `&mut Fields`, and writes
//! the fields and layers of its header. The IPv4 and IPv6 dissectors stay in `dissect.rs`; this
//! module reaches them only through `super::ipv4` and `super::ipv6`.

use super::{
    Addr, Compat, Fields, HeaderPresence, be16, be32, byte, hex_number, ipv4, ipv4_addr, ipv6, mac,
    slice,
};

mod arp;
mod trailer;
mod wlan;

use arp::arp;
use trailer::{Tag, eth_trailer, payload_end};
pub(super) use wlan::radiotap;

/// `rem` = bytes remaining according to the *reported* frame length (may exceed `d.len()`
/// when the capture was truncated, may be less than `d.len()` never).
pub(super) fn ethernet(d: &[u8], rem: usize, fcs: usize, f: &mut Fields) {
    let _ = f.layer("eth", (d.len(), rem), 14, 14);
    if d.len() >= 14 {
        f.note_layer("eth.@", 14, d);
    }
    // The FCS is at the reported end, possibly beyond the snapshot.
    // Keep the Ethernet header intact on very short frames.
    let end = if rem >= 14 + fcs { rem - fcs } else { rem };
    if let Some(kind) = ethernet_header(d, f) {
        f.listed_layer("ethertype");
        eth_payload(d.get(..end).unwrap_or(d), end, kind, 14, f);
        if matches!(fcs, 0 | 4) {
            eth_trailer(d, rem, end, payload_end(d, kind, 14), f);
        }
        // The four-byte Ethernet FCS is read after the payload. A partial
        // trailer can therefore follow a payload exception in io,phs.
        if fcs == 4 && d.len() > end && d.len() < rem {
            f.11.push("_ws.short");
        }
    } else if let Some(len) = be16(d, 12).filter(|t| (1..=1500).contains(t)) {
        // 802.3 with LLC. Only the SNAP encapsulation of an EtherType (OUI 0) is followed.
        f.listed_layer("llc");
        let snap = d.get(14..20) == Some(&[0xaa, 0xaa, 3, 0, 0, 0][..]);
        if let Some(kind) = be16(d, 20).filter(|_| snap) {
            eth_payload(d.get(..end).unwrap_or(d), end, kind, 22, f);
        }
        let stop = 14 + usize::from(len);
        logical_link(d, end, 14, len, f);
        // Up to 4.2 a length beyond the frame is an expert item that the filter finds.
        if stop > end && f.compat().is_40_or_42() {
            f.9.mark(HeaderPresence::MALFORMED);
        }
        if matches!(fcs, 0 | 4) {
            eth_trailer(d, rem, end, Some((stop, Tag::None, 0)), f);
        }
    }
}

/// Marks a frame of `end` bytes whose LLC header at `at`, or spanning tree message, ends early.
/// tshark reads all bytes that the 802.3 length counts, and these are the marks alone: the
/// protocols are not in the hierarchy yet (#550).
fn logical_link(d: &[u8], end: usize, at: usize, len: u16, f: &mut Fields) {
    let reported = usize::from(len).min(end.saturating_sub(at));
    let data = d.get(at..).unwrap_or(&[]);
    if crate::llc::ends_early(data.get(..reported).unwrap_or(data), reported) {
        f.9.mark(HeaderPresence::MALFORMED);
    }
    if data.len() < reported {
        f.9.mark(HeaderPresence::SHORT);
    }
}

// Ethernet bridges expose their inner MAC pair to the same tap. Keep
// this header-only path separate to avoid recursive tunnel dispatch.
pub(super) fn ethernet_header(d: &[u8], f: &mut Fields) -> Option<u16> {
    // tshark emits no eth.* field at all for a header shorter than 14 bytes.
    let dst = slice(d, 0, 6)?;
    let src = slice(d, 6, 6)?;
    let t = be16(d, 12)?;
    if !f.5.disabled {
        if let Some(pair) = Addr::new(src).zip(Addr::new(dst)) {
            f.5.eth.push(pair);
        }
    }
    f.set_text("eth.dst", || mac(dst));
    f.set_text("eth.src", || mac(src));
    // The first three bytes of an address, with the group (0x010000) and local (0x020000)
    // bits in place: `eth.ig` and `eth.lg` are derived from them.
    let oui = |a: &[u8]| be32(a, 0).unwrap_or(0) >> 8;
    f.set("eth.dst.oui", oui(dst));
    f.set("eth.src.oui", oui(src));
    f.set("eth.addr.oui", oui(dst));
    f.set("eth.addr.oui", oui(src));
    match t {
        // tshark shows a zero type/length as an Ethernet II type, whatever the frame size.
        0 => {
            f.set_text("eth.type", || "0x0000".to_owned());
            None
        }
        // 802.3 length field: LLC follows, which is not handled.
        1..=1500 => {
            f.set("eth.len", t);
            None
        }
        // Neither a valid length nor a type.
        1501..=1535 => {
            f.set_text("eth.invalid_lentype", || hex_number(t, 4));
            None
        }
        _ => {
            f.set_text("eth.type", || hex_number(t, 4)); // outer type, as tshark reports it
            Some(t)
        }
    }
}

pub(super) fn loopback(data: &[u8], rem: usize, network_order: bool, f: &mut Fields) {
    let _ = f.layer("null", (data.len(), rem), 4, 4);
    let Some(mut family) = be32(data, 0) else {
        return;
    };
    if !network_order {
        // LINKTYPE_NULL uses host byte order. tshark also recognizes an
        // Ethernet type above 1500 and small swapped family values.
        if family.trailing_zeros() >= 16 {
            family = family.swap_bytes();
        }
        if family > 1500 {
            let kind = u16::try_from(family & 0xffff).unwrap_or_default();
            f.set_text("null.type", || hex_number(kind, 4));
            eth_payload(data, rem, kind, 4, f);
            return;
        }
        if family.trailing_zeros() >= 8 {
            family >>= 8;
        }
    }
    f.set("null.family", family);
    let Some(payload) = data.get(4..) else { return };
    match family {
        2 => ipv4(payload, rem.saturating_sub(4), false, f),
        24 | 28 | 30 => ipv6(payload, rem.saturating_sub(4), false, f),
        _ => f.unclaimed(payload.len(), rem.saturating_sub(4)),
    }
}

// RFC 1661 sections 6.5 and 6.6: the address/control pair can be absent,
// and an odd first protocol octet is the complete compressed protocol.
pub(super) fn ppp(data: &[u8], rem: usize, f: &mut Fields) {
    let _ = f.layer("ppp", (data.len(), rem), 1, 1);
    let mut offset = 0;
    if data.first() == Some(&0xff) {
        f.set("ppp.address", "0xff");
        let Some(control) = byte(data, 1) else {
            f.exception(rem > data.len());
            return;
        };
        f.set_text("ppp.control", || hex_number(control, 2));
        offset = 2;
    }
    let Some(first) = byte(data, offset) else {
        f.exception(rem > data.len());
        return;
    };
    let kind = if first & 1 == 1 {
        offset += 1;
        u16::from(first)
    } else {
        let Some(kind) = be16(data, offset) else {
            f.exception(rem > data.len());
            return;
        };
        offset += 2;
        kind
    };
    f.set_text("ppp.protocol", || hex_number(kind, 4));
    let Some(payload) = data.get(offset..) else {
        return;
    };
    match kind {
        0x21 => ipv4(payload, rem.saturating_sub(offset), false, f),
        0x57 => ipv6(payload, rem.saturating_sub(offset), false, f),
        _ => f.unclaimed(payload.len(), rem.saturating_sub(offset)),
    }
}

/// Linux cooked capture. tshark reads packet type and hardware type before
/// emitting either. SLL2 also reads the protocol and interface index up front.
pub(super) fn cooked(data: &[u8], rem: usize, v2: bool, f: &mut Fields) {
    let header = if v2 { 20 } else { 16 };
    let v2_enter = if f.compat() == Compat::V46 { 11 } else { 12 };
    let enter = if v2 { v2_enter } else { 4 };
    let _ = f.layer("sll", (data.len(), rem), enter, header);
    let (addr, len, protocol) = if v2 {
        let (Some(kind), Some(index), Some(hardware), Some(packet)) =
            (be16(data, 0), be32(data, 4), be16(data, 8), byte(data, 10))
        else {
            return;
        };
        if data.len() < enter {
            return;
        }
        cooked_protocol(kind, f);
        f.set("sll.ifindex", index);
        f.set("sll.hatype", hardware);
        f.set("sll.pkttype", packet);
        (12, byte(data, 11).map(u16::from), Some(kind))
    } else {
        let (Some(packet), Some(hardware)) = (be16(data, 0), be16(data, 2)) else {
            return;
        };
        f.set("sll.pkttype", packet);
        f.set("sll.hatype", hardware);
        (6, be16(data, 4), be16(data, 14))
    };
    let Some(len) = len else { return };
    f.set("sll.halen", len);
    match len {
        4 => {
            if let Some(ip) = slice(data, addr, 4) {
                f.set_text("sll.src.ipv4", || ipv4_addr(ip));
            }
        }
        6 => {
            if let Some(eth) = slice(data, addr, 6) {
                f.set_text("sll.src.eth", || mac(eth));
            }
        }
        _ => {}
    }
    let Some(kind) = protocol else { return };
    if !v2 {
        cooked_protocol(kind, f);
    }
    if kind == 0x0004 {
        // ETH_P_802_2 promises at least DSAP, SSAP and a control octet (#726).
        // Check the wire and snapshot lengths separately, even for an empty payload.
        f.check((data.len(), rem), header + 3);
    } else if kind > 0x0600 {
        f.listed_layer("ethertype");
        eth_payload(data, rem, kind, header, f);
    }
}

fn cooked_protocol(kind: u16, f: &mut Fields) {
    f.set(
        if kind > 0x0600 {
            "sll.etype"
        } else {
            "sll.ltype"
        },
        format_args!("0x{kind:04x}"),
    );
}

pub(super) fn eth_payload(d: &[u8], rem: usize, mut t: u16, mut off: usize, f: &mut Fields) {
    let (mut alone, mut vlans) = (false, 0);
    while matches!(t, 0x8100 | 0x88a8 | 0x9100) {
        let (name, tci) = if t == 0x88a8 {
            ("ieee8021ad", "ieee8021ad.tci")
        } else {
            ("vlan", "vlan.tci")
        };
        let left = (d.len().saturating_sub(off), rem.saturating_sub(off));
        if name == "vlan" {
            // tshark reads 20 VLAN tags, names the next one and stops (4.2.2, 4.4.7, 4.6.4).
            if vlans == 20 {
                let _ = f.layer(name, left, 2, 2);
                return;
            }
            vlans += 1;
        }
        // An 802.1ad tag matches a bare filter once two bytes of it are captured.
        if name == "ieee8021ad" && d.len() >= off + 2 {
            f.9.mark(HeaderPresence::AD);
        }
        let pair_second = alone && t == 0x88a8;
        if pair_second {
            // Two 802.1ad tags in a row are one layer, a third one starts the next.
            alone = false;
            if !f.thrown() {
                f.check(left, 4);
            }
        } else {
            alone = t == 0x88a8;
            let _ = f.layer(name, left, 2, 4);
        }
        if name == "vlan" && left.0 >= 2 {
            f.note_layer("vlan.@", 4, d.get(off..).unwrap_or_default());
        }
        // The tag control information: priority, drop eligible and VLAN ID. A VLAN tag shows
        // them once these two bytes are captured; an 802.1ad tag only with its whole header.
        let inner = be16(d, off + 2);
        if let Some(control) = be16(d, off).filter(|_| name == "vlan" || inner.is_some()) {
            f.set(tci, control);
            if name == "vlan" && vlans == 1 {
                f.5.vlan_id = control & 0xfff;
            }
            if name == "ieee8021ad" {
                // The ID is `svid` and `cvid` in a pair of tags and `id` in a lone one.
                f.set(
                    match (pair_second, inner) {
                        (true, _) => "ieee8021ad.ctci",
                        (false, Some(0x88a8)) => "ieee8021ad.stci",
                        _ => "ieee8021ad.itci",
                    },
                    control,
                );
            }
        }
        let Some(inner) = inner else {
            return;
        };
        if name == "vlan" {
            match inner {
                0..=1500 => {
                    f.set("vlan.len", inner);
                    // Compare with the wire payload after this tag, not the snapshot (#726).
                    if usize::from(inner) > left.1.saturating_sub(4) {
                        f.9.mark(HeaderPresence::MALFORMED);
                    }
                    if inner > 0 {
                        logical_link(d, off + left.1, off + 4, inner, f);
                    }
                }
                _ => f.set_text("vlan.etype", || hex_number(inner, 4)),
            }
        }
        if pair_second {
            f.5.unlisted = f.5.unlisted.saturating_add(1);
        } else {
            f.unlisted_layer("ethertype", f.11.len());
        }
        t = inner;
        off += 4;
    }
    let Some(rest) = d.get(off..) else { return };
    let rem = rem.saturating_sub(off);
    match t {
        0x0800 => ipv4(rest, rem, false, f),
        0x86dd => ipv6(rest, rem, false, f),
        // (0x8035 is RARP, which has the same header)
        0x0806 | 0x8035 => arp(rest, rem, f),
        0x88cc | 0x8942 => lldp(rest, f),
        0x8847 | 0x8848 => mpls(rest, f),
        // Nothing captured of an unknown payload is no exception here.
        _ if rest.is_empty() && (t > 1500 || alone) => {}
        _ => {
            // XNS IDP counts its 30-byte header in the datagram length (#726).
            // Only diagnose a length we actually captured. Keep the opaque payload.
            if t == 0x0600 && be16(rest, 2).is_some_and(|len| len < 30) {
                f.9.mark(HeaderPresence::MALFORMED);
            }
            f.unclaimed(rest.len(), rem);
        }
    }
}

// IEEE 802.1AB: chassis ID, port ID, then TTL. A TLV starts with
// seven type bits and a nine-bit length excluding the two header bytes.
fn lldp(mut data: &[u8], f: &mut Fields) {
    f.proto("lldp");
    // Through 4.2 the entire ID TLV must be captured before its subtype.
    let legacy = f.compat().is_40_or_42();
    let id = |bytes: &[u8], kind| {
        let header = be16(bytes, 0)?;
        let len = usize::from(header & 0x1ff);
        if header >> 9 != kind || len < 2 || (legacy && bytes.len() < 2 + len) {
            return None;
        }
        Some((byte(bytes, 2)?, len))
    };
    for (kind, field) in [(1u16, "lldp.chassis.subtype"), (2, "lldp.port.subtype")] {
        let Some((subtype, len)) = id(data, kind) else {
            if kind == 1 {
                f.9.mark(HeaderPresence::LLDP);
            }
            return;
        };
        f.set(field, subtype);
        let Some(rest) = data.get(2 + len..) else {
            return;
        };
        data = rest;
    }
    if be16(data, 0) == Some(0x0602) {
        if let Some(seconds) = be16(data, 2) {
            f.set("lldp.time_to_live", seconds);
        }
    }
}

// RFC 3032 section 2.1. Bound the number of repeated fields even
// on a long malformed stack with no bottom bit.
pub(super) fn mpls(data: &[u8], f: &mut Fields) {
    f.proto("mpls");
    for entry in data.chunks_exact(4).take(64) {
        let Some(word) = be32(entry, 0) else { break };
        let bottom = (word >> 8) & 1;
        f.set("mpls.label", word >> 12);
        f.set("mpls.exp", (word >> 9) & 7);
        f.set("mpls.bottom", bottom);
        f.set("mpls.ttl", word & 255);
        if bottom != 0 {
            break;
        }
    }
}
