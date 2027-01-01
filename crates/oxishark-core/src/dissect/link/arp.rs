//! ARP: the fixed header, the addresses once the whole packet is captured, and the probe,
//! announcement and gratuitous classification.

use super::super::{
    ArpOperation, Compat, Fields, HeaderPresence, be16, byte, hex_number, hex_text, ipv4_addr, mac,
    slice,
};

fn arp_operation(d: &[u8], hw: usize, proto: usize, compat: Compat) -> Option<ArpOperation> {
    let opcode = be16(d, 6)?;
    let sender = 8 + hw;
    let target = sender + proto;
    let same = proto != 0 && slice(d, sender, proto)? == slice(d, target + hw, proto)?;
    let zero_target = slice(d, target, 6) == Some(&[0; 6]);
    Some(match opcode {
        1 if same && zero_target => ArpOperation::Announcement,
        1 if same => ArpOperation::GratuitousRequest,
        2 if same => ArpOperation::GratuitousReply,
        1 if (compat.is_46() || zero_target) && slice(d, sender, 4)? == [0; 4] => {
            ArpOperation::Probe
        }
        _ => ArpOperation::Opcode(opcode),
    })
}

pub(super) fn arp(d: &[u8], rem: usize, f: &mut Fields) {
    let need = match (byte(d, 4), byte(d, 5)) {
        (Some(h), Some(p)) => 8 + 2 * (usize::from(h) + usize::from(p)),
        _ => 8,
    };
    // A cut packet still shows what is there; the exception is already in the chain.
    let _ = f.layer("arp", (d.len(), rem), 2, need);
    // The hardware type suffices for -Y arp. Our first column is the opcode.
    if (2..8).contains(&d.len()) {
        f.9.mark(HeaderPresence::ARP);
    }
    if f.reads_layers() && d.len() >= 2 {
        let all = f.compat() == Compat::V44;
        let length = if all { d.len() } else { need.min(d.len()) };
        f.note_layer("arp.@", length, d.get(..need).unwrap_or(d));
    }
    // Each fixed field appears as soon as its bytes are captured.
    if let Some(v) = be16(d, 0) {
        f.set("arp.hw.type", v);
    }
    if let Some(v) = be16(d, 2) {
        f.set_text("arp.proto.type", || hex_number(v, 4));
    }
    if let Some(v) = byte(d, 4) {
        f.set("arp.hw.size", v);
    }
    if let Some(v) = byte(d, 5) {
        f.set("arp.proto.size", v);
    }
    if let Some(v) = be16(d, 6) {
        f.set("arp.opcode", v);
    }
    // tshark emits addresses only once the *whole* ARP packet is present.
    let (hln, pln) = (byte(d, 4), byte(d, 5));
    if let (Some(hln), Some(pln)) = (hln, pln) {
        let (hln, pln) = (usize::from(hln), usize::from(pln));
        let whole = d.len() >= 8 + 2 * (hln + pln);
        // Observed with tshark 4.2.2 (see docs/tshark-behaviour.md): a packet that ends inside
        // the addresses shows the first one only from a length that depends on the opcode.
        let need = match be16(d, 6) {
            Some(1 | 2 | 4 | 6) => 8 + 2 * (hln + pln),
            Some(3 | 5 | 8) => 8 + 2 * hln + pln,
            Some(9 | 11..=23) => 8 + hln + pln,
            _ => 8 + hln,
        };
        if d.len() < need {
            return;
        }
        if whole {
            f.14 = arp_operation(d, hln, pln, f.compat());
        }
        // 4.0 prints a set flag as 1.
        let on = if f.compat() == Compat::V40 {
            "1"
        } else {
            "True"
        };
        match f.14 {
            Some(ArpOperation::Probe) => f.set("arp.isprobe", on),
            Some(ArpOperation::Announcement) => {
                f.set("arp.isannouncement", on);
                f.set("arp.isgratuitous", on);
            }
            Some(ArpOperation::GratuitousRequest | ArpOperation::GratuitousReply) => {
                f.set("arp.isgratuitous", on);
            }
            _ => {}
        }
        // Ethernet and IEEE 802 hardware addresses are shown as MACs, others as bytes.
        let mac_hw = matches!(be16(d, 0), Some(1 | 6)) && hln == 6;
        let ipv4 = be16(d, 2) == Some(0x0800) && pln == 4;
        let (src_hw, src_p) = (8, 8 + hln);
        let (dst_hw, dst_p) = (8 + hln + pln, 8 + 2 * hln + pln);
        for (hw, name_mac, name_raw) in [
            (src_hw, "arp.src.hw_mac", "arp.src.hw"),
            (dst_hw, "arp.dst.hw_mac", "arp.dst.hw"),
        ] {
            if let Some(a) = slice(d, hw, hln).filter(|a| !a.is_empty()) {
                if mac_hw {
                    f.set_text(name_mac, || mac(a));
                } else {
                    f.set_text(name_raw, || hex_text(a));
                }
            }
        }
        // (the DRARP error, operation 7, has no address in the last place)
        let addresses = if be16(d, 6) == Some(7) { 1 } else { 2 };
        for (p, name_ip, name_raw) in [
            (src_p, "arp.src.proto_ipv4", "arp.src.proto"),
            (dst_p, "arp.dst.proto_ipv4", "arp.dst.proto"),
        ]
        .into_iter()
        .take(addresses)
        {
            if let Some(a) = slice(d, p, pln).filter(|a| !a.is_empty()) {
                if ipv4 {
                    f.set_text(name_ip, || ipv4_addr(a));
                } else {
                    f.set_text(name_raw, || hex_text(a));
                }
            }
        }
    }
}
