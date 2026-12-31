//! Radiotap and IEEE 802.11: the radiotap header, the WLAN header and beacon tags, and the
//! LLC/SNAP header that hands an `EtherType` to `eth_payload`.

use super::super::{Fields, HeaderPresence, be16, be32, byte, hex_number, mac, slice};
use super::eth_payload;

/// Radiotap integers are little endian. Skip all presence words before the
/// optional aligned TSFT and flags. Other metadata ends at the stated length.
pub(in crate::dissect) fn radiotap(data: &[u8], rem: usize, f: &mut Fields) {
    f.layer("radiotap", (data.len(), rem), 4, 4);
    let (Some(version), Some(length)) = (byte(data, 0), be16(data, 2)) else {
        return;
    };
    let length = usize::from(length.swap_bytes());
    f.set("radiotap.version", version);
    f.set("radiotap.length", length);
    f.check((data.len(), rem), length);
    let Some(header) = data.get(..length) else {
        return;
    };
    let Some(first) = be32(header, 4).map(u32::swap_bytes) else {
        // The declared header fits the capture but cannot hold the first presence word.
        // Report the malformed length without changing the protocol hierarchy (#726).
        f.9.mark(HeaderPresence::MALFORMED);
        return;
    };
    let mut offset = 8;
    let mut word = first;
    while word & 0x8000_0000 != 0 {
        let Some(next) = be32(header, offset) else {
            return;
        };
        word = next.swap_bytes();
        offset += 4;
    }
    if first & 1 != 0 {
        offset = offset.next_multiple_of(8) + 8;
    }
    let flags = if first & 2 != 0 {
        let Some(bits) = byte(header, offset) else {
            return;
        };
        f.set_text("radiotap.flags", || hex_number(bits, 2));
        bits
    } else {
        0
    };
    let len = rem
        .saturating_sub(length)
        .saturating_sub(if flags & 16 != 0 { 4 } else { 0 });
    if let Some(payload) = data.get(length..) {
        f.proto("wlan_radio");
        wlan(
            payload.get(..len).unwrap_or(payload),
            len,
            flags & 32 != 0,
            f,
        );
    }
}

// A beacon has twelve fixed bytes after the MAC header. The first
// tagged parameter is required, then each tag carries its own length.
fn beacon(data: &[u8], rem: usize, f: &mut Fields) {
    if !f.compat().is_46() {
        f.proto("wlan.mgt");
    }
    let mut pos = 36;
    loop {
        if !f.check((data.len(), rem), pos + 2) {
            return;
        }
        pos += 2 + usize::from(byte(data, pos + 1).unwrap_or(0));
        if !f.check((data.len(), rem), pos) || pos >= rem {
            return;
        }
    }
}

// The radio layer reads QoS control before entering the WLAN dissector.
// Independently keep any address fields available in partial headers.
fn wlan_header(data: &[u8], rem: usize, f: &mut Fields) {
    let fc = byte(data, 0).unwrap_or(0);
    let kind = (fc >> 2) & 3;
    let subtype = fc >> 4;
    let four = kind == 2 && byte(data, 1).is_some_and(|b| b & 3 == 3);
    let header = if four { 30 } else { 24 };
    let enter = if kind == 2 && subtype & 8 != 0 {
        header + 2
    } else {
        2
    };
    let need = match (kind, subtype) {
        (1, 12 | 13) => 10,
        (1, _) => 16,
        _ => header,
    };
    if f.layer("wlan", (data.len(), rem), enter, need) && kind == 0 && subtype == 8 {
        beacon(data, rem, f);
    }
}

fn wlan(data: &[u8], rem: usize, padded: bool, f: &mut Fields) {
    wlan_header(data, rem, f);
    let (Some(fc), Some(flags)) = (byte(data, 0), byte(data, 1)) else {
        return;
    };
    let kind = (fc >> 2) & 3;
    let subtype = fc >> 4;
    f.set("wlan.fc.type", kind);
    f.set("wlan.fc.subtype", subtype);
    let Some(receiver) = slice(data, 4, 6) else {
        return;
    };
    f.set_text("wlan.ra", || mac(receiver));
    let Some(sender) = slice(data, 10, 6) else {
        return;
    };
    if kind == 1 {
        if matches!(subtype,2..=5|8..=11|15) {
            f.set_text("wlan.ta", || mac(sender));
        }
        match subtype {
            10 => f.set_text("wlan.bssid", || mac(receiver)),
            14 => f.set_text("wlan.bssid", || mac(sender)),
            _ => {}
        }
        return;
    }
    if kind == 3 {
        return;
    }
    let direction = if kind == 2 { flags & 3 } else { 0 };
    let mut offset = if direction == 3 { 30usize } else { 24 };
    if data.len() < offset {
        return;
    }
    let Some(third) = slice(data, 16, 6) else {
        return;
    };
    let (dst, src, bss) = match direction {
        0 => (receiver, sender, Some(third)),
        1 => (third, sender, Some(receiver)),
        2 => (receiver, third, Some(sender)),
        _ => {
            let Some(fourth) = slice(data, 24, 6) else {
                return;
            };
            (third, fourth, None)
        }
    };
    f.set_text("wlan.ta", || mac(sender));
    f.set_text("wlan.da", || mac(dst));
    f.set_text("wlan.sa", || mac(src));
    if let Some(bssid) = bss {
        f.set_text("wlan.bssid", || mac(bssid));
    }
    // Do not treat protected, null data, later fragments or aggregates as SNAP.
    if kind != 2 || subtype & 4 != 0 || byte(data, 22).is_some_and(|v| v & 15 != 0) {
        return;
    }
    if subtype & 8 != 0 {
        if byte(data, offset).is_some_and(|v| v & 0x80 != 0) {
            return;
        }
        offset += if flags & 0x80 != 0 { 6 } else { 2 };
    }
    if padded {
        offset = offset.next_multiple_of(4);
    }
    if flags & 0x40 != 0 {
        // A complete four-byte WEP trailer alone is not payload.
        let start = offset + 4;
        let trailer_only =
            byte(data, offset + 3).is_some_and(|v| v & 0x20 == 0) && rem == start + 4;
        if f.check((data.len(), rem), start) && data.len() > start && !trailer_only {
            f.proto("data");
        }
        return;
    }
    let payload = data.get(offset..).unwrap_or_default();
    let enter = usize::from(!f.compat().is_46());
    let need = if payload.first() == Some(&0xaa) { 8 } else { 3 };
    f.layer(
        "llc",
        (payload.len(), rem.saturating_sub(offset)),
        enter,
        need,
    );
    if slice(data, offset, 6) == Some(&[0xaa, 0xaa, 3, 0, 0, 0]) {
        if let Some(protocol) = be16(data, offset + 6) {
            eth_payload(data, rem, protocol, offset + 8, f);
        }
    }
}
