//! NTP: the layer and the fixed fields of the header. How many bytes each mode needs is in
//! `crate::ntp`.

use super::super::{Compat, Fields, hex_number};

// A single payload byte suffices, even on a short message (#292).
fn ntp_header(payload: &[u8], f: &mut Fields) {
    if let Some(&flags) = payload.first() {
        let mode = flags & 7;
        f.set_text("ntp.flags", || hex_number(flags, 2));
        // Private messages use the high bits for response and more.
        if mode != 7 {
            f.set("ntp.flags.li", flags >> 6);
        }
        f.set("ntp.flags.vn", (flags >> 3) & 7);
        f.set("ntp.flags.mode", mode);
        // Control and private modes use a different layout after the flags.
        if mode < 6 {
            if let Some(&stratum) = payload.get(1) {
                f.set("ntp.stratum", stratum);
            }
            // RFC 5905 section 7.3: signed log2 seconds, not durations.
            for (offset, name) in [(2, "ntp.ppoll"), (3, "ntp.precision")] {
                if let Some(&octet) = payload.get(offset) {
                    if f.compat() == Compat::V40 {
                        f.set(name, octet);
                    } else {
                        f.set(name, i8::from_be_bytes([octet]));
                    }
                }
            }
        }
    }
}

// The hierarchy sees the first octet even if the rest of the header
// is missing. Control and private NTP messages have shorter headers.
pub(in crate::dissect) fn ntp_udp(payload: &[u8], reported: usize, f: &mut Fields) {
    let need = crate::ntp::need(payload, reported, f.compat());
    f.layer("ntp", (payload.len(), reported), 1, need);
    if !payload.is_empty() {
        f.note_layer("ntp.@", payload.len(), payload);
    }
    ntp_header(payload, f);
}
