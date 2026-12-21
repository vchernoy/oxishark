//! Numeric labels for selected radio protocol columns. See docs/tshark-behaviour.md.
use oxishark_core::{Compat, Fields, Frame};

pub(crate) fn radiotap(fr: &Frame<'_>, fields: &Fields, compat: Compat) -> Option<String> {
    let version = fields.get("radiotap.version")?;
    let length = fields.get("radiotap.length")?.parse::<usize>().ok()?;
    // A truncated header does not reach validation. Extended presence
    // words must fit inside the declared header.
    let invalid = fr.data.get(8..length).is_some()
        && (version != "0"
            || fr
                .data
                .get(4..length)?
                .chunks_exact(4)
                .all(|word| word.last().is_some_and(|b| b & 128 != 0)));
    // Older 4.2 and 4.4 reports omit the malformed-field suffix.
    let malformed = fr.data.get(8..length).is_some()
        && match fr.data.get(4) {
            Some(bits) if bits & 1 != 0 => length < 16,
            Some(bits) if bits & 2 != 0 => length < 9,
            _ => false,
        };
    let suffix = if invalid {
        " (invalid)"
    } else if malformed && matches!(crate::reports::family(compat), "4.0" | "4.6") {
        " (malformed)"
    } else {
        ""
    };
    Some(format!(
        "Radiotap Header v{version}, Length {length}{suffix}"
    ))
}

fn subtype_name(fc: u8, compat: Compat) -> &'static str {
    match fc {
        0x00 => "Association Request",
        0x10 => "Association Response",
        0x20 => "Reassociation Request",
        0x30 => "Reassociation Response",
        0x40 => "Probe Request",
        0x50 => "Probe Response",
        0x60 => "Measurement Pilot",
        0x80 => "Beacon frame",
        0x90 => "ATIM",
        0xa0 => "Disassociate",
        0xb0 => "Authentication",
        0xc0 => "Deauthentication",
        0xd0 => "Action",
        0xe0 => "Action No Ack",
        0xf0 => "Aruba Management",
        0x24 => "Trigger",
        0x34 if crate::reports::family(compat) != "4.0" => "TWT Ack",
        0x54 if crate::reports::family(compat) == "4.0" => "VHT/HE NDP Announcement",
        0x44 => "Beamforming Report Poll",
        0x54 => "VHT/HE/EHT/RANGING NDP Announcement",
        0x74 => "Control Wrapper",
        0x84 => "802.11 Block Ack Req",
        0x94 => "802.11 Block Ack",
        0xa4 => "Power-Save poll",
        0xb4 => "Request-to-send",
        0xc4 => "Clear-to-send",
        0xd4 => "Acknowledgement",
        0xe4 => "CF-End (Control-frame)",
        0xf4 => "CF-End + CF-Ack (Control-frame)",
        0x08 => "Data",
        0x18 => "Data + CF-Ack",
        0x28 => "Data + CF-Poll",
        0x38 => "Data + CF-Ack + CF-Poll",
        0x48 => "Null function (No data)",
        0x58 => "Acknowledgement (No data)",
        0x68 => "CF-Poll (No data)",
        0x78 => "CF-Ack/Poll (No data)",
        0x88 => "QoS Data",
        0x98 => "QoS Data + CF-Acknowledgment",
        0xa8 => "QoS Data + CF-Poll",
        0xb8 => "QoS Data + CF-Ack + CF-Poll",
        0xc8 => "QoS Null function (No data)",
        0xe8 => "QoS CF-Poll (No Data)",
        0xf8 => "QoS CF-Ack + CF-Poll (No data)",
        0x0c => "DMG Beacon",
        0x1c => "S1G Beacon",
        _ => "Unrecognized (Reserved frame)",
    }
}

// Number of captured MAC bytes before the flags suffix appears.
// Some control frames have variable length bodies.
fn flags_at(fc: u8, flags: u8, data: &[u8], reported: usize, compat: Compat) -> Option<usize> {
    match fc & 0x0c {
        0 => Some(24),
        4 => match fc {
            0x34 => Some(22),
            0x44 => Some(17),
            0x54 => None,
            // Block Ack Request and Block Ack with a zero TID and
            // default bitmap. Other bitmap layouts can vary in size.
            0x84 | 0x94 => match (fc, data.get(16)? & 0x1e) {
                (_, 22) => None,
                (0x84, 0 | 2 | 4) => Some(20),
                (0x84, 6) => Some(22),
                (0x84, 12) => Some(26),
                (0x94, 0) => Some(148),
                (0x94, 2) => Some(29),
                (0x94, 4) => Some(28),
                (0x94, 6) => Some(30),
                (0x94, 12) => Some(34),
                _ => Some(18),
            },
            0x74 if compat.legacy_cli() => Some(18),
            // Basic Trigger with zero user info. The common info ends
            // at byte 24, followed by six-byte user info records.
            0x24 if data.len() < 24 && crate::reports::family(compat) != "4.0" => Some(16),
            0x24 if reported < 30 || reported % 6 == 5 => None,
            0x24 => Some(reported - reported % 6),
            0x74 | 0xa4 | 0xb4 | 0xe4 | 0xf4 => Some(16),
            _ => Some(10),
        },
        8 => Some(if flags & 3 == 3 { 30 } else { 24 } + if fc & 0x80 != 0 { 2 } else { 0 }),
        _ => Some(10),
    }
}

pub(crate) fn wlan(fr: &Frame<'_>, fields: &Fields, compat: Compat) -> Option<String> {
    let length = fields.get("radiotap.length")?.parse::<usize>().ok()?;
    if length < 8 {
        return None;
    }
    let data = fr.data.get(length..)?;
    let (&fc, &flags) = (data.first()?, data.get(1)?);
    if fc == 0x74 && data.len() < 12 {
        return None;
    }
    match fc & 3 {
        0 => (),
        1 => {
            let kind = match (fc >> 2) & 7 {
                0 => "QoS Data - with one SID",
                1 => "Management",
                2 => "Control",
                3 => "QoS Data - no SIDs",
                7 => "Extension (currently reserved)",
                _ => "Reserved",
            };
            return Some(format!("IEEE 802.11 PV1 {kind}"));
        }
        version => return Some(format!("IEEE 802.11 Unknown Protocol Version:{version}")),
    }
    let mut label = format!("IEEE 802.11 {}", subtype_name(fc, compat));
    let reported = (fr.orig_len as usize).saturating_sub(length);
    if flags_at(fc, flags, data, reported, compat).is_some_and(|n| data.len() >= n) {
        label.push_str(", Flags: ");
        for (i, ch) in "opmPRMFT".chars().enumerate() {
            label.push(if flags & (128 >> i) == 0 { '.' } else { ch });
        }
        if fields
            .get("radiotap.flags")
            .and_then(|s| u8::from_str_radix(s.strip_prefix("0x")?, 16).ok())
            .is_some_and(|bits| bits & 16 != 0)
        {
            label.push('C');
        }
    } else if fc & 0x8c == 0x88 {
        // QoS data requires the QoS Control field even for the title.
        return None;
    }
    Some(label)
}
