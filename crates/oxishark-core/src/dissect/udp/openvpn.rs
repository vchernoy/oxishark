//! `OpenVPN` over UDP: the opcode and session boundary and the measured exceptions of a control
//! message whose acknowledgement array does not fit.

use super::super::{Fields, HeaderPresence, byte};

/// The initial opcode/key and session-ID boundary, plus the measured complete
/// control-reset V2 (7) complete-wire and snapshot read-order boundaries (#726).
/// Other opcodes and later reads remain unmodelled; no authentication is verified.
pub(in crate::dissect) fn openvpn_udp(payload: &[u8], reported: usize, f: &mut Fields) {
    if f.thrown() {
        return;
    }
    let sizes = (payload.len(), reported);
    let needs = match payload.first() {
        None => 1,
        Some(first) if matches!(first >> 3, 7 | 16) => 9,
        Some(_) => {
            f.proto("openvpn");
            return;
        }
    };
    if f.layer("openvpn", sizes, 1, needs)
        && f.compat().is_46()
        && f.16.is_none()
        && byte(payload, 0).is_some_and(|first| first >> 3 == 7)
    {
        if let Some(short) = openvpn_ack_exception(payload, reported) {
            f.exception(short);
        }
    }
    // The shared initial boundary check gives reported length precedence over
    // captured length and can also select an unreassembled fragment.
    match f.11.last() {
        Some(&"_ws.malformed") => f.9.mark(HeaderPresence::MALFORMED),
        Some(&"_ws.short") => f.9.mark(HeaderPresence::SHORT),
        _ => {}
    }
}

/// Measured alternate prefix, not an authentication or format detector.
fn openvpn_alternate_prefix(payload: &[u8]) -> bool {
    byte(payload, 9).is_some_and(|count| count != 0)
        && payload
            .get(10..13)
            .is_some_and(|id| id.iter().filter(|&&b| b != 0).count() >= 2)
}

/// 4.6.4 observations: the measured alternate prefix selects count offset 37;
/// otherwise offset 9. The second value is the end of the declared ACK array.
fn openvpn_ack_bounds(payload: &[u8]) -> Option<(usize, usize)> {
    if payload.len() < 38 {
        return None;
    }
    let alternate = openvpn_alternate_prefix(payload);
    let offset = if alternate { 37 } else { 9 };
    let count = byte(payload, offset)?;
    let start = offset + 1;
    Some((start, start + 4 * usize::from(count)))
}

/// Bounded exception model: complete array overrun or measured snapshot
/// read-order, not authentication or full dissection. See tshark-behaviour.md.
fn openvpn_ack_exception(payload: &[u8], reported: usize) -> Option<bool> {
    let captured = payload.len();
    if captured == reported {
        // Complete short-wire controls in the 4.6.4 matrices: a missing
        // count after the session ID, an overlong plain ACK array, or
        // the measured alternate-prefix cuts through 32 payload bytes except the complete 29-byte HMAC.
        // Do not infer the unmeasured alternate tail at lengths 33–36;
        // the measured complete 37-byte controls select neither exception.
        if (9..37).contains(&captured) {
            let malformed = match byte(payload, 9) {
                None => true,
                Some(_) if openvpn_alternate_prefix(payload) => captured != 29 && captured <= 32,
                Some(count) => 10 + 4 * usize::from(count) > reported,
            };
            return malformed.then_some(false);
        }
        return openvpn_ack_bounds(payload)
            .filter(|&(_, end)| end > reported)
            .map(|_| false);
    }
    if captured >= reported || captured < 9 || reported < 38 {
        return None;
    }
    // For a snapshot, an earlier uncaptured ACK element wins over a later
    // wire overrun. Only test its endpoint when the array extends past cap;
    // the declared array end is bounded by the single-byte count.
    if let Some((start, _)) = openvpn_ack_bounds(payload).filter(|&(_, end)| end > captured) {
        let next_end = start + 4 * ((captured - start) / 4 + 1);
        if next_end > reported {
            return Some(false);
        }
    }
    // Later field layout is not inferred. All remaining measured snapshots
    // in this scope stopped with a capture truncation.
    Some(true)
}
