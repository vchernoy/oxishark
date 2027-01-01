//! What follows the payload of an Ethernet frame: zero padding, a trailer (VLAN trailer, PRP
//! redundancy control, monitoring switch) and the frame check sequence, and the length of the
//! payload that tells where it ends.

use super::super::{Fields, HeaderPresence, be16, be32, byte, hex_number, hex_text};

/// From 4.4 on tshark looks for the six bytes of a redundancy control trailer (IEC 62439-3) at
/// the end of every trailer: the sequence number, the LAN (0xa or 0xb) and size, the suffix
/// 0x88fb. `size`: how many bytes the frame has there. `fcs`: the last four may be a frame check
/// sequence. Three bytes that are left are too few even to look for it. Returns whether it is
/// there and whether the trailer ends too early.
fn redundancy_control(trailer: &[u8], size: usize, fcs: bool) -> (bool, bool) {
    let found =
        |bytes: &[u8]| matches!(bytes, [.., lan, _, 0x88, 0xfb] if matches!(lan >> 4, 0xa | 0xb));
    if trailer.len() == size && found(trailer) {
        return (true, size < 6);
    }
    let Some(rest) = trailer.get(..size - if fcs { 4 } else { 0 }) else {
        return (false, false);
    };
    let found = found(rest);
    (found, rest.len() == 3 || (found && rest.len() < 6))
}

/// What tshark says about the bytes behind the payload and its padding: `trailer` are the captured
/// ones and how many the frame has. `fcs`: the last four are a frame check sequence. `cut`: the
/// capture ends before the frame does.
fn behind_payload(
    (trailer, size): (&[u8], usize),
    fcs: bool,
    cut: bool,
    lengthy: bool,
    f: &mut Fields,
) {
    let (found, early) = if f.compat().is_40_or_42() {
        (false, false)
    } else {
        redundancy_control(trailer, size, fcs)
    };
    if found && !lengthy {
        f.11.push("prp");
    }
    // A trailer of these sizes may be one of a monitoring switch, which tshark tells by its first
    // eight bytes.
    let monitoring = matches!(size, 8 | 9 | 12 | 13) && trailer.len() < 8;
    if early || cut && (fcs || monitoring) {
        trailer_ends(!early, lengthy, f);
    }
}

/// tshark reads past the end behind the payload of an Ethernet frame. In the hierarchy that
/// stands below the payload, whatever happened there. `lengthy`: behind an 802.3 length the
/// layers of the payload are missing (#550), and the marks have to do.
fn trailer_ends(short: bool, lengthy: bool, f: &mut Fields) {
    if !lengthy {
        f.11.push(if short { "_ws.short" } else { "_ws.malformed" });
    } else if short {
        f.9.mark(HeaderPresence::SHORT);
    } else {
        f.9.mark(HeaderPresence::MALFORMED);
    }
}

/// The last VLAN tag in front of a payload decides where tshark puts the bytes after it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tag {
    None,
    /// 802.1Q (and 0x9100): the bytes after the payload are `vlan.trailer`.
    Vlan,
    /// 802.1ad: the bytes after the payload are not shown.
    Ad,
}

/// Where the payload of an Ethernet frame ends, from the length the IPv4, IPv6 or ARP header
/// (or an 802.3 length behind a VLAN tag) states, and the last tag in front of it. `None` when
/// the length is missing, inconsistent or beyond the frame: tshark then shows no trailer.
pub(super) fn payload_end(d: &[u8], mut t: u16, mut off: usize) -> Option<(usize, Tag, usize)> {
    let mut tag = Tag::None;
    let mut tags = 0;
    while matches!(t, 0x8100 | 0x88a8 | 0x9100) {
        tags += 1;
        tag = if t == 0x88a8 { Tag::Ad } else { Tag::Vlan };
        t = be16(d, off + 2)?;
        off += 4;
    }
    let end = match t {
        1..=1500 if tag != Tag::None => off + usize::from(t),
        0x0800 => {
            let first = byte(d, off)?;
            let header = usize::from(first & 15) * 4;
            let total = usize::from(be16(d, off + 2)?);
            if first >> 4 != 4 || header < 20 || total < header {
                return None;
            }
            off + total
        }
        0x86dd => off + 40 + usize::from(be16(d, off + 4)?),
        // XNS IDP: the length at byte 2 counts the whole datagram.
        0x0600 => off + usize::from(be16(d, off + 2)?),
        0x0806 | 0x8035 => {
            off + 8 + 2 * (usize::from(byte(d, off + 4)?) + usize::from(byte(d, off + 5)?))
        }
        _ => return None,
    };
    Some((end, tag, tags))
}

/// Bytes between the end of the payload and the end of the frame: zero padding up to the
/// 60 byte minimum, a trailer and a frame check sequence that is never verified (observed with
/// tshark 4.2.2, see docs/tshark-behaviour.md). `rem` is the reported frame length, `limit` the
/// length without a declared FCS and `end` where the payload stops.
pub(super) fn eth_trailer(
    d: &[u8],
    rem: usize,
    limit: usize,
    end: Option<(usize, Tag, usize)>,
    f: &mut Fields,
) {
    // A declared FCS (pcapng packet flags) is the last four bytes, shown once all are captured.
    let declared = rem - limit == 4;
    let fcs = |f: &mut Fields| {
        if let Some(sum) = be32(d, rem - 4).filter(|_| d.len() >= rem) {
            f.set_text("eth.fcs", || hex_number(sum, 8));
            f.set("eth.fcs.status", 2);
        }
    };
    let Some((end, tag, tags)) = end else {
        if declared {
            fcs(f);
        }
        return;
    };
    let legacy = f.compat().is_40_or_42();
    // A payload that claims more than the frame holds ends where the frame does; from 4.4 on
    // that still leaves a declared FCS and what is in front of it to be shown.
    let end = if end > limit && declared && !legacy {
        limit
    } else if end > limit {
        if declared {
            fcs(f);
        }
        return;
    } else {
        end
    };
    let total = rem.saturating_sub(end);
    if total == 0 {
        return;
    }
    let seen = d.get(end..rem.min(d.len())).unwrap_or(&[]);
    let lengthy = be16(d, 12 + 4 * tags).is_some_and(|t| t <= 1500);
    // It does not follow a length behind an 802.1ad tag; a declared FCS is not measured.
    let silent = declared || (lengthy && tag == Tag::Ad);
    // tshark looks behind the payload once the capture reaches a byte there, and behind an 802.3
    // length always.
    let looks = !silent && d.len() < rem && (lengthy || !seen.is_empty());
    // The minimum frame: 60 bytes, and from 4.4 on four more for every VLAN tag.
    let minimum = 60 + if legacy { 0 } else { 4 * tags };
    let need = minimum.saturating_sub(end);
    // Zero padding behind a tag with a declared FCS follows a rule not worked out yet.
    if declared
        && legacy
        && tag != Tag::None
        && need > 0
        && rem >= minimum
        && !seen.iter().take(need).any(|&b| b != 0)
    {
        fcs(f);
        return;
    }
    // A frame of 60 bytes or more that stops short of that minimum carries zero padding up
    // to it; the capture must reach the end of the padding to tell, and any other byte means
    // the tail is a trailer. With a declared FCS there must be four bytes after the payload.
    let mut padding = 0;
    if need > 0 && rem >= minimum && (!declared || total >= 4) {
        let first = seen.get(..need).unwrap_or(seen);
        let zeros = first.iter().take_while(|&&b| b == 0).count();
        if zeros < first.len() {
            // From 4.4 on the leading zeros are padding even when another byte follows.
            if !legacy {
                padding = zeros;
            }
        } else if first.len() < need {
            // The zeros may go on: the padding is read up to its end.
            if looks {
                trailer_ends(true, lengthy, f);
            }
            return;
        } else {
            padding = need;
        }
    }
    let left = total - padding;
    if padding > 0 {
        f.set_text("eth.padding", || {
            hex_text(seen.get(..padding).unwrap_or(seen))
        });
    }
    // The last four bytes are an FCS when declared, or on a plain frame of 64 bytes or more;
    // a VLAN tag moves everything after the payload to its trailer.
    let carve = declared || (tag == Tag::None && rem >= 64 && left >= 4);
    if !silent {
        let trailer = (seen.get(padding..).unwrap_or(&[]), left);
        behind_payload(trailer, carve, looks, lengthy, f);
    }
    // Padding leaving less than four bytes for the declared FCS shows nothing after it, except
    // for three bytes (a 63 byte frame) cut by the capture: those are shown as captured.
    let short = declared && padding > 0 && left < 4;
    if short && (d.len() >= rem || left != 3) {
        return;
    }
    if carve && !short {
        fcs(f);
    }
    let shown = if carve && !short {
        left.saturating_sub(4)
    } else {
        left
    };
    let rest = seen.get(padding..).unwrap_or(&[]);
    let rest = rest.get(..shown).unwrap_or(rest);
    if rest.is_empty() {
        return;
    }
    match tag {
        Tag::None => f.set_text("eth.trailer", || hex_text(rest)),
        Tag::Vlan => f.set_text("vlan.trailer", || hex_text(rest)),
        Tag::Ad => {}
    }
}
