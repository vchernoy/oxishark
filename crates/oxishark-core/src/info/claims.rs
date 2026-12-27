//! Data that tshark may give to a dissector unknown here.
//!
//! Such a packet is shown as one of UDP or TCP, which is what tshark does with data that nobody
//! takes. So the line may only count as tshark's when nobody can have taken it: not by the port
//! ([`ports`]), not by what the data looks like, and not because an earlier packet of the
//! conversation looked like that.

use super::ports;
use crate::{Fields, Frame};
use std::collections::HashSet;

/// The conversations whose data looked like that of a protocol that is not dissected.
#[derive(Debug, Clone, Default)]
pub struct Claims {
    tcp: HashSet<u32>,
    udp: HashSet<u32>,
}

/// Room for this many conversations of each kind; behind them every one counts as claimed.
const MOST: usize = 1 << 18;

impl Claims {
    /// Looks at the next packet, shown or not. Returns whether somebody unknown may have it.
    pub fn observe(&mut self, frame: &Frame<'_>, fields: &Fields) -> bool {
        let chain = fields.chain();
        // (what is behind an error message is a quoted packet)
        let last = chain
            .iter()
            .take_while(|p| !matches!(**p, "icmp" | "icmpv6"))
            .filter(|p| !matches!(**p, "data" | "tcp.segments"))
            .last();
        let (set, name, bytes, owned, looks) = match last {
            Some(&"udp") => {
                let Some(udp) = fields.5.udp.last().filter(|udp| udp.payload_len > 0) else {
                    return false;
                };
                let end = udp.payload_at.saturating_add(udp.payload_len);
                let bytes = frame.data.get(udp.payload_at..end);
                // (the dissector of mosh leaves less than 38 bytes)
                let owned = [udp.sport, udp.dport]
                    .iter()
                    .any(|p| ports::udp(*p) && (*p != 60001 || udp.payload_len >= 24));
                (
                    &mut self.udp,
                    "udp.stream",
                    bytes,
                    owned,
                    udp_data as fn(&[u8]) -> bool,
                )
            }
            Some(&"tcp") => {
                let len = fields.get("tcp.len").and_then(|n| n.parse().ok());
                let Some(len) = len.filter(|n| *n > 0) else {
                    return false;
                };
                let (options, size) = fields.list_hint().options;
                let bytes = part(frame.data, options.saturating_add(size), len);
                let owned = ["tcp.srcport", "tcp.dstport"].iter().any(|name| {
                    let port = fields.get(name).and_then(|p| p.parse().ok());
                    port.is_some_and(ports::tcp)
                });
                (
                    &mut self.tcp,
                    "tcp.stream",
                    bytes,
                    owned,
                    tcp_data as fn(&[u8]) -> bool,
                )
            }
            _ => return false,
        };
        let hint = fields.list_hint();
        if !owned && (hint.waits || hint.joined) && bytes.is_some_and(|d| text(d) || !looks(d)) {
            return false; // a dissector that is known has it
        }
        // (put together from fragments, the bytes are not in the frame)
        let looks = bytes.is_none_or(looks);
        let stream = fields.get(name).and_then(|n| n.parse().ok());
        if looks {
            if let Some(stream) = stream.filter(|_| set.len() < MOST) {
                set.insert(stream);
            }
        }
        looks || owned || set.len() >= MOST || stream.is_some_and(|stream| set.contains(&stream))
    }
}

/// The `len` bytes at this address, if they are in the frame.
fn part(data: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    let at = at.checked_sub(data.as_ptr() as usize)?;
    data.get(at..at.checked_add(len)?)
}

/// Text, as in the first line of SIP, JSON or XML.
fn text(d: &[u8]) -> bool {
    matches!(d, [b'<' | b'{' | b'[', ..])
        || d.get(..3)
            .is_some_and(|w| w.iter().all(u8::is_ascii_uppercase))
}

/// A small number and a smaller one: a type and a version, a status or the start of a length. Most
/// binary protocols start like that.
fn typed(d: &[u8]) -> bool {
    matches!(d, [0..=0x1f, 0..=0x13, ..])
}

/// Data that a datagram of STUN, QUIC, DTLS, RTCP, `WireGuard`, Wake-on-LAN, DNS, `BitTorrent` or
/// another protocol with a dissector may start with, whatever its ports.
fn udp_data(d: &[u8]) -> bool {
    let word = |at: usize| d.get(at..at + 4).and_then(|w| <[u8; 4]>::try_from(w).ok());
    let Some(first) = d.first() else { return false };
    let quic = first >> 7 != 0
        && word(1).is_some_and(|version| match version {
            [
                0 | 0xff | b'Q' | b'T' | 0xfa | 0x6b | 0x70 | 0x45 | 0xf0,
                ..,
            ] => true,
            other => other.iter().all(|b| b & 15 == 10),
        });
    let stun = word(4) == Some([0x21, 0x12, 0xa4, 0x42]);
    let dtls = matches!(d, [20..=26, 0xfe, ..]);
    let rtcp = matches!(d, [v, 192..=223, ..] if v >> 6 == 2);
    let magic = d
        .windows(6)
        .take(d.len().saturating_sub(100))
        .any(|w| w == [0xff; 6]);
    // One question, and few or no records.
    let dns = matches!(d.get(4..12), Some([0, 0..=3, 0, _, 0, _, 0, _]));
    let torrent = matches!(d, [b'd', b'1'..=b'9', ..] | [0x21 | 0x31 | 0x41, 0..=2, ..]);
    let pathport = d.starts_with(&[0xed, 1]);
    // (a datagram of the ISO transport protocol: the length of its header, and what it is)
    let transport = matches!(d, [len, 0x40..=0x4f, ..] if usize::from(*len) < d.len());
    (quic || stun || dtls || rtcp || magic || dns)
        || (torrent || pathport || transport || typed(d) || text(d))
}

/// The same for the data of a TCP segment: TPKT, TLS, DCE RPC, TDS, `BitTorrent`, RPC and more.
fn tcp_data(d: &[u8]) -> bool {
    matches!(d, [0x13, b'B', ..] | [b'#', ..] | [0x80, 0, ..]) || typed(d) || text(d)
}
