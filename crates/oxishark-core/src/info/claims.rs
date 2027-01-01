//! Data that tshark may give to a dissector unknown here.
//!
//! Such a packet is shown as one of UDP or TCP, which is what tshark does with data that nobody
//! takes. So the line may only count as tshark's when nobody can have taken it: not by the port
//! ([`ports`]), not by what the data looks like, and not because an earlier packet of the
//! conversation looked like that.

use super::ports;
use crate::{Compat, Fields, Frame};
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

/// The conversations whose data looked like that of a protocol that is not dissected.
#[derive(Debug, Clone, Default)]
pub struct Claims {
    /// By `tcp.stream`.
    tcp: HashSet<u32>,
    /// The streams that began as SSH, which 4.6 then knows on any port.
    ssh: HashSet<u32>,
    /// Hashes of an address and a port: what is known of one also counts for its other
    /// conversations, as the answers of a server that takes a new port for each.
    udp: HashSet<u64>,
    /// Hashes of the two ends between which a TCP segment came in IP fragments. Its data is not
    /// followed, so later segments seem to have a gap in front of them (#691).
    pieces: HashSet<u64>,
    /// A packet told which ports a protocol will use (SDP and RTSP for RTP, FTP for its data).
    announced: bool,
}

/// Room for this many of each kind; behind them every one counts as claimed.
const MOST: usize = 1 << 18;

/// What is unknown of a packet: its data, if the frame has it, and whose its ports are.
struct Unknown<'a> {
    data: Option<&'a [u8]>,
    owned: bool,
    looks: fn(&[u8]) -> bool,
}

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
        let pieces = chain
            .iter()
            .take_while(|p| !matches!(**p, "icmp" | "icmpv6"))
            .any(|p| *p == "tcp")
            && self.in_pieces(fields);
        let claimed = match last {
            Some(&"udp") => self.udp(frame, fields),
            Some(&"tcp") => self.tcp(frame, fields),
            Some(&"http") => {
                self.announced |= fields.get("(http.type)") == Some("application/sdp");
                false
            }
            Some(&"tls") => {
                // (less than four bytes of its first line on a port of TLS)
                self.ssh(segment(frame, fields), fields);
                false
            }
            Some(&("http2" | "dns" | "mdns" | "llmnr" | "ntp" | "dhcp" | "ssdp")) => false,
            // (a protocol that is known by its port only, such as FTP and SIP)
            Some(_) if chain.contains(&"udp") => {
                self.udp(frame, fields);
                false
            }
            Some(_) if chain.contains(&"tcp") => {
                self.tcp(frame, fields);
                false
            }
            _ => false,
        };
        claimed || pieces
    }

    /// Whether this TCP segment came in IP fragments, or one of its conversation before it.
    fn in_pieces(&mut self, fields: &Fields) -> bool {
        let count = ["ip.fragment.count", "ipv6.fragment.count"];
        let now = count.iter().any(|name| fields.get(name).is_some());
        if !now && self.pieces.is_empty() {
            return false;
        }
        // The same for both directions.
        let ends = [
            ["ip.src", "ipv6.src", "tcp.srcport"],
            ["ip.dst", "ipv6.dst", "tcp.dstport"],
        ];
        let ends = ends.map(|names| names.map(|name| fields.get_all(name).last()));
        let mut hash = DefaultHasher::new();
        ends.iter().max().hash(&mut hash);
        ends.iter().min().hash(&mut hash);
        let ends = hash.finish();
        if now && self.pieces.len() < MOST {
            self.pieces.insert(ends);
        }
        self.pieces.len() >= MOST || self.pieces.contains(&ends)
    }

    fn udp(&mut self, frame: &Frame<'_>, fields: &Fields) -> bool {
        let Some(udp) = fields.5.udp.last().filter(|udp| udp.payload_len > 0) else {
            return false;
        };
        let end = udp.payload_at.saturating_add(udp.payload_len);
        let unknown = Unknown {
            data: frame.data.get(udp.payload_at..end),
            // (the dissector of mosh leaves less than 38 bytes)
            owned: [udp.sport, udp.dport]
                .iter()
                .any(|p| ports::udp(*p) && (*p != 60001 || udp.payload_len >= 24)),
            looks: udp_data,
        };
        self.announced |= unknown.announces();
        let claimed = unknown.is_claimed();
        let ends = [
            (["ip.src", "ipv6.src"], udp.sport),
            (["ip.dst", "ipv6.dst"], udp.dport),
        ];
        let ends = ends.map(|(names, port)| {
            let mut hash = DefaultHasher::new();
            for name in names {
                fields.get_all(name).last().hash(&mut hash);
            }
            port.hash(&mut hash);
            hash.finish()
        });
        if claimed && self.udp.len() < MOST {
            self.udp.extend(ends);
        }
        claimed
            || self.announced
            || self.udp.len() >= MOST
            || ends.iter().any(|end| self.udp.contains(end))
    }

    fn tcp(&mut self, frame: &Frame<'_>, fields: &Fields) -> bool {
        if fields.get("tcp.len").is_none_or(|len| len == "0") {
            return false;
        }
        let hint = fields.list_hint();
        let ports = ["tcp.srcport", "tcp.dstport"]
            .map(|name| fields.get(name).and_then(|port| port.parse().ok()));
        let unknown = Unknown {
            data: segment(frame, fields),
            owned: ports.into_iter().flatten().any(ports::tcp),
            looks: tcp_data,
        };
        let ssh = self.ssh(unknown.data, fields);
        let ours = !ssh && unknown.data.is_some_and(|d| text(d) || !tcp_data(d));
        if !unknown.owned && (hint.waits || hint.joined && !self.announced) && ours {
            return false; // a dissector that is known has it
        }
        // (H.225 and Skinny announce ports in binary messages)
        let calls = ports.iter().any(|p| matches!(p, Some(1720 | 2000)));
        self.announced |= calls || unknown.announces();
        let claimed = ssh || unknown.is_claimed();
        let stream = stream(fields);
        if claimed && self.tcp.len() < MOST {
            self.tcp.extend(stream);
        }
        claimed
            || self.announced
            || self.tcp.len() >= MOST
            || stream.is_some_and(|stream| self.tcp.contains(&stream))
    }
}

impl Claims {
    /// Whether the conversation began as SSH, which 4.6 knows by its first line, on any port.
    fn ssh(&mut self, data: Option<&[u8]>, fields: &Fields) -> bool {
        if !matches!(fields.compat(), Compat::V46 | Compat::V46Early) {
            return false;
        }
        let line = b"SSH-";
        let starts = |d: &[u8]| !d.is_empty() && (d.starts_with(line) || line.starts_with(d));
        if data.is_some_and(starts) && self.ssh.len() < MOST {
            self.ssh.extend(stream(fields));
        }
        self.ssh.len() >= MOST || stream(fields).is_some_and(|stream| self.ssh.contains(&stream))
    }
}

fn stream(fields: &Fields) -> Option<u32> {
    fields.get("tcp.stream")?.parse().ok()
}

/// The data of the TCP segment, if it is in the frame.
fn segment<'a>(frame: &Frame<'a>, fields: &Fields) -> Option<&'a [u8]> {
    let (options, size) = fields.list_hint().options;
    let len = fields.get("tcp.len")?.parse().ok()?;
    part(frame.data, options.saturating_add(size), len)
}

impl Unknown<'_> {
    /// (put together from fragments, the bytes are not in the frame)
    fn is_claimed(&self) -> bool {
        self.owned || self.data.is_none_or(self.looks)
    }

    fn announces(&self) -> bool {
        let Some(data) = self.data else { return false };
        let reply = data
            .get(..3)
            .is_some_and(|w| w.iter().all(u8::is_ascii_digit));
        if !(self.owned || reply || text(data)) {
            return false;
        }
        let has = |words: &[&[u8]]| {
            words
                .iter()
                .any(|w| memchr::memmem::find(data, w).is_some())
        };
        let starts = |words: &[&[u8]]| words.iter().any(|w| data.starts_with(w));
        starts(&[b"227", b"228", b"229", b"PORT", b"EPRT", b"LPRT"])
            || has(&[b"\nm=", b"RTP/", b"RAW/", b"client_port"])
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

/// Whether the number may be a time of about now in microseconds since 1970.
pub(super) fn is_recent(time: u64) -> bool {
    (1_000_000_000_000_000..10_000_000_000_000_000).contains(&time)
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
    // (what may be the time of HiPerConTracer, behind a number, a TTL, a round and a checksum)
    let timed = d
        .get(8..16)
        .and_then(|t| t.try_into().ok())
        .is_some_and(|t| is_recent(u64::from_be_bytes(t)));
    (quic || stun || dtls || rtcp || magic || dns || timed)
        || (torrent || pathport || transport || typed(d) || text(d))
}

/// The same for the data of a TCP segment: TPKT, TLS, DCE RPC, TDS, `BitTorrent`, RPC and more.
fn tcp_data(d: &[u8]) -> bool {
    matches!(
        d,
        [0x13, b'B', ..] | [b'#' | 1, ..] | [0x80, 0, ..] | [0xde, 0xad, ..]
    ) || typed(d)
        || text(d)
}
