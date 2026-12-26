//! What the connection table needs from one dissected frame.
//!
//! Addresses, ports, flags and lengths come from oxishark's dissection; the few things Zeek looks
//! at that the dissection does not give (where the transport header starts, IP fragmentation,
//! checksums, the TCP header length) are read from the frame's bytes.
use oxishark_core::{Fields, Frame};
use std::net::IpAddr;

/// Transport-layer facts of one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Tcp {
        sport: u16,
        dport: u16,
        flags: u16,
        seq: u32,
        ack: u32,
        window: u16,
        /// Payload length.
        len: u32,
        /// The payload was captured in full.
        captured: bool,
        /// The header length is shorter than a TCP header or longer than the packet: Zeek keeps
        /// the connection but does not process the packet.
        bad_header: bool,
    },
    Udp {
        sport: u16,
        dport: u16,
        payload: u64,
        /// The UDP length field.
        ulen: Option<u16>,
        /// The UDP length field is smaller than the UDP header.
        bad: bool,
    },
    Icmp {
        v6: bool,
        kind: u8,
        code: u8,
        payload: u64,
        /// The whole message was captured (Zeek counts the packet only then).
        captured: bool,
    },
    /// An IP protocol without its own connection logic (`unknown_transport`).
    Other,
}

/// A fragment of an IP datagram.
#[derive(Debug, Clone)]
pub(crate) struct Frag {
    /// The fragment identification.
    pub(crate) id: u32,
    /// Offset of this fragment's data in the datagram's payload.
    pub(crate) offset: usize,
    /// More fragments follow.
    pub(crate) more: bool,
    /// The protocol of the reassembled payload.
    pub(crate) proto: u8,
    /// Length of the IP header part that is not fragmented (IPv4 header, IPv6 header and the
    /// extension headers before the fragment header).
    pub(crate) header: u64,
    /// The fragment's data.
    pub(crate) data: Vec<u8>,
    pub(crate) v6: bool,
}

/// One IP packet, reduced to what `conn.log` reports.
#[derive(Debug, Clone)]
pub(crate) struct Packet {
    /// The frame's number in the file; for a reassembled datagram, of the fragment that completed it.
    pub(crate) frame: u64,
    /// The same, but for a reassembled datagram the frame of the fragment that came first.
    pub(crate) first_frame: u64,
    /// Capture time in nanoseconds since the Unix epoch.
    pub(crate) ts: u64,
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    /// Length of the IP packet (header included), as the IP header states it.
    pub(crate) ip_bytes: u64,
    pub(crate) ip_proto: u8,
    pub(crate) transport: Transport,
    /// An application protocol recognised in this packet.
    pub(crate) service: Option<&'static str>,
    /// Where the transport payload (TCP or UDP data, ICMP body) lies in the frame's captured
    /// bytes (or in `data` for a reassembled datagram); empty when it was not captured.
    pub(crate) payload: std::ops::Range<usize>,
    /// The TCP or UDP checksum is wrong (only judged when the whole segment was captured).
    pub(crate) bad_checksum: bool,
    /// The IPv4 header checksum is wrong.
    pub(crate) bad_ip_checksum: bool,
    /// The flags word and the question count of a DNS header at the start of the UDP payload
    /// (when 12 bytes were captured).
    pub(crate) dns_head: Option<(u16, u16)>,
    /// The packet is a fragment of a larger datagram.
    pub(crate) frag: Option<Frag>,
    /// The transport segment of a reassembled datagram.
    pub(crate) data: Option<Vec<u8>>,
}

impl Packet {
    /// The transport payload.
    pub(crate) fn payload_bytes<'d>(&'d self, frame: &'d [u8]) -> &'d [u8] {
        let bytes = self.data.as_deref().unwrap_or(frame);
        bytes.get(self.payload.clone()).unwrap_or_default()
    }
}

pub(crate) const TCP_FIN: u16 = 0x01;
pub(crate) const TCP_SYN: u16 = 0x02;
pub(crate) const TCP_RST: u16 = 0x04;
pub(crate) const TCP_ACK: u16 = 0x10;

/// Every dissected field that this module reads: [`crate::Logs::frame`] asks for no others.
/// For the first fragment of an IPv6 datagram that dissection also gives fields of the upper layers,
/// which [`oxishark_core::dissect_as`] does not (the browser's): no log may depend on those.
pub(crate) const FIELDS: [&str; 26] = [
    "ip.src",
    "ip.dst",
    "ip.len",
    "ip.hdr_len",
    "ip.proto",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.plen",
    "ipv6.nxt",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.window_size_value",
    "tcp.len",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "icmp.type",
    "icmp.code",
    "icmpv6.type",
    "icmpv6.code",
    "http.request.method",
    "http.response.code",
    "dns.flags",
];

fn position(f: &Fields, name: &str) -> Option<usize> {
    debug_assert!(FIELDS.contains(&name), "{name} is not in FIELDS");
    f.0.iter().position(|(n, _)| *n == name)
}

fn first<'f>(f: &'f Fields, name: &str) -> Option<&'f str> {
    f.0.get(position(f, name)?).map(|(_, v)| v.as_str())
}

fn number<T: TryFrom<u64>>(f: &Fields, name: &str) -> Option<T> {
    let text = first(f, name)?;
    let value = match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => text.parse::<u64>().ok()?,
    };
    T::try_from(value).ok()
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *d.get(at)?,
        *d.get(at + 1)?,
        *d.get(at + 2)?,
        *d.get(at + 3)?,
    ]))
}

/// Where the transport header of an IP packet starts, as read from its bytes.
struct Layout {
    /// Offset of the IP header in the frame.
    ip: usize,
    /// Offset of the transport header (or of the fragment's data).
    l4: usize,
    /// The protocol of what starts at `l4`.
    proto: u8,
    /// Bytes the IP header says follow `l4`.
    l4_len: usize,
    /// Fragment identification, offset and "more fragments", if the packet is a fragment.
    frag: Option<(u32, usize, bool)>,
    /// Length of the part of the IP header that is not fragmented.
    unfrag: usize,
    /// The IP length field (header included; for IPv6 the payload length plus 40), which is
    /// what Zeek counts in `orig_ip_bytes` even when it is zero.
    counted: u64,
}

/// Finds the IP header in the frame by its addresses (the first one, the outermost).
fn find_ip(data: &[u8], src: IpAddr, dst: IpAddr, v6: bool) -> Option<usize> {
    let mut addrs = Vec::with_capacity(32);
    for a in [src, dst] {
        match a {
            IpAddr::V4(v) => addrs.extend_from_slice(&v.octets()),
            IpAddr::V6(v) => addrs.extend_from_slice(&v.octets()),
        }
    }
    let at = if v6 { 8 } else { 12 };
    let version = if v6 { 6 } else { 4 };
    let found = |needle: &[u8]| {
        data.windows(needle.len()).enumerate().find_map(|(i, w)| {
            let header = i.checked_sub(at)?;
            (w == needle && data.get(header).is_some_and(|b| b >> 4 == version)).then_some(header)
        })
    };
    // The dissection reports the last hop of a source route as the destination: fall back to
    // the source address alone.
    found(&addrs).or_else(|| found(addrs.get(..addrs.len() / 2)?))
}

/// Walks from the IP header at `ip` to the transport header. `None` for a header that Zeek
/// rejects (and then ignores the packet): cut short, lengths that contradict each other or the
/// frame's original length.
fn layout(data: &[u8], ip: usize, v6: bool, orig_len: usize) -> Option<Layout> {
    let captured = data.len().checked_sub(ip)?;
    if !v6 {
        if captured < 20 {
            return None;
        }
        let ihl = usize::from(data.get(ip)? & 0x0f) * 4;
        let field = be16(data, ip + 2)?;
        let mut total = usize::from(field);
        if total == 0 {
            // Segmentation offload zeroes the length; Zeek (with -C) then uses the capture.
            total = captured;
        }
        if orig_len < total + ip || ihl > total || ihl > captured || ihl < 20 {
            return None;
        }
        let word = be16(data, ip + 6)?;
        let offset = usize::from(word & 0x1fff) * 8;
        let more = word & 0x2000 != 0;
        let id = u32::from(be16(data, ip + 4)?);
        return Some(Layout {
            ip,
            l4: ip + ihl,
            proto: *data.get(ip + 9)?,
            l4_len: total - ihl,
            frag: (offset > 0 || more).then_some((id, offset, more)),
            unfrag: ihl,
            counted: u64::from(field),
        });
    }
    if captured < 40 {
        return None;
    }
    let plen = usize::from(be16(data, ip + 4)?);
    let total = plen + 40;
    if orig_len < total + ip {
        return None;
    }
    let mut next = *data.get(ip + 6)?;
    let mut off = ip + 40;
    let mut frag = None;
    let mut unfrag = 40;
    // Extension headers: hop-by-hop, routing, fragment, destination options. A header that is
    // not all there ends the walk; the packet then goes on as that protocol (Zeek logs it as an
    // unknown transport). Any fragment header, even one of a datagram that was never split,
    // sends the packet through reassembly.
    while matches!(next, 0 | 43 | 44 | 60) && frag.is_none() {
        let size = if next == 44 {
            8
        } else {
            match data.get(off + 1) {
                Some(&n) => (usize::from(n) + 1) * 8,
                None => break,
            }
        };
        if off + size > data.len() || off + size > ip + total {
            break;
        }
        let nh = *data.get(off)?;
        if next == 44 {
            let word = be16(data, off + 2)?;
            frag = Some((
                be32(data, off + 4)?,
                usize::from(word & 0xfff8),
                word & 1 != 0,
            ));
            unfrag = off - ip;
        }
        off += size;
        next = nh;
    }
    if off - ip > total || off > data.len() || next == 59 {
        return None;
    }
    Some(Layout {
        ip,
        l4: off,
        proto: next,
        l4_len: ip + total - off,
        frag,
        unfrag,
        counted: u64::try_from(total).unwrap_or(u64::MAX),
    })
}

/// Adds `bytes` to a one's complement sum as 16-bit words; true when `start` plus the words
/// folds to `0xffff` (a right checksum).
fn sum16(bytes: &[u8], start: u64) -> bool {
    let mut sum = start;
    // Four bytes at a time: 2^16 counts as 1 in this sum, so it folds to the same.
    let words = bytes.chunks_exact(4);
    let rest = words.remainder();
    for word in words {
        sum += u64::from(<[u8; 4]>::try_from(word).map_or(0, u32::from_be_bytes));
    }
    for pair in rest.chunks(2) {
        let hi = u64::from(pair.first().copied().unwrap_or(0));
        let lo = u64::from(pair.get(1).copied().unwrap_or(0));
        sum += (hi << 8) | lo;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// The Internet checksum of the pseudo-header and `segment` is right.
fn checksum_ok(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> bool {
    let mut pseudo = Vec::with_capacity(40);
    for a in [src, dst] {
        match a {
            IpAddr::V4(v) => pseudo.extend_from_slice(&v.octets()),
            IpAddr::V6(v) => pseudo.extend_from_slice(&v.octets()),
        }
    }
    let len = u32::try_from(segment.len()).unwrap_or(u32::MAX);
    pseudo.extend_from_slice(&len.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, proto]);
    let mut start = 0;
    for pair in pseudo.chunks(2) {
        start += (u64::from(pair.first().copied().unwrap_or(0)) << 8)
            | u64::from(pair.get(1).copied().unwrap_or(0));
    }
    sum16(segment, start)
}

/// The time of a frame in nanoseconds. Zeek reads captures with microsecond precision: nanoseconds
/// are cut, not rounded.
pub(crate) fn time(frame: &Frame<'_>) -> u64 {
    frame
        .ts_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(frame.ts_nsec / 1000 * 1000))
}

/// Reduces a dissected frame to a [`Packet`], or `None` for a frame without a usable IP header
/// (ARP, a frame cut before the addresses, a transport header too short for Zeek to key).
#[allow(clippy::too_many_lines)]
pub(crate) fn extract(frame: &Frame<'_>, f: &Fields) -> Option<Packet> {
    let ts = time(frame);
    let v4 = position(f, "ip.src");
    let v6 = position(f, "ipv6.src");
    let use_v6 = match (v4, v6) {
        (Some(a), Some(b)) => b < a,
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (None, None) => return None,
    };
    let (src, dst, ip_bytes, header, declared) = if use_v6 {
        let src: IpAddr = first(f, "ipv6.src")?.parse().ok()?;
        let dst: IpAddr = first(f, "ipv6.dst")?.parse().ok()?;
        let plen: u64 = number(f, "ipv6.plen")?;
        (src, dst, plen + 40, 40, number::<u8>(f, "ipv6.nxt"))
    } else {
        let src: IpAddr = first(f, "ip.src")?.parse().ok()?;
        let dst: IpAddr = first(f, "ip.dst")?.parse().ok()?;
        let len: u64 = number(f, "ip.len")?;
        let header = number::<u64>(f, "ip.hdr_len").unwrap_or(20);
        (src, dst, len, header, number::<u8>(f, "ip.proto"))
    };
    let orig_len = usize::try_from(frame.orig_len).unwrap_or(usize::MAX);
    let lay = match find_ip(frame.data, src, dst, use_v6) {
        Some(ip) => Some(layout(
            frame.data,
            ip,
            use_v6,
            orig_len.max(frame.data.len()),
        )?),
        None => None,
    };
    let mut packet = Packet {
        frame: frame.number,
        first_frame: frame.number,
        ts,
        src,
        dst,
        ip_bytes,
        ip_proto: declared.unwrap_or(0),
        transport: Transport::Other,
        service: None,
        payload: 0..0,
        bad_checksum: false,
        bad_ip_checksum: false,
        dns_head: None,
        frag: None,
        data: None,
    };
    if let Some(l) = lay.as_ref() {
        packet.ip_bytes = l.counted;
        if !use_v6 {
            // Zeek keys the connection on the addresses in the header.
            if let Some(d) = frame
                .data
                .get(l.ip + 16..l.ip + 20)
                .and_then(|d| <[u8; 4]>::try_from(d).ok())
            {
                packet.dst = IpAddr::from(d);
            }
            let header = frame.data.get(l.ip..l.l4).unwrap_or_default();
            packet.bad_ip_checksum = !sum16(header, 0);
        }
        if let Some((id, offset, more)) = l.frag {
            let end = l.l4.saturating_add(l.l4_len);
            if end <= frame.data.len() {
                packet.frag = Some(Frag {
                    id,
                    offset,
                    more,
                    proto: l.proto,
                    header: u64::try_from(l.unfrag).unwrap_or(0),
                    data: frame.data.get(l.l4..end).unwrap_or_default().to_vec(),
                    v6: use_v6,
                });
                packet.ip_proto = l.proto;
                return Some(packet);
            }
            // A fragment cut by the snap length cannot be reassembled: Zeek drops it, except a
            // first fragment, which it reads as it is.
            if offset != 0 {
                return None;
            }
        }
    }
    if let Some(l) = lay.as_ref() {
        // The transport header as Zeek reads it: the protocol the IP header names, at the
        // place the IP header says, as far as the capture goes.
        let end = l.l4.saturating_add(l.l4_len).min(frame.data.len());
        let segment = frame.data.get(l.l4..end).unwrap_or_default();
        let t = transport(segment, l.l4_len, l.proto, src, packet.dst, use_v6)?;
        packet.ip_proto = l.proto;
        packet.transport = t.transport;
        packet.payload = l.l4 + t.payload.start..l.l4 + t.payload.end;
        packet.bad_checksum = t.bad_checksum;
        packet.dns_head = t.dns_head;
    } else {
        fields_transport(f, &mut packet, ip_bytes.saturating_sub(header))?;
    }
    packet.service = if position(f, "http.request.method").is_some()
        || position(f, "http.response.code").is_some()
    {
        Some("http")
    } else if position(f, "dns.flags").is_some() {
        Some("dns")
    } else {
        None
    };
    Some(packet)
}

/// The transport facts of a reassembled datagram, read from its bytes: `segment` is the whole
/// transport segment (header and payload).
pub(crate) fn reassembled(
    mut packet: Packet,
    proto: u8,
    v6: bool,
    segment: Vec<u8>,
) -> Option<Packet> {
    let t = transport(&segment, segment.len(), proto, packet.src, packet.dst, v6)?;
    packet.ip_proto = proto;
    packet.transport = t.transport;
    packet.payload = t.payload;
    packet.bad_checksum = t.bad_checksum;
    packet.dns_head = t.dns_head;
    packet.frag = None;
    packet.service = None;
    packet.data = Some(segment);
    Some(packet)
}

/// A transport header read from bytes.
struct L4 {
    transport: Transport,
    /// The payload, relative to the start of the segment.
    payload: std::ops::Range<usize>,
    bad_checksum: bool,
    dns_head: Option<(u16, u16)>,
}

/// Reads the transport header of protocol `proto` from `seg` (the captured bytes of a segment
/// that the IP header says is `declared` bytes long). `None` when the header is too short for
/// Zeek to key a connection (20 bytes for TCP, 8 for UDP and ICMP): Zeek then ignores the packet.
fn transport(
    seg: &[u8],
    declared: usize,
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    v6: bool,
) -> Option<L4> {
    let avail = seg.len().min(declared);
    let whole = seg.get(..declared).filter(|_| seg.len() >= declared);
    let mut out = L4 {
        transport: Transport::Other,
        payload: 0..0,
        bad_checksum: false,
        dns_head: None,
    };
    match proto {
        6 => {
            if avail < 20 {
                return None;
            }
            let th = usize::from(*seg.get(12)? >> 4) * 4;
            let flags = u16::from(*seg.get(13)?) | (u16::from(*seg.get(12)? & 1) << 8);
            let len = declared.saturating_sub(th);
            out.payload = th.min(avail)..avail;
            out.bad_checksum = whole.is_some_and(|w| !checksum_ok(src, dst, 6, w));
            out.transport = Transport::Tcp {
                sport: be16(seg, 0)?,
                dport: be16(seg, 2)?,
                flags,
                seq: be32(seg, 4)?,
                ack: be32(seg, 8)?,
                window: be16(seg, 14)?,
                len: u32::try_from(len).unwrap_or(u32::MAX),
                captured: seg.len() >= declared,
                bad_header: th < 20 || th > declared || th > seg.len(),
            };
        }
        17 => {
            if avail < 8 {
                return None;
            }
            let ulen = be16(seg, 4)?;
            let sum = be16(seg, 6)?;
            // IPv4 may leave the checksum out (zero); IPv6 may not.
            out.bad_checksum =
                whole.is_some_and(|w| (v6 || sum != 0) && !checksum_ok(src, dst, 17, w));
            out.payload = 8..avail;
            let p = seg.get(8..avail).unwrap_or_default();
            if p.len() >= 12 {
                out.dns_head = be16(p, 2).zip(be16(p, 4));
            }
            out.transport = Transport::Udp {
                sport: be16(seg, 0)?,
                dport: be16(seg, 2)?,
                payload: u64::from(ulen.saturating_sub(8)),
                ulen: Some(ulen),
                bad: ulen < 8,
            };
        }
        1 | 58 => {
            if avail < 8 {
                return None;
            }
            out.payload = 8..avail;
            out.bad_checksum = whole.is_some_and(|w| {
                if proto == 58 {
                    !checksum_ok(src, dst, 58, w)
                } else {
                    !sum16(w, 0)
                }
            });
            out.transport = Transport::Icmp {
                v6: proto == 58,
                kind: *seg.first()?,
                code: *seg.get(1)?,
                payload: u64::try_from(declared.saturating_sub(8)).unwrap_or(0),
                captured: seg.len() >= declared,
            };
        }
        _ => {}
    }
    Some(out)
}

/// The transport facts from oxishark's dissected fields, for a frame whose IP header could not
/// be found in its bytes. The outermost transport header is the one that appears first; an ICMP
/// error quotes another header after its own.
fn fields_transport(f: &Fields, packet: &mut Packet, ip_payload: u64) -> Option<()> {
    let candidates = [
        ("tcp.srcport", 6),
        ("udp.srcport", 17),
        ("icmp.type", 1),
        ("icmpv6.type", 58),
    ];
    let outer = candidates
        .iter()
        .filter_map(|(name, proto)| position(f, name).map(|at| (at, *proto)))
        .min();
    let transport = match outer.map(|(_, p)| p) {
        Some(6) => Transport::Tcp {
            sport: number(f, "tcp.srcport")?,
            dport: number(f, "tcp.dstport")?,
            flags: number(f, "tcp.flags").unwrap_or(0),
            seq: number(f, "tcp.seq_raw").unwrap_or(0),
            ack: number(f, "tcp.ack_raw").unwrap_or(0),
            window: number(f, "tcp.window_size_value").unwrap_or(0),
            len: number(f, "tcp.len").unwrap_or(0),
            captured: true,
            bad_header: false,
        },
        Some(17) => {
            let length = number::<u16>(f, "udp.length");
            Transport::Udp {
                sport: number(f, "udp.srcport")?,
                dport: number(f, "udp.dstport")?,
                payload: length.map_or(ip_payload.saturating_sub(8), |l| {
                    u64::from(l.saturating_sub(8))
                }),
                ulen: length,
                bad: length.is_some_and(|l| l < 8),
            }
        }
        Some(p @ (1 | 58)) => {
            let v6 = p == 58;
            let (kind, code) = if v6 {
                (number(f, "icmpv6.type")?, number(f, "icmpv6.code")?)
            } else {
                (number(f, "icmp.type")?, number(f, "icmp.code")?)
            };
            Transport::Icmp {
                v6,
                kind,
                code,
                payload: ip_payload.saturating_sub(8),
                captured: true,
            }
        }
        _ => Transport::Other,
    };
    if let Some((_, p)) = outer {
        packet.ip_proto = p;
    }
    packet.transport = transport;
    Some(())
}
