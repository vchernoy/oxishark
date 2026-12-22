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
    /// The fragment's data as captured.
    pub(crate) data: Vec<u8>,
    /// The fragment's data was captured in full.
    pub(crate) complete: bool,
    pub(crate) v6: bool,
}

/// One IP packet, reduced to what `conn.log` reports.
#[derive(Debug, Clone)]
pub(crate) struct Packet {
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
    /// The flags word of a DNS header at the start of the UDP payload (12 bytes captured).
    pub(crate) dns_flags: Option<u16>,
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

fn position(f: &Fields, name: &str) -> Option<usize> {
    f.0.iter().position(|(n, _)| *n == name)
}

fn first<'f>(f: &'f Fields, name: &str) -> Option<&'f str> {
    f.0.iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.as_str())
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
}

/// Finds the IP header in the frame by its addresses (the first one, the outermost) and walks to
/// the transport header.
fn layout(data: &[u8], src: IpAddr, dst: IpAddr, v6: bool) -> Option<Layout> {
    let mut addrs = Vec::with_capacity(32);
    for a in [src, dst] {
        match a {
            IpAddr::V4(v) => addrs.extend_from_slice(&v.octets()),
            IpAddr::V6(v) => addrs.extend_from_slice(&v.octets()),
        }
    }
    let at = if v6 { 8 } else { 12 };
    let version = if v6 { 6 } else { 4 };
    let ip = data.windows(addrs.len()).enumerate().find_map(|(i, w)| {
        let header = i.checked_sub(at)?;
        (w == addrs.as_slice() && data.get(header).is_some_and(|b| b >> 4 == version))
            .then_some(header)
    })?;
    if !v6 {
        let ihl = usize::from(data.get(ip)? & 0x0f) * 4;
        let total = usize::from(be16(data, ip + 2)?);
        let word = be16(data, ip + 6)?;
        let offset = usize::from(word & 0x1fff) * 8;
        let more = word & 0x2000 != 0;
        let id = u32::from(be16(data, ip + 4)?);
        return Some(Layout {
            ip,
            l4: ip + ihl,
            proto: *data.get(ip + 9)?,
            l4_len: total.saturating_sub(ihl),
            frag: (offset > 0 || more).then_some((id, offset, more)),
            unfrag: ihl,
        });
    }
    let plen = usize::from(be16(data, ip + 4)?);
    let mut next = *data.get(ip + 6)?;
    let mut off = ip + 40;
    let mut frag = None;
    let mut unfrag = 40;
    // Extension headers: hop-by-hop, routing, fragment, destination options.
    while matches!(next, 0 | 43 | 44 | 60) && frag.is_none() {
        let nh = *data.get(off)?;
        if next == 44 {
            let word = be16(data, off + 2)?;
            let offset = usize::from(word & 0xfff8);
            let more = word & 1 != 0;
            if offset > 0 || more {
                frag = Some((be32(data, off + 4)?, offset, more));
                unfrag = off - ip;
            }
            off += 8;
        } else {
            off += (usize::from(*data.get(off + 1)?) + 1) * 8;
        }
        next = nh;
    }
    Some(Layout {
        ip,
        l4: off,
        proto: next,
        l4_len: (ip + 40 + plen).saturating_sub(off),
        frag,
        unfrag,
    })
}

/// The Internet checksum of the pseudo-header and `segment` is right.
fn checksum_ok(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> bool {
    let mut sum: u64 = 0;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            let hi = u64::from(pair.first().copied().unwrap_or(0));
            let lo = u64::from(pair.get(1).copied().unwrap_or(0));
            sum += (hi << 8) | lo;
        }
    };
    for a in [src, dst] {
        match a {
            IpAddr::V4(v) => add(&v.octets()),
            IpAddr::V6(v) => add(&v.octets()),
        }
    }
    let len = u32::try_from(segment.len()).unwrap_or(u32::MAX);
    add(&len.to_be_bytes());
    add(&[0, proto]);
    add(segment);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Reduces a dissected frame to a [`Packet`], or `None` for a frame without a usable IP header
/// (ARP, a frame cut before the addresses, a transport header too short for Zeek to key).
pub(crate) fn extract(frame: &Frame<'_>, f: &Fields) -> Option<Packet> {
    // Zeek reads captures with microsecond precision: nanoseconds are cut, not rounded.
    let ts = frame
        .ts_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(frame.ts_nsec / 1000 * 1000));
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
    let lay = layout(frame.data, src, dst, use_v6);
    let mut packet = Packet {
        ts,
        src,
        dst,
        ip_bytes,
        ip_proto: declared.unwrap_or(0),
        transport: Transport::Other,
        service: None,
        payload: 0..0,
        bad_checksum: false,
        dns_flags: None,
        frag: None,
        data: None,
    };
    if let Some(l) = lay.as_ref() {
        if let Some((id, offset, more)) = l.frag {
            let end = l.l4.saturating_add(l.l4_len);
            let data = frame.data.get(l.l4..end.min(frame.data.len()));
            packet.frag = Some(Frag {
                id,
                offset,
                more,
                proto: l.proto,
                header: u64::try_from(l.unfrag).unwrap_or(0),
                complete: end <= frame.data.len(),
                data: data.unwrap_or_default().to_vec(),
                v6: use_v6,
            });
            packet.ip_proto = l.proto;
            return Some(packet);
        }
    }
    // The outermost transport header is the one that appears first; an ICMP error quotes
    // another header after its own.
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
    let payload_after = |n: u64| ip_bytes.saturating_sub(header).saturating_sub(n);
    let segment = lay.as_ref().map_or(&[][..], |l| {
        let end = l.l4.saturating_add(l.l4_len).min(frame.data.len());
        frame.data.get(l.l4..end).unwrap_or_default()
    });
    let l4_len = lay.as_ref().map_or(0, |l| l.l4_len);
    let whole = lay
        .as_ref()
        .is_some_and(|l| l.l4.saturating_add(l.l4_len) <= frame.data.len());
    let (ip_proto, transport) = match outer.map(|(_, p)| p) {
        Some(6) => {
            // Zeek keys a TCP connection only when 20 header bytes are there.
            if lay.is_some() && (segment.len() < 20 || l4_len < 20) {
                return None;
            }
            let th = segment.get(12).map_or(20, |b| usize::from(b >> 4) * 4);
            let len: u32 = number(f, "tcp.len").unwrap_or(0);
            let bad_header = lay.is_some() && (th < 20 || th > l4_len || th > segment.len());
            let captured = !lay.is_some()
                || segment.len() >= th.saturating_add(usize::try_from(len).unwrap_or(0));
            packet.bad_checksum = whole && !checksum_ok(src, dst, 6, segment);
            (
                6,
                Transport::Tcp {
                    sport: number(f, "tcp.srcport")?,
                    dport: number(f, "tcp.dstport")?,
                    flags: number(f, "tcp.flags").unwrap_or(0),
                    seq: number(f, "tcp.seq_raw").unwrap_or(0),
                    ack: number(f, "tcp.ack_raw").unwrap_or(0),
                    window: number(f, "tcp.window_size_value").unwrap_or(0),
                    len,
                    captured,
                    bad_header,
                },
            )
        }
        Some(17) => {
            if lay.is_some() && (segment.len() < 8 || l4_len < 8) {
                return None;
            }
            let length = number::<u64>(f, "udp.length");
            let sum = be16(segment, 6).unwrap_or(0);
            // IPv4 may leave the checksum out (zero); IPv6 may not.
            packet.bad_checksum =
                whole && (use_v6 || sum != 0) && !checksum_ok(src, dst, 17, segment);
            (
                17,
                Transport::Udp {
                    sport: number(f, "udp.srcport")?,
                    dport: number(f, "udp.dstport")?,
                    payload: length.map_or_else(|| payload_after(8), |l| l.saturating_sub(8)),
                    ulen: length.and_then(|l| u16::try_from(l).ok()),
                    bad: length.is_some_and(|l| l < 8),
                },
            )
        }
        Some(p @ (1 | 58)) => {
            let v6 = p == 58;
            let (kind, code) = if v6 {
                (number(f, "icmpv6.type")?, number(f, "icmpv6.code")?)
            } else {
                (number(f, "icmp.type")?, number(f, "icmp.code")?)
            };
            (
                p,
                Transport::Icmp {
                    v6,
                    kind,
                    code,
                    payload: payload_after(8),
                },
            )
        }
        _ => (declared.unwrap_or(0), Transport::Other),
    };
    packet.ip_proto = ip_proto;
    packet.transport = transport;
    packet.payload = payload_range(frame.data, lay.as_ref(), ip_bytes, &packet.transport);
    if matches!(packet.transport, Transport::Udp { .. }) {
        let p = packet.payload_bytes(frame.data);
        if p.len() >= 12 {
            packet.dns_flags = be16(p, 2);
        }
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

/// The range of the transport payload: it ends where the IP packet ends (as its length field
/// says) and is as long as the transport header says, so link-layer padding and trailers are
/// left out.
fn payload_range(
    data: &[u8],
    lay: Option<&Layout>,
    ip_bytes: u64,
    transport: &Transport,
) -> std::ops::Range<usize> {
    let len = match *transport {
        Transport::Tcp { len, .. } => u64::from(len),
        Transport::Udp { payload, .. } | Transport::Icmp { payload, .. } => payload,
        Transport::Other => return 0..0,
    };
    let Some(header) = lay.map(|l| l.ip) else {
        return 0..0;
    };
    let (Ok(ip_len), Ok(len)) = (usize::try_from(ip_bytes), usize::try_from(len)) else {
        return 0..0;
    };
    let end = header.saturating_add(ip_len);
    let begin = end.saturating_sub(len).max(header);
    begin.min(data.len())..end.min(data.len())
}

/// The transport facts of a reassembled datagram, read from its bytes: `segment` is the whole
/// transport segment (header and payload).
pub(crate) fn reassembled(
    mut packet: Packet,
    proto: u8,
    v6: bool,
    segment: Vec<u8>,
) -> Option<Packet> {
    let (src, dst) = (packet.src, packet.dst);
    let seg = segment.as_slice();
    let transport = match proto {
        6 => {
            let th = usize::from(*seg.get(12)? >> 4) * 4;
            let flags = u16::from(*seg.get(13)?) | (u16::from(*seg.get(12)? & 1) << 8);
            let len = seg.len().saturating_sub(th);
            packet.payload = th.min(seg.len())..seg.len();
            packet.bad_checksum = !checksum_ok(src, dst, 6, seg);
            Transport::Tcp {
                sport: be16(seg, 0)?,
                dport: be16(seg, 2)?,
                flags,
                seq: be32(seg, 4)?,
                ack: be32(seg, 8)?,
                window: be16(seg, 14)?,
                len: u32::try_from(len).unwrap_or(u32::MAX),
                captured: true,
                bad_header: th < 20 || th > seg.len(),
            }
        }
        17 => {
            let ulen = be16(seg, 4)?;
            let sum = be16(seg, 6)?;
            packet.bad_checksum = (v6 || sum != 0) && !checksum_ok(src, dst, 17, seg);
            let payload = usize::from(ulen).saturating_sub(8).min(seg.len().saturating_sub(8));
            packet.payload = 8.min(seg.len())..8 + payload;
            if payload >= 12 {
                packet.dns_flags = be16(seg, 10);
            }
            Transport::Udp {
                sport: be16(seg, 0)?,
                dport: be16(seg, 2)?,
                payload: u64::from(ulen.saturating_sub(8)),
                ulen: Some(ulen),
                bad: ulen < 8,
            }
        }
        1 | 58 => {
            packet.payload = 8.min(seg.len())..seg.len();
            Transport::Icmp {
                v6: proto == 58,
                kind: *seg.first()?,
                code: *seg.get(1)?,
                payload: u64::try_from(seg.len().saturating_sub(8)).unwrap_or(0),
            }
        }
        _ => Transport::Other,
    };
    packet.ip_proto = proto;
    packet.transport = transport;
    packet.frag = None;
    packet.data = Some(segment);
    Some(packet)
}
