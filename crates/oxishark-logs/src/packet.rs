//! What the connection table needs from one dissected frame.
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
        len: u32,
    },
    Udp {
        sport: u16,
        dport: u16,
        payload: u64,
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
    /// bytes; empty when it was not captured.
    pub(crate) payload: std::ops::Range<usize>,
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

/// Reduces a dissected frame to a [`Packet`], or `None` for a frame without a usable IP header
/// (ARP, a frame cut before the addresses, a later IP fragment).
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
        // Later fragments carry no transport header; IP reassembly is not done yet.
        if number::<u64>(f, "ip.frag_offset").unwrap_or(0) > 0 {
            return None;
        }
        let src: IpAddr = first(f, "ip.src")?.parse().ok()?;
        let dst: IpAddr = first(f, "ip.dst")?.parse().ok()?;
        let len: u64 = number(f, "ip.len")?;
        let header = number::<u64>(f, "ip.hdr_len").unwrap_or(20);
        (src, dst, len, header, number::<u8>(f, "ip.proto"))
    };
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
    let (ip_proto, transport) = match outer.map(|(_, p)| p) {
        Some(6) => (
            6,
            Transport::Tcp {
                sport: number(f, "tcp.srcport")?,
                dport: number(f, "tcp.dstport")?,
                flags: number(f, "tcp.flags").unwrap_or(0),
                seq: number(f, "tcp.seq_raw").unwrap_or(0),
                len: number(f, "tcp.len").unwrap_or(0),
            },
        ),
        Some(17) => {
            let length = number::<u64>(f, "udp.length");
            (
                17,
                Transport::Udp {
                    sport: number(f, "udp.srcport")?,
                    dport: number(f, "udp.dstport")?,
                    payload: length.map_or_else(|| payload_after(8), |l| l.saturating_sub(8)),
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
    let payload = payload_range(frame.data, src, dst, use_v6, ip_bytes, header, &transport);
    let service = if position(f, "http.request.method").is_some()
        || position(f, "http.response.code").is_some()
    {
        Some("http")
    } else if position(f, "dns.flags").is_some() {
        Some("dns")
    } else {
        None
    };
    Some(Packet {
        ts,
        src,
        dst,
        ip_bytes,
        ip_proto,
        transport,
        service,
        payload,
    })
}

/// Finds the IP header in the frame by its addresses and returns the range of the transport
/// payload: it ends where the IP packet ends (as its length field says) and is as long as the
/// transport header says, so link-layer padding and trailers are left out. The UDP length field
/// is not trusted: like Zeek, the datagram is the rest of the IP packet after the UDP header.
fn payload_range(
    data: &[u8],
    src: IpAddr,
    dst: IpAddr,
    v6: bool,
    ip_bytes: u64,
    ip_header: u64,
    transport: &Transport,
) -> std::ops::Range<usize> {
    let len = match *transport {
        Transport::Tcp { len, .. } => u64::from(len),
        Transport::Udp { .. } => ip_bytes.saturating_sub(ip_header).saturating_sub(8),
        Transport::Icmp { payload, .. } => payload,
        Transport::Other => return 0..0,
    };
    let mut addrs = Vec::with_capacity(32);
    for a in [src, dst] {
        match a {
            IpAddr::V4(v) => addrs.extend_from_slice(&v.octets()),
            IpAddr::V6(v) => addrs.extend_from_slice(&v.octets()),
        }
    }
    let at = if v6 { 8 } else { 12 };
    let version = if v6 { 6 } else { 4 };
    let start = data.windows(addrs.len()).enumerate().find_map(|(i, w)| {
        let header = i.checked_sub(at)?;
        (w == addrs.as_slice() && data.get(header).is_some_and(|b| b >> 4 == version))
            .then_some(header)
    });
    let Some(header) = start else {
        return 0..0;
    };
    let (Ok(ip_len), Ok(len)) = (usize::try_from(ip_bytes), usize::try_from(len)) else {
        return 0..0;
    };
    let end = header.saturating_add(ip_len);
    let begin = end.saturating_sub(len).max(header);
    begin.min(data.len())..end.min(data.len())
}
