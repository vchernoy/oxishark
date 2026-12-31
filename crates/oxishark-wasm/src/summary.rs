//! A compact per-frame summary kept in the index (issue #94), so that most display filters can be
//! answered without dissecting the frame again.
//!
//! The summary holds the *values the dissector produced* for a fixed set of fields (addresses,
//! ports, TCP flags, stream number, TTL, ICMP type, `frame.*`, the `tcp.analysis.*` flags) and
//! which protocols are present. It is built from the frame's final field list, and it is only
//! trusted when it reproduces that list exactly: [`Summary::build`] decodes what it just encoded
//! and compares it with the original text of every covered field, and marks the frame unusable
//! on any difference (a field that repeats, a value or text that does not fit, two fields that
//! want the same slot). A filter is evaluated on the decoded fields by the reference tests
//! ([`oxishark_filter::Filter::matches_partial`]); what the summary does not hold makes the
//! answer unknown and the frame is dissected as before. So an answer from the summary is the
//! answer of `Filter::matches_reference`, and nothing else is a guess.

use oxishark_core::Fields;
use oxishark_filter::partial::View;
use oxishark_filter::registry::{PROTOCOLS, protocol_present};
use std::net::{Ipv4Addr, Ipv6Addr};

/// The columns with one value per frame that the summary stores, in presence-bit order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Col {
    IpSrc,
    IpDst,
    V6Src,
    V6Dst,
    IpProto,
    V6Nxt,
    IpTtl,
    V6Hlim,
    TcpSrc,
    TcpDst,
    UdpSrc,
    UdpDst,
    TcpFlags,
    TcpLen,
    TcpStream,
    IcmpType,
    IcmpCode,
    Icmp6Type,
    Icmp6Code,
    ArpOp,
}

const COLS: [(&str, Col); 20] = [
    ("ip.src", Col::IpSrc),
    ("ip.dst", Col::IpDst),
    ("ipv6.src", Col::V6Src),
    ("ipv6.dst", Col::V6Dst),
    ("ip.proto", Col::IpProto),
    ("ipv6.nxt", Col::V6Nxt),
    ("ip.ttl", Col::IpTtl),
    ("ipv6.hlim", Col::V6Hlim),
    ("tcp.srcport", Col::TcpSrc),
    ("tcp.dstport", Col::TcpDst),
    ("udp.srcport", Col::UdpSrc),
    ("udp.dstport", Col::UdpDst),
    ("tcp.flags", Col::TcpFlags),
    ("tcp.len", Col::TcpLen),
    ("tcp.stream", Col::TcpStream),
    ("icmp.type", Col::IcmpType),
    ("icmp.code", Col::IcmpCode),
    ("icmpv6.type", Col::Icmp6Type),
    ("icmpv6.code", Col::Icmp6Code),
    ("arp.opcode", Col::ArpOp),
];

/// Fields only the presence of which is kept (their filter is "the frame has it").
const ANALYSIS: [&str; 18] = [
    "tcp.analysis.flags",
    "tcp.analysis.reused_ports",
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.out_of_order",
    "tcp.analysis.lost_segment",
    "tcp.analysis.ack_lost_segment",
    "tcp.analysis.window_update",
    "tcp.analysis.window_full",
    "tcp.analysis.keep_alive",
    "tcp.analysis.keep_alive_ack",
    "tcp.analysis.zero_window",
    "tcp.analysis.zero_window_probe",
    "tcp.analysis.zero_window_probe_ack",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.partial_ack",
    "tcp.analysis.ambiguous_ack",
];

/// The `frame.*` fields, which the index already has (`Meta`).
const FRAME_LEN: &str = "frame.len";
const FRAME_CAP: &str = "frame.cap_len";
const FRAME_TIME: &str = "frame.time_epoch";

/// The summary is usable (it reproduced the frame's fields exactly).
const VALID: u32 = 1 << 31;
// One bit per protocol except frame. Fail at build time if the registry outgrows it.
const _: () = assert!(PROTOCOLS.len() <= 65);

/// What the index knows about a frame outside the summary: the `frame.*` fields come from here.
#[derive(Clone, Copy)]
pub(crate) struct FrameInfo {
    pub(crate) interface: oxishark_core::capture::PacketInterface,
    pub(crate) orig_len: u32,
    pub(crate) cap_len: u32,
    pub(crate) ts_sec: u64,
    pub(crate) ts_nsec: u32,
}

/// The summary of one frame: 40 bytes.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Summary {
    /// Bit `i` of `COLS`: the frame has that field.
    present: u32,
    /// Bit `i` of `ANALYSIS`: the frame has that field; `VALID` in the top bit.
    analysis: u32,
    /// Index of the IPv6 addresses (a pair in the side table) when the frame has any, else the
    /// IPv4 source.
    ip_src: u32,
    ip_dst: u32,
    stream: u32,
    /// Bit `i` of `PROTOCOLS` without `frame`: [`protocol_present`].
    protos: u64,
    tcp_flags: u16,
    tcp_len: u16,
    sport: u16,
    dport: u16,
    proto: u8,
    ttl: u8,
    ty: u8,
    code: u8,
}

fn col_of(name: &str) -> Option<usize> {
    // A match compares lengths first: much cheaper than searching `COLS` for every field of every frame.
    Some(match name {
        "ip.src" => 0,
        "ip.dst" => 1,
        "ipv6.src" => 2,
        "ipv6.dst" => 3,
        "ip.proto" => 4,
        "ipv6.nxt" => 5,
        "ip.ttl" => 6,
        "ipv6.hlim" => 7,
        "tcp.srcport" => 8,
        "tcp.dstport" => 9,
        "udp.srcport" => 10,
        "udp.dstport" => 11,
        "tcp.flags" => 12,
        "tcp.len" => 13,
        "tcp.stream" => 14,
        "icmp.type" => 15,
        "icmp.code" => 16,
        "icmpv6.type" => 17,
        "icmpv6.code" => 18,
        "arp.opcode" => 19,
        _ => return None,
    })
}

/// The bit of each protocol of `PROTOCOLS` (without `frame`) for `fields`: what
/// [`protocol_present`] answers. The protocols that the registry decides by "some field starts
/// with `name.`" are found in one pass over the field names; the others ask the registry.
fn protocol_bits(fields: &Fields) -> u64 {
    let bit = |p: &str| {
        PROTOCOLS
            .iter()
            .filter(|p| **p != "frame")
            .position(|q| *q == p)
    };
    let mut seen = 0u64;
    for (n, _) in &fields.0 {
        let Some((head, _)) = n.split_once('.') else {
            continue;
        };
        if let Some(i) = bit(head) {
            seen |= 1 << i;
        }
    }
    let mut bits = 0u64;
    for (i, p) in PROTOCOLS.iter().filter(|p| **p != "frame").enumerate() {
        // `mdns`, `llmnr` and `ssdp` share the fields of `dns` and `http`; the registry tells which.
        let gate = match *p {
            "mdns" | "llmnr" => "dns",
            "ssdp" => "http",
            other => other,
        };
        // HTTP that only continues a body, and a recognized SSDP header, can leave only a layer in
        // the chain.
        // An extension header (`ipv6.fraghdr`) is a protocol whose name has a dot: the registry
        // looks for its fields.
        let dotted = p.contains('.') && !p.starts_with("_ws.");
        let any = dotted
            || fields.fieldless_protocol(gate)
            || bit(gate).is_some_and(|g| seen & (1 << g) != 0)
            || (matches!(*p, "http" | "ssdp" | "tls") && fields.chain().contains(p))
            // Thrown exceptions are in the chain. Expert items use fieldless_protocol above.
            || (p.starts_with("_ws.") && fields.chain().contains(p));
        let on = any
            && match *p {
                "ip" | "ipv6" | "dns" | "mdns" | "llmnr" | "http" | "ssdp" | "tls" | "x509af"
                | "x509ce" | "x509if" | "x509sat" | "pkix1explicit" | "pkix1implicit" => {
                    protocol_present(p, fields)
                }
                _ if dotted => protocol_present(p, fields),
                _ => true,
            };
        if on {
            bits |= 1 << i;
        }
    }
    bits
}

fn has(present: u32, c: Col) -> bool {
    present & (1 << (c as u32)) != 0
}

impl Summary {
    /// The summary of a frame whose final field list is `fields`; IPv6 addresses go to `v6` (one
    /// pair per such frame, pointed to by `ip_src`).
    pub(crate) fn build(fields: &Fields, info: FrameInfo, v6: &mut Vec<[u8; 32]>) -> Self {
        let mut seen: [Option<&str>; COLS.len()] = [None; COLS.len()];
        let mut ok = true;
        let mut analysis = 0u32;
        let v6_start = v6.len();
        let (mut len, mut cap, mut time) = (None, None, None);
        for (name, text) in &fields.0 {
            if let Some(i) = col_of(name) {
                ok &= seen.get(i).copied().flatten().is_none();
                if let Some(slot) = seen.get_mut(i) {
                    *slot = Some(text);
                }
            } else if let Some(i) = name
                .strip_prefix("tcp.analysis.")
                .and_then(|_| ANALYSIS.iter().position(|n| n == name))
            {
                analysis |= 1 << i;
            } else {
                let slot = match *name {
                    FRAME_LEN => &mut len,
                    FRAME_CAP => &mut cap,
                    FRAME_TIME => &mut time,
                    _ => continue,
                };
                ok &= slot.is_none();
                *slot = Some(text.as_str());
            }
        }
        let mut s = Self {
            analysis,
            ..Self::default()
        };
        let addresses = fields.ip_addresses();
        for (i, (_, col)) in COLS.iter().enumerate() {
            if let Some(text) = seen.get(i).copied().flatten() {
                s.present |= 1 << i;
                ok &= s.encode(*col, text, addresses, v6);
            }
        }
        // Two fields that share a slot cannot both be kept.
        let n = |cs: &[Col]| cs.iter().filter(|c| has(s.present, **c)).count() <= 1;
        ok &= n(&[Col::IpSrc, Col::V6Src]) && n(&[Col::IpDst, Col::V6Dst]);
        ok &= n(&[Col::IpProto, Col::V6Nxt]) && n(&[Col::IpTtl, Col::V6Hlim]);
        ok &= n(&[Col::TcpSrc, Col::UdpSrc]) && n(&[Col::TcpDst, Col::UdpDst]);
        ok &=
            n(&[Col::IcmpType, Col::Icmp6Type, Col::ArpOp]) && n(&[Col::IcmpCode, Col::Icmp6Code]);
        // A frame has one IPv6 pair or no IPv6 address at all (the two names are stored together).
        ok &= has(s.present, Col::V6Src) == has(s.present, Col::V6Dst);
        s.protos = protocol_bits(fields);
        if ok {
            ok = s.verify(&seen, [len, cap, time], info, v6);
        }
        if ok {
            s.analysis |= VALID;
        } else {
            v6.truncate(v6_start); // not referenced by a usable summary
        }
        if !ok {
            s = Self {
                protos: s.protos,
                ..Self::default()
            };
        }
        s
    }

    /// Stores `text` as column `c`; false if it does not fit (the caller marks the frame unusable).
    fn encode(
        &mut self,
        c: Col,
        text: &str,
        addresses: Option<(&[u8], &[u8])>,
        v6: &mut Vec<[u8; 32]>,
    ) -> bool {
        let dec = |t: &str| t.parse::<u32>().ok();
        match c {
            // The verification pass below still compares reconstructed text
            // with the original fields. Fall back to parsing on partial headers.
            Col::IpSrc | Col::IpDst => {
                let addr = addresses
                    .and_then(|(src, dst)| {
                        <[u8; 4]>::try_from(if c == Col::IpSrc { src } else { dst }).ok()
                    })
                    .map(u32::from_be_bytes)
                    .or_else(|| text.parse::<Ipv4Addr>().ok().map(u32::from));
                let Some(addr) = addr else { return false };
                if c == Col::IpSrc {
                    self.ip_src = addr;
                } else {
                    self.ip_dst = addr;
                }
                true
            }
            Col::V6Src | Col::V6Dst => {
                let addr = addresses
                    .and_then(|(src, dst)| {
                        <[u8; 16]>::try_from(if c == Col::V6Src { src } else { dst }).ok()
                    })
                    .or_else(|| text.parse::<Ipv6Addr>().ok().map(|a| a.octets()));
                let Some(addr) = addr else { return false };
                if c == Col::V6Src {
                    self.ip_src = u32::try_from(v6.len()).unwrap_or(u32::MAX);
                    let mut pair = [0; 32];
                    pair[..16].copy_from_slice(&addr);
                    v6.push(pair);
                } else {
                    if !has(self.present, Col::V6Src) {
                        return false;
                    }
                    let Some(pair) = v6.last_mut() else {
                        return false;
                    };
                    pair[16..].copy_from_slice(&addr);
                }
                true
            }
            Col::IpProto | Col::V6Nxt => dec(text)
                .and_then(|v| u8::try_from(v).ok())
                .map(|v| self.proto = v)
                .is_some(),
            Col::IpTtl | Col::V6Hlim => dec(text)
                .and_then(|v| u8::try_from(v).ok())
                .map(|v| self.ttl = v)
                .is_some(),
            Col::TcpSrc | Col::UdpSrc => dec(text)
                .and_then(|v| u16::try_from(v).ok())
                .map(|v| self.sport = v)
                .is_some(),
            Col::TcpDst | Col::UdpDst => dec(text)
                .and_then(|v| u16::try_from(v).ok())
                .map(|v| self.dport = v)
                .is_some(),
            Col::TcpFlags => text
                .strip_prefix("0x")
                .and_then(|h| u16::from_str_radix(h, 16).ok())
                .map(|v| self.tcp_flags = v)
                .is_some(),
            Col::TcpLen => dec(text)
                .and_then(|v| u16::try_from(v).ok())
                .map(|v| self.tcp_len = v)
                .is_some(),
            Col::TcpStream => dec(text).map(|v| self.stream = v).is_some(),
            Col::IcmpType | Col::Icmp6Type | Col::ArpOp => dec(text)
                .and_then(|v| u8::try_from(v).ok())
                .map(|v| self.ty = v)
                .is_some(),
            Col::IcmpCode | Col::Icmp6Code => dec(text)
                .and_then(|v| u8::try_from(v).ok())
                .map(|v| self.code = v)
                .is_some(),
        }
    }

    /// The text of column `c`, if the frame has it (the inverse of `encode`).
    fn text(&self, c: Col, v6: &[[u8; 32]]) -> Option<String> {
        let mut out = String::new();
        self.write_text(c, v6, &mut out).then_some(out)
    }

    /// Writes the text of column `c` into `out` (cleared first); false if the frame lacks it.
    fn write_text(&self, c: Col, v6: &[[u8; 32]], out: &mut String) -> bool {
        use std::fmt::Write as _;
        out.clear();
        if !has(self.present, c) {
            return false;
        }
        let _ = match c {
            Col::IpSrc => write!(out, "{}", Ipv4Addr::from(self.ip_src)),
            Col::IpDst => write!(out, "{}", Ipv4Addr::from(self.ip_dst)),
            Col::V6Src | Col::V6Dst => {
                let Some(pair) = v6.get(self.ip_src as usize) else {
                    return false;
                };
                let part = if c == Col::V6Src {
                    pair.get(..16)
                } else {
                    pair.get(16..)
                };
                let Some(part) = part.and_then(|p| <[u8; 16]>::try_from(p).ok()) else {
                    return false;
                };
                write!(out, "{}", Ipv6Addr::from(part))
            }
            Col::IpProto | Col::V6Nxt => write!(out, "{}", self.proto),
            Col::IpTtl | Col::V6Hlim => write!(out, "{}", self.ttl),
            Col::TcpSrc | Col::UdpSrc => write!(out, "{}", self.sport),
            Col::TcpDst | Col::UdpDst => write!(out, "{}", self.dport),
            Col::TcpFlags => write!(out, "0x{:04x}", self.tcp_flags),
            Col::TcpLen => write!(out, "{}", self.tcp_len),
            Col::TcpStream => write!(out, "{}", self.stream),
            Col::IcmpType | Col::Icmp6Type | Col::ArpOp => write!(out, "{}", self.ty),
            Col::IcmpCode | Col::Icmp6Code => write!(out, "{}", self.code),
        };
        true
    }

    /// Does decoding give back exactly the original text of every covered field?
    fn verify(
        &self,
        seen: &[Option<&str>; COLS.len()],
        frame: [Option<&str>; 3],
        info: FrameInfo,
        v6: &[[u8; 32]],
    ) -> bool {
        use std::fmt::Write as _;
        let mut buf = String::new();
        for (i, (_, c)) in COLS.iter().enumerate() {
            let got = self.write_text(*c, v6, &mut buf).then_some(buf.as_str());
            if got != seen.get(i).copied().flatten() {
                return false;
            }
        }
        let [len, cap, time] = frame;
        let mut same = |want: Option<&str>, f: &dyn Fn(&mut String)| {
            buf.clear();
            f(&mut buf);
            want == Some(buf.as_str())
        };
        same(len, &|b| {
            let _ = write!(b, "{}", info.orig_len);
        }) && same(cap, &|b| {
            let _ = write!(b, "{}", info.cap_len);
        }) && same(time, &|b| {
            let _ = write!(b, "{}.{:09}", info.ts_sec, info.ts_nsec);
        })
    }

    // A rejected frame can still establish SSDP for a later datagram, also with the message that
    // an ICMP error quotes.
    pub(crate) fn excludes_ssdp(&self) -> bool {
        self.io_tap_guaranteed() && self.sport != 1900 && self.dport != 1900
    }

    pub(crate) fn valid(&self) -> bool {
        self.analysis & VALID != 0
    }

    /// Only ICMP errors carrying a cut quote can miss the I/O tap.
    /// Require a complete summary and leave both ICMP families to dissection.
    pub(crate) fn io_tap_guaranteed(&self) -> bool {
        self.valid() && !has(self.present, Col::IcmpType) && !has(self.present, Col::Icmp6Type)
    }

    /// The fields of `needs` that the frame has, as the dissector wrote them (a frame's own
    /// order is not kept: every covered name has at most one value, and reading a field does not
    /// depend on the order of different names).
    pub(crate) fn fields(
        &self,
        needs: &[Need],
        info: FrameInfo,
        v6: &[[u8; 32]],
        packet: impl Fn(&mut Fields),
    ) -> Fields {
        let mut f = Fields::default();
        for need in needs {
            match *need {
                Need::Col(i) => {
                    if let Some((n, c)) = COLS.get(i) {
                        if let Some(t) = self.text(*c, v6) {
                            f.0.push((n, t));
                        }
                    }
                }
                Need::Analysis(i) => {
                    if let Some(n) = ANALYSIS.get(i).filter(|_| self.analysis & (1 << i) != 0) {
                        f.0.push((n, "1".to_owned()));
                    }
                }
                Need::Packet => packet(&mut f),
                Need::Interface => info.interface.add_fields(&mut f),
                Need::Len => f.0.push((FRAME_LEN, info.orig_len.to_string())),
                Need::Cap => f.0.push((FRAME_CAP, info.cap_len.to_string())),
                Need::Time => f.0.push((FRAME_TIME, time_text(info))),
            }
        }
        f
    }

    pub(crate) fn view<'a>(&self, known: &'a [&'static str]) -> SummaryView<'a> {
        SummaryView {
            valid: self.valid(),
            protos: self.protos,
            known,
        }
    }
}

/// A covered field a filter reads, resolved once so that decoding a frame does not search names.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Need {
    Col(usize),
    Analysis(usize),
    Interface,
    Packet,
    Len,
    Cap,
    Time,
}

/// Resolves the field names a filter reads: what to decode from a summary, and which of the names
/// a summary covers (the others make a test unknown).
pub(crate) fn resolve(names: &[&'static str]) -> (Vec<Need>, Vec<&'static str>) {
    let (mut needs, mut known) = (Vec::new(), Vec::new());
    for name in names {
        if oxishark_core::capture::RecordInfo::PACKET_COLUMNS.contains(name) {
            if !needs.iter().any(|n| matches!(n, Need::Packet)) {
                needs.push(Need::Packet);
            }
            known.push(*name);
            continue;
        }
        if oxishark_core::capture::PacketInterface::COLUMNS.contains(name) {
            if !needs.iter().any(|n| matches!(n, Need::Interface)) {
                needs.push(Need::Interface);
            }
            known.push(*name);
            continue;
        }
        let need = if let Some(i) = col_of(name) {
            Need::Col(i)
        } else if let Some(i) = ANALYSIS.iter().position(|n| n == name) {
            Need::Analysis(i)
        } else {
            match *name {
                FRAME_LEN => Need::Len,
                FRAME_CAP => Need::Cap,
                FRAME_TIME => Need::Time,
                _ => continue,
            }
        };
        needs.push(need);
        known.push(*name);
    }
    (needs, known)
}

fn time_text(info: FrameInfo) -> String {
    format!("{}.{:09}", info.ts_sec, info.ts_nsec)
}

/// What a [`Summary`] lets the filter evaluator know.
pub(crate) struct SummaryView<'a> {
    valid: bool,
    protos: u64,
    /// The names the filter reads that the summary covers (see [`resolve`]).
    known: &'a [&'static str],
}

impl View for SummaryView<'_> {
    fn covers(&self, name: &str) -> bool {
        self.valid && self.known.contains(&name)
    }

    fn protocol(&self, name: &str) -> Option<bool> {
        if name == "frame" {
            return Some(true);
        }
        let i = PROTOCOLS
            .iter()
            .filter(|p| **p != "frame")
            .position(|p| *p == name)?;
        // The protocol bits come from the dissected field list and do not depend on the columns,
        // so they are known even when the columns are not.
        Some(self.protos & (1 << i) != 0)
    }
}

#[test]
fn summary_still_fits_in_40_bytes() {
    assert_eq!(std::mem::size_of::<Summary>(), 40);
}
