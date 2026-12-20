//! Dissectors for stage 0: `Ethernet` (with `802.1Q`), `ARP`, `IPv4`, `IPv6`, `ICMP`, `ICMPv6`,
//! `TCP` and `UDP`.
//!
//! Field names and value formats follow tshark so that results can be compared cell by cell.
//! Rule for malformed input: emit every field whose bytes are all present, stop at the first
//! structural problem. This mirrors what tshark does (see README, "Что выяснилось про tshark").

use crate::capture::Frame;

/// TCP ports tshark hands to its HTTP dissector; elsewhere it guesses, see `http::heuristic`.
const HTTP_TCP_PORTS: [u16; 10] = [80, 3128, 3132, 5985, 8080, 8088, 11371, 1900, 2869, 2710];

/// Whether a packet sits inside an ICMP error, and in which IP version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    No,
    InV4,
    InV6,
}

/// Ordered (name, value) pairs for one frame.
#[derive(Debug, Default, Clone)]
pub struct Fields(pub Vec<(&'static str, String)>);

impl Fields {
    #[allow(clippy::needless_pass_by_value)] // callers pass plain integers
    pub(crate) fn set(&mut self, name: &'static str, value: impl ToString) {
        self.0.push((name, value.to_string()));
    }
    /// First value recorded under `name`, if any.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
    /// Every value recorded under `name`, in dissection order. A field repeats when a packet is
    /// quoted inside an ICMP error: tshark prints `4|4` for `ip.version`.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) fn byte(d: &[u8], o: usize) -> Option<u8> {
    d.get(o).copied()
}
pub(crate) fn be16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(o)?, *d.get(o.checked_add(1)?)?]))
}
pub(crate) fn be32(d: &[u8], o: usize) -> Option<u32> {
    let s: [u8; 4] = d.get(o..o.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(s))
}
pub(crate) fn slice(d: &[u8], o: usize, n: usize) -> Option<&[u8]> {
    d.get(o..o.checked_add(n)?)
}

fn mac(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
fn ipv4_addr(b: &[u8]) -> String {
    b.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// RFC 5952 text form: lowercase, no leading zeros, longest zero run (>= 2 groups) as `::`.
///
/// Like `inet_ntop`, an address with exactly six leading zero groups (or `::ffff:` followed by
/// two groups) is printed with a dotted IPv4 tail. Verified against tshark output.
#[must_use]
pub fn ipv6_addr(b: &[u8]) -> String {
    let groups: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes(c.try_into().unwrap_or([0, 0])))
        .collect();
    let (mut best_start, mut best_len) = (0usize, 0usize);
    let (mut run_start, mut run_len) = (0usize, 0usize);
    for (idx, &group) in groups.iter().enumerate() {
        if group == 0 {
            if run_len == 0 {
                run_start = idx;
            }
            run_len += 1;
            if run_len > best_len {
                (best_start, best_len) = (run_start, run_len);
            }
        } else {
            run_len = 0;
        }
    }
    if best_start == 0 && (best_len == 6 || (best_len == 5 && groups.get(5) == Some(&0xffff))) {
        if let Some(tail) = b.get(12..16).filter(|_| b.len() == 16) {
            let v4 = ipv4_addr(tail);
            return if best_len == 5 {
                format!("::ffff:{v4}")
            } else {
                format!("::{v4}")
            };
        }
    }
    let hex = |s: &[u16]| {
        s.iter()
            .map(|x| format!("{x:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best_len >= 2 {
        let (head, rest) = groups.split_at(best_start.min(groups.len()));
        let tail = rest.get(best_len..).unwrap_or(&[]);
        format!("{}::{}", hex(head), hex(tail))
    } else {
        hex(&groups)
    }
}

/// Dissects one frame into tshark-named fields.
#[must_use]
pub fn dissect(frame: &Frame) -> Fields {
    let mut f = Fields::default();
    f.set("frame.len", frame.orig_len);
    f.set("frame.cap_len", frame.data.len());
    f.set(
        "frame.time_epoch",
        format!("{}.{:09}", frame.ts_sec, frame.ts_nsec),
    );
    let rem = frame.orig_len as usize;
    match frame.linktype {
        1 => ethernet(&frame.data, rem, &mut f),
        // DLT_RAW (12 and 14 on different BSDs) and LINKTYPE_RAW: the version nibble picks the
        // dissector, any other version (and an empty frame) gives no fields beyond `frame.*`.
        // tshark's raw dissector also ignores a frame with fewer than 8 captured bytes.
        12 | 14 | 101 => match frame
            .data
            .first()
            .map(|b| b >> 4)
            .filter(|_| frame.data.len() >= 8)
        {
            Some(4) => ipv4(&frame.data, rem, false, &mut f),
            Some(6) => ipv6(&frame.data, rem, false, &mut f),
            _ => {}
        },
        // LINKTYPE_IPV4: always the IPv4 dissector, which hands version 6 over to IPv6.
        228 => match frame.data.first().map(|b| b >> 4) {
            Some(6) => ipv6(&frame.data, rem, false, &mut f),
            _ => ipv4(&frame.data, rem, false, &mut f),
        },
        // LINKTYPE_IPV6: always the IPv6 dissector, whatever the version nibble says.
        229 => ipv6(&frame.data, rem, false, &mut f),
        _ => {}
    }
    f
}

/// `rem` = bytes remaining according to the *reported* frame length (may exceed `d.len()`
/// when the capture was truncated, may be less than `d.len()` never).
fn ethernet(d: &[u8], rem: usize, f: &mut Fields) {
    // tshark emits no eth.* field at all for a header shorter than 14 bytes.
    let (Some(dst), Some(src), Some(mut t)) = (slice(d, 0, 6), slice(d, 6, 6), be16(d, 12)) else {
        return;
    };
    f.set("eth.dst", mac(dst));
    f.set("eth.src", mac(src));
    if t < 1536 {
        return; // 802.3 length field: LLC, not handled
    }
    f.set("eth.type", format!("0x{t:04x}")); // outer type, as tshark reports it
    let mut off = 14usize;
    while matches!(t, 0x8100 | 0x88a8 | 0x9100) {
        let Some(inner) = be16(d, off + 2) else {
            return;
        };
        t = inner;
        off += 4;
    }
    let Some(rest) = d.get(off..) else { return };
    let rem = rem.saturating_sub(off);
    match t {
        0x0800 => ipv4(rest, rem, false, f),
        0x86dd => ipv6(rest, rem, false, f),
        0x0806 => arp(rest, f),
        _ => {}
    }
}

fn arp(d: &[u8], f: &mut Fields) {
    if let Some(v) = be16(d, 6) {
        f.set("arp.opcode", v);
    }
    // tshark emits addresses only once the *whole* ARP packet is present.
    let (hln, pln) = (byte(d, 4), byte(d, 5));
    if let (Some(hln), Some(pln)) = (hln, pln) {
        if d.len() < 8 + 2 * (hln as usize + pln as usize) {
            return;
        }
        if be16(d, 0) == Some(1) && hln == 6 {
            if let Some(m) = slice(d, 8, 6) {
                f.set("arp.src.hw_mac", mac(m));
            }
        }
        if be16(d, 2) == Some(0x0800) && pln == 4 {
            let base = 8 + 2 * hln as usize - hln as usize; // after sender hw address
            if let Some(a) = slice(d, base, 4) {
                f.set("arp.src.proto_ipv4", ipv4_addr(a));
            }
            if let Some(a) = slice(d, base + 4 + hln as usize, 4) {
                f.set("arp.dst.proto_ipv4", ipv4_addr(a));
            }
        }
    }
}

/// tshark leaves out `ip.dst` of a header whose options run past the captured bytes: the walk
/// over the options (end-of-list, no-op, or kind/length/data) must finish inside the capture.
fn ipv4_options_complete(d: &[u8], hl: usize) -> bool {
    let mut pos = 20usize;
    while pos < hl {
        match byte(d, pos) {
            None => return false,
            Some(0) => return true,
            Some(1) => pos += 1,
            Some(_) => match byte(d, pos + 1) {
                None => return false,
                // A bogus length (shorter than the kind/length bytes, or past the header)
                // ends the walk without an exception.
                Some(len) if len < 2 || pos + usize::from(len) > hl => return true,
                Some(len) => pos += usize::from(len),
            },
        }
        if pos > d.len() {
            return false;
        }
    }
    true
}

/// `quoted`: this packet is the copy inside an ICMP error, which tshark dissects in a reduced way.
fn ipv4(d: &[u8], rem: usize, quoted: bool, f: &mut Fields) {
    let Some(b0) = byte(d, 0) else { return };
    f.set("ip.version", b0 >> 4);
    if b0 >> 4 == 6 && !quoted {
        // Ethernet type 0x0800 carrying an IPv6 packet: the `ip` dissector hands it over to `ipv6`.
        ipv6(d, rem, false, f);
        return;
    }
    if b0 >> 4 != 4 {
        return; // "Bogus IPv4 version": tshark emits only the version
    }
    let hl = ((b0 & 0x0f) as usize) * 4;
    f.set("ip.hdr_len", hl);
    if hl < 20 {
        return; // "Bogus IP header length": tshark stops here
    }
    // `ip.len` of 0 is read as TCP segmentation offload: tshark shows the reported length of the
    // packet instead (as a 16-bit value), skips the "Bogus IP length" check and carries on.
    let raw_total = be16(d, 2);
    let tso = raw_total == Some(0);
    let total = if tso {
        Some((rem & 0xffff) as u16)
    } else {
        raw_total
    };
    if let Some(v) = total {
        f.set("ip.len", v);
        if !tso && (v as usize) < hl {
            return; // "Bogus IP length": nothing after ip.len
        }
    }
    if let Some(v) = be16(d, 4) {
        f.set("ip.id", format!("0x{v:04x}"));
    }
    let word = be16(d, 6); // flags and fragment offset are one 16-bit field
    if let Some(v) = word {
        f.set("ip.flags", format!("0x{:02x}", v >> 13));
    }
    let frag = word.map(|v| v & 0x1fff);
    if let Some(v) = frag {
        f.set("ip.frag_offset", v);
    }
    let more_fragments = word.is_some_and(|v| v & 0x2000 != 0);
    if let Some(v) = byte(d, 8) {
        f.set("ip.ttl", v);
    }
    let proto = byte(d, 9);
    if let Some(v) = proto {
        f.set("ip.proto", v);
    }
    if let Some(v) = be16(d, 10) {
        f.set("ip.checksum", format!("0x{v:04x}"));
    }
    if let Some(a) = slice(d, 12, 4) {
        f.set("ip.src", ipv4_addr(a));
    }
    if let Some(a) = slice(d, 16, 4).filter(|_| ipv4_options_complete(d, hl)) {
        f.set("ip.dst", ipv4_addr(a));
    }
    if frag != Some(0) {
        return; // non-first fragment: no upper layer without reassembly
    }
    let (Some(proto), Some(total)) = (proto, total) else {
        return;
    };
    // tshark trusts ip.len only as far as the frame really extends.
    let total = (total as usize).min(rem);
    let end = if total >= hl {
        total.min(d.len())
    } else {
        d.len()
    };
    let payload = d.get(hl..end).unwrap_or(&[]);
    let reported = total.checked_sub(hl);
    match proto {
        1 => icmp(payload, reported, quoted, f, false),
        6 => tcp(
            payload,
            reported,
            more_fragments,
            if quoted { Quote::InV4 } else { Quote::No },
            f,
        ),
        17 => udp(payload, f),
        _ => {}
    }
}

fn ipv6(d: &[u8], rem: usize, quoted: bool, f: &mut Fields) {
    let Some(b0) = byte(d, 0) else { return };
    f.set("ipv6.version", b0 >> 4);
    f.set("ip.version", b0 >> 4); // tshark also sets this generated field for IPv6
    if b0 >> 4 != 6 {
        return;
    }
    let nxt = byte(d, 6);
    // tshark adds payload length and next header together: neither shows up in a header cut
    // before byte 7 (verified on quoted headers of 1..49 bytes).
    let plen = be16(d, 4).filter(|_| nxt.is_some());
    if let Some(v) = plen {
        f.set("ipv6.plen", v);
    }
    if let Some(v) = nxt {
        f.set("ipv6.nxt", v);
    }
    if let Some(v) = byte(d, 7) {
        f.set("ipv6.hlim", v);
    }
    if let Some(a) = slice(d, 8, 16) {
        f.set("ipv6.src", ipv6_addr(a));
    }
    if let Some(a) = slice(d, 24, 16) {
        f.set("ipv6.dst", ipv6_addr(a));
    }
    let (Some(plen), Some(mut nh)) = (plen, nxt) else {
        return;
    };
    // Walk extension headers (hop-by-hop, routing, destination options, fragment).
    let (mut off, mut ext) = (40usize, 0usize);
    loop {
        let step = match nh {
            0 | 43 | 60 => byte(d, off + 1).map(|l| (l as usize + 1) * 8),
            44 => {
                if be16(d, off + 2).is_none_or(|v| v >> 3 != 0) {
                    return; // non-first fragment
                }
                Some(8)
            }
            _ => break,
        };
        let (Some(advance), Some(following)) = (step, byte(d, off)) else {
            return;
        };
        nh = following;
        off += advance;
        ext += advance;
    }
    let claimed = (40 + plen as usize).min(rem);
    let end = claimed.min(d.len());
    let payload = d.get(off..end).unwrap_or(&[]);
    let reported = claimed.checked_sub(40 + ext);
    match nh {
        6 => tcp(
            payload,
            reported,
            false,
            if quoted { Quote::InV6 } else { Quote::No },
            f,
        ),
        17 => udp(payload, f),
        58 => icmp(payload, reported, quoted, f, true),
        _ => {}
    }
}

/// The IP packet quoted by an ICMP error (tshark calls the `ip` dissector on it, which hands
/// version 6 over to `ipv6`; any other version leaves only `ip.version`).
fn quoted_packet(d: &[u8], rem: usize, v6_error: bool, f: &mut Fields) {
    let is_v6 = byte(d, 0).is_some_and(|b| b >> 4 == 6);
    if is_v6 {
        ipv6(d, rem, true, f);
    } else if !v6_error {
        ipv4(d, rem, true, f);
    }
}

fn icmp(d: &[u8], reported: Option<usize>, quoted: bool, f: &mut Fields, v6: bool) {
    // tshark: ICMP shorter than 6 bytes is Malformed with no fields at all; ICMPv6 starts
    // yielding the type with the first byte (verified by truncating every length).
    if d.len() < if v6 { 1 } else { 6 } {
        return;
    }
    let (tn, cn) = if v6 {
        ("icmpv6.type", "icmpv6.code")
    } else {
        ("icmp.type", "icmp.code")
    };
    let kind = byte(d, 0);
    if let Some(v) = kind {
        f.set(tn, v);
    }
    if let Some(v) = byte(d, 1) {
        f.set(cn, v);
    }
    let carries_packet = kind.is_some_and(|t| {
        if v6 {
            (1..=4).contains(&t)
        } else {
            matches!(t, 3 | 4 | 5 | 11 | 12)
        }
    });
    // tshark 4.2 also unpacks an error quoted inside an error (`4|4|3`); 4.6 stops after one level.
    // Follow the newer behaviour: CI runs it.
    if carries_packet && !quoted {
        if let Some(inner) = d.get(8..).filter(|i| !i.is_empty()) {
            let mut rem = reported.map_or(0, |r| r.saturating_sub(8));
            let mut inner = inner;
            if !v6 && kind == Some(5) {
                // A redirect quotes only "header + 8 bytes": tshark cuts the quoted packet at
                // 4 * (low nibble of its first byte) + 8, whatever the IP version really is.
                let cut = inner.first().map_or(0, |b| usize::from(b & 0x0f) * 4 + 8);
                inner = inner.get(..cut.min(inner.len())).unwrap_or(inner);
                rem = rem.min(cut);
            }
            quoted_packet(inner, rem, v6, f);
        }
    }
}

fn udp(d: &[u8], f: &mut Fields) {
    // Like TCP, the ports show up together: neither is emitted from a 2 or 3 byte header.
    if let (Some(src), Some(dst)) = (be16(d, 0), be16(d, 2)) {
        f.set("udp.srcport", src);
        f.set("udp.dstport", dst);
    }
    if let Some(v) = be16(d, 4) {
        f.set("udp.length", v);
    }
    if let Some(v) = be16(d, 6) {
        f.set("udp.checksum", format!("0x{v:04x}"));
    }
    let (Some(src), Some(dst)) = (be16(d, 0), be16(d, 2)) else {
        return;
    };
    if let Some(payload) = d.get(8..) {
        let cut = be16(d, 4).is_some_and(|l| usize::from(l).saturating_sub(8) > payload.len());
        if [src, dst].contains(&1900) {
            crate::http::dissect(payload, true, cut, f); // SSDP is HTTP over UDP
        }
        if [src, dst].iter().any(|p| matches!(p, 53 | 5353 | 5355)) {
            crate::dns::dissect(payload, [src, dst].contains(&5353), f);
        }
    }
}

/// `fragmented`: IPv4 first fragment (MF set) -- tshark cannot know the segment length then.
fn tcp(d: &[u8], reported: Option<usize>, fragmented: bool, quote: Quote, f: &mut Fields) {
    if let (Some(src), Some(dst)) = (be16(d, 0), be16(d, 2)) {
        f.set("tcp.srcport", src);
        f.set("tcp.dstport", dst);
    }
    if d.len() < 16 {
        return; // tshark reads the window (bytes 14-16) before adding seq/ack: ports only
    }
    // tshark leaves the raw sequence number out of a TCP segment quoted inside an IPv4 packet.
    if let Some(v) = be32(d, 4).filter(|_| quote != Quote::InV4) {
        f.set("tcp.seq_raw", v);
    }
    if let Some(v) = be32(d, 8) {
        f.set("tcp.ack_raw", v);
    }
    let hl = byte(d, 12).map(|b| ((b >> 4) as usize) * 4);
    if let Some(h) = hl {
        f.set("tcp.hdr_len", h);
    }
    if let Some(v) = be16(d, 12) {
        f.set("tcp.flags", format!("0x{:04x}", v & 0x0fff));
    }
    if let Some(v) = be16(d, 14) {
        f.set("tcp.window_size_value", v);
    }
    if let Some(v) = be16(d, 16) {
        f.set("tcp.checksum", format!("0x{v:04x}"));
    }
    if let Some(v) = be16(d, 18) {
        f.set("tcp.urgent_pointer", v);
    }
    let Some(hl) = hl else { return };
    if hl < 20 {
        return;
    }
    if let Some(r) = reported
        .and_then(|r| r.checked_sub(hl))
        .filter(|_| !fragmented && quote == Quote::No)
    {
        f.set("tcp.len", r);
    }
    let opts = d.get(20..hl.min(d.len())).unwrap_or(&[]);
    let mut pos = 0usize;
    while let Some(&kind) = opts.get(pos) {
        match kind {
            0 => break,
            1 => pos += 1,
            _ => {
                let Some(&olen) = opts.get(pos + 1) else {
                    break;
                };
                let olen = usize::from(olen);
                if olen < 2 {
                    break;
                }
                let opt = opts.get(pos..).unwrap_or(&[]);
                match (kind, olen) {
                    (2, 4) => {
                        if let Some(val) = be16(opt, 2) {
                            f.set("tcp.options.mss_val", val);
                        }
                    }
                    (3, 3) => {
                        if let Some(val) = byte(opt, 2) {
                            f.set("tcp.options.wscale.shift", val);
                        }
                    }
                    (8, 10) => {
                        if let Some(val) = be32(opt, 2) {
                            f.set("tcp.options.timestamp.tsval", val);
                        }
                    }
                    _ => {}
                }
                pos += olen;
            }
        }
    }
    // A segment with RST set is not handed to the application protocols.
    let reset = byte(d, 13).is_some_and(|b| b & 0x04 != 0);
    if let (Some(src), Some(dst), Some(payload), false) =
        (be16(d, 0), be16(d, 2), d.get(hl..), reset)
    {
        if [src, dst].iter().any(|p| HTTP_TCP_PORTS.contains(p))
            || crate::http::heuristic(src, dst, payload)
        {
            let cut = reported
                .and_then(|r| r.checked_sub(hl))
                .is_some_and(|r| r > payload.len());
            crate::http::dissect(payload, false, cut, f);
        }
        if [src, dst].iter().any(|p| matches!(p, 53 | 5353)) {
            crate::dns::dissect_tcp(payload, [src, dst].contains(&5353), f);
        }
    }
}
