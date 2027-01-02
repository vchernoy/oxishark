//! UDP: the header and its length rules, the choice of the application dissector for a datagram
//! (the lower port first, then the higher one, then the heuristics, after any Decode As rule of
//! `udp_ports`), and the small protocols that need no module of their own. DHCP, NTP, SSDP and
//! `OpenVPN` have their own child modules.
//!
//! `udp` is called by the IPv4 and IPv6 layers (also for a datagram quoted in an ICMP error); it
//! writes into `&mut Fields`, queues the taps for the flow tables and calls `udp_app`.

use super::{
    Compat, Fields, HeaderPresence, Ssdp, TapUdp, UdpProtocol, be16, byte, hex_number, hex_text,
    link,
};

mod dhcp;
mod ntp;
mod openvpn;
mod ssdp;

use dhcp::{dhcp_header, dhcpv6_header};

pub(super) use ntp::ntp_udp;
pub(super) use openvpn::openvpn_udp;
use ssdp::ssdp_udp;

/// How many bytes the heuristic dissectors read of a UDP payload of `n` bytes that begins with
/// `payload` and that no dissector wants. Observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10 for every first
/// and third byte and lengths up to 200 (#1355); `frame.protocols` names the dissector that a cut
/// payload stops: `wg` reads 4 bytes, `dns` see [`crate::dns::heuristic_need`], `wol` 6 of 102 and
/// more, `dtls` more behind a first byte of 0x20 to 0x3f from 4.4 on. `dns`: whether that heuristic is
/// on. Some contents need more (a DTLS record or an RTCP packet); those cuts are not found.
pub(super) fn heuristics_need(payload: &[u8], n: usize, dns: bool, compat: Compat) -> usize {
    if n < 4 {
        return 1;
    }
    let start = byte(payload, 0).unwrap_or(0);
    let needed = if !compat.is_40_or_42() && (0x20..=0x3f).contains(&start) {
        let third = byte(payload, 2).unwrap_or(0);
        let mut rest = payload.iter().take(16).enumerate();
        let zero = rest.all(|(i, &b)| b == 0 || i == 0 || i == 2);
        dtls_need(n, start, (zero, third))
    } else if dns {
        crate::dns::heuristic_need(payload, n)
    } else {
        0
    };
    needed.max(if n < 102 { 4 } else { 6 })
}

/// [`heuristics_need`] for a first byte of 0x20 to 0x3f from 4.4 on (observed on 4.4.19 and 4.6.10,
/// #204), in groups of four values. Only the first byte, the third byte and whether the other bytes
/// are zero were varied.
fn dtls_need(n: usize, start: u8, (rest_zero, third): (bool, u8)) -> usize {
    if !rest_zero {
        return match start & 0x0c {
            0x04 => 4,
            0x0c => n.min(5),
            _ => n.min(13),
        };
    }
    match start & 0x0c {
        0x04 if third != 0 => 4,
        0x04 => match n {
            4 | 5 => n,
            6 => 5,
            7 | 8 => 7,
            9..=14 => 9,
            15 | 16 => 15,
            _ => 16,
        },
        0x0c => match n {
            4..=6 => n,
            7 => 6,
            8 | 9 => 8,
            10..=15 => 10,
            _ => 16,
        },
        _ => n.min(16),
    }
}

// Compare the UDP length with the enclosing reported payload size, not the
// captured size. IPv6 UDP length zero takes its size from the enclosing packet
// (RFC 2675 section 4).
pub(super) fn check_udp_length(payload: &[u8], reported: Option<usize>, v6: bool, f: &mut Fields) {
    if be16(payload, 4)
        .zip(reported)
        .filter(|&(len, limit)| !v6 || len != 0 || limit < 8)
        .is_some_and(|(len, limit)| len < 8 || usize::from(len) > limit)
    {
        f.9.mark(HeaderPresence::MALFORMED);
    }
}

pub(super) fn udp(d: &[u8], on_wire: Option<usize>, (v6, quoted): (bool, bool), f: &mut Fields) {
    let length = be16(d, 4);
    let jumbo = v6 && length == Some(0);
    if quoted {
        f.listed_layer("udp");
        // Only a length that is too small is odd here: a quote ends early anyway. The mark stands
        // among the fields, so that it goes with a quoted first fragment that shows as data (#869).
        let least = if jumbo {
            on_wire
        } else {
            length.map(usize::from)
        };
        if least.is_some_and(|n| n < 8) {
            f.malformed_item();
        }
    } else {
        // First read the length. A bad length ends dissection before the
        // checksum. For IPv6 zero the enclosing length takes its place.
        let reported = on_wire.unwrap_or(d.len());
        let checksum = length.is_some_and(|n| n >= 8) || (jumbo && reported >= 8);
        f.layer("udp", (d.len(), reported), 4, if checksum { 8 } else { 6 });
    }
    // Like TCP, the ports show up together: neither is emitted from a 2 or 3 byte header.
    let ports = be16(d, 0).zip(be16(d, 2));
    if let Some((src, dst)) = ports {
        f.note_layer("udp.@", 8, d);
        f.set("udp.srcport", src);
        f.set("udp.dstport", dst);
    }
    if let Some(v) = length {
        f.set("udp.length", v);
    }
    // A length below 8 is "Bad length": tshark stops after the field, with no checksum and no
    // application protocol. (IPv6 reads 0 as a jumbogram: the datagram runs to the packet's end.)
    if length.is_some_and(|l| l < 8) && !jumbo {
        return;
    }
    if let Some(v) = be16(d, 6) {
        f.set_text("udp.checksum", || hex_number(v, 4));
        // 3 is "Not present" (a zero checksum over IPv4 or in a quote), 4 "Illegal" (over IPv6).
        f.set(
            "udp.checksum.status",
            if v != 0 {
                2
            } else if v6 && !quoted {
                4
            } else {
                3
            },
        );
    }
    let Some((src, dst)) = ports else { return };
    let end = length.filter(|_| !jumbo).map_or(d.len(), usize::from);
    let payload = d.get(8..end.min(d.len()));
    if !f.5.disabled && length.is_some() && be16(d, 6).is_some() {
        if let Some((a, b)) = f.3 {
            f.5.udp.push(TapUdp {
                payload_at: payload.map_or(0, |p| p.as_ptr() as usize),
                payload_len: payload.map_or(0, <[u8]>::len),
                src: a,
                dst: b,
                sport: src,
                dport: dst,
                error: quoted,
                ssdp: Ssdp::No,
            });
        }
    }
    // Everything the packet carries after the header, whatever udp.length says, unless the
    // datagram claims to have no data.
    let shown = d.get(8..).filter(|p| !p.is_empty() && length != Some(8));
    if let (Some((a, b)), Some(_)) = (f.3, be16(d, 6)) {
        f.5.udp_hdr = Some(crate::udpconv::Header {
            src: (a, src),
            dst: (b, dst),
            quoted,
            // 4.0 to 4.2 leave the times off a datagram that says it has no data.
            timed: length != Some(8) || !f.compat().is_40_or_42(),
            ssdp: Ssdp::No,
        });
    }
    if let Some(p) = shown {
        f.set_text("udp.payload", || hex_text(p));
    }
    // The application protocol sees only what udp.length covers.
    if let Some(payload) = payload {
        // What the datagram claims, but no more than the packet that carries it really has.
        let carried = on_wire.map_or(payload.len(), |r| r.saturating_sub(8));
        let reported = if jumbo {
            carried
        } else {
            usize::from(length.unwrap_or(0))
                .saturating_sub(8)
                .min(carried)
        };
        let cut = reported > payload.len();
        if length == Some(8) || (jumbo && carried == 0) {
            return;
        }
        if reported == 0 {
            return f.exception(false);
        }
        // Of a quoted datagram the capture has to hold one byte of data at least.
        if quoted && payload.is_empty() {
            return;
        }
        let depth = f.11.len();
        udp_app(payload, reported, cut, (src, dst), f);
        // Older profiles show unclaimed UDP data even inside an ICMP quote.
        if quoted && f.compat().is_46() && matches!(f.11.get(depth..), Some(["data"])) {
            f.11.truncate(depth);
        }
    }
}

fn vxlan_udp(payload: &[u8], f: &mut Fields) {
    if let Some(inner) = payload.get(8..) {
        link::ethernet_header(inner, f);
    }
}

/// tshark's choice of application dissector for a datagram: the lower port first, then the
/// higher one, then the heuristics. A port owned by some other dissector ends the search
/// (that dissector is not implemented here, so nothing is added).
fn udp_app(payload: &[u8], reported: usize, cut: bool, (src, dst): (u16, u16), f: &mut Fields) {
    f.12 = reported;
    if let Some(binding) = &mut f.10 {
        // Explicit overrides precede ordinary registrations on either port.
        match binding.ports.selected(src, dst) {
            Some(UdpProtocol::Ssdp) => return ssdp_udp(payload, cut, (src, dst), f),
            Some(UdpProtocol::Data) => return f.unclaimed(payload.len(), reported),
            Some(UdpProtocol::Vxlan) => return vxlan_udp(payload, f),
            Some(kind @ (UdpProtocol::Dns | UdpProtocol::Mdns | UdpProtocol::Llmnr)) => {
                let mdns = kind == UdpProtocol::Mdns;
                let name = match kind {
                    UdpProtocol::Mdns => "mdns",
                    UdpProtocol::Llmnr => "llmnr",
                    _ => "dns",
                };
                binding.matched = Some(name);
                return dns_udp(payload, name, mdns, f);
            }
            Some(UdpProtocol::Dhcp) => return dhcp_header(payload, reported, f),
            Some(UdpProtocol::Ntp) => return ntp_udp(payload, reported, f),
            None => {}
        }
    }
    let response = byte(payload, 2).is_some_and(|b| b & 0x80 != 0);
    let mut order = [(src, false), (dst, true)];
    if dst < src {
        order.swap(0, 1);
    }
    for (port, is_dst) in order {
        // A disabled override still replaces the original registration.
        // Try the opposite port, then the ordinary payload heuristics.
        if f.10
            .as_ref()
            .is_some_and(|binding| binding.ports.skip_port(port))
        {
            continue;
        }
        match port {
            4789 | 8472 if crate::ports::claimed(port, is_dst, response, reported, f.compat()) => {
                return vxlan_udp(payload, f);
            }
            67 | 68 => return dhcp_header(payload, reported, f),
            546 | 547 => return dhcpv6_header(payload, f),
            123 => return ntp_udp(payload, reported, f),
            1900 => return ssdp_udp(payload, cut, (src, dst), f),
            // Anything else on these ports is left to the other port and the heuristics (#1416).
            161 | 162 | 8161 => {
                if let Some((enter, end)) = snmp_message(payload, reported) {
                    let cap = payload.len();
                    if f.layer("snmp", (cap, reported), enter, end) && end < reported {
                        f.unclaimed(cap - end, reported - end);
                    }
                    return;
                }
            }
            53 | 5353 | 5355 => {
                let name = match port {
                    5353 => "mdns",
                    5355 => "llmnr",
                    _ => "dns",
                };
                return dns_udp(payload, name, port == 5353, f);
            }
            _ if crate::ports::claimed(port, is_dst, response, reported, f.compat()) => {
                return match crate::protoports::name(
                    crate::protoports::UDP,
                    port,
                    is_dst,
                    f.compat(),
                ) {
                    Some("openvpn") => openvpn_udp(payload, reported, f),
                    Some("who") => who_udp(payload, reported, f),
                    Some(name) => {
                        let all = crate::protoports::reads_all(name, false, f.compat());
                        let need = if all { reported } else { 1 };
                        f.layer(name, (payload.len(), reported), 1, need);
                    }
                    None => f.udp_data(payload, reported),
                };
            }
            _ => {}
        }
    }
    if !f
        .10
        .as_ref()
        .is_some_and(|binding| binding.ports.dns_heuristic_disabled())
        && crate::dns::heuristic(payload, reported, f.compat())
    {
        dns_udp(payload, "dns", false, f);
    } else {
        f.udp_data(payload, reported);
    }
}

/// Whether tshark takes a datagram on an SNMP port for SNMP, and then how many bytes it must have to be
/// counted as SNMP and where the message ends. It is a BER SEQUENCE whose length (its low 32 bits) fits in the
/// datagram, with an INTEGER first. One that ends before that is SNMP too, on the wire or by the
/// capture. The bit "constructed" of both tags does not matter. The indefinite form of the length,
/// which SNMP does not allow, is taken unless the end mark follows at once.
///
/// Swept on 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10 (#1416): every value of the first four bytes of a
/// message, the forms of the length and every cut; every datagram of one or two bytes.
fn snmp_message(payload: &[u8], reported: usize) -> Option<(usize, usize)> {
    /// A BER tag.
    enum Tag {
        /// A universal one: its number, and the offset behind it.
        Universal(u32, usize),
        /// One of another class.
        Other,
        /// The bytes end before it, or the capture ends in it.
        End,
    }
    let tag = |at: usize| {
        let Some(&first) = payload.get(at) else {
            return Tag::End;
        };
        let (mut number, mut next) = (u32::from(first & 0x1f), at + 1);
        if number == 0x1f {
            number = 0;
            loop {
                match payload.get(next) {
                    Some(&b) => {
                        number = number << 7 | u32::from(b & 0x7f);
                        next += 1;
                        if b & 0x80 == 0 {
                            break;
                        }
                    }
                    None if payload.len() < reported => return Tag::End,
                    // The datagram ends in it: the number is what was read.
                    None => break,
                }
            }
        }
        match first & 0xc0 {
            0 => Tag::Universal(number, next),
            _ => Tag::Other,
        }
    };
    if reported == 0 {
        return None;
    }
    let ends = Some((payload.len() + 1, reported));
    let at = match tag(0) {
        Tag::Universal(16, at) => at,
        Tag::End => return ends,
        _ => return None,
    };
    let Some(&first) = payload.get(at) else {
        return ends;
    };
    let mut start = at + 1;
    let length = match first {
        0x80 if payload.get(start..start + 2) == Some(&[0, 0]) => return None,
        0x80 => return ends,
        0x81.. => {
            let octets = payload.get(start..start + usize::from(first & 0x7f));
            let Some(octets) = octets else {
                return ends;
            };
            start += octets.len();
            octets.iter().fold(0, |n: u32, &b| n << 8 | u32::from(b))
        }
        _ => first.into(),
    };
    let end = start.saturating_add(usize::try_from(length).ok()?);
    if end > reported {
        return None;
    }
    match tag(start) {
        Tag::Universal(2, at) => match payload.get(at) {
            Some(&version) => Some((at + 2, end.max(at + 1 + usize::from(version)))),
            None => ends,
        },
        Tag::End => ends,
        _ => None,
    }
}

/// A packet of `rwhod`: 60 bytes, and 24 for each of up to 42 users. One that ends inside a field
/// is malformed, and short if only the capture ends there (swept over every length up to 140 bytes
/// and every cut on 4.2.2, 4.4.19, 4.6.4 and 4.6.10, #1301).
fn who_udp(payload: &[u8], reported: usize, f: &mut Fields) {
    let users = (0..42).map(|user| 60 + 24 * user);
    let ends = [1, 2, 4, 8, 12, 44, 48, 52, 56, 60].into_iter().chain(
        users
            .take_while(|&start| start < reported)
            .flat_map(|start| [8, 16, 20, 24].map(|end| start + end)),
    );
    let need = ends.into_iter().find(|&end| end > payload.len());
    f.layer("who", (payload.len(), reported), 1, need.unwrap_or(1));
}

/// The DNS dissector, under the name of the protocol that owns the port.
fn dns_udp(payload: &[u8], name: &'static str, mdns: bool, f: &mut Fields) {
    // The filter cannot infer the fallback protocol from the original ports.
    if let Some(binding) = &mut f.10 {
        if binding.ports.disabled(UdpProtocol::Mdns) || binding.ports.disabled(UdpProtocol::Llmnr) {
            binding.matched = Some(name);
        }
    }
    // The transaction ID and flags precede the protocol node.
    let sizes = (payload.len(), f.12);
    if [1, 2, 4].into_iter().any(|need| !f.check(sizes, need)) {
        return;
    }
    let note = match name {
        "mdns" => "mdns.@",
        "llmnr" => "llmnr.@",
        _ => "dns.@",
    };
    f.note_layer(note, payload.len(), payload);
    let at = f.11.len();
    crate::dns::dissect(payload, mdns, f);
    if let Some(slot) = f.11.get_mut(at) {
        *slot = name;
    }
}
