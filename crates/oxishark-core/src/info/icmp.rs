//! ICMP and `ICMPv6` messages.

use super::{Context, Out};
use std::borrow::Cow;
use std::fmt::Write as _;

/// The name of an ICMP type as tshark pads it, and the names of its codes.
#[allow(clippy::too_many_lines)]
fn kind(ty: u32) -> (&'static str, &'static [&'static str]) {
    match ty {
        0 => ("Echo (ping) reply    ", &[]),
        1 | 2 => ("Reserved            ", &[]),
        3 => (
            "Destination unreachable ",
            &[
                "Network unreachable",
                "Host unreachable",
                "Protocol unreachable",
                "Port unreachable",
                "Fragmentation needed",
                "Source route failed",
                "Destination network unknown",
                "Destination host unknown",
                "Source host isolated",
                "Network administratively prohibited",
                "Host administratively prohibited",
                "Network unreachable for TOS",
                "Host unreachable for TOS",
                "Communication administratively filtered",
                "Host precedence violation",
                "Precedence cutoff in effect",
            ],
        ),
        4 => ("Source quench (flow control)", &[]),
        5 => (
            "Redirect             ",
            &[
                "Redirect for network",
                "Redirect for host",
                "Redirect for TOS and network",
                "Redirect for TOS and host",
            ],
        ),
        6 => ("Alternate host address ", &["Alternate address for host"]),
        8 => ("Echo (ping) request  ", &[]),
        10 => ("Router solicitation ", &[]),
        11 => (
            "Time-to-live exceeded ",
            &[
                "Time to live exceeded in transit",
                "Fragment reassembly time exceeded",
            ],
        ),
        12 => (
            "Parameter problem    ",
            &[
                "Pointer indicates the error",
                "Required option missing",
                "Bad length",
            ],
        ),
        13 => ("Timestamp request    ", &[]),
        14 => ("Timestamp reply      ", &[]),
        15 => ("Information request  ", &[]),
        16 => ("Information reply    ", &[]),
        17 => ("Address mask request ", &[]),
        18 => ("Address mask reply   ", &[]),
        19 => ("Reserved (for security)", &[]),
        30 => ("Traceroute          ", &[]),
        31 => ("Datagram Conversion Error", &[]),
        32 => ("Mobile Host Redirect", &[]),
        33 => ("IPv6 Where-Are-You  ", &[]),
        34 => ("IPv6 I-Am-Here      ", &[]),
        35 => ("Mobile Registration Request", &[]),
        36 => ("Mobile Registration Reply", &[]),
        37 => ("Domain Name Request ", &[]),
        38 => ("Domain Name Reply   ", &[]),
        39 => ("SKIP                ", &[]),
        40 => (
            "Photuris             ",
            &[
                "Bad SPI",
                "Authentication Failed",
                "Decompression Failed",
                "Decryption Failed",
                "Need Authentication",
                "Need Authorization",
            ],
        ),
        41 => ("Experimental mobility protocols", &[]),
        42 => ("Extended Echo request ", &["No error"]),
        43 => (
            "Extended Echo reply  ",
            &[
                "No error",
                "Malformed Query",
                "No Such Interface",
                "No Such Table Entry",
                "Multiple Interfaces Satisfy Query",
            ],
        ),
        9 => ("Router advertisement ", &[]),
        _ => ("Unknown ICMP (obsolete or malformed?)", &[]),
    }
}

/// Appends what an echo carries.
fn echo(out: &mut Out<'_>, context: Context) {
    // tshark may take the data for that of another tool, which has a time in it: always when there
    // are 16 bytes, and else when the time is one in microseconds.
    let data = out.area().unwrap_or_default();
    // Behind the time that ping puts in front (8 or 16 bytes) it looks again.
    let is_tool = |data: &[u8]| {
        let time = data
            .get(8..16)
            .and_then(|t| t.try_into().ok())
            .map(u64::from_be_bytes);
        data.len() == 16 || time.is_some_and(super::claims::is_recent)
    };
    let behind = |at| starts_with_time(data) && data.get(at..).is_some_and(is_tool);
    out.exact &= !(is_tool(data) || behind(8) || behind(16));
    out.exact &= out.fields.get("ip.fragment.count").is_none();
    out.exact &= out.fields.get("ipv6.fragment.count").is_none();
    out.exact &= !context.forgotten;
    if let Some(n) = context.request {
        let _ = write!(out.info, " (request in {n})");
    }
}

pub(super) fn v4(out: &mut Out<'_>, context: Context) {
    out.protocol = Cow::Borrowed("ICMP");
    let (Some(ty), Some(code)) = (out.number("icmp.type"), out.number("icmp.code")) else {
        out.exact = false;
        return;
    };
    let (name, codes) = kind(ty);
    out.info.push_str(name);
    match ty {
        0 | 8 | 13..=18 => {
            let id = out.number("icmp.ident").unwrap_or_else(|| {
                out.exact = false;
                0
            });
            let seq = out.number("icmp.seq").unwrap_or(0);
            let seq = u16::try_from(seq).unwrap_or(0);
            let _ = write!(out.info, "id=0x{id:04x}, seq={seq}/{}", seq.swap_bytes());
            // (observed: behind an authentication header there is no TTL)
            let at = out.chain.iter().position(|p| *p == "icmp");
            let below = at.and_then(|at| out.chain.get(at.checked_sub(1)?));
            if below == Some(&"ip") {
                let ttl = out.own("ip.ttl", "ip");
                let _ = write!(out.info, ", ttl={ttl}");
            } else {
                out.exact &= below == Some(&"ah");
            }
            echo(out, context);
        }
        9 => {
            let text = match code {
                0 => "(Normal router advertisement)",
                16 => "(Does not route common traffic)",
                _ => {
                    let _ = write!(out.info, "(Unknown code: {code})");
                    return;
                }
            };
            out.info.clear();
            let _ = write!(out.info, "Mobile IP Advertisement {text}");
        }
        _ if codes.is_empty() => {}
        _ => {
            let _ = match codes.get(code as usize) {
                Some(text) => write!(out.info, "({text})"),
                None => write!(out.info, "(Unknown code: {code})"),
            };
        }
    }
}

/// The codes of the `ICMPv6` errors. From 4.4 they start with a capital letter.
fn error(ty: u32) -> &'static [&'static str] {
    match ty {
        1 => &[
            "no route to destination",
            "Administratively prohibited",
            "Beyond scope of source address",
            "Address unreachable",
            "Port unreachable",
            "Source address failed ingress/egress policy",
            "Reject route to destination",
        ],
        3 => &[
            "hop limit exceeded in transit",
            "fragment reassembly time exceeded",
        ],
        4 => &[
            "erroneous header field encountered",
            "unrecognized Next Header type encountered",
            "unrecognized IPv6 option encountered",
        ],
        _ => &[],
    }
}

pub(super) fn v6(out: &mut Out<'_>, context: Context) {
    out.protocol = Cow::Borrowed("ICMPv6");
    let (Some(ty), Some(code)) = (out.number("icmpv6.type"), out.number("icmpv6.code")) else {
        out.exact = false;
        return;
    };
    let name = match ty {
        1 => "Destination Unreachable",
        2 => "Packet Too Big",
        3 => "Time Exceeded",
        4 => "Parameter Problem",
        128 => "Echo (ping) request",
        129 => "Echo (ping) reply",
        130 => "Multicast Listener Query",
        131 => "Multicast Listener Report",
        132 => "Multicast Listener Done",
        133 => "Router Solicitation",
        134 => "Router Advertisement",
        135 => "Neighbor Solicitation",
        136 => "Neighbor Advertisement",
        137 => "Redirect",
        143 => "Multicast Listener Report Message v2",
        _ => {
            out.exact = false;
            let _ = write!(out.info, "Type {ty}");
            return;
        }
    };
    out.info.push_str(name);
    match ty {
        1 | 3 | 4 => {
            let Some(text) = error(ty).get(code as usize) else {
                out.exact = false;
                return;
            };
            let mut text = (*text).to_owned();
            if !out.fields.compat().is_40_or_42() {
                if let Some(first) = text.get_mut(..1) {
                    first.make_ascii_uppercase();
                }
            }
            let _ = write!(out.info, " ({text})");
        }
        128 | 129 => {
            let id = out.number("icmpv6.echo.identifier").unwrap_or_else(|| {
                out.exact = false;
                0
            });
            let seq = out.field("icmpv6.echo.sequence_number");
            let limit = out.own("ipv6.hlim", "ipv6");
            let _ = write!(out.info, " id=0x{id:04x}, seq={seq}, hop limit={limit}");
            echo(out, context);
        }
        133..=135 => {
            if ty == 135 {
                let target = out.field("icmpv6.nd.ns.target_address");
                let _ = write!(out.info, " for {target}");
            }
            links(out);
        }
        136 => {
            let target = out.field("icmpv6.nd.na.target_address");
            let flags = out.number("icmpv6.nd.na.flag").unwrap_or(0);
            let names: Vec<_> = [(31, "rtr"), (30, "sol"), (29, "ovr")]
                .into_iter()
                .filter(|(bit, _)| flags >> bit & 1 != 0)
                .map(|(_, name)| name)
                .collect();
            let names = if names.is_empty() {
                "none".to_owned()
            } else {
                names.join(", ")
            };
            let _ = write!(out.info, " {target} ({names})");
            links(out);
        }
        // (a message that has not what it announces ends early)
        130 => {
            let sources = out.fields.get_all("icmpv6.mld.source_address").count();
            let announced = out.number("icmpv6.mld.nb_sources").unwrap_or(0);
            out.exact &= usize::try_from(announced) == Ok(sources);
        }
        143 => {
            let records = out.fields.get_all("icmpv6.mldr.mar.record_type").count();
            let announced = out.number("icmpv6.mldr.nb_mcast_records").unwrap_or(0);
            let sources = out.fields.get_all("icmpv6.mldr.mar.source_address").count();
            let counts = out.fields.get_all("icmpv6.mldr.mar.nb_sources");
            let expected: usize = counts.filter_map(|n| n.parse::<usize>().ok()).sum();
            out.exact &= announced > 0 && usize::try_from(announced) == Ok(records);
            out.exact &= sources == expected;
        }
        137 => links(out),
        _ => {}
    }
}

/// The link-layer addresses in the options, in their order.
fn links(out: &mut Out<'_>) {
    for (name, address) in &out.fields.0 {
        let text = match *name {
            "icmpv6.opt.src_linkaddr" => " from ",
            "icmpv6.opt.target_linkaddr" => " is at ",
            _ => continue,
        };
        out.exact &= address.len() == 17; // (others are written in another way)
        out.info.push_str(text);
        out.info.push_str(address);
    }
}

/// Whether the data may start with seconds since 1970 and a part of a second, in 8 or 16 bytes.
fn starts_with_time(data: &[u8]) -> bool {
    let word = |at: usize, little: bool, wide: bool| {
        let bytes = data.get(at..at + if wide { 8 } else { 4 })?;
        let digit = |all: u64, b: &u8| all << 8 | u64::from(*b);
        Some(if little {
            bytes.iter().rev().fold(0, digit)
        } else {
            bytes.iter().fold(0, digit)
        })
    };
    [(true, true), (true, false), (false, true), (false, false)]
        .into_iter()
        .any(|(little, wide)| {
            let part = word(if wide { 8 } else { 4 }, little, wide);
            word(0, little, wide).is_some_and(|s| (1 << 28..1 << 32).contains(&s))
                && part.is_some_and(|p| p < 1_000_000_000)
        })
}
