//! Numeric text, PSML and tab-separated packet summaries for Ethernet UDP, ARP and echo packets.
use oxishark_core::{Fields, Frame};
use std::io::Write as _;

fn query(fields: &Fields, data: &[u8]) -> Option<String> {
    let (kind, name) = fields.simple_dns_question(data)?;
    Some(format!(
        "Standard query {} {kind} {name}",
        fields.get("dns.id")?
    ))
}

fn arp(fields: &Fields, data: &[u8]) -> Option<String> {
    use oxishark_core::dissect::ArpOperation;
    if data.get(14..20)? != [0, 1, 8, 0, 6, 4]
        || !matches!(data.len(), 42 | 60)
        || data.get(42..)?.iter().any(|b| *b != 0)
    {
        return None;
    }
    let source = fields.get("arp.src.proto_ipv4")?;
    let destination = fields.get("arp.dst.proto_ipv4")?;
    let mac = fields.get("arp.src.hw_mac")?;
    Some(match fields.arp_operation()? {
        ArpOperation::Opcode(1) => format!("Who has {destination}? Tell {source}"),
        ArpOperation::Opcode(2) => format!("{source} is at {mac}"),
        ArpOperation::Announcement => format!("ARP Announcement for {source}"),
        ArpOperation::Probe => format!("Who has {destination}? (ARP Probe)"),
        ArpOperation::GratuitousRequest => format!("Gratuitous ARP for {source} (Request)"),
        ArpOperation::GratuitousReply => format!("Gratuitous ARP for {source} (Reply)"),
        ArpOperation::Opcode(_) => return None,
    })
}

fn echo(data: &[u8], v6: bool, limit: &str) -> Option<String> {
    let [kind, 0, _, _, a, b, c, d] = *data.get(..8)? else {
        return None;
    };
    let id = u16::from_be_bytes([a, b]);
    let seq = u16::from_be_bytes([c, d]);
    let action = match (v6, kind) {
        (false, 8) | (true, 128) => "request",
        (false, 0) | (true, 129) => "reply",
        _ => return None,
    };
    Some(if v6 {
        format!("Echo (ping) {action} id=0x{id:04x}, seq={seq}, hop limit={limit}")
    } else {
        format!(
            "Echo (ping) {action:<7}  id=0x{id:04x}, seq={seq}/{}, ttl={limit}",
            seq.swap_bytes()
        )
    })
}

fn summary<'a>(
    frame: &Frame<'_>,
    fields: &'a Fields,
) -> Option<(&'a str, &'a str, &'static str, String)> {
    let (src, dst, start) = match frame.data.get(12..14)? {
        [8, 6] => {
            return Some((
                fields.get("eth.src")?,
                fields.get("eth.dst")?,
                "ARP",
                arp(fields, frame.data)?,
            ));
        }
        [8, 0]
            if frame.data.get(14) == Some(&0x45)
                && matches!(fields.get("icmp.type"), Some("8" | "0")) =>
        {
            let len = fields.get("ip.len")?.parse::<u16>().ok()?;
            let packet = frame.data.get(14..)?.get(..usize::from(len))?;
            if !matches!(packet.get(6..8)?, [0 | 0x40, 0]) || fields.get("ip.proto") != Some("1") {
                return None;
            }
            return Some((
                fields.get("ip.src")?,
                fields.get("ip.dst")?,
                "ICMP",
                echo(packet.get(20..)?, false, fields.get("ip.ttl")?)?,
            ));
        }
        [0x86, 0xdd] if fields.get("ipv6.nxt") == Some("58") => {
            let len = fields.get("ipv6.plen")?.parse::<u16>().ok()?;
            let packet = frame.data.get(54..)?.get(..usize::from(len))?;
            return Some((
                fields.get("ipv6.src")?,
                fields.get("ipv6.dst")?,
                "ICMPv6",
                echo(packet, true, fields.get("ipv6.hlim")?)?,
            ));
        }
        [8, 0] if frame.data.get(14) == Some(&0x45) && fields.get("ip.proto") == Some("17") => {
            (fields.get("ip.src")?, fields.get("ip.dst")?, 34)
        }
        [0x86, 0xdd] if fields.get("ipv6.nxt") == Some("17") => {
            (fields.get("ipv6.src")?, fields.get("ipv6.dst")?, 54)
        }
        _ => return None,
    };
    let len = fields.get("udp.length")?.parse::<usize>().ok()?;
    let payload = frame.data.get(start + 8..start + len)?;
    let (protocol, info) = match fields.chain().last()? {
        &"dns" => ("DNS", query(fields, payload)?),
        &"data" | &"udp" => {
            let source = fields.get("udp.srcport")?;
            let destination = fields.get("udp.dstport")?;
            (
                "UDP",
                format!("{source} → {destination} Len={}", payload.len()),
            )
        }
        _ => return None,
    };
    Some((src, dst, protocol, info))
}

mod arp_history;
pub(crate) use arp_history::ArpHistory;

fn sections(out: &mut Vec<u8>, tag: &str, columns: [&str; 7]) {
    let _ = writeln!(out, "<{tag}>");
    for value in columns {
        out.extend(b"<section>");
        crate::pdml::attribute(out, value);
        out.extend(b"</section>\n");
    }
    let _ = writeln!(out, "</{tag}>\n");
}

pub(crate) fn psml_start(out: &mut Vec<u8>) {
    let _ = writeln!(
        out,
        r#"<?xml version="1.0" encoding="utf-8"?>
<psml version="0" creator="oxishark/{}">"#,
        env!("CARGO_PKG_VERSION")
    );
    sections(
        out,
        "structure",
        [
            "No.",
            "Time",
            "Source",
            "Destination",
            "Protocol",
            "Length",
            "Info",
        ],
    );
}

#[derive(Clone, Copy)]
pub(crate) struct PacketOptions {
    pub(crate) conflict: Option<std::net::Ipv4Addr>,
    pub(crate) request: Option<u64>,
    pub(crate) mac_names: bool,
}

pub(crate) fn packet(
    out: &mut Vec<u8>,
    frame: &Frame<'_>,
    fields: &Fields,
    time: &str,
    format: &str,
    options: PacketOptions,
) -> Option<()> {
    if frame.linktype != 1 || frame.data.len() != usize::try_from(frame.orig_len).ok()? {
        return None;
    }
    let (src, dst, protocol, mut info) = summary(frame, fields)?;
    if let Some(number) = options.request {
        use std::fmt::Write as _;
        let _ = write!(info, " (request in {number})");
    }
    // Only ARP rows show link-layer addresses; with MAC names on they show the names.
    let (src, dst) = if options.mac_names && protocol == "ARP" {
        (
            oxishark_core::names::resolve_mac_text(src).into(),
            oxishark_core::names::resolve_mac_text(dst).into(),
        )
    } else {
        (
            std::borrow::Cow::Borrowed(src),
            std::borrow::Cow::Borrowed(dst),
        )
    };
    let (src, dst) = (src.as_ref(), dst.as_ref());
    if let Some(ip) = options.conflict {
        use std::fmt::Write as _;
        let _ = write!(info, " (duplicate use of {ip} detected!)");
    }
    if format == "psml" {
        sections(
            out,
            "packet",
            [
                &frame.number.to_string(),
                time,
                src,
                dst,
                protocol,
                &frame.orig_len.to_string(),
                &info,
            ],
        );
        return Some(());
    }
    let sep = if format == "tabs" { '\t' } else { ' ' };
    let _ = writeln!(
        out,
        "{:>5}{sep}{time:>10}{sep}{src:>12}{sep}→{sep}{dst:<12}{sep}{protocol}{sep}{}{sep}{info}",
        frame.number, frame.orig_len
    );
    Some(())
}
