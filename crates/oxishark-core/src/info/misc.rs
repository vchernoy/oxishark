//! ARP, IP without a protocol above it, NTP, DHCP and link layers.

use super::{Context, Out};
use crate::capture::Frame;
use crate::dissect::ArpOperation;
use std::borrow::Cow;
use std::fmt::Write as _;

pub(super) fn arp(frame: &Frame<'_>, out: &mut Out<'_>, context: Context) {
    out.protocol = Cow::Borrowed("ARP");
    let data = frame.data;
    // Ethernet and IPv4, with one VLAN tag at most, and nothing but padding behind it.
    let tag = if data.get(12..14) == Some(&[0x81, 0]) {
        4
    } else {
        0
    };
    let end = 42 + tag;
    if frame.linktype != 1
        || !matches!(data.get(12 + tag..14 + tag), Some([8, 6] | [0x80, 0x35]))
        || data.get(14 + tag..20 + tag) != Some(&[0, 1, 8, 0, 6, 4])
        || !(data.len() == end || data.len() == 60)
        || data.get(end..).unwrap_or_default().iter().any(|b| *b != 0)
    {
        out.exact = false;
    }
    let source = out.field("arp.src.proto_ipv4");
    let operation = out.fields.arp_operation();
    // (an error has no such address)
    let destination = if matches!(operation, Some(ArpOperation::Opcode(7))) {
        String::new()
    } else {
        out.field("arp.dst.proto_ipv4")
    };
    let mac = out.field("arp.src.hw_mac");
    let text = match operation {
        Some(ArpOperation::Opcode(1)) => format!("Who has {destination}? Tell {source}"),
        Some(ArpOperation::Opcode(2)) => format!("{source} is at {mac}"),
        Some(ArpOperation::Announcement) => format!("ARP Announcement for {source}"),
        Some(ArpOperation::Probe) => format!("Who has {destination}? (ARP Probe)"),
        Some(ArpOperation::GratuitousRequest) => format!("Gratuitous ARP for {source} (Request)"),
        Some(ArpOperation::GratuitousReply) => format!("Gratuitous ARP for {source} (Reply)"),
        Some(ArpOperation::Opcode(n)) => {
            let (protocol, text) = arp_rest(n, [&source, &destination, &mac], out);
            out.protocol = Cow::Borrowed(protocol);
            text
        }
        None => {
            out.exact = false;
            String::new()
        }
    };
    out.push(&text);
    out.exact &= !context.forgotten;
    if let Some(ip) = context.conflict {
        let _ = write!(out.info, " (duplicate use of {ip} detected!)");
    }
}

/// The protocol and the text for an operation other than the request and the reply of ARP.
fn arp_rest(
    operation: u16,
    [source, destination, mac]: [&str; 3],
    out: &mut Out<'_>,
) -> (&'static str, String) {
    let mars = match operation {
        3 | 5 | 8 => {
            let target = out.field("arp.dst.hw_mac");
            let protocol = match operation {
                3 => "RARP",
                5 => "DRARP",
                _ => "Inverse ARP",
            };
            return (protocol, format!("Who is {target}? Tell {mac}"));
        }
        4 | 6 => {
            let target = out.field("arp.dst.hw_mac");
            let protocol = if operation == 4 { "RARP" } else { "DRARP" };
            return (protocol, format!("{target} is at {destination}"));
        }
        7 => return ("DRARP", "DRARP Error".to_owned()),
        9 => return ("Inverse ARP", format!("{mac} is at {source}")),
        10 => return ("ARP", "ARP NAK".to_owned()),
        11 => "request",
        12 => "MULTI request",
        13 => "MSERV request",
        14 => "JOIN request",
        15 => "LEAVE",
        16 => "NAK",
        17 => "UNSERV request",
        18 => "SJOIN request",
        19 => "SLEAVE",
        20 => "grouplist request",
        21 => "grouplist reply",
        22 => "redirect map",
        23 => {
            let text = format!("MAPOS UNARP request from {mac} at {source}");
            return ("MAPOS", text);
        }
        24 | 25 => {
            let text = format!("Experimental {} ( opcode {operation} )", operation - 23);
            return ("ARP", text);
        }
        0 | u16::MAX => return ("ARP", format!("Reserved opcode {operation}")),
        _ => return ("ARP", format!("Unknown ARP opcode {operation:#06x}")),
    };
    ("MARS", format!("MARS {mars} from {mac} at {source}"))
}

/// An IP packet whose payload nothing dissected.
pub(super) fn network(top: &str, out: &mut Out<'_>) {
    out.protocol = Cow::Borrowed(if top == "ip" { "IPv4" } else { "IPv6" });
    out.exact = false;
    let next = if top == "ip" { "ip.proto" } else { "ipv6.nxt" };
    if let Some(n) = out.fields.get(next) {
        let _ = write!(out.info, "IP protocol {n}");
    }
}

pub(super) fn ntp(out: &mut Out<'_>) {
    out.protocol = Cow::Borrowed("NTP");
    let version = out.number("ntp.flags.vn");
    let mode = match out.number("ntp.flags.mode") {
        Some(1) => "symmetric active",
        Some(2) => "symmetric passive",
        Some(3) => "client",
        Some(4) => "server",
        Some(5) => "broadcast",
        _ => {
            out.exact = false;
            "message"
        }
    };
    let version = version.unwrap_or(0);
    out.exact &= (1..=4).contains(&version);
    let _ = write!(out.info, "NTP Version {version}, {mode}");
}

pub(super) fn dhcp(out: &mut Out<'_>) {
    out.protocol = Cow::Borrowed("DHCP");
    let last = out.fields.get_all("dhcp.option.dhcp").last();
    let kind = match last.and_then(|kind| kind.parse().ok()) {
        Some(1) => "Discover",
        Some(2) => "Offer",
        Some(3) => "Request",
        Some(4) => "Decline",
        Some(5) => "ACK",
        Some(6) => "NAK",
        Some(7) => "Release",
        Some(8) => "Inform",
        _ => {
            out.exact = false;
            "message"
        }
    };
    out.exact &= out.fields.get_all("dhcp.option.dhcp").count() == 1;
    let id = out.number("dhcp.id").unwrap_or_else(|| {
        out.exact = false;
        0
    });
    // (the port of a boot server that leaves the addresses to another one)
    let boot = ["udp.srcport", "udp.dstport"]
        .iter()
        .any(|port| out.fields.get(port) == Some("4011"));
    let proxy = if boot { "proxy" } else { "" };
    let _ = write!(out.info, "{proxy}DHCP {kind:<8} - Transaction ID 0x{id:x}");
}

/// Any other protocol: only its name.
pub(super) fn other(top: &str, out: &mut Out<'_>) {
    out.exact = false;
    out.protocol = Cow::Owned(match top {
        "" | "eth" => "Ethernet".to_owned(),
        name => name.to_uppercase(),
    });
    if let Some(ty) = out.fields.get("eth.type") {
        let _ = write!(out.info, "EtherType {ty}");
    }
}
