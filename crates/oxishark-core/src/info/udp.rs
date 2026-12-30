//! UDP datagrams, and the protocols over UDP.

use super::{Out, dns, http, misc};
use crate::dissect::Compat;
use crate::names::Transport;
use std::borrow::Cow;
use std::fmt::Write as _;

pub(super) fn describe(top: &str, out: &mut Out<'_>) {
    // (a length that is not that of the datagram is named)
    let length = out.number("udp.length").map(|n| n as usize);
    let real = out.fields.5.udp.last().map(|udp| udp.payload_len + 8);
    out.exact &= length.is_some() && length == real;
    match top {
        "udp" => {
            out.protocol = Cow::Borrowed("UDP");
            header(out);
        }
        "dns" | "mdns" | "llmnr" => dns::describe(top, out),
        "ssdp" => http::ssdp(out),
        "ntp" => misc::ntp(out),
        "dhcp" => misc::dhcp(out),
        other => {
            header(out);
            out.protocol = Cow::Owned(other.to_uppercase());
            out.exact = false;
        }
    }
}

/// `5000 → 5001 Len=4`
fn header(out: &mut Out<'_>) {
    let ports = ["udp.srcport", "udp.dstport"];
    out.ports(Transport::Udp, out.services, ports);
    // (tshark begins to use the names of ports only after the first datagram)
    out.exact &= !out.services;
    let Some(udp) = out.fields.5.udp.last().filter(|udp| !udp.error) else {
        out.exact = false;
        return;
    };
    let _ = write!(out.info, " Len={}", udp.payload_len);
    // (of the port of ICQ even one byte is read)
    out.exact &= !ports
        .iter()
        .any(|port| out.fields.get(port) == Some("4000"));
    // (and 4.0 looks for DNS on every port)
    out.exact &= out.fields.compat() != Compat::V40 || udp.payload_len < 12;
    if out.has("ipv6") && out.number("udp.checksum") == Some(0) {
        out.info.push_str(" [ILLEGAL CHECKSUM (0)]");
    }
}
