//! UDP datagrams, and the protocols over UDP.

use super::{Out, dns, http, misc};
use crate::capture::Frame;
use crate::dissect::Compat;
use crate::names::{Transport, service_name};
use std::borrow::Cow;
use std::fmt::Write as _;

pub(super) fn describe(frame: &Frame<'_>, top: &str, out: &mut Out<'_>) {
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
        "dhcp" => misc::dhcp(frame, out),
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
    // Observed: names only when there is no data.
    let empty = out
        .fields
        .5
        .udp
        .last()
        .is_some_and(|udp| udp.payload_len == 0);
    let services = out.services && empty;
    for (name, arrow) in ports.into_iter().zip([" → ", ""]) {
        let port = out.field(name);
        let service = port.parse().ok().filter(|_| services);
        if let Some(service) = service.and_then(|port| service_name(Transport::Udp, port)) {
            out.info.extend([service, "(", &port, ")"]);
        } else {
            out.info.push_str(&port);
        }
        out.info.push_str(arrow);
    }
    // (4.0 has a longer list of names)
    out.exact &= !services || out.fields.compat() != Compat::V40;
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
