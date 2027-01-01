//! SSDP, which is HTTP over UDP: what the HTTP dissector makes of the datagram, and what the
//! conversation tables learn about it.

use super::super::{Fields, Ssdp, SsdpData};

pub(super) fn ssdp_udp(payload: &[u8], cut: bool, ports: (u16, u16), f: &mut Fields) {
    if payload.starts_with(b"PRI * HTTP/2.0\r\n") {
        f.4 = Some(ports);
        return f.proto("http2");
    }
    // SSDP is HTTP over UDP (a datagram the capture cut short gives no HTTP object)
    f.7.udp = !cut;
    let at = f.11.len();
    crate::http::dissect(payload, true, cut, f);
    let message = payload.strip_prefix(b"\r\n").unwrap_or(payload);
    // The port alone does not add SSDP. A recognized request,
    // status line or header contributes the HTTP layer here.
    let recognized = f.11.get(at) == Some(&"http");
    f.11.truncate(at);
    let mut data = SsdpData {
        blank: f.7.read.blank,
        short: false,
    };
    let mut ssdp = Ssdp::Data(data);
    if recognized {
        ssdp = if f.7.read.begins {
            Ssdp::Starts
        } else {
            Ssdp::No
        };
        f.proto("ssdp");
        if f.7.broken {
            f.exception(cut);
        }
    } else if cut {
        // (how long the datagram has to be: swept for a few of the shortest messages)
        let (blank, reported) = (message.len() < payload.len(), f.12);
        let throws = match message {
            [] => !blank || reported >= 4,
            [b] if blank => matches!(b, 0x20..0x7f) && reported >= 22,
            [_] => reported >= 4,
            [0x20..0x7f, ..] => crate::http::ends_in_first_line(message, f.compat()),
            _ => false,
        };
        if throws {
            f.exception(true);
            // One byte behind a blank line is enough in a conversation of SSDP.
            data.short = true;
            ssdp = if blank && message.len() == 1 {
                Ssdp::Data(data)
            } else {
                Ssdp::No
            };
        }
    }
    if let Some(header) = &mut f.5.udp_hdr {
        header.ssdp = ssdp;
    }
    if let Some(tap) = f.5.udp.last_mut() {
        tap.ssdp = ssdp;
    }
}
