//! `DHCPv4`, BOOTP and `DHCPv6` headers: how much of a message tshark needs before it names the
//! protocol, and the fixed fields. The options are in `crate::dhcp`.

use super::super::{Compat, Fields, HeaderPresence, be32, byte, hex_number, ipv4_addr, mac, slice};

// RFC 8415 sections 8 and 9. Relay envelopes have a hop count and
// two addresses instead of the three-byte transaction identifier.
pub(super) fn dhcpv6_header(data: &[u8], f: &mut Fields) {
    f.proto("dhcpv6");
    let Some(kind) = byte(data, 0) else {
        return;
    };
    if f.reads_layers() {
        f.note_dhcpv6(data, f.12);
    }
    f.set("dhcpv6.msgtype", kind);
    if !matches!(kind, 12 | 13) {
        if let Some([a, b, c]) = data.get(1..4) {
            f.set_text("dhcpv6.xid", || format!("0x{a:02x}{b:02x}{c:02x}"));
        }
    }
}

/// Where the first read of a DHCP message ends that needs more than the captured bytes, up to the
/// options (every pair of captured and reported length on 4.2.2, 4.4.19, 4.6.4 and 4.6.10, #1349).
/// tshark looks at the hardware address of a request before anything else.
fn dhcp_header_need(data: &[u8], compat: Compat) -> usize {
    const FIELDS: &[usize] = &[4, 8, 10, 12, 16, 20, 24, 28];
    let cap = data.len();
    if cap < 3 {
        return cap + 1;
    }
    let address = 28 + usize::from(byte(data, 2).unwrap_or(0));
    if dhcp_names_late(data) {
        if let Some(end) = [28, address].into_iter().find(|&end| end > cap) {
            return end;
        }
    }
    // (up to 4.4 the server name is read before the first byte of the file name)
    let names: &[usize] = if compat.is_46() {
        &[44, 109, 236]
    } else {
        &[44, 45, 108, 109, 236]
    };
    let address = Some(address).filter(|&end| end < 44);
    let fields = FIELDS.iter().copied().chain(address);
    let mut ends = fields.chain(names.iter().copied());
    ends.find(|&end| end > cap)
        .unwrap_or_else(|| dhcp_options_start(data))
}

/// Where the options start: behind the magic cookie, or behind 64 bytes of vendor data without it.
fn dhcp_options_start(data: &[u8]) -> usize {
    match data.get(236..240) {
        Some(&[99, 130, 83, 99]) => 240,
        _ => 300,
    }
}

/// A request with a hardware address: tshark names the protocol once it has that address.
fn dhcp_names_late(data: &[u8]) -> bool {
    byte(data, 0) == Some(1) && byte(data, 2).is_some_and(|len| len != 0)
}

// RFC 2131 section 2 and RFC 2132. A cut while locating the
// message type can leave just protocol presence.
// Skip option bodies by length, stopping at the end marker.
fn dhcp_options_cut(data: &[u8], reported: usize) -> bool {
    if data.len() >= reported {
        return false;
    }
    let mut pos = dhcp_options_start(data);
    while pos < reported {
        match byte(data, pos) {
            None => return true,
            Some(255) => return false,
            Some(0) => pos += 1,
            Some(_) => {
                let Some(len) = byte(data, pos + 1) else {
                    return true;
                };
                pos += 2 + usize::from(len);
            }
        }
    }
    false
}

pub(super) fn dhcp_header(data: &[u8], reported: usize, f: &mut Fields) {
    let sizes = (data.len(), reported);
    let need = dhcp_header_need(data, f.compat());
    let Some(hw_len) = byte(data, 2) else {
        f.check(sizes, need);
        return;
    };
    if dhcp_names_late(data) && data.len() < 28 + usize::from(hw_len) {
        f.check(sizes, need);
        return;
    }
    f.proto("dhcp");
    f.note_layer("dhcp.@", data.len(), data);
    if dhcp_options_cut(data, reported) {
        f.9.mark(HeaderPresence::DHCP);
        f.exception(true);
        return;
    }
    if let Some(op) = byte(data, 0) {
        f.set("dhcp.type", op);
    }
    if let Some(hw) = byte(data, 1) {
        f.set_text("dhcp.hw.type", || hex_number(hw, 2));
    }
    f.set("dhcp.hw.len", hw_len);
    if let Some(hops) = byte(data, 3) {
        f.set("dhcp.hops", hops);
    }
    if let Some(id) = be32(data, 4) {
        f.set_text("dhcp.id", || hex_number(id, 8));
    }
    for (offset, name) in [
        (12, "dhcp.ip.client"),
        (16, "dhcp.ip.your"),
        (20, "dhcp.ip.server"),
        (24, "dhcp.ip.relay"),
    ] {
        if let Some(ip) = slice(data, offset, 4) {
            f.set_text(name, || ipv4_addr(ip));
        }
    }
    crate::dhcp::header(data, f);
    // The hardware address shows as a MAC only for Ethernet-like six-byte addresses.
    if hw_len == 6 && matches!(byte(data, 1), Some(1 | 6)) {
        if let Some(address) = slice(data, 28, 6) {
            f.set_text("dhcp.hw.mac_addr", || mac(address));
        }
    }
    if f.check(sizes, need) {
        crate::dhcp::options(data, need, reported, f);
        f.check(sizes, reported);
    }
}
