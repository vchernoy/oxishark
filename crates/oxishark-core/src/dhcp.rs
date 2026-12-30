//! `DHCPv4` options (RFC 2132 and related RFCs) and the fixed-header fields after the addresses.
//!
//! Every field here is a plain decode of one option body; the rules for odd lengths come from
//! observed tshark output (`docs/tshark-behaviour.md`, "`DHCPv4` options").

use crate::dissect::{Compat, Fields, be16, be32, byte, ipv4_addr, mac, slice};

/// How the body of an option turns into fields.
#[derive(Clone, Copy)]
enum Kind {
    /// One address per four bytes (a trailing partial group is ignored).
    Ips(&'static str),
    /// Exactly one address.
    Ip(&'static str),
    /// A text value cut at the first NUL.
    Text(&'static str),
    Byte(&'static str),
    /// The first byte of a body of one or more.
    First(&'static str),
    /// One value per byte.
    Bytes(&'static str),
    Short(&'static str),
    /// One value per two bytes.
    Shorts(&'static str),
    Long(&'static str),
    /// A single byte, shown as a boolean.
    Flag(&'static str),
    /// Pairs of addresses, each pair filling two fields.
    Pairs(&'static str, &'static str),
}

use Kind::{Byte, Bytes, First, Flag, Ip, Ips, Long, Pairs, Short, Shorts, Text};

fn kind(code: u8) -> Option<Kind> {
    Some(match code {
        1 => Ip("dhcp.option.subnet_mask"),
        3 => Ips("dhcp.option.router"),
        4 => Ips("dhcp.option.time_server"),
        5 => Ips("dhcp.option.name_server"),
        6 => Ips("dhcp.option.domain_name_server"),
        7 => Ips("dhcp.option.log_server"),
        8 => Ips("dhcp.option.quotes_server"),
        9 => Ips("dhcp.option.lpr_server"),
        10 => Ips("dhcp.option.impress_server"),
        11 => Ips("dhcp.option.resource_location_server"),
        12 => Text("dhcp.option.hostname"),
        13 => Short("dhcp.option.boot_file_size"),
        14 => Text("dhcp.option.merit_dump_file"),
        15 => Text("dhcp.option.domain_name"),
        16 => Ip("dhcp.option.swap_server"),
        17 => Text("dhcp.option.root_path"),
        18 => Text("dhcp.option.extension_path"),
        19 => Flag("dhcp.option.ip_forwarding"),
        20 => Flag("dhcp.option.non_local_source_routing"),
        21 => Pairs(
            "dhcp.option.policy_filter.ip",
            "dhcp.option.policy_filter.subnet_mask",
        ),
        22 => Short("dhcp.option.max_datagram_reassembly_size"),
        23 => Byte("dhcp.option.default_ip_ttl"),
        24 => Long("dhcp.option.path_mtu_aging_timeout"),
        25 => Shorts("dhcp.option.path_mtu_plateau_table_item"),
        26 => Short("dhcp.option.interface_mtu"),
        27 => Flag("dhcp.option.all_subnets_are_local"),
        28 => Ip("dhcp.option.broadcast_address"),
        29 => Flag("dhcp.option.perform_mask_discovery"),
        30 => Flag("dhcp.option.mask_supplier"),
        31 => Flag("dhcp.option.perform_router_discover"),
        32 => Ip("dhcp.option.router_solicitation_address"),
        33 => Pairs(
            "dhcp.option.static_route.ip",
            "dhcp.option.static_route.router",
        ),
        34 => Flag("dhcp.option.trailer_encapsulation"),
        35 => Long("dhcp.option.arp_cache_timeout"),
        36 => Flag("dhcp.option.ethernet_encapsulation"),
        37 => Byte("dhcp.option.tcp_default_ttl"),
        38 => Long("dhcp.option.tcp_keepalive_interval"),
        39 => Flag("dhcp.option.tcp_keepalive_garbage"),
        40 => Text("dhcp.option.nis_domain"),
        41 => Ips("dhcp.option.nis_server"),
        42 => Ips("dhcp.option.ntp_server"),
        44 => Ips("dhcp.option.netbios_over_tcpip_name_server"),
        45 => Ips("dhcp.option.netbios_over_tcpip_dd_name_server"),
        46 => Byte("dhcp.option.netbios_over_tcpip_node_type"),
        47 => Text("dhcp.option.netbios_over_tcpip_scope"),
        48 => Ips("dhcp.option.xwindows_system_font_server"),
        49 => Ips("dhcp.option.xwindows_system_display_manager"),
        50 => Ip("dhcp.option.requested_ip_address"),
        51 => Long("dhcp.option.ip_address_lease_time"),
        52 => First("dhcp.option.option_overload"),
        53 => First("dhcp.option.dhcp"),
        54 => Ip("dhcp.option.dhcp_server_id"),
        55 => Bytes("dhcp.option.request_list_item"),
        56 => Text("dhcp.option.message"),
        57 => Short("dhcp.option.dhcp_max_message_size"),
        58 => Long("dhcp.option.renewal_time_value"),
        59 => Long("dhcp.option.rebinding_time_value"),
        60 => Text("dhcp.option.vendor_class_id"),
        64 => Text("dhcp.option.nis_plus_domain"),
        65 => Ips("dhcp.option.nis_plus_server"),
        66 => Text("dhcp.option.tftp_server_name"),
        67 => Text("dhcp.option.bootfile_name"),
        68 => Ips("dhcp.option.mobile_ip_home_agent"),
        69 => Ips("dhcp.option.smtp_server"),
        70 => Ips("dhcp.option.pop3_server"),
        71 => Ips("dhcp.option.nntp_server"),
        72 => Ips("dhcp.option.default_www_server"),
        73 => Ips("dhcp.option.default_finger_server"),
        74 => Ips("dhcp.option.default_irc_server"),
        75 => Ips("dhcp.option.streettalk_server"),
        76 => Ips("dhcp.option.streettalk_da_server"),
        93 => Shorts("dhcp.option.client_system_architecture"),
        252 => Text("dhcp.option.private_proxy_autodiscovery"),
        _ => return None,
    })
}

/// The fixed fields between the relay address and the options.
pub(crate) fn header(data: &[u8], f: &mut Fields) {
    if let Some(secs) = be16(data, 8) {
        f.set("dhcp.secs", secs);
    }
    if let Some(flags) = be16(data, 10) {
        f.set_text("dhcp.flags", || format!("0x{flags:04x}"));
        f.set_text("dhcp.flags.reserved", || {
            format!("0x{:04x}", flags & 0x7fff)
        });
    }
    if data.len() >= 236 {
        // Names and boot files may hold text, which shows up to the first NUL.
        for (offset, size, name) in [(44, 64, "dhcp.server"), (108, 128, "dhcp.file")] {
            if let Some(text) = slice(data, offset, size) {
                crate::http::ascii(f, name, text);
            }
        }
    }
    if let Some(cookie @ [99, 130, 83, 99]) = slice(data, 236, 4) {
        f.set_text("dhcp.cookie", || ipv4_addr(cookie));
    }
}

fn text(bool_value: bool, compat: Compat) -> &'static str {
    match (compat, bool_value) {
        (Compat::V40, true) => "1",
        (Compat::V40, false) => "0",
        (_, true) => "True",
        (_, false) => "False",
    }
}

/// From 4.6 on, the bodies of an option that appears several times are joined (RFC 3396) and
/// decoded once. Returns the joined body of each repeated code, in order of first appearance.
fn joined_repeats(data: &[u8], start: usize) -> Vec<(u8, Vec<u8>)> {
    let mut seen: Vec<(u8, Vec<u8>, usize)> = Vec::new();
    let mut pos = start;
    while let Some(code) = byte(data, pos) {
        match code {
            0 => pos += 1,
            255 => break,
            _ => {
                let Some(len) = byte(data, pos + 1).map(usize::from) else {
                    break;
                };
                let Some(body) = slice(data, pos + 2, len) else {
                    break;
                };
                match seen.iter_mut().find(|(c, _, _)| *c == code) {
                    Some((_, joined, count)) => {
                        joined.extend_from_slice(body);
                        *count += 1;
                    }
                    None => seen.push((code, body.to_vec(), 1)),
                }
                pos += 2 + len;
            }
        }
    }
    seen.into_iter()
        .filter(|(_, _, count)| *count > 1)
        .map(|(code, joined, _)| (code, joined))
        .collect()
}

fn client_identifier(body: &[u8], f: &mut Fields) {
    if let (7, [kind @ 1..=47, address @ ..]) = (body.len(), body) {
        f.set_text("dhcp.hw.type", || format!("0x{kind:02x}"));
        if matches!(kind, 1 | 6) {
            f.set_text("dhcp.hw.mac_addr", || mac(address));
        }
    }
}

/// RFC 4702: flags, two obsolete response codes, then the name (DNS labels when the E flag is set).
/// Returns false when the name is malformed, which ends the option walk.
fn fqdn(body: &[u8], f: &mut Fields) -> bool {
    let compat = f.compat();
    let [flags, rcode1, rcode2, name @ ..] = body else {
        return true;
    };
    let flags = *flags;
    f.set_text("dhcp.fqdn.flags", || format!("0x{flags:02x}"));
    let mbz = flags >> 4;
    f.set_text("dhcp.fqdn.mbz", || format!("0x{mbz:02x}"));
    for (bit, name) in [
        (8, "dhcp.fqdn.n"),
        (4, "dhcp.fqdn.e"),
        (2, "dhcp.fqdn.o"),
        (1, "dhcp.fqdn.s"),
    ] {
        f.set(name, text(flags & bit != 0, compat));
    }
    f.set("dhcp.fqdn.rcode1", *rcode1);
    f.set("dhcp.fqdn.rcode2", *rcode2);
    if name.is_empty() {
        return true;
    }
    if flags & 4 == 0 {
        crate::http::ascii(f, "dhcp.fqdn.name", name);
        return true;
    }
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut rest = name;
    while let [len, tail @ ..] = rest {
        let len = usize::from(*len);
        if len == 0 {
            break;
        }
        let Some(label) = tail.get(..len) else {
            return false;
        };
        labels.push(label);
        rest = tail.get(len..).unwrap_or_default();
    }
    let joined = labels.join(&b'.');
    if joined.is_empty() {
        crate::http::ascii(f, "dhcp.fqdn.name", b"<Root>");
    } else {
        crate::http::ascii(f, "dhcp.fqdn.name", &joined);
    }
    true
}

/// Returns whether tshark goes on behind the option.
fn option_body(code: u8, body: &[u8], f: &mut Fields) -> bool {
    // These read a byte without asking for the length (all codes swept with lengths 0 to 24).
    if body.is_empty() && (matches!(code, 53 | 79) || code == 120 && f.compat().is_46()) {
        f.exception(false);
        return false;
    }
    if code == 61 {
        client_identifier(body, f);
    } else if code == 81 {
        return fqdn(body, f);
    } else if let Some(kind) = kind(code) {
        decode(kind, body, f);
    }
    true
}

/// Something of an option is missing: up to `need`. Malformed when the datagram ends before that,
/// short when the capture does (#1145, #1349).
fn incomplete_option(data: &[u8], reported: usize, need: usize, f: &mut Fields) {
    f.note_line("(odd)", String::new);
    f.check((data.len(), reported), need);
}

/// Walks the options from `start` on. An option counts once its whole body is captured;
/// the end option stops the walk, and bytes after it show as padding only.
pub(crate) fn options(data: &[u8], start: usize, reported: usize, f: &mut Fields) {
    let joined = if matches!(f.compat(), Compat::V46 | Compat::V46Early) {
        joined_repeats(data, start)
    } else {
        Vec::new()
    };
    let mut done: Vec<u8> = Vec::new();
    let mut pos = start;
    while let Some(code) = byte(data, pos) {
        match code {
            0 => {
                f.set("dhcp.option.type", 0);
                while byte(data, pos) == Some(0) {
                    pos += 1;
                }
            }
            255 => {
                f.set("dhcp.option.type", 0);
                f.set("dhcp.option.end", 255);
                return;
            }
            _ => {
                let Some(len) = byte(data, pos + 1).map(usize::from) else {
                    incomplete_option(data, reported, pos + 2, f);
                    return;
                };
                f.set("dhcp.option.type", code);
                f.set("dhcp.option.length", len);
                let Some(body) = slice(data, pos + 2, len) else {
                    incomplete_option(data, reported, pos + 2 + len, f);
                    return;
                };
                let whole = match joined.iter().find(|(c, _)| *c == code) {
                    Some(_) if done.contains(&code) => None,
                    Some((_, all)) => {
                        done.push(code);
                        Some(all.as_slice())
                    }
                    None => Some(body),
                };
                if let Some(whole) = whole {
                    if !option_body(code, whole, f) {
                        return;
                    }
                }
                pos += 2 + len;
            }
        }
    }
}

fn decode(kind: Kind, body: &[u8], f: &mut Fields) {
    let compat = f.compat();
    match kind {
        Ips(name) => {
            for ip in body.chunks_exact(4) {
                f.set_text(name, || ipv4_addr(ip));
            }
        }
        Ip(name) => {
            if body.len() == 4 {
                f.set_text(name, || ipv4_addr(body));
            }
        }
        Text(name) => crate::http::ascii(f, name, body),
        Byte(name) => {
            if let [v] = body {
                f.set(name, *v);
            }
        }
        First(name) => {
            if let Some(v) = body.first() {
                f.set(name, *v);
            }
        }
        Bytes(name) => {
            for v in body {
                f.set(name, *v);
            }
        }
        Short(name) => {
            if body.len() == 2 {
                if let Some(v) = be16(body, 0) {
                    f.set(name, v);
                }
            }
        }
        Shorts(name) => {
            for pair in body.chunks_exact(2) {
                if let Some(v) = be16(pair, 0) {
                    f.set(name, v);
                }
            }
        }
        Long(name) => {
            if body.len() == 4 {
                if let Some(v) = be32(body, 0) {
                    f.set(name, v);
                }
            }
        }
        Flag(name) => {
            if let [v] = body {
                f.set(name, text(*v != 0, compat));
            }
        }
        Pairs(first, second) => {
            for pair in body.chunks_exact(8) {
                if let (Some(a), Some(b)) = (pair.get(..4), pair.get(4..)) {
                    f.set_text(first, || ipv4_addr(a));
                    f.set_text(second, || ipv4_addr(b));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_incomplete_option_throws() {
        let malformed = Some("_ws.malformed");
        for (tail, unsnapped, thrown) in [
            (&[12, 20, b'a', b'b', b'c'][..], 0, malformed),
            (&[12][..], 0, malformed),
            (&[12, 3, b'a', b'b', b'c', 255][..], 0, None),
            (&[12, 3, b'a', b'b', b'c'][..], 0, None),
            (&[0, 0, 255, 12][..], 0, None),
            // The capture ends in the option; the datagram behind it, or in it as well.
            (&[12, 20, b'a', b'b', b'c'][..], 18, Some("_ws.short")),
            (&[12, 20, b'a', b'b', b'c'][..], 16, malformed),
            (&[12][..], 5, Some("_ws.short")),
            // A message type without a value.
            (&[53, 0, 255][..], 0, malformed),
        ] {
            let mut data = vec![0; 240];
            data.extend_from_slice(tail);
            let mut f = Fields::default();
            f.proto("dhcp");
            options(&data, 240, data.len() + unsnapped, &mut f);
            let expected: Vec<_> = std::iter::once("dhcp").chain(thrown).collect();
            assert_eq!(f.chain(), expected, "{tail:?} + {unsnapped}");
        }
    }
}
