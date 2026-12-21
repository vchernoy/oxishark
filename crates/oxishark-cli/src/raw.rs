//! Raw frame metadata and protocol spans for -T jsonraw -j frame.
use oxishark_core::{Fields, Frame};
use std::io::Write as _;

fn raw_value(out: &mut Vec<u8>, bytes: &[u8], start: usize, legacy: bool, indent: &str) {
    let _ = write!(out, "[\n{indent}  \"");
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    let _ = write!(
        out,
        "\",\n{indent}  {start},\n{indent}  {},\n{indent}  0,\n{indent}  1",
        bytes.len()
    );
    if !legacy {
        let _ = write!(out, ",\n{indent}  0");
    }
    let _ = write!(out, "\n{indent}]");
}

fn span(out: &mut Vec<u8>, name: &str, bytes: &[u8], start: usize, legacy: bool) {
    let _ = write!(out, "\n        \"{name}_raw\": ");
    raw_value(out, bytes, start, legacy, "        ");
    let _ = write!(out, ",\n        \"{name}\": {{");
    if name != "frame" {
        let _ = write!(out, "\n          \"filtered\": \"{name}\"\n        }}");
    }
}

fn metadata(out: &mut Vec<u8>, position: crate::json::Position<'_>, family: &str) {
    let legacy = family != "4.6";
    let extra = if legacy { "" } else { ",\n            0" };
    let mut comma = false;
    let mut field = |name: &str, kind: u8| {
        if comma {
            out.push(b',');
        }
        comma = true;
        let _ = write!(
            out,
            "\n          \"frame.{name}_raw\": [\n            \"\",\n            0,\n            0,\n            0,\n            {kind}{extra}\n          ]"
        );
        if matches!(name, "interface_id" | "packet_flags") {
            let _ = write!(
                out,
                r#",
          "frame.{name}_tree": {{
            "filtered": "frame.{name}"
          }}"#
            );
        }
    };
    let options = position.info.options.unwrap_or_default();
    if matches!(
        position.info.format,
        oxishark_core::capture::RecordFormat::Pcapng { .. }
    ) {
        field("section_number", 7);
        field("interface_id", 7);
        if options.queue.is_some() {
            field("interface_queue", 7);
        }
        if options.flags.is_some() {
            field("packet_flags", 7);
        }
        if options.id {
            field("packet_id", 11);
        }
    }
    field("encap_type", 13);
    if position.info.precision.is_some() {
        field("time", 24);
        if family == "4.0" {
            field("offset_shift", 25);
            field("time_epoch", 25);
        } else {
            field("time_utc", 24);
            field("time_epoch", 24);
            field("offset_shift", 25);
        }
        if legacy || position.previous.captured {
            field("time_delta", 25);
        }
        if legacy || position.previous.displayed == Some(true) {
            field("time_delta_displayed", 25);
        }
        field("time_relative", 25);
    }
    field("number", 7);
    field("len", 7);
    field("cap_len", 7);
    if options.drops {
        field("drop_count", 11);
    }
    field("marked", 2);
    field("ignored", 2);
    if options.flags.is_some_and(|v| matches!(v & 3, 1 | 2)) {
        field("p2p_dir", 12);
    }
    field("protocols", 26);
    if !legacy {
        field("encoding", 7);
    }
    out.extend(b"\n        }");
}

// Group only repeated customer tags. Single layers retain the ordinary shape.
fn grouped_vlans(out: &mut Vec<u8>, bytes: &[u8], start: usize, legacy: bool) {
    out.extend(b",\n        \"vlan_raw\": [");
    for (i, tag) in bytes.chunks_exact(4).enumerate() {
        if i != 0 {
            out.push(b',');
        }
        out.extend(b"\n          ");
        raw_value(out, tag, start + i * 4, legacy, "          ");
    }
    out.extend(b"\n        ],\n        \"vlan\": [");
    for (i, _) in bytes.chunks_exact(4).enumerate() {
        if i != 0 {
            out.push(b',');
        }
        out.extend(b"\n          {\n            \"filtered\": \"vlan\"\n          }");
    }
    out.extend(b"\n        ]");
}

pub(crate) fn supported_link(link: u32) -> bool {
    matches!(link, 0 | 1 | 9 | 101 | 108 | 113 | 228 | 229 | 276)
}

// Return the network header offset and EtherType. For bare IP the raw
// protocol covers the whole packet but consumes no header bytes.
fn link_span(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    legacy: bool,
    unique_keys: bool,
) -> Option<(usize, u16)> {
    let data = fr.data;
    let (name, offset, kind) = match fr.linktype {
        1 => return ethernet_span(out, data, legacy, unique_keys),
        101 | 228 | 229 => {
            let kind = match (fr.linktype, data.first()? >> 4) {
                (101 | 228, 4) => 0x0800,
                (101 | 229, 6) => 0x86dd,
                _ => return None,
            };
            // Unlike a header, raw IP has no accompanying filtered object.
            if fr.linktype == 101 || !legacy {
                out.extend(b",\n        \"raw_raw\": ");
                raw_value(out, data, 0, legacy, "        ");
            }
            return Some((0, kind));
        }
        0 | 108 => (
            "null",
            4,
            match data.get(..4)? {
                [0, 0, 0, 2] => 0x0800,
                [0, 0, 0, 24 | 28 | 30] => 0x86dd,
                [2, 0, 0, 0] if fr.linktype == 0 => 0x0800,
                [24 | 28 | 30, 0, 0, 0] if fr.linktype == 0 => 0x86dd,
                _ => return None,
            },
        ),
        9 => (
            "ppp",
            4,
            match data.get(..4)? {
                [255, 3, 0, 0x21] => 0x0800,
                [255, 3, 0, 0x57] => 0x86dd,
                _ => return None,
            },
        ),
        113 | 276 => {
            let (size, type_pos) = if fr.linktype == 113 {
                (16, 14)
            } else {
                (20, 0)
            };
            let kind = u16::from_be_bytes(data.get(type_pos..type_pos + 2)?.try_into().ok()?);
            if !matches!(kind, 0x0800 | 0x86dd) {
                return None;
            }
            ("sll", size, kind)
        }
        _ => return None,
    };
    if data.get(offset)? >> 4 != if kind == 0x0800 { 4 } else { 6 } {
        return None;
    }
    out.push(b',');
    span(out, name, data.get(..offset)?, 0, legacy);
    Some((offset, kind))
}

fn ethernet_span(
    out: &mut Vec<u8>,
    data: &[u8],
    legacy: bool,
    unique_keys: bool,
) -> Option<(usize, u16)> {
    out.push(b',');
    span(out, "eth", data.get(..14)?, 0, legacy);
    let mut offset = 14;
    let mut ethernet = data.get(12..)?;
    if ethernet.starts_with(&[0x88, 0xa8]) {
        out.push(b',');
        span(out, "ieee8021ad", data.get(14..18)?, 14, legacy);
        offset = 18;
        ethernet = ethernet.get(4..)?;
    }
    let start = offset;
    while matches!(ethernet.get(..2), Some([0x81 | 0x91, 0])) {
        // The span contains the TCI and following EtherType.
        ethernet = ethernet.get(4..)?;
        offset += 4;
    }
    let tags = data.get(start..offset)?;
    if unique_keys && tags.len() > 4 {
        grouped_vlans(out, tags, start, legacy);
    } else {
        for (i, tag) in tags.chunks_exact(4).enumerate() {
            out.push(b',');
            span(out, "vlan", tag, start + i * 4, legacy);
        }
    }
    Some((
        offset,
        u16::from_be_bytes(ethernet.get(..2)?.try_into().ok()?),
    ))
}

pub(crate) fn layers(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    f: &Fields,
    family: &str,
    position: crate::json::Position<'_>,
    unique_keys: bool,
) -> Option<()> {
    let data = fr.data;
    if usize::try_from(fr.orig_len).ok()? != data.len() {
        return None;
    }
    let legacy = family != "4.6";
    if position.info.options?.comment {
        span(out, "pkt_comment", &[], 0, legacy);
        out.push(b',');
    }
    span(out, "frame", data, 0, legacy);
    metadata(out, position, family);
    let (mut offset, kind) = link_span(out, fr, legacy, unique_keys)?;
    let ip_start = offset;
    let payload = data.get(offset..)?;
    let mut layer = |name: &str, size: usize| {
        let end = offset.checked_add(size)?;
        out.push(b',');
        span(out, name, data.get(offset..end)?, offset, legacy);
        offset = end;
        Some(())
    };
    let length = |name| f.get(name)?.parse::<usize>().ok();
    let (protocol, size) = match kind {
        0x0806
            if payload.len() == 28
                && payload.get(4..6)? == [6, 4]
                && f.get("arp.opcode").is_some() =>
        {
            return layer("arp", 28);
        }
        0x0800
            if length("ip.len")? == payload.len()
                && length("ip.hdr_len")? == 20
                && length("ip.frag_offset")? == 0
                && matches!(f.get("ip.flags"), Some("0x00" | "0x02")) =>
        {
            layer("ip", 20)?;
            (f.get("ip.proto")?, payload.len().checked_sub(20)?)
        }
        0x86dd if length("ipv6.plen")? + 40 == payload.len() => {
            layer("ipv6", 40)?;
            (f.get("ipv6.nxt")?, payload.len().checked_sub(40)?)
        }
        _ => return None,
    };
    match protocol {
        "17" if size == 8 && length("udp.length")? == size => layer("udp", 8),
        "17" if size > 8
            && length("udp.length")? == size
            && f.chain().ends_with(&["udp", "data"]) =>
        {
            layer("udp", 8)?;
            layer("data", size.checked_sub(8)?)
        }
        "17" if size > 8 && length("udp.length")? == size && f.get("ntp.flags").is_some() => {
            layer("udp", 8)?;
            layer("ntp", size.checked_sub(8)?)?;
            // The empty exception marker starts at the enclosing IP header.
            if f.chain().last() == Some(&"_ws.malformed") {
                out.push(b',');
                span(out, "_ws.malformed", &[], ip_start, legacy);
            }
            Some(())
        }
        "17" if size >= 20 && length("udp.length")? == size && f.get("dns.id").is_some() => {
            layer("udp", 8)?;
            // udp_app tries registered ports in ascending order. Heuristic
            // DNS has none of these ports and uses the ordinary DNS name.
            let ports = [length("udp.srcport")?, length("udp.dstport")?];
            let name = if ports.contains(&53) {
                "dns"
            } else if ports.contains(&5353) {
                "mdns"
            } else if ports.contains(&5355) {
                "llmnr"
            } else {
                "dns"
            };
            layer(name, size.checked_sub(8)?)
        }
        "1" if size >= 8 && matches!(f.get("icmp.type"), Some("0" | "8")) => layer("icmp", size),
        "58" if size >= 8 && matches!(f.get("icmpv6.type"), Some("128" | "129")) => {
            layer("icmpv6", size)
        }
        "6" if size >= 20 && length("tcp.hdr_len")? == size => layer("tcp", size),
        _ => None,
    }
}
