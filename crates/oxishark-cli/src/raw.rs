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

// Group repeated four-byte VLAN tags or MPLS entries only on request.
fn stack(out: &mut Vec<u8>, bytes: &[u8], start: usize, legacy: bool, unique: bool, name: &str) {
    if !unique || bytes.len() <= 4 {
        for (i, tag) in bytes.chunks_exact(4).enumerate() {
            out.push(b',');
            span(out, name, tag, start + i * 4, legacy);
        }
        return;
    }
    let _ = write!(out, ",\n        \"{name}_raw\": [");
    for (i, tag) in bytes.chunks_exact(4).enumerate() {
        if i != 0 {
            out.push(b',');
        }
        out.extend(b"\n          ");
        raw_value(out, tag, start + i * 4, legacy, "          ");
    }
    let _ = write!(out, "\n        ],\n        \"{name}\": [");
    for (i, _) in bytes.chunks_exact(4).enumerate() {
        if i != 0 {
            out.push(b',');
        }
        let _ = write!(
            out,
            "\n          {{\n            \"filtered\": \"{name}\"\n          }}"
        );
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
    stack(out, tags, start, legacy, unique_keys, "vlan");
    Some((
        offset,
        u16::from_be_bytes(ethernet.get(..2)?.try_into().ok()?),
    ))
}

// A capture may end between two header reads. The failing read is
// malformed if it could not fit even on the wire, short otherwise.
fn echo(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    ip_start: usize,
    start: usize,
    v6: bool,
    legacy: bool,
) -> Option<()> {
    let bytes = fr.data.get(start..)?;
    let wire = usize::try_from(fr.orig_len).ok()?.checked_sub(start)?;
    if wire == 0 {
        return None;
    }
    if let Some(kind) = bytes.first() {
        if !matches!((v6, kind), (true, 128 | 129) | (false, 0 | 8)) {
            return None;
        }
    }
    if v6 && bytes.is_empty() {
        out.extend(b",\n        \"icmpv6_raw\": ");
        raw_value(out, bytes, start, legacy, "        ");
    } else if v6 || bytes.len() >= 6 {
        out.push(b',');
        span(
            out,
            if v6 { "icmpv6" } else { "icmp" },
            bytes,
            start,
            legacy,
        );
    }
    let boundaries: &[usize] = if v6 { &[1, 2, 4, 6, 8] } else { &[1, 2, 6, 8] };
    if let Some(required) = boundaries.iter().find(|&&n| n > bytes.len()) {
        out.push(b',');
        if *required > wire {
            span(out, "_ws.malformed", &[], ip_start, legacy);
        } else {
            short_marker(out, legacy);
        }
    }
    Some(())
}

// A complete label contributes a span even if the next header is cut.
fn mpls(
    out: &mut Vec<u8>,
    bytes: &[u8],
    start: usize,
    missing: usize,
    legacy: bool,
    unique: bool,
) -> Option<()> {
    let mut size = 0;
    let mut bottom = false;
    for entry in bytes.chunks_exact(4) {
        if size >= 64 * 4 || u16::from_be_bytes(entry.get(..2)?.try_into().ok()?) == 0 {
            return None; // over the field limit or special-purpose label
        }
        size += 4;
        if entry.get(2)? & 1 != 0 {
            bottom = true;
            break;
        }
    }
    stack(out, bytes.get(..size)?, start, legacy, unique, "mpls");
    let rest = bytes.get(size..)?;
    out.push(b',');
    if bottom && !rest.is_empty() {
        if rest.first()? >> 4 != 15 {
            return None;
        }
        span(out, "data", rest, start + size, legacy);
    } else if rest.len().checked_add(missing)? < (if bottom { 1 } else { 4 }) {
        span(out, "_ws.malformed", &[], start, legacy);
    } else {
        short_marker(out, legacy);
    }
    Some(())
}

fn short_marker(out: &mut Vec<u8>, legacy: bool) {
    out.extend(b"\n        \"_ws.short_raw\": ");
    raw_value(out, &[], 0, legacy, "        ");
}

// Advertisements with no authentication. VRRPv2 carries eight unused
// bytes after its addresses. Missing only those bytes gives no short marker.
fn vrrp(
    out: &mut Vec<u8>,
    bytes: &[u8],
    offset: usize,
    missing: usize,
    legacy: bool,
    kind: u16,
) -> Option<()> {
    let wire = bytes.len().checked_add(missing)?;
    let width = if kind == 0x86dd { 16 } else { 4 };
    let tail = match bytes.first() {
        None | Some(0x31) => 0,
        Some(0x21) if kind == 0x0800 && bytes.get(4).is_none_or(|&auth| auth == 0) => 8,
        _ => return None,
    };
    let addresses = wire.checked_sub(8 + tail)?;
    if addresses == 0
        || addresses % width != 0
        || addresses / width > 255
        || bytes
            .get(3)
            .is_some_and(|&count| usize::from(count) != addresses / width)
    {
        return None;
    }
    if (1..4).contains(&bytes.len()) {
        out.extend(b",\n        \"vrrp_raw\": ");
        raw_value(out, bytes, offset, legacy, "        ");
    }
    transport_span(
        out,
        bytes,
        offset,
        missing.saturating_sub(tail),
        legacy,
        "vrrp",
        4,
    );
    Some(())
}

fn igmp(
    out: &mut Vec<u8>,
    bytes: &[u8],
    offset: usize,
    missing: usize,
    legacy: bool,
) -> Option<()> {
    if bytes.len().checked_add(missing)? != 8 {
        return None;
    }
    // A membership query needs the response time to determine its version.
    let minimum = match bytes.first() {
        Some(0x11) => 2,
        None | Some(0x12 | 0x16 | 0x17) => 1,
        _ => return None,
    };
    transport_span(out, bytes, offset, missing, legacy, "igmp", minimum);
    Some(())
}

// RFC 4340 Data with a short or extended sequence number, no options or payload.
fn dccp(out: &mut Vec<u8>, bytes: &[u8], start: usize, missing: usize, legacy: bool) -> Option<()> {
    let (offset, bits) = match bytes.len().checked_add(missing)? {
        12 => (3, 4),
        16 => (4, 5),
        _ => return None,
    };
    if bytes.get(4).is_some_and(|&v| v != offset) || bytes.get(8).is_some_and(|&v| v != bits) {
        return None;
    }
    transport_span(out, bytes, start, missing, legacy, "dccp", 4);
    Some(())
}

// RFC 9260 common header alone or one four-byte SHUTDOWN ACK,
// COOKIE ACK or SHUTDOWN COMPLETE. Other chunks can add layers.
fn sctp(out: &mut Vec<u8>, bytes: &[u8], start: usize, missing: usize, legacy: bool) -> Option<()> {
    match bytes.len().checked_add(missing)? {
        12 => {}
        16 => {
            let suffix = bytes.get(12..).unwrap_or_default();
            if ![8, 11, 14]
                .iter()
                .any(|kind| [*kind, 0, 0, 4].starts_with(suffix))
            {
                return None;
            }
        }
        _ => return None,
    }
    transport_span(out, bytes, start, missing, legacy, "sctp", 12);
    Some(())
}

fn transport_span(
    out: &mut Vec<u8>,
    bytes: &[u8],
    start: usize,
    missing: usize,
    legacy: bool,
    name: &str,
    minimum: usize,
) {
    out.push(b',');
    if bytes.len() >= minimum {
        span(out, name, bytes, start, legacy);
        if missing != 0 {
            out.push(b',');
        }
    }
    if missing != 0 {
        short_marker(out, legacy);
    }
}

fn udp_cut(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    fields: &Fields,
    start: usize,
    family: &str,
) -> Option<()> {
    let legacy = family != "4.6";
    let wire = usize::try_from(fr.orig_len).ok()?.checked_sub(start)?;
    let bytes = fr.data.get(start..)?;
    if wire < 8 || (bytes.len() >= 6 && fields.get("udp.length")?.parse::<usize>().ok()? != wire) {
        return None;
    }
    // The node starts after both ports, even if the checksum is missing.
    if bytes.len() >= 4 {
        out.push(b',');
        span(out, "udp", bytes.get(..bytes.len().min(8))?, start, legacy);
    }
    if let Some(payload) = bytes.get(8..) {
        // Newer releases can insert DTLS spans for these prefixes (#468).
        if matches!(family, "4.4" | "4.6") && matches!(payload.first(), Some(0x20..=0x3f)) {
            return None;
        }
        if fields.chain().ends_with(&["udp", "data"]) {
            // For a possible DNS message TShark inspects the counts before
            // falling back to data. A short capture can stop at this probe.
            let probing = wire > 20 && payload.len() < 10 && payload.get(2)? & 0x78 == 0;
            if !probing {
                out.push(b',');
                span(out, "data", payload, start + 8, legacy);
                return Some(());
            }
        } else if !fields.chain().ends_with(&["udp", "_ws.short"]) {
            return None;
        }
    }
    out.push(b',');
    short_marker(out, legacy);
    Some(())
}

// Mandatory LLDP TLVs with an end marker and optional zero padding.
// Return the raw span length and whether the next TLV read was cut.
fn lldp_layout(bytes: &[u8], missing: usize, start: usize, older: bool) -> Option<(usize, bool)> {
    let wire = bytes.len().checked_add(missing)?;
    if wire < 14 {
        return None;
    }
    let mut pos = 0;
    for kind in 1..=3 {
        let Some(pair) = bytes.get(pos..pos + 2) else {
            return (missing > 0).then_some((bytes.len(), true));
        };
        let header = u16::from_be_bytes(pair.try_into().ok()?);
        let len = usize::from(header & 511);
        if header >> 9 != kind || len < 2 || (kind == 3 && len != 2) {
            return None;
        }
        pos += 2 + len;
        if pos + 2 > wire {
            return None;
        }
        if pos > bytes.len() {
            return Some((bytes.len(), true));
        }
    }
    // Only an unpadded frame, the minimum Ethernet frame without FCS, or a
    // single-tag frame with four extra trailer bytes (64 wire bytes, #530).
    let total = wire.checked_add(start)?;
    if wire != pos + 2
        && !(total == 60 && matches!(start, 14 | 18))
        && !(total == 64 && start == 18)
    {
        return None;
    }
    let tail = bytes.get(pos..)?;
    if tail.iter().any(|&v| v != 0) {
        return None;
    }
    // Exactly at the TTL boundary there is no attempt to read the end marker.
    let shutdown = bytes.get(pos - 2..pos)? == [0, 0];
    let short = tail.len() == 1
        || (missing > 0
            && if older {
                shutdown && tail.len() >= 2 && bytes.len() + start < 60
            } else {
                wire == 46 && tail.len() > 2
            });
    let size = if older {
        bytes.len()
    } else {
        bytes.len().min(pos + 2)
    };
    Some((size, short))
}

fn lldp_span(
    out: &mut Vec<u8>,
    fields: &Fields,
    bytes: &[u8],
    start: usize,
    missing: usize,
    family: &str,
) -> Option<()> {
    let legacy = family != "4.6";
    let (size, short) = lldp_layout(bytes, missing, start, matches!(family, "4.0" | "4.2"))?;
    let captured = bytes.get(..size)?;
    out.push(b',');
    if fields.get("lldp.chassis.subtype").is_some() {
        span(out, "lldp", captured, start, legacy);
    } else {
        out.extend(b"\n        \"lldp_raw\": ");
        raw_value(out, captured, start, legacy, "        ");
    }
    if short {
        out.push(b',');
        short_marker(out, legacy);
    }
    Some(())
}

fn arp_span(
    out: &mut Vec<u8>,
    fields: &Fields,
    bytes: &[u8],
    start: usize,
    missing: usize,
    legacy: bool,
) -> Option<()> {
    if bytes.get(4).is_some_and(|n| *n != 6)
        || bytes.get(5).is_some_and(|n| *n != 4)
        || (missing == 0 && fields.get("arp.opcode").is_none())
    {
        return None;
    }
    transport_span(out, bytes, start, missing, legacy, "arp", 2);
    Some(())
}

// A terminal AH is a separate layer on IPv4 and part of the IPv6 span.
fn terminal_ah(bytes: &[u8], missing: usize) -> Option<()> {
    let length = match bytes.len().checked_add(missing)? {
        12 => 1,
        24 => 4,
        _ => return None,
    };
    let expected = [59, length, 0, 0];
    bytes
        .iter()
        .zip(expected)
        .all(|(&a, b)| a == b)
        .then_some(())
}

fn esp_header(out: &mut Vec<u8>, bytes: &[u8], start: usize, missing: usize, legacy: bool) {
    if bytes.len() < 4 {
        out.extend(b",\n        \"esp_raw\": ");
        raw_value(out, bytes, start, legacy, "        ");
    }
    transport_span(out, bytes, start, missing, legacy, "esp", 4);
}

fn frame_span(
    out: &mut Vec<u8>,
    data: &[u8],
    position: crate::json::Position<'_>,
    family: &str,
) -> Option<()> {
    let legacy = family != "4.6";
    if position.info.options?.comment {
        span(out, "pkt_comment", &[], 0, legacy);
        out.push(b',');
    }
    span(out, "frame", data, 0, legacy);
    metadata(out, position, family);
    Some(())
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
    let wire = usize::try_from(fr.orig_len).ok()?;
    let missing = wire.checked_sub(data.len())?;
    let legacy = family != "4.6";
    frame_span(out, data, position, family)?;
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
        0x88cc | 0x8942 if fr.linktype == 1 => {
            return lldp_span(out, f, payload, offset, missing, family);
        }
        0x8847 | 0x8848 if fr.linktype == 1 => {
            return mpls(out, payload, offset, missing, legacy, unique_keys);
        }
        0x0806 if wire.checked_sub(ip_start)? == 28 => {
            return arp_span(out, f, payload, offset, missing, legacy);
        }
        0x0800
            if length("ip.len")? == wire.checked_sub(ip_start)?
                && length("ip.hdr_len")? == 20
                && length("ip.frag_offset")? == 0
                && matches!(f.get("ip.flags"), Some("0x00" | "0x02")) =>
        {
            layer("ip", 20)?;
            (f.get("ip.proto")?, payload.len().checked_sub(20)?)
        }
        0x86dd if length("ipv6.plen")?.checked_add(40)? == wire.checked_sub(ip_start)? => {
            if f.get("ipv6.nxt") == Some("51") {
                let ah = payload.get(40..)?;
                terminal_ah(ah, missing)?;
                let include = missing == 0 || (ah.len() >= 2 && !matches!(family, "4.0" | "4.2"));
                layer("ipv6", if include { payload.len() } else { 40 })?;
                if missing != 0 {
                    out.push(b',');
                    short_marker(out, legacy);
                }
                return Some(());
            }
            layer("ipv6", 40)?;
            (f.get("ipv6.nxt")?, payload.len().checked_sub(40)?)
        }
        _ => return None,
    };
    match protocol {
        "1" if kind == 0x0800 => echo(out, fr, ip_start, offset, false, legacy),
        "58" if kind == 0x86dd => echo(out, fr, ip_start, offset, true, legacy),
        "112" => vrrp(out, data.get(offset..)?, offset, missing, legacy, kind),
        "2" if kind == 0x0800 => igmp(out, data.get(offset..)?, offset, missing, legacy),
        "50" if size.checked_add(missing)? == 8 => {
            esp_header(out, data.get(offset..)?, offset, missing, legacy);
            Some(())
        }
        "51" => {
            let ah = data.get(offset..)?;
            terminal_ah(ah, missing)?;
            transport_span(out, ah, offset, missing, legacy, "ah", 2);
            Some(())
        }
        "33" => dccp(out, data.get(offset..)?, offset, missing, legacy),
        "132" => sctp(out, data.get(offset..)?, offset, missing, legacy),
        "17" if missing != 0 => udp_cut(out, fr, f, offset, family),
        _ if missing != 0 => None,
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
            // A Decode As rule takes precedence over registered DNS ports.
            let name = f
                .chain()
                .iter()
                .copied()
                .find(|name| matches!(*name, "dns" | "mdns" | "llmnr"))?;
            layer(name, size.checked_sub(8)?)
        }
        "6" if size >= 20 && length("tcp.hdr_len")? == size => layer("tcp", size),
        _ => None,
    }
}
