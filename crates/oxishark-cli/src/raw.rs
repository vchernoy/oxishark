//! Raw frame metadata and protocol spans for -T jsonraw -j frame.
use oxishark_core::{Fields, Frame};
use std::io::Write as _;

fn span(out: &mut Vec<u8>, name: &str, bytes: &[u8], start: usize, legacy: bool) {
    let _ = write!(out, "\n        \"{name}_raw\": [\n          \"");
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    let extra = if legacy { "" } else { ",\n          0" };
    let _ = write!(
        out,
        "\",\n          {start},\n          {},\n          0,\n          1{extra}\n        ],\n        \"{name}\": {{",
        bytes.len()
    );
    if name != "frame" {
        let _ = write!(out, "\n          \"filtered\": \"{name}\"\n        }}");
    }
}

fn metadata(out: &mut Vec<u8>, first: bool, printed: bool, family: &str) {
    let legacy = family != "4.6";
    let extra = if legacy { "" } else { ",\n            0" };
    let mut field = |name: &str, kind: u8| {
        if name != "encap_type" {
            out.push(b',');
        }
        let _ = write!(
            out,
            "\n          \"frame.{name}_raw\": [\n            \"\",\n            0,\n            0,\n            0,\n            {kind}{extra}\n          ]"
        );
    };
    field("encap_type", 13);
    field("time", 24);
    if family == "4.0" {
        field("offset_shift", 25);
        field("time_epoch", 25);
    } else {
        field("time_utc", 24);
        field("time_epoch", 24);
        field("offset_shift", 25);
    }
    if legacy || !first {
        field("time_delta", 25);
    }
    if legacy || printed {
        field("time_delta_displayed", 25);
    }
    field("time_relative", 25);
    field("number", 7);
    field("len", 7);
    field("cap_len", 7);
    field("marked", 2);
    field("ignored", 2);
    field("protocols", 26);
    if !legacy {
        field("encoding", 7);
    }
    out.extend(b"\n        }");
}

pub(crate) fn layers(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    f: &Fields,
    family: &str,
    printed: bool,
) -> Option<()> {
    let data = fr.data;
    if usize::try_from(fr.orig_len).ok()? != data.len() {
        return None;
    }
    let legacy = family != "4.6";
    span(out, "frame", data, 0, legacy);
    metadata(out, fr.number == 1, printed, family);
    let mut offset: usize = 0;
    let mut layer = |name: &str, size: usize| {
        let end = offset.checked_add(size)?;
        out.push(b',');
        span(out, name, data.get(offset..end)?, offset, legacy);
        offset = end;
        Some(())
    };
    layer("eth", 14)?;
    // Each tag spans the TCI and following EtherType. Accept an outer
    // service tag and/or one customer tag without duplicating layer keys.
    let mut ethernet = data.get(12..)?;
    if ethernet.starts_with(&[0x88, 0xa8]) {
        layer("ieee8021ad", 4)?;
        ethernet = ethernet.get(4..)?;
    }
    if matches!(ethernet.get(..2), Some([0x81 | 0x91, 0])) {
        layer("vlan", 4)?;
        ethernet = ethernet.get(4..)?;
    }
    let kind = ethernet.get(..2)?;
    let payload = ethernet.get(2..)?;
    let length = |name| f.get(name)?.parse::<usize>().ok();
    let (protocol, size) = match kind {
        [8, 6]
            if payload.len() == 28
                && payload.get(4..6)? == [6, 4]
                && f.get("arp.opcode").is_some() =>
        {
            return layer("arp", 28);
        }
        [8, 0]
            if length("ip.len")? == payload.len()
                && length("ip.hdr_len")? == 20
                && length("ip.frag_offset")? == 0
                && matches!(f.get("ip.flags"), Some("0x00" | "0x02")) =>
        {
            layer("ip", 20)?;
            (f.get("ip.proto")?, payload.len().checked_sub(20)?)
        }
        [0x86, 0xdd] if length("ipv6.plen")? + 40 == payload.len() => {
            layer("ipv6", 40)?;
            (f.get("ipv6.nxt")?, payload.len().checked_sub(40)?)
        }
        _ => return None,
    };
    match protocol {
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
