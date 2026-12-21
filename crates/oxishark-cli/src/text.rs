//! Numeric text and tab-separated packet summaries for plain Ethernet UDP.
use oxishark_core::{Fields, Frame};
use std::io::Write as _;

fn query(fields: &Fields, data: &[u8]) -> Option<String> {
    // One uncompressed Internet question, no resource records or extensions.
    if !matches!(fields.get("dns.flags")?, "0x0100" | "0x0000")
        || data.get(4..12)? != [0, 1, 0, 0, 0, 0, 0, 0]
        || !data.ends_with(&[0, 1])
    {
        return None;
    }
    let name = fields.get("dns.qry.name")?;
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || data.len() != name.len() + 18
    {
        return None;
    }
    let kind = match fields.get("dns.qry.type")? {
        "1" => "A",
        "28" => "AAAA",
        _ => return None,
    };
    Some(format!(
        "Standard query {} {kind} {name}",
        fields.get("dns.id")?
    ))
}

pub(crate) fn packet(
    out: &mut Vec<u8>,
    frame: &Frame<'_>,
    fields: &Fields,
    time: &str,
    tabs: bool,
) -> Option<()> {
    if frame.linktype != 1 || frame.data.len() != usize::try_from(frame.orig_len).ok()? {
        return None;
    }
    let (src, dst, start) = match frame.data.get(12..14)? {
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
    let sep = if tabs { '\t' } else { ' ' };
    let _ = writeln!(
        out,
        "{:>5}{sep}{time:>10}{sep}{src:>12}{sep}→{sep}{dst:<12}{sep}{protocol}{sep}{}{sep}{info}",
        frame.number, frame.orig_len
    );
    Some(())
}
