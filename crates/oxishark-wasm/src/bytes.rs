//! A bounded preview of one frame. Only map fixed, directly encoded fields.
use oxishark_core::Frame;
use std::fmt::Write as _;

const LIMIT: usize = 4096;

pub(crate) fn preview(frame: &Frame<'_>) -> String {
    let data = frame.data.get(..LIMIT).unwrap_or(frame.data);
    let mut out = format!(r#"{{"length":{},"hex":""#, frame.data.len());
    for byte in data {
        let _ = write!(out, "{byte:02x}");
    }
    out.push_str(r#"","ranges":["#);
    let mut sep = "";
    let mut add = |name: &str, at: usize, len: usize| {
        if data.get(at..at + len).is_some() {
            let _ = write!(out, r#"{sep}["{name}",{at},{len}]"#);
            sep = ",";
        }
    };
    if frame.linktype == 1 {
        add("eth.dst", 0, 6);
        add("eth.src", 6, 6);
        add("eth.type", 12, 2);
        let mut base = 14;
        let mut kind = data.get(12..14);
        while matches!(kind, Some([0x81, 0] | [0x88, 0xa8])) {
            kind = data.get(base + 2..base + 4);
            base += 4;
        }
        if let Some(packet) = data.get(base..) {
            network(kind, packet, |name, off, len| add(name, base + off, len));
        }
    }
    if matches!(frame.linktype, 12 | 14 | 101 | 228 | 229) {
        let kind: &[u8] = if data.first().is_some_and(|v| v >> 4 == 6) {
            &[0x86, 0xdd]
        } else {
            &[8, 0]
        };
        network(Some(kind), data, add);
    }
    out.push_str("]}");
    out
}

fn network(kind: Option<&[u8]>, packet: &[u8], mut add: impl FnMut(&str, usize, usize)) {
    let Some(first) = packet.first() else { return };
    let (proto, start) = match (kind, first >> 4) {
        (Some([8, 0]), 4) => {
            for (name, off, len) in [
                ("ip.version", 0, 1),
                ("ip.hdr_len", 0, 1),
                ("ip.len", 2, 2),
                ("ip.id", 4, 2),
                ("ip.flags", 6, 2),
                ("ip.frag_offset", 6, 2),
                ("ip.ttl", 8, 1),
                ("ip.proto", 9, 1),
                ("ip.checksum", 10, 2),
                ("ip.src", 12, 4),
                ("ip.dst", 16, 4),
            ] {
                add(name, off, len);
            }
            let size = usize::from(first & 15) * 4;
            if size < 20
                || !matches!(packet.get(6..8),Some([flags,0]) if flags.trailing_zeros() >= 5)
            {
                return;
            }
            (packet.get(9), size)
        }
        (Some([0x86, 0xdd]), 6) => {
            for (name, off, len) in [
                ("ipv6.version", 0, 1),
                ("ipv6.plen", 4, 2),
                ("ipv6.nxt", 6, 1),
                ("ipv6.hlim", 7, 1),
                ("ipv6.src", 8, 16),
                ("ipv6.dst", 24, 16),
            ] {
                add(name, off, len);
            }
            (packet.get(6), 40)
        }
        _ => return,
    };
    let fields: &[(&str, usize, usize)] = match proto {
        Some(17) => &[
            ("udp.srcport", 0, 2),
            ("udp.dstport", 2, 2),
            ("udp.length", 4, 2),
            ("udp.checksum", 6, 2),
        ],
        Some(6) => &[
            ("tcp.srcport", 0, 2),
            ("tcp.dstport", 2, 2),
            ("tcp.seq_raw", 4, 4),
            ("tcp.ack_raw", 8, 4),
            ("tcp.hdr_len", 12, 1),
            ("tcp.flags", 12, 2),
            ("tcp.window_size_value", 14, 2),
            ("tcp.checksum", 16, 2),
            ("tcp.urgent_pointer", 18, 2),
        ],
        Some(1) => &[("icmp.type", 0, 1), ("icmp.code", 1, 1)],
        _ => &[],
    };
    for &(name, off, len) in fields {
        add(name, start + off, len);
    }
}
