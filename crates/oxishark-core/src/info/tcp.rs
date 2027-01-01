//! TCP segments, and the protocols over TCP.

use super::{Out, dns, http, tls};
use crate::dissect::{Compat, be32};
use crate::names::{Transport, service_name_in};
use std::borrow::Cow;
use std::fmt::Write as _;

/// The analysis in front of the text, in tshark's order.
const NOTES: [(&str, &str); 15] = [
    ("tcp.analysis.zero_window_probe", "TCP ZeroWindowProbe"),
    (
        "tcp.analysis.zero_window_probe_ack",
        "TCP ZeroWindowProbeAck",
    ),
    ("tcp.analysis.zero_window", "TCP ZeroWindow"),
    ("tcp.analysis.ack_lost_segment", "TCP ACKed unseen segment"),
    (
        "tcp.analysis.lost_segment",
        "TCP Previous segment not captured",
    ),
    (
        "tcp.analysis.spurious_retransmission",
        "TCP Spurious Retransmission",
    ),
    (
        "tcp.analysis.fast_retransmission",
        "TCP Fast Retransmission",
    ),
    ("tcp.analysis.retransmission", "TCP Retransmission"),
    ("tcp.analysis.out_of_order", "TCP Out-Of-Order"),
    ("tcp.analysis.reused_ports", "TCP Port numbers reused"),
    ("tcp.analysis.window_update", "TCP Window Update"),
    ("tcp.analysis.window_full", "TCP Window Full"),
    ("tcp.analysis.keep_alive", "TCP Keep-Alive"),
    ("tcp.analysis.keep_alive_ack", "TCP Keep-Alive ACK"),
    ("tcp.analysis.duplicate_ack", "TCP Dup ACK"),
];

/// The texts seen next to each other in tshark's output (bits of [`NOTES`]).
const TOGETHER: [u16; 8] = [
    1 << 1 | 1 << 2,
    1 << 2 | 1 << 3,
    1 << 2 | 1 << 12,
    1 << 3 | 1 << 4,
    1 << 4 | 1 << 9,
    1 << 3 | 1 << 4 | 1 << 9,
    1 << 7 | 1 << 9,
    1 << 8 | 1 << 9,
];

/// The notes on what the conversation shows about the segment.
fn analysis(out: &mut Out<'_>) {
    if out.fields.get("tcp.analysis.flags").is_none()
        && out.fields.get("tcp.analysis.duplicate_ack").is_none()
    {
        return;
    }
    let mut kinds = 0u16;
    for (i, (field, text)) in NOTES.into_iter().enumerate() {
        if out.fields.get(field).is_none() {
            continue;
        }
        if text == "TCP Retransmission" && kinds & (1 << 5 | 1 << 6) != 0 {
            continue; // the field comes with the two special kinds as well
        }
        kinds |= 1 << i;
        if text == "TCP Dup ACK" {
            let (frame, n) = (
                out.field("tcp.analysis.duplicate_ack_frame"),
                out.field("tcp.analysis.duplicate_ack_num"),
            );
            let _ = write!(out.info, "[{text} {frame}#{n}] ");
        } else {
            let _ = write!(out.info, "[{text}] ");
        }
    }
    out.exact &= kinds.count_ones() < 2 || TOGETHER.contains(&kinds);
}

const FLAGS: [&str; 9] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"];

/// `80 → 5000 [ACK] Seq=1 Ack=1 Win=64 Len=0` and the options.
fn header(out: &mut Out<'_>) {
    // Up to 4.2 these ports have no names, also with `-N t`.
    let services = out.context.services && !out.fields.compat().is_40_or_42();
    let ports = ["tcp.srcport", "tcp.dstport"];
    out.ports(Transport::Tcp, services, ports);
    // (but 4.2 names one that an earlier packet showed in its tree, and 4.4 does not name one that
    // came with UDP before)
    let compat = out.fields.compat();
    let learns = compat == Compat::V42 && out.context.tree || compat == Compat::V44;
    if out.context.services && learns {
        out.exact &= !ports.iter().any(|port| {
            let port = out.number(port).and_then(|port| port.try_into().ok());
            port.is_some_and(|port| service_name_in(compat, Transport::Tcp, port).is_some())
        });
    }
    let Some(flags) = out.number("tcp.flags") else {
        out.exact = false;
        return;
    };
    // (the last three of them may be a counter instead)
    let counts = out.fields.list_hint().counts_ce;
    let counter = format!("ACE={}", flags >> 6 & 7);
    let names: Vec<_> = FLAGS
        .iter()
        .take(if counts { 6 } else { 9 })
        .enumerate()
        .filter(|(i, _)| flags >> i & 1 != 0)
        .map(|(_, name)| *name)
        .chain(counts.then_some(counter.as_str()))
        .collect();
    let names = if names.is_empty() {
        "<None>".to_owned()
    } else {
        names.join(", ")
    };
    // (reserved bits, and a counter with no name in front)
    out.exact &= flags >> 9 == 0 && !(counts && flags.trailing_zeros() >= 6);
    let seq = out.field("tcp.seq");
    let _ = write!(out.info, " [{names}] Seq={seq}");
    if flags & 0x10 != 0 {
        let ack = out.field("tcp.ack");
        let _ = write!(out.info, " Ack={ack}");
    }
    let raw = out.number("tcp.window_size_value").unwrap_or(0);
    let shift = out.fields.list_hint().scale;
    let _ = write!(out.info, " Win={}", u64::from(raw) << shift.min(14));
    if flags & 0x20 != 0 {
        let urgent = out.field("tcp.urgent_pointer");
        let _ = write!(out.info, " Urg={urgent}");
    }
    let len = out.field("tcp.len");
    let _ = write!(out.info, " Len={len}");
    match out.area() {
        Some(area) => options(area, out),
        None => out.exact = false, // a reassembled datagram
    }
}

/// The options that tshark names in the list.
fn options(mut rest: &[u8], out: &mut Out<'_>) {
    while let Some((&kind, tail)) = rest.split_first() {
        match kind {
            0 => return,
            1 => {
                rest = tail;
                continue;
            }
            _ => {}
        }
        let len = usize::from(tail.first().copied().unwrap_or(0));
        let Some(opt) = rest.get(..len).filter(|o| o.len() >= 2) else {
            out.exact = false;
            return;
        };
        let word = |at| be32(opt, at).unwrap_or(0);
        let info = &mut out.info;
        let _ = match (kind, len) {
            (2, 4) => write!(info, " MSS={}", word(0) & 0xffff),
            (3, 3) => write!(
                info,
                " WS={}",
                1u32 << opt.get(2).copied().unwrap_or(0).min(14)
            ),
            (4, 2) => write!(info, " SACK_PERM"),
            (8, 10) => write!(info, " TSval={} TSecr={}", word(2), word(6)),
            (5, 10 | 18 | 26 | 34) => {
                // (without an acknowledgment nothing says what the numbers are relative to)
                let acks = out
                    .number("tcp.flags")
                    .is_some_and(|flags| flags & 0x10 != 0);
                out.exact &= acks;
                let ack = out.number_ack();
                let info = &mut out.info;
                for block in opt.get(2..).unwrap_or_default().chunks_exact(8) {
                    let edge = |at| be32(block, at).unwrap_or(0).wrapping_sub(ack);
                    let _ = write!(info, " SLE={} SRE={}", edge(0), edge(4));
                }
                Ok(())
            }
            _ => {
                out.exact = false;
                out.guessed |= kind == 30; // MPTCP
                Ok(())
            }
        };
        out.exact &= kind != 3 || opt.get(2).is_none_or(|s| *s <= 14);
        rest = rest.get(len..).unwrap_or_default();
    }
}

impl Out<'_> {
    /// What to take from an acknowledged sequence number for the relative one.
    fn number_ack(&self) -> u32 {
        let (raw, rel) = (self.number("tcp.ack_raw"), self.number("tcp.ack"));
        raw.unwrap_or(0).wrapping_sub(rel.unwrap_or(0))
    }
}

pub(super) fn describe(frame: u64, cut: bool, top: &str, out: &mut Out<'_>) {
    out.protocol = Cow::Borrowed("TCP");
    analysis(out);
    let waits = out.fields.list_hint().waits;
    match top {
        "http" => {
            if !http::over_tcp(out) {
                header(out);
            }
        }
        "http2" => {
            header(out);
            out.exact = false;
        }
        "tls" => tls::describe(out),
        "dns" | "mdns" => dns::over_tcp(top, out),
        "tcp" => {
            if !http::head(out) {
                header(out);
            }
        }
        other => {
            header(out);
            out.guess(other.to_uppercase());
            return;
        }
    }
    let hint = out.fields.list_hint();
    let later = out.fields.get("(http.later)").is_some();
    if waits && !later && out.protocol == "TCP" && out.fields.compat().is_40_or_42() {
        if !out.info.is_empty() {
            out.info.push(' ');
        }
        out.info.push_str("[TCP segment of a reassembled PDU]");
    }
    let modern = !out.fields.compat().is_40_or_42();
    if modern && out.protocol == "TCP" && out.fields.get("(http.again)").is_some() {
        // The segment ended what the dissector had asked for, and it asked for more.
        let _ = write!(out.info, " [TCP PDU reassembled in {frame}]");
    }
    let again = [
        "tcp.analysis.retransmission",
        "tcp.analysis.out_of_order",
        "tcp.analysis.keep_alive",
        "tcp.analysis.zero_window_probe",
    ]
    .iter()
    .any(|name| out.fields.get(name).is_some());
    let data = out.number("tcp.len").is_some_and(|n| n > 0);
    // Not followed: what tshark says of data that was sent again and is part of a message, of a
    // tunnel, and of the ports of HART-IP, DNP 3.0 and one
    // that has an owner up to 4.2 (31000).
    let ports = [out.number("tcp.srcport"), out.number("tcp.dstport")];
    // Nothing shows data that a protocol took and did not say what it waits for.
    let hidden = data && out.chain.last() == Some(&"tcp") && !waits && !again;
    let claimed = [false, true].into_iter().zip(ports).any(|(dst, port)| {
        port.and_then(|p| u16::try_from(p).ok())
            .is_some_and(|p| crate::http::claimed(p, dst, out.fields.compat()))
    });
    let ssl = out.protocol == "SSL";
    let compat = out.fields.compat();
    // Not followed either: 4.0 in much of TCP; what an unknown protocol of 8 to 12 bytes is taken
    // for up to 4.2; HTTP on the port of TLS; and data that the capture cut.
    let plain = matches!(top, "tcp" | "");
    let few = out.number("tcp.len").is_some_and(|n| (8..=12).contains(&n));
    let web = matches!(top, "http" | "http2") || out.fields.get("(http.head)").is_some();
    let secure = ports
        .iter()
        .flatten()
        .any(|port| u16::try_from(*port).is_ok_and(|port| crate::tls::port_app(port).is_some()));
    let known = compat != Compat::V40
        && !(plain && few && !waits)
        && !(web && ports.contains(&Some(443)) && (waits || hint.joined))
        && !(plain && !web && secure && (waits && !hint.tls || data && again))
        && !(data && cut);
    out.exact &= known && !hint.unsure;
    let flags = out.number("tcp.flags").unwrap_or(0);
    let (fin, acks) = (flags & 1 != 0, flags & 0x10 != 0);
    // (4.6 tells a late one of these from one that was sent again)
    out.exact &= acks && (data || !fin) || !again || compat.is_40_or_42();
    out.exact &= !(fin && hint.messy);
    let taken = hidden || data && claimed && out.protocol == "TCP";
    out.exact &= !ssl;
    let lost = data
        && (taken
            || again && (waits || hint.joined)
            || hint.tunnel
            || hint.messy
            || ports
                .iter()
                .any(|p| matches!(p, Some(5094 | 20000 | 31000))));
    out.exact &= !lost;
    out.guessed |= lost;
}
