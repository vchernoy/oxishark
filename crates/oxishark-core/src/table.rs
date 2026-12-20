//! TSV output in the format `oracle/compare.py` reads: header row, one row per frame,
//! columns named after tshark fields. Columns missing here count as "unsupported".

use crate::capture::Frame;
use crate::dissect::{Compat, dissect_as};

/// Every field stage 0 can emit. Keep in sync with the "supported" set in `oracle/fields.py`.
pub const COLUMNS: &[&str] = &[
    "frame.number",
    "frame.len",
    "frame.cap_len",
    "frame.time_epoch",
    "eth.dst",
    "eth.src",
    "eth.type",
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "ip.version",
    "ip.hdr_len",
    "ip.len",
    "ip.id",
    "ip.flags",
    "ip.frag_offset",
    "ip.ttl",
    "ip.proto",
    "ip.checksum",
    "ip.src",
    "ip.dst",
    "ipv6.version",
    "ipv6.plen",
    "ipv6.nxt",
    "ipv6.hlim",
    "ipv6.src",
    "ipv6.dst",
    "icmp.type",
    "icmp.code",
    "icmpv6.type",
    "icmpv6.code",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.hdr_len",
    "tcp.flags",
    "tcp.window_size_value",
    "tcp.checksum",
    "tcp.urgent_pointer",
    "tcp.len",
    "tcp.options.mss_val",
    "tcp.options.wscale.shift",
    "tcp.options.timestamp.tsval",
    "udp.srcport",
    "udp.dstport",
    "udp.length",
    "udp.checksum",
    "dns.id",
    "dns.flags",
    "dns.count.queries",
    "dns.count.answers",
    "dns.qry.name",
    "dns.qry.type",
    "dns.a",
    "http.request.method",
    "http.request.uri",
    "http.request.version",
    "http.response.code",
    "http.host",
    "http.content_length",
];

/// True if `name` is a field this analyzer can emit (the oracle's "supported" set).
#[must_use]
pub fn is_supported_field(name: &str) -> bool {
    COLUMNS.contains(&name)
}

/// All values of field `name` in a dissected frame, in dissection order (empty if absent).
///
/// `frame.number` comes from the frame itself, everything else from the dissector. An empty value
/// is a value (`Host:` with nothing after it): it shows as an empty place between aggregators.
#[must_use]
pub fn field_values(fr: &Frame<'_>, fields: &crate::dissect::Fields, name: &str) -> Vec<String> {
    if name == "frame.number" {
        return vec![fr.number.to_string()];
    }
    fields
        .0
        .iter()
        .filter(|(n, _)| *n == name)
        .map(|(_, v)| v.clone())
        .collect()
}

/// The values of `name` inside its `layer`-th protocol instance (counting from 1), as `field#N`
/// selects them. An instance is a run of consecutive fields of the same protocol, so the packet
/// quoted inside an ICMP error is the second `ip` layer.
#[must_use]
pub fn field_layer_values(
    fr: &Frame<'_>,
    fields: &crate::dissect::Fields,
    name: &str,
    layer: usize,
) -> Vec<String> {
    if name == "frame.number" {
        return if layer == 1 {
            vec![fr.number.to_string()]
        } else {
            Vec::new()
        };
    }
    let proto = name.split('.').next().unwrap_or(name);
    let mut count = 0;
    let mut prev: Option<&str> = None;
    let mut out = Vec::new();
    for (n, v) in &fields.0 {
        let p = n.split('.').next().unwrap_or(n);
        if p == proto && prev != Some(proto) {
            count += 1;
        }
        prev = Some(p);
        if count == layer && *n == name {
            out.push(v.clone());
        }
    }
    out
}

/// Writes the TSV header row ([`COLUMNS`]).
///
/// # Errors
///
/// Only the errors of `out`.
pub fn write_tsv_header(out: &mut impl std::io::Write) -> std::io::Result<()> {
    out.write_all(COLUMNS.join("\t").as_bytes())?;
    out.write_all(b"\n")
}

/// Dissects `fr` and writes its TSV row.
///
/// # Errors
///
/// Only the errors of `out`.
pub fn write_tsv_row(
    out: &mut impl std::io::Write,
    fr: &Frame<'_>,
    compat: Compat,
) -> std::io::Result<()> {
    let fields = dissect_as(fr, compat);
    for (i, c) in COLUMNS.iter().enumerate() {
        if i > 0 {
            out.write_all(b"\t")?;
        }
        if *c == "frame.number" {
            write!(out, "{}", fr.number)?;
        } else {
            for (k, v) in fields.get_all(c).enumerate() {
                if k > 0 {
                    out.write_all(b"|")?;
                }
                out.write_all(v.as_bytes())?;
            }
        }
    }
    out.write_all(b"\n")
}

/// Renders frames as TSV: a header row of [`COLUMNS`], then one row per frame.
#[must_use]
pub fn to_tsv(frames: &[Frame<'_>], compat: Compat) -> String {
    let mut out = Vec::new();
    // Writing to a Vec cannot fail.
    let _ = write_tsv_header(&mut out);
    for fr in frames {
        let _ = write_tsv_row(&mut out, fr, compat);
    }
    String::from_utf8_lossy(&out).into_owned()
}
