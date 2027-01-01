//! One line of the packet list: the addresses, the protocol and the Info text of a frame.
//!
//! tshark writes its own Info text for every protocol it knows, far more than this crate dissects.
//! So a [`Line`] says whether it is known to be tshark's: [`Line::exact`] is set only where the text
//! was found equal on the test captures, and everything unusual (a protocol only named by its port, an
//! option whose text is not known, odd characters) clears it. A caller must show the difference;
//! `tools/oracle/packet_list.py` fails on any line that claims to be exact and is not.

pub(crate) mod body;
mod claims;
mod dns;
mod http;
mod icmp;
mod misc;
mod ports;
mod tcp;
mod tls;
mod udp;

use crate::capture::Frame;
use crate::dissect::{FieldPlan, Fields, mac};
use crate::names::{Transport, service_name_in};
pub use claims::Claims;
use std::borrow::Cow;

/// What frames before this one add to its line, besides what is in its fields.
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Context {
    /// An IPv4 address that another hardware address used before (ARP).
    pub conflict: Option<std::net::Ipv4Addr>,
    /// The frame of the request that this echo reply answers.
    pub request: Option<u64>,
    /// Data of the packet may be that of a protocol unknown here (see [`Claims`]).
    pub claimed: bool,
    /// Ports have the names of their services in front, as `http(80)`.
    pub services: bool,
    /// Something else than the list reads the packets too, such as a display filter. tshark says
    /// more of a body without data then.
    pub tree: bool,
    /// There were too many packets of its kind to know the other two for certain.
    pub forgotten: bool,
}

/// The fields that the lines are made from.
const FIELDS: &[&str] = &[
    "arp.dst.hw_mac",
    "arp.dst.proto_ipv4",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "dhcp.id",
    "dhcp.option.dhcp",
    "dns.a",
    "dns.a.ch.addr",
    "dns.a.ch.domain",
    "dns.aaaa",
    "dns.cname",
    "dns.count.add_rr",
    "dns.count.answers",
    "dns.count.auth_rr",
    "dns.count.prerequisites",
    "dns.count.queries",
    "dns.count.updates",
    "dns.count.zones",
    "dns.dname",
    "dns.flags",
    "dns.hinfo.cpu",
    "dns.hinfo.os",
    "dns.id",
    "dns.mx.mail_exchange",
    "dns.mx.preference",
    "dns.naptr.flags",
    "dns.naptr.order",
    "dns.naptr.preference",
    "dns.ns",
    "dns.nsec.next_domain_name",
    "dns.ptr.domain_name",
    "dns.qry.name",
    "dns.qry.qu",
    "dns.qry.type",
    "dns.resp.cache_flush",
    "dns.resp.len",
    "dns.resp.name",
    "dns.resp.type",
    "dns.soa.mname",
    "dns.srv.instance",
    "dns.srv.name",
    "dns.srv.port",
    "dns.srv.priority",
    "dns.srv.target",
    "dns.srv.weight",
    "dns.wks.address",
    "eth.type",
    "icmp.code",
    "icmp.ident",
    "icmp.seq",
    "icmp.type",
    "icmpv6.code",
    "icmpv6.echo.identifier",
    "icmpv6.echo.sequence_number",
    "icmpv6.mld.nb_sources",
    "icmpv6.mld.source_address",
    "icmpv6.mldr.mar.nb_sources",
    "icmpv6.mldr.mar.record_type",
    "icmpv6.mldr.mar.source_address",
    "icmpv6.mldr.nb_mcast_records",
    "icmpv6.nd.na.flag",
    "icmpv6.nd.na.target_address",
    "icmpv6.nd.ns.target_address",
    "icmpv6.opt.src_linkaddr",
    "icmpv6.opt.target_linkaddr",
    "icmpv6.type",
    "ip.dst",
    "ip.fragment.count",
    "ip.len",
    "ip.proto",
    "ip.src",
    "ip.ttl",
    "ipv6.dst",
    "ipv6.fragment.count",
    "ipv6.hlim",
    "ipv6.nxt",
    "ipv6.opt.type",
    "ipv6.plen",
    "ipv6.routing.segleft",
    "ipv6.src",
    "ntp.flags.mode",
    "ntp.flags.vn",
    "sll.src.eth",
    "sll.src.ipv4",
    "tcp.ack",
    "tcp.ack_raw",
    "tcp.analysis.ack_lost_segment",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.duplicate_ack_frame",
    "tcp.analysis.duplicate_ack_num",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.flags",
    "tcp.analysis.keep_alive",
    "tcp.analysis.keep_alive_ack",
    "tcp.analysis.lost_segment",
    "tcp.analysis.out_of_order",
    "tcp.analysis.retransmission",
    "tcp.analysis.reused_ports",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.window_full",
    "tcp.analysis.window_update",
    "tcp.analysis.zero_window",
    "tcp.analysis.zero_window_probe",
    "tcp.analysis.zero_window_probe_ack",
    "tcp.dstport",
    "tcp.flags",
    "tcp.len",
    "tcp.seq",
    "tcp.srcport",
    "tcp.stream",
    "tcp.urgent_pointer",
    "tcp.window_size_value",
    "tls.alert_message.desc",
    "tls.alert_message.level",
    "tls.handshake.extensions.supported_version",
    "tls.handshake.extensions_server_name",
    "tls.handshake.fragment.count",
    "tls.handshake.random",
    "tls.handshake.type",
    "tls.heartbeat_message.type",
    "tls.ignored_unknown_record",
    "tls.record.content_type",
    "tls.record.opaque_type",
    "udp.checksum",
    "udp.dstport",
    "udp.length",
    "udp.srcport",
    "udp.stream",
];

/// What the dissectors note for the lines beside the fields.
const NOTES: &[&str] = &[
    "(odd)",
    "(http.again)",
    "(http.head)",
    "(http.last)",
    "(http.later)",
    "(http.line)",
    "(http.media)",
    "(http.odd)",
    "(http.rest)",
    "(http.type)",
    "(tls.chosen)",
    "(tls.odd)",
    "(tls.version)",
];

/// tshark cuts an Info text behind this many bytes.
const MOST_TEXT: usize = 4095;

/// The plan for a run that prints the packet list and nothing else.
#[must_use]
pub fn plan() -> FieldPlan {
    FieldPlan::new(FIELDS.iter().chain(NOTES).copied()).with_lines()
}

/// A line of the packet list without its number, time and length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line<'a> {
    /// The source: the innermost network address, or the link-layer one. May be empty.
    pub source: Cow<'a, str>,
    /// The destination, likewise.
    pub destination: Cow<'a, str>,
    /// Whether the addresses are Ethernet addresses, or one of them (in a packet that is cut).
    pub hardware: bool,
    /// The protocol column.
    pub protocol: Cow<'static, str>,
    /// The protocol is one that is not read here, or the packet is damaged or cut: tshark may write
    /// the name in another way, or name a protocol above or below.
    pub guessed: bool,
    /// The Info column; control characters are escaped.
    pub info: String,
    /// The whole line is known to be what tshark prints.
    pub exact: bool,
}

/// A line in the making.
struct Out<'a> {
    /// The bytes of the frame.
    data: &'a [u8],
    fields: &'a Fields,
    /// The protocols of the frame (see [`Fields::chain`]).
    chain: &'a [&'static str],
    protocol: Cow<'static, str>,
    /// See [`Line::guessed`].
    guessed: bool,
    info: String,
    exact: bool,
    context: Context,
}

impl<'a> Out<'a> {
    /// Names a protocol that is not read here.
    fn guess(&mut self, protocol: String) {
        self.protocol = Cow::Owned(protocol);
        self.guessed = true;
        self.exact = false;
    }

    /// Appends `text`, which may come from the packet.
    fn push(&mut self, text: &str) {
        if text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            self.text(text);
            return;
        }
        // tshark's own escapes are not reproduced; ours keep a terminal safe.
        self.exact = false;
        for c in text.chars() {
            if c.is_control()
                || matches!(c, '\u{ad}' | '\u{61c}' | '\u{feff}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                self.info.extend(c.escape_unicode());
            } else {
                self.info.push(c);
            }
        }
    }

    /// Appends `text`, which is ours.
    fn text(&mut self, text: &str) {
        crate::text::push(&mut self.info, text);
    }

    /// Appends `name` and a number.
    fn item(&mut self, name: &str, value: impl Into<u64>) {
        self.text(name);
        crate::text::push_decimal(&mut self.info, value.into(), 1);
    }

    /// The first value of a field, or nothing and a line that is not exact.
    fn field(&mut self, name: &str) -> &'a str {
        let value = self.fields.get(name);
        self.exact &= value.is_some();
        value.unwrap_or_default()
    }

    /// The value of a field that every `layer` has once, from the innermost one of the frame's own.
    fn own(&mut self, name: &'a str, layer: &str) -> &'a str {
        let count = self
            .chain
            .iter()
            .take_while(|p| !matches!(**p, "icmp" | "icmpv6"))
            .filter(|p| **p == layer)
            .count();
        let value = self.fields.get_all(name).take(count).last();
        self.exact &= value.is_some();
        value.unwrap_or_default()
    }

    /// The two ports, as `80 → 5000`.
    fn ports(&mut self, transport: Transport, named: bool, fields: [&str; 2]) {
        for (field, arrow) in fields.into_iter().zip([" → ", ""]) {
            let port = self.field(field);
            let service = port.parse().ok().filter(|_| named);
            let compat = self.fields.compat();
            let service = service.and_then(|port| service_name_in(compat, transport, port));
            if let Some(service) = service {
                self.info.extend([service, "(", port, ")"]);
            } else {
                self.text(port);
            }
            self.text(arrow);
        }
    }

    fn number(&self, name: &str) -> Option<u32> {
        let text = self.fields.get(name)?;
        text.strip_prefix("0x").map_or_else(
            || text.parse().ok(),
            |hex| u32::from_str_radix(hex, 16).ok(),
        )
    }

    /// The part of the packet that [`ListHint::options`](crate::dissect::ListHint) names, unless it
    /// was put together from several frames.
    fn area(&self) -> Option<&'a [u8]> {
        let (at, len) = self.fields.list_hint().options;
        let at = at.wrapping_sub(self.data.as_ptr() as usize);
        self.data.get(at..at.wrapping_add(len))
    }

    /// Whether the frame has this protocol.
    fn has(&self, name: &str) -> bool {
        self.chain.contains(&name)
    }
}

/// The line of `frame`, whose dissection (with everything the conversation adds) is `fields`.
#[must_use]
pub fn line<'a>(frame: &'a Frame<'_>, fields: &'a Fields, context: Context) -> Line<'a> {
    let chain = fields.chain();
    // (the segments of a message stand behind what ended its dissection)
    let last = chain.iter().rev().find(|n| **n != "tcp.segments");
    let thrown = last.filter(|n| n.starts_with("_ws.")).copied();
    let mut out = Out {
        data: frame.data,
        fields,
        chain,
        protocol: Cow::Borrowed(""),
        guessed: false,
        // (room for nearly every text, so that it does not grow piece by piece)
        info: String::with_capacity(128),
        exact: true,
        context,
    };
    describe(frame, &mut out, context);
    out.exact &= !context.claimed;
    // (one of them has a name of its own then)
    out.guessed |= context.claimed && matches!(&*out.protocol, "TCP" | "UDP");
    // Where the IP packet ends in an Ethernet frame.
    let end = (frame.linktype == 1).then(|| {
        let tags = chain
            .iter()
            .filter(|p| matches!(**p, "vlan" | "ieee8021ad"))
            .count();
        let ip = out.number("ip.len");
        let ip = ip.or_else(|| out.number("ipv6.plen").map(|n| n + 40));
        ip.map(|len| 14 + 4 * tags + len as usize)
    });
    let end = end.flatten();
    // tshark may find fault from 4.4 on with what is behind the packet.
    if !fields.compat().is_40_or_42() && frame.data.len() != 60 {
        out.exact &= end.is_none_or(|end| frame.data.len() <= end);
    }
    if frame.data.len() < frame.orig_len as usize {
        // Compared for data that was cut, not for messages or for what is behind the packet.
        let data = match own_top(chain) {
            "udp" | "tcp" => true,
            "icmp" => matches!(out.number("icmp.type"), Some(0 | 8)),
            "icmpv6" => matches!(out.number("icmpv6.type"), Some(128 | 129)),
            _ => false,
        };
        out.exact &= data && end.is_none_or(|end| frame.data.len() < end);
    }
    // What is written of a packet that ends too early depends on where it ends. It is known for an
    // ICMP error whose length points past its end, which comes behind all the texts.
    out.exact &= thrown.is_none() || thrown == Some("_ws.malformed") && fields.5.past_end;
    let odd = ["(odd)", "(http.odd)", "(tls.odd)"]
        .iter()
        .any(|note| fields.get(note).is_some());
    out.exact &= !odd;
    out.exact &= !fields.io_tap_skipped();
    let broken = odd || thrown.is_some() || matches!(&*out.protocol, "SSL" | "SSDP");
    out.guessed |= broken && !out.exact;
    let short = thrown == Some("_ws.short") || thrown.is_none() && fields.io_tap_skipped();
    if short {
        out.info.push_str("[Packet size limited during capture]");
    } else if thrown == Some("_ws.malformed") {
        out.info.push_str("[Malformed Packet]");
    }
    let (source, destination, hardware) = addresses(frame, &mut out);
    if out.info.len() > MOST_TEXT {
        let end = (0..=MOST_TEXT)
            .rev()
            .find(|at| out.info.is_char_boundary(*at));
        out.info.truncate(end.unwrap_or(0));
    }
    Line {
        source,
        destination,
        hardware,
        protocol: out.protocol,
        guessed: out.guessed,
        info: out.info,
        exact: out.exact,
    }
}

/// The layer that gives the line its text: the last one that is a protocol of its own.
fn own_top<'a>(chain: &[&'a str]) -> &'a str {
    // An error message quotes a packet: the layers behind it are not the frame's own.
    let own = chain
        .iter()
        .position(|p| matches!(*p, "icmp" | "icmpv6"))
        .map_or(chain, |at| chain.get(..=at).unwrap_or(chain));
    own.iter()
        .rev()
        .find(|p| {
            !p.starts_with("_ws.") && !matches!(**p, "data" | "tcp.segments" | "data-text-lines")
        })
        .copied()
        .unwrap_or("")
}

fn describe(frame: &Frame<'_>, out: &mut Out<'_>, context: Context) {
    let top = own_top(out.chain);
    if out.has("tcp") && !matches!(top, "icmp" | "icmpv6") {
        return tcp::describe(
            frame.number,
            frame.data.len() < frame.orig_len as usize,
            top,
            out,
        );
    }
    if out.has("udp") && !matches!(top, "icmp" | "icmpv6") {
        return udp::describe(top, out);
    }
    match top {
        "arp" => misc::arp(frame, out, context),
        "icmp" => icmp::v4(out, context),
        "icmpv6" => icmp::v6(out, context),
        "ip" | "ipv6" => misc::network(top, out),
        _ => misc::other(top, out),
    }
}

/// The address columns: those of the innermost IP header that is the frame's own, else the
/// hardware addresses.
fn addresses<'a>(frame: &Frame<'_>, out: &mut Out<'a>) -> (Cow<'a, str>, Cow<'a, str>, bool) {
    let own = out
        .chain
        .iter()
        .take_while(|p| !matches!(**p, "icmp" | "icmpv6"));
    let (mut v4, mut v6, mut last) = (0usize, 0usize, "");
    for name in own {
        match *name {
            "ip" => v4 += 1,
            "ipv6" => v6 += 1,
            "eth" if v4 + v6 > 0 => out.exact = false, // a tunnel of frames
            _ => continue,
        }
        last = name;
    }
    let (count, names) = match last {
        "ip" => (v4, ("ip.src", "ip.dst")),
        "ipv6" => {
            // Not followed: tshark shows an address of a routing header or of a home address option.
            let ends = |name: &str, value: &str| out.fields.get_all(name).all(|v| v == value);
            let homes = out
                .fields
                .get_all("ipv6.opt.type")
                .any(|kind| kind == "0xc9");
            out.exact &= ends("ipv6.routing.segleft", "0") && !homes;
            (v6, ("ipv6.src", "ipv6.dst"))
        }
        _ => (0, ("", "")),
    };
    let nth = |name: &'static str| {
        count
            .checked_sub(1)
            .and_then(|n| out.fields.get_all(name).nth(n))
    };
    if let (Some(src), Some(dst)) = (nth(names.0), nth(names.1)) {
        return (src.into(), dst.into(), false);
    }
    let data = frame.data;
    let (whole, modern) = (data.len() >= 12, out.fields.compat().is_46());
    out.exact &= last.is_empty() && frame.linktype == 1 && whole;
    // A header that is cut can have the source alone. Without it, the addresses below count.
    let below = match frame.linktype {
        1 => [data.get(6..12), data.get(..6)].map(|at| at.map(|at| Cow::Owned(mac(at)))),
        113 | 276 => {
            // (an address of four bytes is one of IPv4 for tshark)
            let sender = out.fields.get("sll.src.eth");
            let sender = sender.or_else(|| out.fields.get("sll.src.ipv4"));
            [sender.map(Cow::Borrowed), None]
        }
        // (no address at all, and 4.6 does not say so of raw IP)
        0 if data.len() < 2 => [None, None],
        9 if data.is_empty() => [None, None],
        12 | 14 | 101 if modern => [None, None],
        0 | 9 | 12 | 14 | 101 | 108 => [0, 1].map(|_| Some("N/A".into())),
        _ => [None, None],
    };
    let [source, destination] = below;
    let source = innermost(out, ["ip.src", "ipv6.src"]).or(source);
    let destination = innermost(out, ["ip.dst", "ipv6.dst"]).or(destination);
    let hardware = frame.linktype == 1;
    (
        source.unwrap_or_default(),
        destination.unwrap_or_default(),
        hardware,
    )
}

/// The address of the last IP header of the frame's own that has one.
fn innermost<'a>(out: &Out<'a>, names: [&'static str; 2]) -> Option<Cow<'a, str>> {
    let own = out
        .chain
        .iter()
        .take_while(|p| !matches!(**p, "icmp" | "icmpv6"));
    let (mut seen, mut found) = ([0, 0], None);
    for version in own.filter_map(|p| ["ip", "ipv6"].iter().position(|name| name == p)) {
        let value = names
            .get(version)
            .zip(seen.get(version))
            .and_then(|(name, at)| out.fields.get_all(name).nth(*at));
        found = value.or(found);
        if let Some(count) = seen.get_mut(version) {
            *count += 1;
        }
    }
    found.map(Cow::Borrowed)
}

#[cfg(test)]
mod tests {
    /// Every field that this module reads has to be in the plan of the list, else its text would be
    /// missing without a word.
    #[test]
    fn the_plan_has_every_field_that_is_read() {
        let sources = [
            include_str!("info.rs"),
            include_str!("info/body.rs"),
            include_str!("info/claims.rs"),
            include_str!("info/dns.rs"),
            include_str!("info/http.rs"),
            include_str!("info/icmp.rs"),
            include_str!("info/misc.rs"),
            include_str!("info/tcp.rs"),
            include_str!("info/tls.rs"),
            include_str!("info/udp.rs"),
        ];
        let mut read = 0;
        for word in sources
            .iter()
            .flat_map(|text| text.split('"').skip(1).step_by(2))
        {
            let note = word.contains('(') && word.ends_with(')') && !word.contains([' ', '{']);
            // (`tcp.segments` is read as a protocol of the frame only)
            if note || word != "tcp.segments" && crate::table::is_supported_field(word) {
                read += 1;
                let mut plan = super::FIELDS.iter().chain(super::NOTES);
                assert!(plan.any(|name| *name == word), "{word}");
            }
        }
        assert!(read > super::FIELDS.len());
    }
}
