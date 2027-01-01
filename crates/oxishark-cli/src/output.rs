//! `-T fields` rendering, byte-compatible with tshark 4.2.2 (and 4.6.x with `Compat::V46`).

use crate::args::{FieldSpec, Occurrence, Options, Quote, field_spec};
use oxishark_core::names::Transport;
use oxishark_core::nametable::NameTable;
use oxishark_core::table::{field_layer_iter, field_layer_values, field_values, sources};
use oxishark_core::{Compat, Fields, Frame};

/// Appends the `-T fields` preamble (BOM, header row) to `out`.
pub(crate) fn push_preamble(out: &mut Vec<u8>, o: &Options) {
    if o.bom {
        out.extend_from_slice(&[0xef, 0xbb, 0xbf]);
    }
    if o.header {
        for (i, name) in o.fields.iter().enumerate() {
            if i > 0 {
                out.push(o.separator);
            }
            out.extend_from_slice(name.as_bytes());
        }
        out.push(b'\n');
    }
}

fn flag_values(spec: &FieldSpec<'_>, fr: &Frame<'_>, fields: &Fields) -> Option<Vec<String>> {
    use oxishark_filter::value::Value;
    let (def, numeric) = spec.bits?;
    let values = if let Some(n) = spec.nth {
        // A truncated header may not have flags. Select the parent by
        // protocol layer before extracting the bit.
        let mut selected = fields.empty_selection();
        def.each_dependency(|base| {
            selected
                .0
                .extend(field_layer_iter(fields, base, n).map(|text| (base, text.to_owned())));
        });
        def.values(fr.number, &selected)
    } else {
        def.values(fr.number, fields)
    };
    Some(
        values
            .into_iter()
            .filter_map(|value| match value {
                Value::Uint(v) => Some(v.to_string()),
                Value::Bool(v) if numeric => Some(u8::from(v).to_string()),
                Value::Bool(v) => Some(if v { "True" } else { "False" }.to_owned()),
                _ => None,
            })
            .collect(),
    )
}

/// How one column finds its values.
#[derive(Clone, Copy)]
enum Column {
    /// Always empty.
    Blank,
    /// Values of up to two fields (numbers in [`Rows::names`]), copied as they are.
    Direct(usize, usize),
    /// The same, escaped and quoted as asked.
    Cell(usize, usize),
    /// The same, unless names are resolved for this field.
    Named(usize, usize),
    /// Computed from a flags field: empty when the frame does not have that field.
    Flags(usize),
    /// Anything else, looked up without the index.
    Other,
}

/// No value (in the lists of [`Rows`]).
const NONE: u32 = u32::MAX;

/// Lays out `-T fields` rows. The fields of a frame are sorted into the columns in one pass, so a
/// row costs the columns plus the fields, not one search through all the fields per column.
pub(crate) struct Rows<'s> {
    selectors: &'s [Selector<'s>],
    columns: Vec<Column>,
    /// The fields the columns read.
    names: NameTable,
    /// For each of `names`, the first and last value of the current frame (positions in its
    /// field list).
    ends: Vec<(u32, u32)>,
    /// For each field of the current frame, the next one with the same name.
    next: Vec<u32>,
}

/// The values of one or two fields in dissection order.
struct Values<'a> {
    fields: &'a Fields,
    next: &'a [u32],
    a: u32,
    b: u32,
}

impl<'a> Iterator for Values<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let at = self.a.min(self.b) as usize;
        let after = *self.next.get(at)?;
        if self.a <= self.b {
            self.a = after;
        } else {
            self.b = after;
        }
        self.fields.0.get(at).map(|(_, v)| v.as_str())
    }
}

/// Appends a value. Most are shorter than a call to `memcpy` is worth, or a call of this.
#[allow(clippy::inline_always)]
#[inline(always)]
pub(crate) fn put(out: &mut Vec<u8>, text: &[u8]) {
    if text.len() > 32 {
        out.extend_from_slice(text);
        return;
    }
    out.reserve(text.len());
    let mut words = text.chunks_exact(8);
    for word in words.by_ref() {
        if let Some(word) = word.first_chunk::<8>() {
            out.extend_from_slice(word);
        }
    }
    for &c in words.remainder() {
        out.push(c);
    }
}

/// Appends a number in decimal, with `fill` in front of it up to `width` characters.
pub(crate) fn put_number(out: &mut Vec<u8>, value: u64, width: usize, fill: u8) {
    let digits = value.checked_ilog10().unwrap_or(0);
    for _ in digits as usize + 1..width {
        out.push(fill);
    }
    for place in (0..=digits).rev() {
        // One digit: always below 10.
        out.push(b'0' + (value / 10u64.pow(place) % 10) as u8);
    }
}

impl<'s> Rows<'s> {
    pub(crate) fn new(selectors: &'s [Selector<'s>]) -> Self {
        let kinds = || selectors.iter().map(|e| e.as_ref().map(|(_, spec)| spec));
        let indexed = |spec: &FieldSpec<'_>| {
            spec.nth.is_none() && !matches!(spec.name, "" | "frame.number" | crate::args::COMMENT)
        };
        // The field a flags column cannot do without comes first among its dependencies.
        let flags_base = |spec: &FieldSpec<'_>| {
            let mut base = None;
            if let Some((def, _)) = spec.bits {
                def.each_dependency(|name| {
                    base.get_or_insert(name);
                });
            }
            base
        };
        let names = NameTable::new(kinds().flatten().filter(|s| indexed(s)).flat_map(|spec| {
            let (a, b) = flags_base(spec).map_or_else(|| sources(spec.name), |base| (base, base));
            [a, b]
        }));
        let number = |name: &str| names.number(name).unwrap_or(usize::MAX);
        let columns = kinds()
            .map(|spec| {
                let Some(spec) = spec.filter(|s| !s.name.is_empty()) else {
                    return Column::Blank;
                };
                if !indexed(spec) {
                    return Column::Other;
                }
                if spec.bits.is_some() {
                    return flags_base(spec).map_or(Column::Other, |n| Column::Flags(number(n)));
                }
                let (a, b) = sources(spec.name);
                // One list is enough when both names are the same.
                let (a, b) = (number(a), if a == b { usize::MAX } else { number(b) });
                if spec.direct_tsv {
                    Column::Direct(a, b)
                } else if spec.name.ends_with("host") || spec.name.ends_with("_resolved") {
                    Column::Named(a, b)
                } else {
                    Column::Cell(a, b)
                }
            })
            .collect();
        Self {
            selectors,
            columns,
            ends: vec![(NONE, NONE); names.len()],
            names,
            next: Vec::new(),
        }
    }

    /// Sorts the fields of a frame into the lists.
    fn index(&mut self, fields: &Fields) {
        self.ends.fill((NONE, NONE));
        self.next.clear();
        self.next.resize(fields.0.len(), NONE);
        for (at, (name, _)) in (0u32..).zip(&fields.0) {
            let Some(ends) = self.names.number(name).and_then(|n| self.ends.get_mut(n)) else {
                continue;
            };
            match self.next.get_mut(ends.1 as usize) {
                Some(last) => *last = at,
                None => ends.0 = at,
            }
            ends.1 = at;
        }
    }

    fn values<'a>(&'a self, a: usize, b: usize, fields: &'a Fields) -> Values<'a> {
        let first = |n: usize| self.ends.get(n).map_or(NONE, |e| e.0);
        Values {
            fields,
            next: &self.next,
            a: first(a),
            b: first(b),
        }
    }

    /// Renders borrowed values directly into the reusable row buffer.
    pub(crate) fn push(
        &mut self,
        out: &mut Vec<u8>,
        fr: &Frame<'_>,
        dissected: &Fields,
        o: &Options,
        compat: Compat,
    ) {
        self.index(dissected);
        for (i, (entry, column)) in self.selectors.iter().zip(&self.columns).enumerate() {
            if i > 0 {
                out.push(o.separator);
            }
            match *column {
                Column::Blank => {}
                Column::Direct(a, b) => {
                    let mut values = self.values(a, b, dissected);
                    if let Some(first) = values.next() {
                        put(out, first.as_bytes());
                        for next in values {
                            append(out, &[o.aggregator], o, compat);
                            put(out, next.as_bytes());
                        }
                    }
                }
                Column::Cell(a, b) => {
                    let mut values = self.values(a, b, dissected).peekable();
                    if values.peek().is_some() {
                        cell(out, values, o, compat);
                    }
                }
                Column::Named(a, b) => {
                    let mut values = self.values(a, b, dissected).peekable();
                    let Some((_, spec)) = entry.as_ref().filter(|_| values.peek().is_some()) else {
                        continue;
                    };
                    if o.hosts.applies(spec.name) || mac_resolved(o, spec.name) {
                        let values = selected_values(fr, dissected, spec, o);
                        cell(out, values.iter().map(String::as_str), o, compat);
                    } else {
                        cell(out, values, o, compat);
                    }
                }
                Column::Flags(base) => {
                    if self.values(base, usize::MAX, dissected).next().is_none() {
                        continue;
                    }
                    let values = entry
                        .as_ref()
                        .and_then(|(_, spec)| flag_values(spec, fr, dissected));
                    if let Some(values) = values {
                        cell(out, values.iter().map(String::as_str), o, compat);
                    }
                }
                Column::Other => {
                    if let Some((_, spec)) = entry {
                        push_other(out, fr, dissected, o, compat, spec);
                    }
                }
            }
        }
        out.push(b'\n');
    }
}

/// A column the index does not serve: the frame number, comments and `field#N`.
fn push_other(
    out: &mut Vec<u8>,
    fr: &Frame<'_>,
    dissected: &Fields,
    o: &Options,
    compat: Compat,
    spec: &FieldSpec<'_>,
) {
    if spec.nth.is_some() && crate::args::is_output_protocol(spec.name) {
        return;
    }
    if spec.name == "frame.number" {
        if spec.nth.unwrap_or(1) == 1 {
            // Decimal digits need no escaping unless one is the separator.
            if o.quote == Quote::None && !o.separator.is_ascii_digit() {
                use std::io::Write as _;
                let _ = write!(out, "{}", fr.number);
            } else {
                let number = fr.number.to_string();
                cell(out, std::iter::once(number.as_str()), o, compat);
            }
        }
    } else if spec.name == crate::args::COMMENT {
        if spec.nth.unwrap_or(1) == 1 {
            cell_with(out, dissected.get_all(spec.name), o, compat, comment_text);
        }
    } else if spec.bits.is_some() {
        if let Some(values) = flag_values(spec, fr, dissected) {
            cell(out, values.iter().map(String::as_str), o, compat);
        }
    } else if o.hosts.applies(spec.name) || mac_resolved(o, spec.name) {
        let values = selected_values(fr, dissected, spec, o);
        cell(out, values.iter().map(String::as_str), o, compat);
    } else if let Some(n) = spec.nth {
        cell(out, field_layer_iter(dissected, spec.name, n), o, compat);
    }
}

/// 4.6 escapes the joined cell, including the aggregator itself.
fn append(out: &mut Vec<u8>, body: &[u8], o: &Options, compat: Compat) {
    let legacy = compat.legacy_cli();
    for &c in body {
        // The controls from BEL to CR are written as C escapes. Observed exceptions: 4.0 and 4.2
        // write BEL (7) as it is, and 4.0 also writes VT (11) as it is (#686, #835).
        let raw = match compat {
            Compat::V40 => c == 7 || c == 11,
            Compat::V42 => c == 7,
            _ => false,
        };
        if let Some(letter) = b"abtnvfr"
            .get(usize::from(c.wrapping_sub(7)))
            .filter(|_| (7..=13).contains(&c) && !raw)
        {
            out.extend_from_slice(&[b'\\', *letter]);
            continue;
        }
        if !legacy {
            match c {
                b'\\' => out.push(b'\\'),
                b'"' if o.quote == Quote::Double => out.push(c),
                b'\'' if o.quote == Quote::Single => out.push(c),
                _ if o.quote == Quote::None && c == o.separator => out.push(b'\\'),
                _ => {}
            }
        }
        out.push(c);
    }
}

fn frame_label(
    fr: &Frame<'_>,
    info: oxishark_core::capture::RecordInfo<'_>,
    compat: Compat,
) -> String {
    use std::fmt::Write as _;
    let packet = if matches!(compat, Compat::V46 | Compat::V46Early) {
        "Packet, "
    } else {
        ""
    };
    let wire = fr.orig_len;
    let cap = u32::try_from(fr.data.len()).unwrap_or(u32::MAX);
    let unit = |n| if n == 1 { "byte" } else { "bytes" };
    let mut text = format!(
        "Frame {}: {packet}{wire} {} on wire ({} bits), {cap} {} captured ({} bits)",
        fr.number,
        unit(wire),
        wire.wrapping_mul(8),
        unit(cap),
        cap.wrapping_mul(8)
    );
    if let Some(interface) = info.interface_name {
        let _ = write!(
            text,
            " on interface {interface}, id {}",
            info.interface.interface_id
        );
    }
    text
}

fn arp_label(fields: &Fields) -> String {
    use oxishark_core::dissect::ArpOperation;
    let Some(op) = fields.arp_operation() else {
        return "arp".to_owned();
    };
    let description = match op {
        ArpOperation::Announcement => "ARP Announcement",
        ArpOperation::Probe => "ARP Probe",
        ArpOperation::GratuitousRequest => "request/gratuitous ARP",
        ArpOperation::GratuitousReply => "reply/gratuitous ARP",
        ArpOperation::Opcode(code) => {
            // Reuse the version-independent opcode names printed by -G values.
            let known = oxishark_filter::names::TABLE.lines().find_map(|line| {
                let (n, text) = line.strip_prefix("*|V|arp.opcode|")?.split_once('|')?;
                (n.parse() == Ok(code)).then_some(text)
            });
            let Some(text) = known else {
                return format!("Address Resolution Protocol (opcode 0x{code:04x})");
            };
            text
        }
    };
    format!("Address Resolution Protocol ({description})")
}

fn ntp_label(fields: &Fields) -> Option<String> {
    let version = match fields.get("ntp.flags.vn")? {
        "1" => "NTP Version 1",
        "2" => "NTP Version 2",
        "3" => "NTP Version 3",
        "4" => "NTP Version 4",
        _ => "reserved",
    };
    let mode = match fields.get("ntp.flags.mode")? {
        "1" => "symmetric active",
        "2" => "symmetric passive",
        "3" => "client",
        "4" => "server",
        "5" => "broadcast",
        "6" => "control",
        "7" => "private",
        _ => "reserved",
    };
    Some(format!("Network Time Protocol ({version}, {mode})"))
}

fn dns_labels(name: &'static str, fields: &mut Fields) {
    let protocol = match name {
        "mdns" => "Multicast Domain Name System",
        "llmnr" => "Link-local Multicast Name Resolution",
        _ => "Domain Name System",
    };
    let labels = fields
        .get_all("dns.flags")
        .filter_map(|flags| {
            let flags = u16::from_str_radix(flags.strip_prefix("0x")?, 16).ok()?;
            let kind = if flags & 0x8000 == 0 {
                "query"
            } else {
                "response"
            };
            Some((name, format!("{protocol} ({kind})")))
        })
        .collect::<Vec<_>>();
    fields.0.extend(labels);
}

// Display the existing values, including the short prefix of a quoted header.
fn port_label(
    port: &str,
    transport: Transport,
    services: Option<crate::reports::Services>,
) -> std::borrow::Cow<'_, str> {
    let Some(names) = services else {
        return port.into();
    };
    let name = port
        .parse()
        .ok()
        .and_then(|n| names.get(transport, n))
        .unwrap_or(port);
    format!("{name} ({port})").into()
}

/// A MAC address with its resolved name in front (`Broadcast (ff:ff:ff:ff:ff:ff)`), as the
/// Ethernet label shows it while MAC names are on; unresolved addresses repeat themselves.
fn mac_label(address: &str, names: bool) -> std::borrow::Cow<'_, str> {
    if names {
        let name = oxishark_core::names::resolve_mac_text(address);
        format!("{name} ({address})").into()
    } else {
        address.into()
    }
}

fn tcp_label(fields: &Fields, services: Option<crate::reports::Services>) -> Option<String> {
    use std::fmt::Write as _;
    let src = fields.get("tcp.srcport")?;
    let dst = fields.get("tcp.dstport")?;
    let src = port_label(src, Transport::Tcp, services);
    let dst = port_label(dst, Transport::Tcp, services);
    let mut label = format!("Transmission Control Protocol, Src Port: {src}, Dst Port: {dst}");
    if let Some(seq) = fields.get("tcp.seq") {
        let _ = write!(label, ", Seq: {seq}");
    }
    if let Some(flags) = fields.get("tcp.flags") {
        if let Some(ack) = fields.get("tcp.ack").filter(|_| {
            flags
                .strip_prefix("0x")
                .and_then(|s| u16::from_str_radix(s, 16).ok())
                .is_some_and(|bits| bits & 0x10 != 0)
        }) {
            let _ = write!(label, ", Ack: {ack}");
        }
        if let Some(length) = fields.get("tcp.len") {
            let _ = write!(label, ", Len: {length}");
        }
    }
    Some(label)
}

fn add_port_labels(
    fields: &mut Fields,
    name: &'static str,
    services: Option<crate::reports::Services>,
) {
    let (source, destination) = match name {
        "sctp" => ("sctp.srcport", "sctp.dstport"),
        _ => ("udp.srcport", "udp.dstport"),
    };
    // Include a quoted header even when absent from the hierarchy chain.
    let labels = fields
        .get_all(source)
        .zip(fields.get_all(destination))
        .map(|(src, dst)| {
            let text = if name == "sctp" {
                // SCTP labels always carry the parenthesized number, named or not.
                let services = Some(services.unwrap_or(crate::reports::Services::NONE));
                let src = port_label(src, Transport::Sctp, services);
                let dst = port_label(dst, Transport::Sctp, services);
                format!("Stream Control Transmission Protocol, Src Port: {src}, Dst Port: {dst}")
            } else {
                let src = port_label(src, Transport::Udp, services);
                let dst = port_label(dst, Transport::Udp, services);
                format!("User Datagram Protocol, Src Port: {src}, Dst Port: {dst}")
            };
            (name, text)
        })
        .collect::<Vec<_>>();
    fields.0.extend(labels);
}

/// Protocol selectors are labels in the output tree. A numbered
/// selector such as frame#1 only looks up ordinary fields.
pub(crate) fn add_protocols(
    fr: &Frame<'_>,
    info: &oxishark_core::capture::RecordInfo<'_>,
    fields: &mut Fields,
    compat: Compat,
    protocols: &[&'static str],
    services: Option<crate::reports::Services>,
    mac_names: bool,
) {
    for &name in protocols {
        // Count the first field in each header, including ICMP quotes.
        // ESP and ICMPv6 may be present before their first field.
        let first = match name {
            "igmp" => Some("igmp.type"),
            "ospf" => Some("ospf.version"),
            "lldp" => Some("lldp.chassis.subtype"),
            "vrrp" => Some("vrrp.typever"),
            "icmp" => Some("icmp.type"),
            "icmpv6" => Some("icmpv6.type"),
            "ah" => Some("ah.next_header"),
            "esp" => Some("esp.spi"),
            _ => None,
        };
        if let Some(field) = first {
            let count =
                fields.get_all(field).count() + usize::from(fields.fieldless_protocol(name));
            fields.0.extend((0..count).map(|_| (name, name.to_owned())));
            continue;
        }
        let label = match name {
            "frame" => frame_label(fr, *info, compat),
            "tcp" => {
                let Some(text) = tcp_label(fields, services) else {
                    continue;
                };
                text
            }
            "http" => {
                let count = fields.chain().iter().filter(|&&p| p == "http").count();
                fields.0.extend((0..count).map(|_| (name, name.to_owned())));
                continue;
            }
            "udp" | "sctp" => {
                add_port_labels(fields, name, services);
                continue;
            }
            "eth" => {
                // The outer Ethernet header may carry an IEEE 802.3 length
                // instead of an EtherType. The supported tunnel payloads
                // use Ethernet II. Pair the addresses in dissection order.
                let outer = (fr.linktype == 1)
                    .then(|| fr.data.get(12..14)?.try_into().ok().map(u16::from_be_bytes))
                    .flatten();
                let labels = fields
                    .get_all("eth.src")
                    .zip(fields.get_all("eth.dst"))
                    .enumerate()
                    .map(|(i, (src, dst))| {
                        let src = mac_label(src, mac_names);
                        let dst = mac_label(dst, mac_names);
                        let text = match (i, outer) {
                            (0, Some(1..=1500)) => "IEEE 802.3 Ethernet ".to_owned(),
                            (0, Some(1501..=1535)) => {
                                format!("Ethernet Unknown, Src: {src}, Dst: {dst}")
                            }
                            _ if compat.is_40_or_42() => {
                                format!("Ethernet II, Src: {src}, Dst: {dst}")
                            }
                            _ => name.to_owned(),
                        };
                        (name, text)
                    })
                    .collect::<Vec<_>>();
                fields.0.extend(labels);
                continue;
            }
            "ip" | "ipv6" => continue, // Already collected by the IP dissectors.
            "radiotap" | "wlan" => {
                let label = if name == "wlan" {
                    crate::radio::wlan(fr, fields, compat)
                } else {
                    crate::radio::radiotap(fr, fields, compat)
                };
                let Some(text) = label else { continue };
                text
            }
            _ if !fields.chain().contains(&name) => continue,
            "dns" | "mdns" | "llmnr" => {
                dns_labels(name, fields);
                continue;
            }
            "ntp" => {
                let Some(label) = ntp_label(fields) else {
                    continue;
                };
                label
            }
            "arp" => arp_label(fields),
            "sll" if fr.linktype == 276 => "Linux cooked capture v2".to_owned(),
            "sll" => "Linux cooked capture v1".to_owned(),
            _ => name.to_owned(),
        };
        fields.0.insert(0, (name, label));
    }
}

// Only expand comments requested by -e, after display filtering. Bound
// the number of strings produced even for an option full of newlines.
pub(crate) fn add_comments(
    fields: &mut Fields,
    comments: oxishark_core::capture::PacketComments<'_>,
    split_lines: bool,
) -> bool {
    let before = fields.0.len();
    for bytes in comments.values() {
        let bytes = bytes.split(|b| *b == 0).next().unwrap_or_default();
        let value = String::from_utf8_lossy(bytes);
        if let Some((first, _)) = value.split_once('\n').filter(|_| split_lines) {
            for line in std::iter::once(first).chain(value.split_terminator('\n')) {
                if fields.0.len() - before >= 65536 {
                    return false;
                }
                fields.0.push((crate::args::COMMENT, line.to_owned()));
            }
        }
        if fields.0.len() - before >= 65536 {
            return false;
        }
        fields.0.push((crate::args::COMMENT, value.into_owned()));
    }
    let count = fields.0.len() - before;
    fields.0.rotate_right(count);
    true
}

fn comment_text(out: &mut Vec<u8>, body: &[u8], o: &Options, compat: Compat) {
    for part in body.split_inclusive(|b| (7..=13).contains(b)) {
        if let Some((&last, rest)) = part.split_last() {
            if let Some(escaped) = last
                .checked_sub(7)
                .and_then(|i| b"abtnvfr".get(usize::from(i)))
            {
                append(out, rest, o, compat);
                out.extend_from_slice(&[b'\\', *escaped]);
            } else {
                append(out, part, o, compat);
            }
        }
    }
}

/// Absent values stay blank. A present empty string still receives quotes.
fn cell<'a>(out: &mut Vec<u8>, values: impl Iterator<Item = &'a str>, o: &Options, compat: Compat) {
    cell_with(out, values, o, compat, append);
}

fn cell_with<'a>(
    out: &mut Vec<u8>,
    mut values: impl Iterator<Item = &'a str>,
    o: &Options,
    compat: Compat,
    render: fn(&mut Vec<u8>, &[u8], &Options, Compat),
) {
    let first = match o.occurrence {
        Occurrence::Last => values.by_ref().last(),
        _ => values.next(),
    };
    let Some(value) = first else { return };
    let quote = match o.quote {
        Quote::None => None,
        Quote::Double => Some(b'"'),
        Quote::Single => Some(b'\''),
    };
    if let Some(q) = quote {
        out.push(q);
    }
    render(out, value.as_bytes(), o, compat);
    if o.occurrence == Occurrence::All {
        for next in values {
            append(out, &[o.aggregator], o, compat);
            render(out, next.as_bytes(), o, compat);
        }
    }
    if let Some(q) = quote {
        out.push(q);
    }
}

/// Keep the original spelling for JSON keys. Only the last occurrence of
/// each identical raw selector emits a value, even for layer selectors.
pub(crate) type Selector<'a> = Option<(&'a str, FieldSpec<'a>)>;

// Numeric values and addresses never contain tabs or backslashes.
// Exclude generated columns, derived values and names that may be resolved.
// The aggregator is user input and still needs the regular escaping rules.
fn direct_tsv(spec: &FieldSpec<'_>, o: &Options) -> bool {
    use oxishark_filter::value::FieldType;
    o.quote == Quote::None
        && o.separator == b'\t'
        && o.occurrence == Occurrence::All
        && !spec.endpoint
        && spec.nth.is_none()
        && spec.bits.is_none()
        && spec.name != "frame.number"
        && !crate::args::is_output_protocol(spec.name)
        && oxishark_filter::registry::lookup(spec.name).is_some_and(|def| {
            matches!(
                def.ty,
                FieldType::Uint(_)
                    | FieldType::Int8
                    | FieldType::Time
                    | FieldType::Ipv4
                    | FieldType::Ipv6
                    | FieldType::Mac
            )
        })
}

/// A field whose values are written as stored: no layer, bit, name or frame number special case.
fn direct_json(spec: &FieldSpec<'_>, o: &Options) -> bool {
    !spec.name.is_empty()
        && spec.nth.is_none()
        && spec.bits.is_none()
        && spec.name != "frame.number"
        && !crate::args::is_output_protocol(spec.name)
        && !crate::hosts::Hosts::is_name_field(spec.name)
        && !mac_resolved(o, spec.name)
}

pub(crate) fn resolve(o: &Options, compat: Compat) -> (Vec<Selector<'_>>, bool) {
    let mut seen = std::collections::HashSet::new();
    let mut plan: Vec<_> = o
        .fields
        .iter()
        .rev()
        .map(|raw| {
            let name = raw.as_str();
            if !seen.insert(name) {
                return None;
            }
            let mut spec = field_spec(name, compat)?;
            spec.direct_tsv = direct_tsv(&spec, o);
            spec.direct_json = direct_json(&spec, o);
            Some((name, spec))
        })
        .collect();
    plan.reverse();
    let metadata = plan.iter().flatten().any(|(_, spec)| {
        matches!(
            spec.name,
            crate::args::IF_NAME | crate::args::IF_DESCRIPTION
        ) || oxishark_core::capture::PacketInterface::COLUMNS.contains(&spec.name)
    });
    (plan, metadata)
}

/// The `eth.*_resolved` fields show MAC names while `-N m` is on (the default).
fn mac_resolved(o: &Options, name: &str) -> bool {
    o.mac_names
        && matches!(
            name,
            "eth.src_resolved" | "eth.dst_resolved" | "eth.addr_resolved"
        )
}

fn selected_values(
    fr: &Frame<'_>,
    dissected: &Fields,
    spec: &FieldSpec<'_>,
    o: &Options,
) -> Vec<String> {
    let hosts = &o.hosts;
    let mut values = match spec.nth {
        _ if spec.name.is_empty() => Vec::new(),
        Some(_) if crate::args::is_output_protocol(spec.name) => Vec::new(),
        Some(n) => field_layer_values(fr, dissected, spec.name, n),
        None => field_values(fr, dissected, spec.name),
    };
    if hosts.applies(spec.name) {
        for value in &mut values {
            if let Some(name) = hosts.lookup(value) {
                name.clone_into(value);
            }
        }
    } else if mac_resolved(o, spec.name) {
        for value in &mut values {
            if let Some(name) =
                oxishark_core::names::parse_mac(value).and_then(oxishark_core::names::mac_name)
            {
                *value = name;
            }
        }
    }
    values
}

pub(crate) fn occurrences(values: &[String], occurrence: Occurrence) -> &[String] {
    match occurrence {
        Occurrence::First => values.first_chunk::<1>().map_or(&[][..], |v| v.as_slice()),
        Occurrence::Last => values.last_chunk::<1>().map_or(&[][..], |v| v.as_slice()),
        Occurrence::All => values,
    }
}

/// What `selected` gives for one selector.
pub(crate) fn selected_one<'a>(
    fr: &'a Frame<'_>,
    dissected: &'a Fields,
    entry: &'a Selector<'a>,
    o: &'a Options,
) -> Option<(&'a str, Vec<String>)> {
    let (name, spec) = entry.as_ref()?;
    if let Some(values) = flag_values(spec, fr, dissected) {
        return Some((*name, values));
    }
    let values = selected_values(fr, dissected, spec, o);
    Some((*name, values))
}

/// Preserve blank columns for duplicate selectors in TSV, omit them in JSON.
pub(crate) fn selected<'a>(
    fr: &'a Frame<'_>,
    dissected: &'a Fields,
    selectors: &'a [Selector<'a>],
    o: &'a Options,
) -> impl Iterator<Item = Option<(&'a str, Vec<String>)>> + 'a {
    selectors.iter().map(move |entry| {
        let (name, spec) = entry.as_ref()?;
        if let Some(values) = flag_values(spec, fr, dissected) {
            return Some((*name, values));
        }
        let values = selected_values(fr, dissected, spec, o);
        Some((*name, values))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_those_of_format() {
        let powers = (0..20).flat_map(|n| [10u64.pow(n) - 1, 10u64.pow(n), 10u64.pow(n) + 1]);
        for value in powers.chain([u64::MAX]) {
            for width in [0, 1, 5, 9, 25] {
                let mut out = vec![];
                put_number(&mut out, value, width, b' ');
                put_number(&mut out, value, width, b'0');
                let want = format!("{value:>width$}{value:0>width$}");
                assert_eq!(String::from_utf8(out).unwrap(), want);
            }
        }
    }

    #[test]
    fn direct_columns_keep_repeats_and_escape_the_aggregator() {
        let options = Options {
            fields: ["frame.number", "ip.src", "ip.ttl", "ip.dst", "dns.qry.name"]
                .map(String::from)
                .to_vec(),
            separator: b'\t',
            aggregator: b'\\',
            occurrence: Occurrence::All,
            quote: Quote::None,
            ..Options::default()
        };
        let mut fields = Fields::default();
        fields.0.extend([
            ("ip.src", "192.0.2.1".to_owned()),
            ("ip.ttl", "64".to_owned()),
            ("ip.src", "192.0.2.2".to_owned()),
            ("dns.qry.name", "a\\b".to_owned()),
        ]);
        let frame = Frame {
            number: 1,
            ts_sec: 0,
            ts_nsec: 0,
            orig_len: 0,
            linktype: 1,
            data: &[],
        };
        for compat in [Compat::V42, Compat::V44, Compat::V46] {
            let (mut plan, _) = resolve(&options, compat);
            let mut fast = Vec::new();
            let mut reference = Vec::new();
            Rows::new(&plan).push(&mut fast, &frame, &fields, &options, compat);
            for (_, spec) in plan.iter_mut().flatten() {
                assert_eq!(
                    spec.direct_tsv,
                    matches!(spec.name, "ip.src" | "ip.ttl" | "ip.dst")
                );
                spec.direct_tsv = false;
            }
            Rows::new(&plan).push(&mut reference, &frame, &fields, &options, compat);
            assert_eq!(fast, reference);
        }
    }

    #[test]
    fn escaped_aggregator_and_empty_occurrences() {
        let mut out = Vec::new();
        let mut options = Options {
            separator: b',',
            aggregator: b',',
            ..Options::default()
        };
        cell(&mut out, ["a", "b,c"].into_iter(), &options, Compat::V46);
        assert_eq!(out, br"a\,b\,c");
        out.clear();
        cell(&mut out, ["a", "b,c"].into_iter(), &options, Compat::V42);
        assert_eq!(out, b"a,b,c");
        out.clear();
        options.quote = Quote::Double;
        cell(&mut out, std::iter::empty(), &options, Compat::V46);
        assert_eq!(out, [] as [u8; 0]);
        cell(&mut out, std::iter::once(""), &options, Compat::V46);
        assert_eq!(out, b"\"\"");
        out.clear();
        options.occurrence = Occurrence::Last;
        cell(
            &mut out,
            ["skip", "a\"b"].into_iter(),
            &options,
            Compat::V46,
        );
        assert_eq!(out, b"\"a\"\"b\"");
    }
}
