//! The field registry: every field a display filter can name, with its type and where its value
//! comes from. This is the analogue of `tshark -G fields` for the fields oxishark dissects.
//!
//! The registry reads the dissected [`Fields`] of a frame and nothing else, so a new dissector
//! field becomes filterable by adding one line here (and its name to `oxishark-core`'s `COLUMNS`).

use crate::Supplied;
use crate::value::{FieldType, Layer, Val, Value, parse_field_text, parse_field_val};
use oxishark_core::Fields;
use oxishark_core::layers::{self, LAYERS, is_note};
use std::sync::LazyLock;

/// Where a field's values come from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Source {
    /// The frame's own number (not a dissected field).
    FrameNumber,
    /// All values the dissector recorded under this name.
    Direct(&'static str),
    /// A field that only says "this was found" (tshark's `FT_NONE`, such as the TCP analysis
    /// flags): one true value per frame that has the field. A filter can only ask whether it is
    /// there (#1108).
    Present(&'static str),
    /// A Boolean field that is true wherever it stands: `== 1` and `== 0` are allowed.
    True(&'static str),
    /// Values of several dissector fields, in order (`ip.addr` = `ip.src` then `ip.dst`).
    Union(&'static [&'static str]),
    /// The bytes of a protocol, which the dissector notes under this name: see [`data_of`].
    Layer(&'static str),
    /// `(value of base & mask) >> shift`, one value per value of `base`. A [`FieldType::Bool`]
    /// field yields whether the masked bits are non-zero; it exists whenever `base` does.
    Bits(&'static str, u64, u32),
    /// A flag bit of `tcp.flags` that does not exist where `tcp.flags.ace` does: in accurate ECN
    /// the flags AE, CWR and ECE are a counter.
    TcpFlagBit(u64),
    /// A bit group of `dns.flags` that tshark does not show for every DNS-like packet:
    /// `show_if` is the set of flag bits one of which must be set for the field to exist (0 for any
    /// packet; 0x8000 leaves it out of queries), `not_llmnr` fields do not
    /// exist for LLMNR (UDP port 5355), which has its own flags.
    DnsBits {
        mask: u64,
        shift: u32,
        show_if: u64,
        not_llmnr: bool,
    },
}

/// A filterable field.
#[derive(Debug, Clone, Copy)]
pub struct FieldDef {
    /// Wireshark field name (`ip.src`).
    pub name: &'static str,
    /// Type, which decides literals and operators.
    pub ty: FieldType,
    pub(crate) source: Source,
}

impl FieldDef {
    /// Whether this field is derived from the flags of an IP, TCP or DNS header.
    #[must_use]
    pub fn is_header_flag(&self) -> bool {
        matches!(
            self.source,
            Source::Bits(..) | Source::TcpFlagBit(_) | Source::DnsBits { .. }
        )
    }

    /// Whether the field only says that something is there (tshark's `FT_NONE`): a filter can use
    /// its name alone and cannot compare it.
    #[must_use]
    pub fn has_no_value(&self) -> bool {
        matches!(self.source, Source::Present(_))
    }

    /// Calls `f` with each dissector field name [`FieldDef::values`] reads (none for the frame
    /// number): a view of a frame that holds every value of all of them gives the same values as
    /// the whole frame.
    pub fn each_dependency(&self, mut f: impl FnMut(&'static str)) {
        match self.source {
            Source::FrameNumber => {}
            Source::Direct(n)
            | Source::Present(n)
            | Source::True(n)
            | Source::Layer(n)
            | Source::Bits(n, _, _) => f(n),
            Source::Union(names) => names.iter().for_each(|n| f(n)),
            Source::TcpFlagBit(_) => {
                for n in ["tcp.flags", "tcp.flags.ace"] {
                    f(n);
                }
            }
            Source::DnsBits { .. } => {
                for n in ["dns.flags", "udp.srcport", "udp.dstport"] {
                    f(n);
                }
            }
        }
    }

    /// Calls `f` on the values [`FieldDef::values`] would return, in the same order and without
    /// building them; stops as soon as `f` returns true and says whether it did. The optimized
    /// evaluators' way in: no allocation, and a test that is settled by the first value never
    /// parses the others.
    pub(crate) fn any_value<'a>(
        &self,
        frame_number: u64,
        fields: &'a Fields,
        f: &mut impl FnMut(Val<'a>) -> bool,
    ) -> bool {
        let ty = self.ty;
        let direct = |n: &'static str, f: &mut dyn FnMut(Val<'a>) -> bool| {
            fields
                .get_all(n)
                .filter_map(|t| parse_field_val(ty, t))
                .any(f)
        };
        match self.source {
            Source::FrameNumber => f(Val::Uint(frame_number)),
            Source::Direct(n) => direct(n, f),
            Source::Present(n) | Source::True(n) => {
                fields.get_all(n).next().is_some() && f(Val::Bool(true))
            }
            Source::Union(names) => names.iter().any(|n| direct(n, f)),
            // (a test of a protocol's bytes runs on the values)
            Source::Layer(_) => false,
            Source::Bits(base, mask, shift) => any_bits(ty, fields, base, mask, shift, 0, false, f),
            Source::TcpFlagBit(mask) => {
                fields.get_all("tcp.flags.ace").next().is_none()
                    && any_bits(ty, fields, "tcp.flags", mask, 0, 0, false, f)
            }
            Source::DnsBits {
                mask,
                shift,
                show_if,
                not_llmnr,
            } => any_bits(ty, fields, "dns.flags", mask, shift, show_if, not_llmnr, f),
        }
    }

    /// All values of this field in a dissected frame, in dissection order (empty if absent).
    #[must_use]
    pub fn values(&self, frame_number: u64, fields: &Fields) -> Vec<Value> {
        match self.source {
            Source::FrameNumber => vec![Value::Uint(frame_number)],
            Source::Direct(n) => direct(self.ty, n, fields),
            Source::Present(n) | Source::True(n) => fields
                .get_all(n)
                .next()
                .map(|_| vec![Value::Bool(true)])
                .unwrap_or_default(),
            Source::Union(names) => names
                .iter()
                .flat_map(|n| direct(self.ty, n, fields))
                .collect(),
            Source::Layer(note) => (fields.get_all(note).filter_map(layers::read))
                .map(|(length, data)| Value::Layer(Layer { length, data }))
                .collect(),
            Source::Bits(base, mask, shift) => bits(self.ty, fields, base, mask, shift, 0, false),
            Source::TcpFlagBit(mask) if fields.get_all("tcp.flags.ace").next().is_some() => {
                let _ = mask;
                Vec::new()
            }
            Source::TcpFlagBit(mask) => bits(self.ty, fields, "tcp.flags", mask, 0, 0, false),
            Source::DnsBits {
                mask,
                shift,
                show_if,
                not_llmnr,
            } => bits(
                self.ty,
                fields,
                "dns.flags",
                mask,
                shift,
                show_if,
                not_llmnr,
            ),
        }
    }

    /// How many values the frame has: a field without a value counts each time it is there.
    pub(crate) fn count(&self, frame_number: u64, fields: &Fields) -> usize {
        match self.source {
            Source::Present(n) | Source::True(n) | Source::Layer(n) => fields.get_all(n).count(),
            _ => self.values(frame_number, fields).len(),
        }
    }
}

/// A `show_if` that also asks for LLMNR: `dns.flags.conflict` and `dns.flags.tentative` are flags of
/// that protocol alone.
const LLMNR_ONLY: u64 = 1 << 32;

/// `0x8020` is the rule of `dns.flags.authenticated`: queries have it only when the bit is set up to
/// tshark 4.2; from 4.4 on it exists in responses alone.
fn effective_show_if(show_if: u64, fields: &Fields) -> u64 {
    if show_if == 0x8020 && !fields.compat().is_40_or_42() {
        0x8000
    } else {
        show_if
    }
}

/// `(base & mask) >> shift` for each value of `base` (see [`Source::Bits`]).
fn bits(
    ty: FieldType,
    fields: &Fields,
    base: &str,
    mask: u64,
    shift: u32,
    show_if: u64,
    not_llmnr: bool,
) -> Vec<Value> {
    if not_llmnr && dns_kind(fields) == "llmnr" {
        return Vec::new();
    }
    if show_if & LLMNR_ONLY != 0 && dns_kind(fields) != "llmnr" {
        return Vec::new();
    }
    let show_if = effective_show_if(show_if & !LLMNR_ONLY, fields);
    fields
        .get_all(base)
        .filter_map(|t| match parse_field_text(FieldType::Uint(64), t) {
            Some(Value::Uint(v)) => Some(v),
            _ => None,
        })
        .filter(|v| show_if == 0 || v & show_if != 0)
        .map(|v| v & mask)
        .map(|v| {
            if ty == FieldType::Bool {
                Value::Bool(v != 0)
            } else {
                Value::Uint(v >> shift)
            }
        })
        .collect()
}

/// The early-exit twin of [`bits`].
#[allow(clippy::too_many_arguments)]
fn any_bits<'a>(
    ty: FieldType,
    fields: &'a Fields,
    base: &'static str,
    mask: u64,
    shift: u32,
    show_if: u64,
    not_llmnr: bool,
    f: &mut impl FnMut(Val<'a>) -> bool,
) -> bool {
    if not_llmnr && dns_kind(fields) == "llmnr" {
        return false;
    }
    if show_if & LLMNR_ONLY != 0 && dns_kind(fields) != "llmnr" {
        return false;
    }
    let show_if = effective_show_if(show_if & !LLMNR_ONLY, fields);
    fields
        .get_all(base)
        .filter_map(|t| match parse_field_val(FieldType::Uint(64), t) {
            Some(Val::Uint(v)) => Some(v),
            _ => None,
        })
        .filter(|v| show_if == 0 || v & show_if != 0)
        .map(|v| v & mask)
        .any(|v| {
            f(if ty == FieldType::Bool {
                Val::Bool(v != 0)
            } else {
                Val::Uint(v >> shift)
            })
        })
}

/// Empty strings are real values for text fields (`http.request.uri` of `PUT`), so they are kept.
fn direct(ty: FieldType, name: &str, fields: &Fields) -> Vec<Value> {
    fields
        .get_all(name)
        .filter_map(|t| {
            match ty {
                FieldType::Double => fields.response_time().map(|x| Value::Double(x.into())),
                _ => None,
            }
            .or_else(|| parse_field_text(ty, t))
        })
        .collect()
}

/// Protocol names usable on their own (`tcp`, `dns`).
pub const PROTOCOLS: &[&str] = &[
    "frame",
    "eth",
    "vlan",
    "ieee8021ad",
    "sll",
    "null",
    "ppp",
    "radiotap",
    "wlan",
    "arp",
    "ip",
    "ipv6",
    "ipv6.hopopts",
    "ipv6.routing",
    "ipv6.fraghdr",
    "ipv6.dstopts",
    "icmp",
    "icmpv6",
    "tcp",
    "udp",
    "dns",
    "mdns",
    "llmnr",
    "http",
    "ssdp",
    "ah",
    "esp",
    "ntp",
    "igmp",
    "vrrp",
    "sctp",
    "ospf",
    "dccp",
    "mpls",
    "lldp",
    "dhcp",
    "dhcpv6",
    "tls",
    // The certificate protocols tshark lists in `frame.protocols` below a TLS Certificate message.
    // A bare filter on them matches no frame (observed on 4.2.2 and 4.6.x), see `protocol_present`.
    "x509af",
    "x509ce",
    "x509if",
    "x509sat",
    "pkix1explicit",
    "pkix1implicit",
    // Malformed expert items and exceptions, data cut by the capture length, and data that is in
    // the other fragments of a datagram.
    "_ws.malformed",
    "_ws.short",
    "_ws.unreassembled",
];

/// `pkcs-1` is a name tshark 4.0, 4.2 and 4.4 accept in a filter (and that matches no frame); 4.6.4
/// and 4.6.10 reject it. It is outside `PROTOCOLS` so that the completions and the summaries need
/// not know it; the parser accepts it by version.
pub const PKCS_1: &str = "pkcs-1";

/// Which protocol name tshark gives a frame carrying `dns.*` fields: UDP port 53 is `dns`, 5353
/// `mdns`, 5355 `llmnr`, and when both ports of a datagram are registered the lower one wins
/// (Wireshark tries the lower port first). TCP and unregistered ports are plain `dns`.
pub(crate) fn dns_kind(fields: &Fields) -> &'static str {
    if let Some(kind) = fields.forced_dns_kind() {
        return kind;
    }
    let port = |n: &str| fields.get_all(n).next().and_then(|v| v.parse::<u32>().ok());
    let (Some(a), Some(b)) = (port("udp.srcport"), port("udp.dstport")) else {
        return "dns";
    };
    let name = |p: u32| match p {
        53 => Some((p, "dns")),
        5353 => Some((p, "mdns")),
        5355 => Some((p, "llmnr")),
        _ => None,
    };
    [name(a), name(b)]
        .into_iter()
        .flatten()
        .min_by_key(|&(p, _)| p)
        .map_or("dns", |(_, n)| n)
}

/// True if a UDP port field of the frame equals `port`.
fn udp_port_is(fields: &Fields, port: &str) -> bool {
    ["udp.srcport", "udp.dstport"]
        .iter()
        .any(|n| fields.get_all(n).any(|v| v == port))
}

fn has_prefix(fields: &Fields, name: &str) -> bool {
    fields.0.iter().any(|(n, _)| {
        n.strip_prefix(name).is_some_and(|r| {
            // The extension headers carried by IPv4 (protocols 0, 43, 44, 60) record
            // `ipv6.*` fields without an IPv6 layer: they do not make `ipv6` present.
            r.starts_with('.')
                && !is_note(n)
                // (an HTTPS record of DNS can hold configurations of Encrypted Client Hello)
                && !(name == "tls" && (r.starts_with(".ech") || r.starts_with(".malformed")))
                && !(name == "ipv6"
                    && ["opt", "hopopts", "routing", "fraghdr", "dstopts"]
                        .iter()
                        .any(|x| r[1..].split('.').next() == Some(*x)))
        })
    })
}

/// Does the protocol match a bare display filter, including known
/// truncated headers that yield no named fields?
#[must_use]
pub fn protocol_present(name: &str, fields: &Fields) -> bool {
    match name {
        "frame" => true,
        // `ip.version` is also recorded for IPv6 packets (tshark has that hidden field); an
        // IPv4 header is one that adds more `ip.version` values than there are `ipv6.version`.
        "ip" => fields.get_all("ip.version").count() > fields.get_all("ipv6.version").count(),
        // DNS fields are `dns.*` for all three protocols; the port tells which one tshark names.
        "dns" | "mdns" | "llmnr" => has_prefix(fields, "dns") && dns_kind(fields) == name,
        // SSDP is HTTP over UDP (normally port 1900): the fields are `http.*`, the protocol is `ssdp`.
        "ssdp" => {
            fields.chain().contains(&"ssdp")
                || (has_prefix(fields, "http") && udp_port_is(fields, "1900"))
        }
        "http" => {
            // (a message can be a body alone, without a field)
            (has_prefix(fields, "http") || fields.chain().contains(&"http"))
                && !udp_port_is(fields, "1900")
                && !fields.chain().contains(&"ssdp")
        }
        "tls" => fields.chain().contains(&"tls") || has_prefix(fields, "tls"),
        "x509af" | "x509ce" | "x509if" | "x509sat" | "pkix1explicit" | "pkix1implicit"
        | "pkcs-1" => false,
        "_ws.malformed" | "_ws.short" | "_ws.unreassembled" => {
            fields.fieldless_protocol(name) || fields.chain().contains(&name)
        }
        _ => fields.fieldless_protocol(name) || has_prefix(fields, name),
    }
}

/// Looks a field up by its Wireshark name.
#[must_use]
pub fn lookup(name: &str) -> Option<&'static FieldDef> {
    FIELDS
        .iter()
        .chain(crate::emitted::fields())
        .find(|f| f.name == name)
}

/// Extra fields available when the caller maintains capture and display history.
pub const CAPTURE_TIMES: [&str; 3] = [
    "frame.time_delta",
    "frame.time_delta_displayed",
    "frame.time_relative",
];

const fn duration(name: &'static str) -> FieldDef {
    FieldDef {
        name,
        ty: FieldType::Time,
        source: Source::Direct(name),
    }
}

static TIME_FIELDS: [FieldDef; 3] = [
    duration(CAPTURE_TIMES[0]),
    duration(CAPTURE_TIMES[1]),
    duration(CAPTURE_TIMES[2]),
];

/// The columns of the packet list as fields, available when the caller adds them to the fields of
/// each frame: number, time, source, destination, protocol, length and Info. Release 4.0 has none.
pub const COLUMNS: [&str; 7] = [
    "_ws.col.number",
    "_ws.col.cls_time",
    "_ws.col.def_src",
    "_ws.col.def_dst",
    "_ws.col.protocol",
    "_ws.col.packet_length",
    "_ws.col.info",
];

const fn column(name: &'static str) -> FieldDef {
    FieldDef {
        name,
        ty: FieldType::Str,
        source: Source::Direct(name),
    }
}

static COLUMN_FIELDS: [FieldDef; 7] = [
    column(COLUMNS[0]),
    column(COLUMNS[1]),
    column(COLUMNS[2]),
    column(COLUMNS[3]),
    column(COLUMNS[4]),
    column(COLUMNS[5]),
    column(COLUMNS[6]),
];

const PACKET: [&str; 16] = oxishark_core::capture::RecordInfo::PACKET_COLUMNS;

const fn number(name: &'static str, width: u32) -> FieldDef {
    FieldDef {
        name,
        ty: FieldType::Uint(width),
        source: Source::Direct(name),
    }
}

const fn link_error(name: &'static str, bit: u32) -> FieldDef {
    // Ignore profile-specific True/False vs 1/0 formatting.
    FieldDef {
        name,
        ty: FieldType::Bool,
        source: Source::Bits(PACKET[3], 1 << bit, bit),
    }
}

static PACKET_FIELDS: [FieldDef; 16] = [
    number(PACKET[0], 32),
    number(PACKET[1], 64),
    number(PACKET[2], 64),
    number(PACKET[3], 32),
    number(PACKET[4], 32),
    number(PACKET[5], 32),
    number(PACKET[6], 32),
    number(PACKET[7], 32),
    link_error(PACKET[8], 24),
    link_error(PACKET[9], 25),
    link_error(PACKET[10], 26),
    link_error(PACKET[11], 27),
    link_error(PACKET[12], 28),
    link_error(PACKET[13], 29),
    link_error(PACKET[14], 30),
    link_error(PACKET[15], 31),
];

/// The frame itself, which every frame has once.
pub(crate) static FRAME: FieldDef = FieldDef {
    name: "frame",
    ty: FieldType::Bytes,
    source: Source::FrameNumber,
};

/// The bytes of the protocol `name` as a field, if the dissector notes them.
pub(crate) fn data_of(name: &str) -> Option<&'static FieldDef> {
    static ALL: LazyLock<Vec<FieldDef>> = LazyLock::new(|| {
        let field = |&(name, note): &(&'static str, &'static str)| FieldDef {
            name,
            ty: FieldType::Bytes,
            source: Source::Layer(note),
        };
        LAYERS.iter().map(field).collect()
    });
    ALL.iter().find(|def| def.name == name)
}

// Keep both operands on the same profile, including field-to-field comparisons.
pub(crate) fn lookup_as(
    name: &str,
    compat: oxishark_core::Compat,
    supplied: &Supplied<'_>,
) -> Option<&'static FieldDef> {
    if compat == oxishark_core::Compat::V40 {
        match name {
            "frame.time_utc" => return None,
            "ntp.ppoll" => {
                return Some(&FieldDef {
                    name: "ntp.ppoll",
                    ty: FieldType::Uint(8),
                    source: Source::Direct("ntp.ppoll"),
                });
            }
            "ntp.precision" => {
                return Some(&FieldDef {
                    name: "ntp.precision",
                    ty: FieldType::Uint(8),
                    source: Source::Direct("ntp.precision"),
                });
            }
            _ => (),
        }
    }
    let columns = supplied.columns && compat != oxishark_core::Compat::V40;
    let of = |given: bool, fields: &'static [FieldDef]| if given { fields } else { &[] };
    lookup(name).or_else(|| {
        of(supplied.times, &TIME_FIELDS)
            .iter()
            .chain(of(supplied.packet, &PACKET_FIELDS))
            .chain(of(columns, &COLUMN_FIELDS))
            .find(|f| f.name == name)
    })
}

/// Every registered field.
#[must_use]
pub fn fields() -> &'static [FieldDef] {
    static ALL: LazyLock<Vec<FieldDef>> = LazyLock::new(|| {
        FIELDS
            .iter()
            .chain(crate::emitted::fields())
            .copied()
            .collect()
    });
    &ALL
}

pub(crate) static FIELDS: &[FieldDef] = &[
    FieldDef {
        name: "frame.number",
        ty: FieldType::Uint(32),
        source: Source::FrameNumber,
    },
    FieldDef {
        name: "frame.section_number",
        ty: FieldType::Uint(32),
        source: Source::Direct("frame.section_number"),
    },
    FieldDef {
        name: "frame.interface_id",
        ty: FieldType::Uint(32),
        source: Source::Direct("frame.interface_id"),
    },
    FieldDef {
        name: "frame.len",
        ty: FieldType::Uint(32),
        source: Source::Direct("frame.len"),
    },
    FieldDef {
        name: "frame.cap_len",
        ty: FieldType::Uint(32),
        source: Source::Direct("frame.cap_len"),
    },
    FieldDef {
        name: "frame.protocols",
        ty: FieldType::Str,
        source: Source::Direct("frame.protocols"),
    },
    FieldDef {
        name: "frame.time_epoch",
        ty: FieldType::Time,
        source: Source::Direct("frame.time_epoch"),
    },
    // (the same moment: the zone only matters where tshark writes it)
    FieldDef {
        name: "frame.time",
        ty: FieldType::Time,
        source: Source::Direct("frame.time_epoch"),
    },
    FieldDef {
        name: "frame.time_utc",
        ty: FieldType::Time,
        source: Source::Direct("frame.time_epoch"),
    },
    FieldDef {
        name: "eth.dst",
        ty: FieldType::Mac,
        source: Source::Direct("eth.dst"),
    },
    FieldDef {
        name: "eth.src",
        ty: FieldType::Mac,
        source: Source::Direct("eth.src"),
    },
    FieldDef {
        name: "eth.type",
        ty: FieldType::Uint(16),
        source: Source::Direct("eth.type"),
    },
    FieldDef {
        name: "sll.pkttype",
        ty: FieldType::Uint(16),
        source: Source::Direct("sll.pkttype"),
    },
    FieldDef {
        name: "sll.hatype",
        ty: FieldType::Uint(16),
        source: Source::Direct("sll.hatype"),
    },
    FieldDef {
        name: "sll.halen",
        ty: FieldType::Uint(16),
        source: Source::Direct("sll.halen"),
    },
    FieldDef {
        name: "sll.ifindex",
        ty: FieldType::Uint(32),
        source: Source::Direct("sll.ifindex"),
    },
    FieldDef {
        name: "sll.src.eth",
        ty: FieldType::Mac,
        source: Source::Direct("sll.src.eth"),
    },
    FieldDef {
        name: "sll.src.ipv4",
        ty: FieldType::Ipv4,
        source: Source::Direct("sll.src.ipv4"),
    },
    FieldDef {
        name: "sll.etype",
        ty: FieldType::Uint(16),
        source: Source::Direct("sll.etype"),
    },
    FieldDef {
        name: "sll.ltype",
        ty: FieldType::Uint(16),
        source: Source::Direct("sll.ltype"),
    },
    FieldDef {
        name: "null.family",
        ty: FieldType::Uint(32),
        source: Source::Direct("null.family"),
    },
    FieldDef {
        name: "null.type",
        ty: FieldType::Uint(16),
        source: Source::Direct("null.type"),
    },
    FieldDef {
        name: "ppp.address",
        ty: FieldType::Uint(8),
        source: Source::Direct("ppp.address"),
    },
    FieldDef {
        name: "ppp.control",
        ty: FieldType::Uint(8),
        source: Source::Direct("ppp.control"),
    },
    FieldDef {
        name: "ppp.protocol",
        ty: FieldType::Uint(16),
        source: Source::Direct("ppp.protocol"),
    },
    FieldDef {
        name: "radiotap.version",
        ty: FieldType::Uint(8),
        source: Source::Direct("radiotap.version"),
    },
    FieldDef {
        name: "radiotap.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("radiotap.length"),
    },
    FieldDef {
        name: "radiotap.flags",
        ty: FieldType::Uint(8),
        source: Source::Direct("radiotap.flags"),
    },
    FieldDef {
        name: "wlan.fc.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("wlan.fc.type"),
    },
    FieldDef {
        name: "wlan.fc.subtype",
        ty: FieldType::Uint(8),
        source: Source::Direct("wlan.fc.subtype"),
    },
    FieldDef {
        name: "wlan.ra",
        ty: FieldType::Mac,
        source: Source::Direct("wlan.ra"),
    },
    FieldDef {
        name: "wlan.ta",
        ty: FieldType::Mac,
        source: Source::Direct("wlan.ta"),
    },
    FieldDef {
        name: "wlan.da",
        ty: FieldType::Mac,
        source: Source::Direct("wlan.da"),
    },
    FieldDef {
        name: "wlan.sa",
        ty: FieldType::Mac,
        source: Source::Direct("wlan.sa"),
    },
    FieldDef {
        name: "wlan.bssid",
        ty: FieldType::Mac,
        source: Source::Direct("wlan.bssid"),
    },
    FieldDef {
        name: "ntp.flags",
        ty: FieldType::Uint(8),
        source: Source::Direct("ntp.flags"),
    },
    FieldDef {
        name: "ntp.flags.li",
        ty: FieldType::Uint(8),
        source: Source::Direct("ntp.flags.li"),
    },
    FieldDef {
        name: "ntp.flags.vn",
        ty: FieldType::Uint(8),
        source: Source::Direct("ntp.flags.vn"),
    },
    FieldDef {
        name: "ntp.flags.mode",
        ty: FieldType::Uint(8),
        source: Source::Direct("ntp.flags.mode"),
    },
    FieldDef {
        name: "ntp.stratum",
        ty: FieldType::Uint(8),
        source: Source::Direct("ntp.stratum"),
    },
    FieldDef {
        name: "ntp.ppoll",
        ty: FieldType::Int8,
        source: Source::Direct("ntp.ppoll"),
    },
    FieldDef {
        name: "ntp.precision",
        ty: FieldType::Int8,
        source: Source::Direct("ntp.precision"),
    },
    FieldDef {
        name: "dhcpv6.msgtype",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcpv6.msgtype"),
    },
    FieldDef {
        name: "dhcpv6.xid",
        ty: FieldType::Uint(24),
        source: Source::Direct("dhcpv6.xid"),
    },
    FieldDef {
        name: "dhcp.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.type"),
    },
    FieldDef {
        name: "dhcp.hw.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.hw.type"),
    },
    FieldDef {
        name: "dhcp.hw.len",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.hw.len"),
    },
    FieldDef {
        name: "dhcp.hops",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.hops"),
    },
    FieldDef {
        name: "dhcp.id",
        ty: FieldType::Uint(32),
        source: Source::Direct("dhcp.id"),
    },
    FieldDef {
        name: "dhcp.ip.client",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.ip.client"),
    },
    FieldDef {
        name: "dhcp.ip.your",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.ip.your"),
    },
    FieldDef {
        name: "dhcp.ip.server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.ip.server"),
    },
    FieldDef {
        name: "dhcp.ip.relay",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.ip.relay"),
    },
    FieldDef {
        name: "dhcp.hw.mac_addr",
        ty: FieldType::Mac,
        source: Source::Direct("dhcp.hw.mac_addr"),
    },
    FieldDef {
        name: "dhcp.option.subnet_mask",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.subnet_mask"),
    },
    FieldDef {
        name: "dhcp.option.router",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.router"),
    },
    FieldDef {
        name: "dhcp.option.time_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.time_server"),
    },
    FieldDef {
        name: "dhcp.option.name_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.name_server"),
    },
    FieldDef {
        name: "dhcp.option.domain_name_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.domain_name_server"),
    },
    FieldDef {
        name: "dhcp.option.log_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.log_server"),
    },
    FieldDef {
        name: "dhcp.option.quotes_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.quotes_server"),
    },
    FieldDef {
        name: "dhcp.option.lpr_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.lpr_server"),
    },
    FieldDef {
        name: "dhcp.option.impress_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.impress_server"),
    },
    FieldDef {
        name: "dhcp.option.resource_location_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.resource_location_server"),
    },
    FieldDef {
        name: "dhcp.option.hostname",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.hostname"),
    },
    FieldDef {
        name: "dhcp.option.boot_file_size",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.option.boot_file_size"),
    },
    FieldDef {
        name: "dhcp.option.merit_dump_file",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.merit_dump_file"),
    },
    FieldDef {
        name: "dhcp.option.domain_name",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.domain_name"),
    },
    FieldDef {
        name: "dhcp.option.swap_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.swap_server"),
    },
    FieldDef {
        name: "dhcp.option.root_path",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.root_path"),
    },
    FieldDef {
        name: "dhcp.option.extension_path",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.extension_path"),
    },
    FieldDef {
        name: "dhcp.option.policy_filter.ip",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.policy_filter.ip"),
    },
    FieldDef {
        name: "dhcp.option.policy_filter.subnet_mask",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.policy_filter.subnet_mask"),
    },
    FieldDef {
        name: "dhcp.option.max_datagram_reassembly_size",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.option.max_datagram_reassembly_size"),
    },
    FieldDef {
        name: "dhcp.option.default_ip_ttl",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.default_ip_ttl"),
    },
    FieldDef {
        name: "dhcp.option.path_mtu_aging_timeout",
        ty: FieldType::Uint(32),
        source: Source::Direct("dhcp.option.path_mtu_aging_timeout"),
    },
    FieldDef {
        name: "dhcp.option.path_mtu_plateau_table_item",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.option.path_mtu_plateau_table_item"),
    },
    FieldDef {
        name: "dhcp.option.interface_mtu",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.option.interface_mtu"),
    },
    FieldDef {
        name: "dhcp.option.broadcast_address",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.broadcast_address"),
    },
    FieldDef {
        name: "dhcp.option.router_solicitation_address",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.router_solicitation_address"),
    },
    FieldDef {
        name: "dhcp.option.static_route.ip",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.static_route.ip"),
    },
    FieldDef {
        name: "dhcp.option.static_route.router",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.static_route.router"),
    },
    FieldDef {
        name: "dhcp.option.arp_cache_timeout",
        ty: FieldType::Uint(32),
        source: Source::Direct("dhcp.option.arp_cache_timeout"),
    },
    FieldDef {
        name: "dhcp.option.tcp_default_ttl",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.tcp_default_ttl"),
    },
    FieldDef {
        name: "dhcp.option.tcp_keepalive_interval",
        ty: FieldType::Uint(32),
        source: Source::Direct("dhcp.option.tcp_keepalive_interval"),
    },
    FieldDef {
        name: "dhcp.option.nis_domain",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.nis_domain"),
    },
    FieldDef {
        name: "dhcp.option.nis_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.nis_server"),
    },
    FieldDef {
        name: "dhcp.option.ntp_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.ntp_server"),
    },
    FieldDef {
        name: "dhcp.option.netbios_over_tcpip_name_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.netbios_over_tcpip_name_server"),
    },
    FieldDef {
        name: "dhcp.option.netbios_over_tcpip_dd_name_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.netbios_over_tcpip_dd_name_server"),
    },
    FieldDef {
        name: "dhcp.option.netbios_over_tcpip_node_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.netbios_over_tcpip_node_type"),
    },
    FieldDef {
        name: "dhcp.option.netbios_over_tcpip_scope",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.netbios_over_tcpip_scope"),
    },
    FieldDef {
        name: "dhcp.option.xwindows_system_font_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.xwindows_system_font_server"),
    },
    FieldDef {
        name: "dhcp.option.xwindows_system_display_manager",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.xwindows_system_display_manager"),
    },
    FieldDef {
        name: "dhcp.option.requested_ip_address",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.requested_ip_address"),
    },
    FieldDef {
        name: "dhcp.option.ip_address_lease_time",
        ty: FieldType::Uint(32),
        source: Source::Direct("dhcp.option.ip_address_lease_time"),
    },
    FieldDef {
        name: "dhcp.option.option_overload",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.option_overload"),
    },
    FieldDef {
        name: "dhcp.option.dhcp",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.dhcp"),
    },
    FieldDef {
        name: "dhcp.option.dhcp_server_id",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.dhcp_server_id"),
    },
    FieldDef {
        name: "dhcp.option.request_list_item",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.request_list_item"),
    },
    FieldDef {
        name: "dhcp.option.message",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.message"),
    },
    FieldDef {
        name: "dhcp.option.dhcp_max_message_size",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.option.dhcp_max_message_size"),
    },
    FieldDef {
        name: "dhcp.option.renewal_time_value",
        ty: FieldType::Uint(32),
        source: Source::Direct("dhcp.option.renewal_time_value"),
    },
    FieldDef {
        name: "dhcp.option.rebinding_time_value",
        ty: FieldType::Uint(32),
        source: Source::Direct("dhcp.option.rebinding_time_value"),
    },
    FieldDef {
        name: "dhcp.option.vendor_class_id",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.vendor_class_id"),
    },
    FieldDef {
        name: "dhcp.option.nis_plus_domain",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.nis_plus_domain"),
    },
    FieldDef {
        name: "dhcp.option.nis_plus_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.nis_plus_server"),
    },
    FieldDef {
        name: "dhcp.option.tftp_server_name",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.tftp_server_name"),
    },
    FieldDef {
        name: "dhcp.option.bootfile_name",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.bootfile_name"),
    },
    FieldDef {
        name: "dhcp.option.mobile_ip_home_agent",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.mobile_ip_home_agent"),
    },
    FieldDef {
        name: "dhcp.option.smtp_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.smtp_server"),
    },
    FieldDef {
        name: "dhcp.option.pop3_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.pop3_server"),
    },
    FieldDef {
        name: "dhcp.option.nntp_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.nntp_server"),
    },
    FieldDef {
        name: "dhcp.option.default_www_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.default_www_server"),
    },
    FieldDef {
        name: "dhcp.option.default_finger_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.default_finger_server"),
    },
    FieldDef {
        name: "dhcp.option.default_irc_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.default_irc_server"),
    },
    FieldDef {
        name: "dhcp.option.streettalk_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.streettalk_server"),
    },
    FieldDef {
        name: "dhcp.option.streettalk_da_server",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.option.streettalk_da_server"),
    },
    FieldDef {
        name: "dhcp.option.client_system_architecture",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.option.client_system_architecture"),
    },
    FieldDef {
        name: "dhcp.option.private_proxy_autodiscovery",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.option.private_proxy_autodiscovery"),
    },
    FieldDef {
        name: "dhcp.secs",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.secs"),
    },
    FieldDef {
        name: "dhcp.flags",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.flags"),
    },
    FieldDef {
        name: "dhcp.server",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.server"),
    },
    FieldDef {
        name: "dhcp.file",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.file"),
    },
    FieldDef {
        name: "dhcp.cookie",
        ty: FieldType::Ipv4,
        source: Source::Direct("dhcp.cookie"),
    },
    FieldDef {
        name: "dhcp.option.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.type"),
    },
    FieldDef {
        name: "dhcp.option.end",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.end"),
    },
    FieldDef {
        name: "dhcp.option.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.option.length"),
    },
    FieldDef {
        name: "dhcp.flags.bc",
        ty: FieldType::Bool,
        source: Source::Bits("dhcp.flags", 0x8000, 15),
    },
    FieldDef {
        name: "dhcp.flags.reserved",
        ty: FieldType::Uint(16),
        source: Source::Direct("dhcp.flags.reserved"),
    },
    FieldDef {
        name: "dhcp.fqdn.flags",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.fqdn.flags"),
    },
    FieldDef {
        name: "dhcp.fqdn.mbz",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.fqdn.mbz"),
    },
    FieldDef {
        name: "dhcp.fqdn.rcode1",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.fqdn.rcode1"),
    },
    FieldDef {
        name: "dhcp.fqdn.rcode2",
        ty: FieldType::Uint(8),
        source: Source::Direct("dhcp.fqdn.rcode2"),
    },
    FieldDef {
        name: "dhcp.fqdn.name",
        ty: FieldType::Str,
        source: Source::Direct("dhcp.fqdn.name"),
    },
    FieldDef {
        name: "dhcp.fqdn.n",
        ty: FieldType::Bool,
        source: Source::Bits("dhcp.fqdn.flags", 8, 0),
    },
    FieldDef {
        name: "dhcp.fqdn.e",
        ty: FieldType::Bool,
        source: Source::Bits("dhcp.fqdn.flags", 4, 0),
    },
    FieldDef {
        name: "dhcp.fqdn.o",
        ty: FieldType::Bool,
        source: Source::Bits("dhcp.fqdn.flags", 2, 0),
    },
    FieldDef {
        name: "dhcp.fqdn.s",
        ty: FieldType::Bool,
        source: Source::Bits("dhcp.fqdn.flags", 1, 0),
    },
    FieldDef {
        name: "lldp.chassis.subtype",
        ty: FieldType::Uint(8),
        source: Source::Direct("lldp.chassis.subtype"),
    },
    FieldDef {
        name: "lldp.port.subtype",
        ty: FieldType::Uint(8),
        source: Source::Direct("lldp.port.subtype"),
    },
    FieldDef {
        name: "lldp.time_to_live",
        ty: FieldType::Uint(16),
        source: Source::Direct("lldp.time_to_live"),
    },
    FieldDef {
        name: "mpls.label",
        ty: FieldType::Uint(32),
        source: Source::Direct("mpls.label"),
    },
    FieldDef {
        name: "mpls.exp",
        ty: FieldType::Uint(32),
        source: Source::Direct("mpls.exp"),
    },
    FieldDef {
        name: "mpls.bottom",
        ty: FieldType::Uint(32),
        source: Source::Direct("mpls.bottom"),
    },
    FieldDef {
        name: "mpls.ttl",
        ty: FieldType::Uint(32),
        source: Source::Direct("mpls.ttl"),
    },
    FieldDef {
        name: "dccp.srcport",
        ty: FieldType::Uint(16),
        source: Source::Direct("dccp.srcport"),
    },
    FieldDef {
        name: "dccp.dstport",
        ty: FieldType::Uint(16),
        source: Source::Direct("dccp.dstport"),
    },
    FieldDef {
        name: "dccp.data_offset",
        ty: FieldType::Uint(8),
        source: Source::Direct("dccp.data_offset"),
    },
    FieldDef {
        name: "dccp.ccval",
        ty: FieldType::Uint(8),
        source: Source::Direct("dccp.ccval"),
    },
    FieldDef {
        name: "dccp.cscov",
        ty: FieldType::Uint(8),
        source: Source::Direct("dccp.cscov"),
    },
    FieldDef {
        name: "dccp.checksum",
        ty: FieldType::Uint(16),
        source: Source::Direct("dccp.checksum"),
    },
    FieldDef {
        name: "tls.record.content_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.record.content_type"),
    },
    FieldDef {
        name: "tls.record.opaque_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.record.opaque_type"),
    },
    FieldDef {
        name: "tls.record.version",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.record.version"),
    },
    FieldDef {
        name: "tls.record.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.record.length"),
    },
    FieldDef {
        name: "tls.handshake.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.type"),
    },
    FieldDef {
        name: "tls.handshake.length",
        ty: FieldType::Uint(24),
        source: Source::Direct("tls.handshake.length"),
    },
    FieldDef {
        name: "tls.handshake.version",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.version"),
    },
    FieldDef {
        name: "tls.handshake.session_id_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.session_id_length"),
    },
    FieldDef {
        name: "tls.handshake.cipher_suites_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.cipher_suites_length"),
    },
    FieldDef {
        name: "tls.handshake.ciphersuite",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.ciphersuite"),
    },
    FieldDef {
        name: "tls.handshake.comp_methods_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.comp_methods_length"),
    },
    FieldDef {
        name: "tls.handshake.comp_method",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.comp_method"),
    },
    FieldDef {
        name: "tls.handshake.extensions_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_length"),
    },
    FieldDef {
        name: "tls.handshake.extension.type",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extension.type"),
    },
    FieldDef {
        name: "tls.handshake.extension.len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extension.len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_server_name_list_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_server_name_list_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_server_name_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_server_name_type"),
    },
    FieldDef {
        name: "tls.handshake.extensions_server_name_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_server_name_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_server_name",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.extensions_server_name"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alpn_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_alpn_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alpn_str_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_alpn_str_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alpn_str",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.extensions_alpn_str"),
    },
    FieldDef {
        name: "tls.handshake.extensions.supported_versions_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions.supported_versions_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions.supported_version",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions.supported_version"),
    },
    FieldDef {
        name: "tls.handshake.extensions_supported_groups_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_supported_groups_length"),
    },
    FieldDef {
        name: "tls.handshake.extensions_supported_group",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_supported_group"),
    },
    FieldDef {
        name: "tls.handshake.extensions_ec_point_formats_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_ec_point_formats_length"),
    },
    FieldDef {
        name: "tls.handshake.extensions_ec_point_format",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_ec_point_format"),
    },
    FieldDef {
        name: "tls.handshake.sig_hash_alg_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.sig_hash_alg_len"),
    },
    FieldDef {
        name: "tls.handshake.sig_hash_alg",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.sig_hash_alg"),
    },
    FieldDef {
        name: "tls.handshake.sig_hash_hash",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.sig_hash_hash"),
    },
    FieldDef {
        name: "tls.handshake.sig_hash_sig",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.sig_hash_sig"),
    },
    FieldDef {
        name: "tls.extension.psk_ke_modes_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.extension.psk_ke_modes_length"),
    },
    FieldDef {
        name: "tls.extension.psk_ke_mode",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.extension.psk_ke_mode"),
    },
    FieldDef {
        name: "tls.handshake.extensions_key_share_client_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_key_share_client_length"),
    },
    FieldDef {
        name: "tls.handshake.extensions_key_share_group",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_key_share_group"),
    },
    FieldDef {
        name: "tls.handshake.extensions_key_share_key_exchange_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_key_share_key_exchange_length"),
    },
    FieldDef {
        name: "tls.handshake.extensions_key_share_selected_group",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_key_share_selected_group"),
    },
    FieldDef {
        name: "tls.handshake.extensions_reneg_info_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_reneg_info_len"),
    },
    FieldDef {
        name: "tls.handshake.ja3_full",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.ja3_full"),
    },
    FieldDef {
        name: "tls.handshake.ja3",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.ja3"),
    },
    FieldDef {
        name: "tls.handshake.ja3s_full",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.ja3s_full"),
    },
    FieldDef {
        name: "tls.handshake.ja3s",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.ja3s"),
    },
    FieldDef {
        name: "tls.handshake.ja4",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.ja4"),
    },
    FieldDef {
        name: "tls.handshake.ja4_r",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.ja4_r"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.identities.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions.psk.identities.length"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.identity.identity_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions.psk.identity.identity_length"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.identity.obfuscated_ticket_age",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.extensions.psk.identity.obfuscated_ticket_age"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.binders_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions.psk.binders_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.binders",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extensions.psk.binders"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.identity.selected",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions.psk.identity.selected"),
    },
    FieldDef {
        name: "tls.alert_message",
        ty: FieldType::Bool,
        source: Source::Present("tls.alert_message"),
    },
    FieldDef {
        name: "tls.alert_message.level",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.alert_message.level"),
    },
    FieldDef {
        name: "tls.alert_message.desc",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.alert_message.desc"),
    },
    FieldDef {
        name: "tls.change_cipher_spec",
        ty: FieldType::Bool,
        source: Source::Present("tls.change_cipher_spec"),
    },
    FieldDef {
        name: "tls.app_data_proto",
        ty: FieldType::Str,
        source: Source::Direct("tls.app_data_proto"),
    },
    FieldDef {
        name: "tls.handshake.server_curve_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.server_curve_type"),
    },
    FieldDef {
        name: "tls.handshake.server_named_curve",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.server_named_curve"),
    },
    FieldDef {
        name: "tls.handshake.server_point_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.server_point_len"),
    },
    FieldDef {
        name: "tls.handshake.sig_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.sig_len"),
    },
    FieldDef {
        name: "tls.handshake.p_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.p_len"),
    },
    FieldDef {
        name: "tls.handshake.g_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.g_len"),
    },
    FieldDef {
        name: "tls.handshake.ys_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.ys_len"),
    },
    FieldDef {
        name: "tls.handshake.yc_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.yc_len"),
    },
    FieldDef {
        name: "tls.handshake.client_point_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.client_point_len"),
    },
    FieldDef {
        name: "tls.handshake.epms_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.epms_len"),
    },
    FieldDef {
        name: "tls.handshake.cert_types_count",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.cert_types_count"),
    },
    FieldDef {
        name: "tls.handshake.cert_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.cert_type"),
    },
    FieldDef {
        name: "tls.handshake.dnames_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.dnames_len"),
    },
    FieldDef {
        name: "tls.handshake.dname_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.dname_len"),
    },
    FieldDef {
        name: "tls.handshake.dname",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.dname"),
    },
    FieldDef {
        name: "tls.handshake.client_cert_vrfy.sig_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.client_cert_vrfy.sig_len"),
    },
    FieldDef {
        name: "tls.handshake.session_ticket_lifetime_hint",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.session_ticket_lifetime_hint"),
    },
    FieldDef {
        name: "tls.handshake.session_ticket_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.session_ticket_length"),
    },
    FieldDef {
        name: "tls.resumed",
        ty: FieldType::Bool,
        source: Source::Present("tls.resumed"),
    },
    FieldDef {
        name: "tls.handshake.certificates_length",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.certificates_length"),
    },
    FieldDef {
        name: "tls.handshake.certificates",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.certificates"),
    },
    FieldDef {
        name: "tls.handshake.certificate_length",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.certificate_length"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.digitalSignature",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.digitalSignature"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.contentCommitment",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.contentCommitment"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.keyEncipherment",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.keyEncipherment"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.dataEncipherment",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.dataEncipherment"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.keyAgreement",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.keyAgreement"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.keyCertSign",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.keyCertSign"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.cRLSign",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.cRLSign"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.encipherOnly",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.encipherOnly"),
    },
    FieldDef {
        name: "x509ce.KeyUsage.decipherOnly",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.KeyUsage.decipherOnly"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.unused",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.unused"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.keyCompromise",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.keyCompromise"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.cACompromise",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.cACompromise"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.affiliationChanged",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.affiliationChanged"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.superseded",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.superseded"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.cessationOfOperation",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.cessationOfOperation"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.certificateHold",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.certificateHold"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.privilegeWithdrawn",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.privilegeWithdrawn"),
    },
    FieldDef {
        name: "x509ce.ReasonFlags.aACompromise",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.ReasonFlags.aACompromise"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.ssl.client",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.ssl.client"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.ssl.server",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.ssl.server"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.smime",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.smime"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.object.signing",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.object.signing"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.reserved.for.future.use",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.reserved.for.future.use"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.ssl.ca",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.ssl.ca"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.smime.ca",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.smime.ca"),
    },
    FieldDef {
        name: "ns.cert.exts.CertType.object.signing.ca",
        ty: FieldType::Bool,
        source: Source::Direct("ns.cert.exts.CertType.object.signing.ca"),
    },
    FieldDef {
        name: "x509sat.PrintableString",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.PrintableString"),
    },
    FieldDef {
        name: "x509sat.CountryName",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.CountryName"),
    },
    FieldDef {
        name: "x509sat.TelephoneNumber",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.TelephoneNumber"),
    },
    FieldDef {
        name: "x509sat.DestinationIndicator",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.DestinationIndicator"),
    },
    FieldDef {
        name: "x509sat.IA5String",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.IA5String"),
    },
    FieldDef {
        name: "x509af.Userid",
        ty: FieldType::Str,
        source: Source::Direct("x509af.Userid"),
    },
    FieldDef {
        name: "ber.bitstring.padding",
        ty: FieldType::Uint(8),
        source: Source::Direct("ber.bitstring.padding"),
    },
    FieldDef {
        name: "x509af.signedCertificate_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.signedCertificate_element"),
    },
    FieldDef {
        name: "x509af.algorithmIdentifier_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.algorithmIdentifier_element"),
    },
    FieldDef {
        name: "x509af.version",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509af.version"),
    },
    FieldDef {
        name: "x509af.signature_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.signature_element"),
    },
    FieldDef {
        name: "x509af.issuer",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509af.issuer"),
    },
    FieldDef {
        name: "x509if.rdnSequence",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509if.rdnSequence"),
    },
    FieldDef {
        name: "x509af.validity_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.validity_element"),
    },
    FieldDef {
        name: "x509af.notBefore",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509af.notBefore"),
    },
    FieldDef {
        name: "x509af.notAfter",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509af.notAfter"),
    },
    FieldDef {
        name: "x509af.subject",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509af.subject"),
    },
    FieldDef {
        name: "x509af.rdnSequence",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509af.rdnSequence"),
    },
    FieldDef {
        name: "x509af.subjectPublicKeyInfo_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.subjectPublicKeyInfo_element"),
    },
    FieldDef {
        name: "x509af.extensions",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509af.extensions"),
    },
    FieldDef {
        name: "x509af.Extension_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.Extension_element"),
    },
    FieldDef {
        name: "x509af.utcTime",
        ty: FieldType::Str,
        source: Source::Direct("x509af.utcTime"),
    },
    FieldDef {
        name: "x509af.DSS_Params_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.DSS_Params_element"),
    },
    FieldDef {
        name: "pkcs1.RSASSA_PSS_params_element",
        ty: FieldType::Bool,
        source: Source::Present("pkcs1.RSASSA_PSS_params_element"),
    },
    FieldDef {
        name: "pkixalgs.RSASSA_PSS_params_element",
        ty: FieldType::Bool,
        source: Source::Present("pkixalgs.RSASSA_PSS_params_element"),
    },
    FieldDef {
        name: "pkcs1.hashAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("pkcs1.hashAlgorithm_element"),
    },
    FieldDef {
        name: "pkixalgs.hashAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("pkixalgs.hashAlgorithm_element"),
    },
    FieldDef {
        name: "pkcs1.maskGenAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("pkcs1.maskGenAlgorithm_element"),
    },
    FieldDef {
        name: "pkixalgs.maskGenAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("pkixalgs.maskGenAlgorithm_element"),
    },
    FieldDef {
        name: "pkcs1.HashAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("pkcs1.HashAlgorithm_element"),
    },
    FieldDef {
        name: "pkixalgs.HashAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("pkixalgs.HashAlgorithm_element"),
    },
    FieldDef {
        name: "pkcs1.saltLength",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.saltLength"),
    },
    FieldDef {
        name: "pkixalgs.saltLength",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.saltLength"),
    },
    FieldDef {
        name: "pkcs1.trailerField",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.trailerField"),
    },
    FieldDef {
        name: "pkixalgs.trailerField",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.trailerField"),
    },
    FieldDef {
        name: "pkcs1.ECParameters",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.ECParameters"),
    },
    FieldDef {
        name: "pkixalgs.ECParameters",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.ECParameters"),
    },
    FieldDef {
        name: "pkcs1.specifiedCurve_element",
        ty: FieldType::Bool,
        source: Source::Present("pkcs1.specifiedCurve_element"),
    },
    FieldDef {
        name: "pkixalgs.specifiedCurve_element",
        ty: FieldType::Bool,
        source: Source::Present("pkixalgs.specifiedCurve_element"),
    },
    FieldDef {
        name: "pkcs1.version",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.version"),
    },
    FieldDef {
        name: "pkixalgs.version",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.version"),
    },
    FieldDef {
        name: "pkcs1.fieldID_element",
        ty: FieldType::Bool,
        source: Source::Present("pkcs1.fieldID_element"),
    },
    FieldDef {
        name: "pkixalgs.fieldID_element",
        ty: FieldType::Bool,
        source: Source::Present("pkixalgs.fieldID_element"),
    },
    FieldDef {
        name: "pkcs1.Prime_p",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.Prime_p"),
    },
    FieldDef {
        name: "pkixalgs.Prime_p",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.Prime_p"),
    },
    FieldDef {
        name: "pkcs1.curve_element",
        ty: FieldType::Bool,
        source: Source::Present("pkcs1.curve_element"),
    },
    FieldDef {
        name: "pkixalgs.curve_element",
        ty: FieldType::Bool,
        source: Source::Present("pkixalgs.curve_element"),
    },
    FieldDef {
        name: "pkcs1.order",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.order"),
    },
    FieldDef {
        name: "pkixalgs.order",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.order"),
    },
    FieldDef {
        name: "pkcs1.cofactor",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.cofactor"),
    },
    FieldDef {
        name: "pkixalgs.cofactor",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.cofactor"),
    },
    FieldDef {
        name: "x509af.algorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("x509af.algorithm_element"),
    },
    FieldDef {
        name: "x509af.subjectPublicKey.rsa",
        ty: FieldType::Bool,
        source: Source::Present("x509af.subjectPublicKey.rsa"),
    },
    FieldDef {
        name: "pkcs1.publicExponent",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkcs1.publicExponent"),
    },
    FieldDef {
        name: "pkixalgs.publicExponent",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkixalgs.publicExponent"),
    },
    FieldDef {
        name: "x509if.RDNSequence_item",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509if.RDNSequence_item"),
    },
    FieldDef {
        name: "x509if.RelativeDistinguishedName_item_element",
        ty: FieldType::Bool,
        source: Source::Present("x509if.RelativeDistinguishedName_item_element"),
    },
    FieldDef {
        name: "x509sat.teletexString",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.teletexString"),
    },
    FieldDef {
        name: "x509sat.printableString",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.printableString"),
    },
    FieldDef {
        name: "x509sat.universalString",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.universalString"),
    },
    FieldDef {
        name: "x509sat.bmpString",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.bmpString"),
    },
    FieldDef {
        name: "x509sat.uTF8String",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.uTF8String"),
    },
    FieldDef {
        name: "x509sat.DirectoryString",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509sat.DirectoryString"),
    },
    FieldDef {
        name: "x509ce.GeneralName",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.GeneralName"),
    },
    FieldDef {
        name: "x509ce.otherName_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.otherName_element"),
    },
    FieldDef {
        name: "x509ce.rfc822Name",
        ty: FieldType::Str,
        source: Source::Direct("x509ce.rfc822Name"),
    },
    FieldDef {
        name: "x509ce.dNSName",
        ty: FieldType::Str,
        source: Source::Direct("x509ce.dNSName"),
    },
    FieldDef {
        name: "x509ce.x400Address_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.x400Address_element"),
    },
    FieldDef {
        name: "x509ce.directoryName",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.directoryName"),
    },
    FieldDef {
        name: "x509ce.ediPartyName_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.ediPartyName_element"),
    },
    FieldDef {
        name: "x509ce.uniformResourceIdentifier",
        ty: FieldType::Str,
        source: Source::Direct("x509ce.uniformResourceIdentifier"),
    },
    FieldDef {
        name: "x509sat.UTF8String",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.UTF8String"),
    },
    FieldDef {
        name: "pkixqualified.XmppAddr",
        ty: FieldType::Str,
        source: Source::Direct("pkixqualified.XmppAddr"),
    },
    FieldDef {
        name: "pkixqualified.SRVName",
        ty: FieldType::Str,
        source: Source::Direct("pkixqualified.SRVName"),
    },
    FieldDef {
        name: "x509ce.IPAddress.ipv4",
        ty: FieldType::Ipv4,
        source: Source::Direct("x509ce.IPAddress.ipv4"),
    },
    FieldDef {
        name: "x509ce.IPAddress.ipv4_mask",
        ty: FieldType::Ipv4,
        source: Source::Direct("x509ce.IPAddress.ipv4_mask"),
    },
    FieldDef {
        name: "x509ce.IPAddress.ipv6",
        ty: FieldType::Ipv6,
        source: Source::Direct("x509ce.IPAddress.ipv6"),
    },
    FieldDef {
        name: "x509ce.IPAddress.ipv6_mask",
        ty: FieldType::Ipv6,
        source: Source::Direct("x509ce.IPAddress.ipv6_mask"),
    },
    FieldDef {
        name: "x509af.critical",
        ty: FieldType::Bool,
        source: Source::Direct("x509af.critical"),
    },
    FieldDef {
        name: "x509ce.AttributesSyntax",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.AttributesSyntax"),
    },
    FieldDef {
        name: "x509ce.Attribute_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.Attribute_element"),
    },
    FieldDef {
        name: "x509if.values",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509if.values"),
    },
    FieldDef {
        name: "x509ce.PrivateKeyUsagePeriod_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.PrivateKeyUsagePeriod_element"),
    },
    FieldDef {
        name: "x509ce.GeneralNames",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.GeneralNames"),
    },
    FieldDef {
        name: "x509ce.BasicConstraintsSyntax_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.BasicConstraintsSyntax_element"),
    },
    FieldDef {
        name: "x509ce.cA",
        ty: FieldType::Bool,
        source: Source::Direct("x509ce.cA"),
    },
    FieldDef {
        name: "ocsp.responseStatus",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.responseStatus"),
    },
    FieldDef {
        name: "ocsp.responseBytes_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.responseBytes_element"),
    },
    FieldDef {
        name: "ocsp.responseType.id",
        ty: FieldType::Str,
        source: Source::Direct("ocsp.responseType.id"),
    },
    FieldDef {
        name: "ocsp.BasicOCSPResponse_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.BasicOCSPResponse_element"),
    },
    FieldDef {
        name: "ocsp.tbsResponseData_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.tbsResponseData_element"),
    },
    FieldDef {
        name: "ocsp.signatureAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.signatureAlgorithm_element"),
    },
    FieldDef {
        name: "ocsp.certs",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.certs"),
    },
    FieldDef {
        name: "ocsp.Certificate_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.Certificate_element"),
    },
    FieldDef {
        name: "ocsp.version",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.version"),
    },
    FieldDef {
        name: "ocsp.responderID",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.responderID"),
    },
    FieldDef {
        name: "ocsp.byName",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.byName"),
    },
    FieldDef {
        name: "ocsp.responses",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.responses"),
    },
    FieldDef {
        name: "ocsp.SingleResponse_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.SingleResponse_element"),
    },
    FieldDef {
        name: "ocsp.responseExtensions",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.responseExtensions"),
    },
    FieldDef {
        name: "ocsp.certID_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.certID_element"),
    },
    FieldDef {
        name: "ocsp.hashAlgorithm_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.hashAlgorithm_element"),
    },
    FieldDef {
        name: "ocsp.certStatus",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.certStatus"),
    },
    FieldDef {
        name: "ocsp.good_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.good_element"),
    },
    FieldDef {
        name: "ocsp.revoked_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.revoked_element"),
    },
    FieldDef {
        name: "ocsp.revocationReason",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.revocationReason"),
    },
    FieldDef {
        name: "ocsp.unknown_element",
        ty: FieldType::Bool,
        source: Source::Present("ocsp.unknown_element"),
    },
    FieldDef {
        name: "ocsp.singleExtensions",
        ty: FieldType::Uint(32),
        source: Source::Direct("ocsp.singleExtensions"),
    },
    FieldDef {
        name: "pkix1explicit.Extension_element",
        ty: FieldType::Bool,
        source: Source::Present("pkix1explicit.Extension_element"),
    },
    FieldDef {
        name: "pkix1explicit.critical",
        ty: FieldType::Bool,
        source: Source::Direct("pkix1explicit.critical"),
    },
    FieldDef {
        name: "x509ce.CRLNumber",
        ty: FieldType::Uint(64),
        source: Source::Direct("x509ce.CRLNumber"),
    },
    FieldDef {
        name: "x509ce.CRLReason",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.CRLReason"),
    },
    FieldDef {
        name: "x509ce.pathLenConstraint",
        ty: FieldType::Uint(64),
        source: Source::Direct("x509ce.pathLenConstraint"),
    },
    FieldDef {
        name: "x509ce.CRLDistPointsSyntax",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.CRLDistPointsSyntax"),
    },
    FieldDef {
        name: "x509ce.DistributionPoint_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.DistributionPoint_element"),
    },
    FieldDef {
        name: "x509ce.PolicyMappingsSyntax",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.PolicyMappingsSyntax"),
    },
    FieldDef {
        name: "x509ce.PolicyMappingsSyntax_item_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.PolicyMappingsSyntax_item_element"),
    },
    FieldDef {
        name: "x509ce.AuthorityKeyIdentifier_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.AuthorityKeyIdentifier_element"),
    },
    FieldDef {
        name: "x509ce.authorityCertIssuer",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.authorityCertIssuer"),
    },
    FieldDef {
        name: "x509ce.PolicyConstraintsSyntax_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.PolicyConstraintsSyntax_element"),
    },
    FieldDef {
        name: "x509ce.requireExplicitPolicy",
        ty: FieldType::Uint(64),
        source: Source::Direct("x509ce.requireExplicitPolicy"),
    },
    FieldDef {
        name: "x509ce.inhibitPolicyMapping",
        ty: FieldType::Uint(64),
        source: Source::Direct("x509ce.inhibitPolicyMapping"),
    },
    FieldDef {
        name: "x509ce.KeyPurposeIDs",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.KeyPurposeIDs"),
    },
    FieldDef {
        name: "x509ce.SkipCerts",
        ty: FieldType::Uint(64),
        source: Source::Direct("x509ce.SkipCerts"),
    },
    FieldDef {
        name: "pkix1implicit.AuthorityInfoAccessSyntax",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkix1implicit.AuthorityInfoAccessSyntax"),
    },
    FieldDef {
        name: "pkix1implicit.AccessDescription_element",
        ty: FieldType::Bool,
        source: Source::Present("pkix1implicit.AccessDescription_element"),
    },
    FieldDef {
        name: "pkix1implicit.accessLocation",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkix1implicit.accessLocation"),
    },
    FieldDef {
        name: "pkix1explicit.Features",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkix1explicit.Features"),
    },
    FieldDef {
        name: "pkix1explicit.Features_item",
        ty: FieldType::Uint(16),
        source: Source::Direct("pkix1explicit.Features_item"),
    },
    FieldDef {
        name: "x509sat.BMPString",
        ty: FieldType::Str,
        source: Source::Direct("x509sat.BMPString"),
    },
    FieldDef {
        name: "x509sat.Integer",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509sat.Integer"),
    },
    FieldDef {
        name: "x509ce.CertificateTemplate_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.CertificateTemplate_element"),
    },
    FieldDef {
        name: "x509ce.templateMajorVersion",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.templateMajorVersion"),
    },
    FieldDef {
        name: "x509ce.templateMinorVersion",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.templateMinorVersion"),
    },
    FieldDef {
        name: "ns_cert_exts.BaseUrl",
        ty: FieldType::Str,
        source: Source::Direct("ns_cert_exts.BaseUrl"),
    },
    FieldDef {
        name: "ns_cert_exts.RevocationUrl",
        ty: FieldType::Str,
        source: Source::Direct("ns_cert_exts.RevocationUrl"),
    },
    FieldDef {
        name: "ns_cert_exts.CaRevocationUrl",
        ty: FieldType::Str,
        source: Source::Direct("ns_cert_exts.CaRevocationUrl"),
    },
    FieldDef {
        name: "ns_cert_exts.CertRenewalUrl",
        ty: FieldType::Str,
        source: Source::Direct("ns_cert_exts.CertRenewalUrl"),
    },
    FieldDef {
        name: "ns_cert_exts.CaPolicyUrl",
        ty: FieldType::Str,
        source: Source::Direct("ns_cert_exts.CaPolicyUrl"),
    },
    FieldDef {
        name: "ns_cert_exts.SslServerName",
        ty: FieldType::Str,
        source: Source::Direct("ns_cert_exts.SslServerName"),
    },
    FieldDef {
        name: "ns_cert_exts.Comment",
        ty: FieldType::Str,
        source: Source::Direct("ns_cert_exts.Comment"),
    },
    FieldDef {
        name: "x509ce.NameConstraintsSyntax_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.NameConstraintsSyntax_element"),
    },
    FieldDef {
        name: "x509ce.permittedSubtrees",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.permittedSubtrees"),
    },
    FieldDef {
        name: "x509ce.excludedSubtrees",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.excludedSubtrees"),
    },
    FieldDef {
        name: "x509ce.GeneralSubtree_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.GeneralSubtree_element"),
    },
    FieldDef {
        name: "x509ce.base",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.base"),
    },
    FieldDef {
        name: "x509ce.minimum",
        ty: FieldType::Uint(64),
        source: Source::Direct("x509ce.minimum"),
    },
    FieldDef {
        name: "x509ce.maximum",
        ty: FieldType::Uint(64),
        source: Source::Direct("x509ce.maximum"),
    },
    FieldDef {
        name: "x509ce.distributionPoint",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.distributionPoint"),
    },
    FieldDef {
        name: "x509ce.fullName",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.fullName"),
    },
    FieldDef {
        name: "x509ce.nameRelativeToCRLIssuer",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.nameRelativeToCRLIssuer"),
    },
    FieldDef {
        name: "x509ce.cRLIssuer",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.cRLIssuer"),
    },
    FieldDef {
        name: "x509ce.CertificatePoliciesSyntax",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.CertificatePoliciesSyntax"),
    },
    FieldDef {
        name: "x509ce.PolicyInformation_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.PolicyInformation_element"),
    },
    FieldDef {
        name: "x509ce.policyQualifiers",
        ty: FieldType::Uint(32),
        source: Source::Direct("x509ce.policyQualifiers"),
    },
    FieldDef {
        name: "x509ce.PolicyQualifierInfo_element",
        ty: FieldType::Bool,
        source: Source::Present("x509ce.PolicyQualifierInfo_element"),
    },
    FieldDef {
        name: "pkix1explicit.DirectoryString",
        ty: FieldType::Str,
        source: Source::Direct("pkix1explicit.DirectoryString"),
    },
    FieldDef {
        name: "pkix1implicit.UserNotice_element",
        ty: FieldType::Bool,
        source: Source::Present("pkix1implicit.UserNotice_element"),
    },
    FieldDef {
        name: "pkix1implicit.noticeRef_element",
        ty: FieldType::Bool,
        source: Source::Present("pkix1implicit.noticeRef_element"),
    },
    FieldDef {
        name: "pkix1implicit.organization",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkix1implicit.organization"),
    },
    FieldDef {
        name: "pkix1implicit.noticeNumbers",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkix1implicit.noticeNumbers"),
    },
    FieldDef {
        name: "pkix1implicit.noticeNumbers_item",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkix1implicit.noticeNumbers_item"),
    },
    FieldDef {
        name: "pkix1implicit.explicitText",
        ty: FieldType::Uint(32),
        source: Source::Direct("pkix1implicit.explicitText"),
    },
    FieldDef {
        name: "pkix1implicit.ia5String",
        ty: FieldType::Str,
        source: Source::Direct("pkix1implicit.ia5String"),
    },
    FieldDef {
        name: "pkix1implicit.visibleString",
        ty: FieldType::Str,
        source: Source::Direct("pkix1implicit.visibleString"),
    },
    FieldDef {
        name: "pkix1implicit.bmpString",
        ty: FieldType::Str,
        source: Source::Direct("pkix1implicit.bmpString"),
    },
    FieldDef {
        name: "pkix1implicit.utf8String",
        ty: FieldType::Str,
        source: Source::Direct("pkix1implicit.utf8String"),
    },
    FieldDef {
        name: "tls.compress_certificate.algorithm",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.compress_certificate.algorithm"),
    },
    FieldDef {
        name: "tls.compress_certificate.algorithms_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.compress_certificate.algorithms_length"),
    },
    FieldDef {
        name: "tls.compress_certificate.compressed_certificate_message.length",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.compress_certificate.compressed_certificate_message.length"),
    },
    FieldDef {
        name: "tls.compress_certificate.uncompressed_length",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.compress_certificate.uncompressed_length"),
    },
    FieldDef {
        name: "tls.early_data.max_early_data_size",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.early_data.max_early_data_size"),
    },
    FieldDef {
        name: "tls.ech.client_hello_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.ech.client_hello_type"),
    },
    FieldDef {
        name: "tls.ech.config_id",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.ech.config_id"),
    },
    FieldDef {
        name: "tls.ech.echconfig",
        ty: FieldType::Bool,
        source: Source::Present("tls.ech.echconfig"),
    },
    FieldDef {
        name: "tls.ech.echconfig.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.echconfig.length"),
    },
    FieldDef {
        name: "tls.ech.echconfig.version",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.echconfig.version"),
    },
    FieldDef {
        name: "tls.ech.echconfigcontents.extensions_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.echconfigcontents.extensions_length"),
    },
    FieldDef {
        name: "tls.ech.echconfigcontents.maximum_name_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.ech.echconfigcontents.maximum_name_length"),
    },
    FieldDef {
        name: "tls.ech.echconfigcontents.public_name",
        ty: FieldType::Str,
        source: Source::Direct("tls.ech.echconfigcontents.public_name"),
    },
    FieldDef {
        name: "tls.ech.echconfigcontents.public_name_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.ech.echconfigcontents.public_name_length"),
    },
    FieldDef {
        name: "tls.ech.echconfiglist_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.echconfiglist_length"),
    },
    FieldDef {
        name: "tls.ech.enc_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.enc_length"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig",
        ty: FieldType::Bool,
        source: Source::Present("tls.ech.hpke.keyconfig"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.cipher_suite",
        ty: FieldType::Bool,
        source: Source::Present("tls.ech.hpke.keyconfig.cipher_suite"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.cipher_suite.aead_id",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.hpke.keyconfig.cipher_suite.aead_id"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.cipher_suite.kdf_id",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.hpke.keyconfig.cipher_suite.kdf_id"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.cipher_suites",
        ty: FieldType::Bool,
        source: Source::Present("tls.ech.hpke.keyconfig.cipher_suites"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.cipher_suites_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.hpke.keyconfig.cipher_suites_length"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.config_id",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.ech.hpke.keyconfig.config_id"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.kem_id",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.hpke.keyconfig.kem_id"),
    },
    FieldDef {
        name: "tls.ech.hpke.keyconfig.public_key_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.hpke.keyconfig.public_key_length"),
    },
    FieldDef {
        name: "tls.ech.payload_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.ech.payload_length"),
    },
    FieldDef {
        name: "tls.ech.retry_configs",
        ty: FieldType::Bool,
        source: Source::Present("tls.ech.retry_configs"),
    },
    FieldDef {
        name: "tls.ech_echconfig_invalid_version",
        ty: FieldType::Bool,
        source: Source::Present("tls.ech_echconfig_invalid_version"),
    },
    FieldDef {
        name: "tls.extension.oid_filters.oid_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.extension.oid_filters.oid_length"),
    },
    FieldDef {
        name: "tls.extension.oid_filters.values_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.extension.oid_filters.values_length"),
    },
    FieldDef {
        name: "tls.handshake",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake"),
    },
    FieldDef {
        name: "tls.handshake.cert_type.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.cert_type.type"),
    },
    FieldDef {
        name: "tls.handshake.cert_type.types",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.cert_type.types"),
    },
    FieldDef {
        name: "tls.handshake.cert_type.types_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.cert_type.types_len"),
    },
    FieldDef {
        name: "tls.handshake.cert_types",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.cert_types"),
    },
    FieldDef {
        name: "tls.handshake.cert_url.padding",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.cert_url.padding"),
    },
    FieldDef {
        name: "tls.handshake.cert_url.url",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.cert_url.url"),
    },
    FieldDef {
        name: "tls.handshake.cert_url.url_hash",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.cert_url.url_hash"),
    },
    FieldDef {
        name: "tls.handshake.cert_url.url_hash_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.cert_url.url_hash_len"),
    },
    FieldDef {
        name: "tls.handshake.cert_url.url_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.cert_url.url_len"),
    },
    FieldDef {
        name: "tls.handshake.cert_url_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.cert_url_type"),
    },
    FieldDef {
        name: "tls.handshake.certificate_request_context_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.certificate_request_context_length"),
    },
    FieldDef {
        name: "tls.handshake.ciphersuites",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.ciphersuites"),
    },
    FieldDef {
        name: "tls.handshake.comp_methods",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.comp_methods"),
    },
    FieldDef {
        name: "tls.handshake.cred.pubkey_len",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.cred.pubkey_len"),
    },
    FieldDef {
        name: "tls.handshake.cred.signature_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.cred.signature_len"),
    },
    FieldDef {
        name: "tls.handshake.cred.valid_time",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.cred.valid_time"),
    },
    FieldDef {
        name: "tls.handshake.dnames",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.dnames"),
    },
    FieldDef {
        name: "tls.handshake.exponent_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.exponent_len"),
    },
    FieldDef {
        name: "tls.handshake.extension",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extension"),
    },
    FieldDef {
        name: "tls.handshake.extension.heartbeat.mode",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extension.heartbeat.mode"),
    },
    FieldDef {
        name: "tls.handshake.extensions.cookie_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions.cookie_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.binder",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extensions.psk.binder"),
    },
    FieldDef {
        name: "tls.handshake.extensions.psk.binder.binder_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions.psk.binder.binder_length"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alpn_list",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extensions_alpn_list"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alps_alpn_list",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extensions_alps_alpn_list"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alps_alpn_str",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.extensions_alps_alpn_str"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alps_alpn_str_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_alps_alpn_str_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_alps_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_alps_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_ec_point_formats",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extensions_ec_point_formats"),
    },
    FieldDef {
        name: "tls.handshake.extensions_ech_outer_extensions",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extensions_ech_outer_extensions"),
    },
    FieldDef {
        name: "tls.handshake.extensions_ech_outer_extensions_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_ech_outer_extensions_length"),
    },
    FieldDef {
        name: "tls.handshake.extensions_npn",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.extensions_npn"),
    },
    FieldDef {
        name: "tls.handshake.extensions_npn_str_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_npn_str_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_srp_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_srp_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_srp_username",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.extensions_srp_username"),
    },
    FieldDef {
        name: "tls.handshake.extensions_status_request_exts_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_status_request_exts_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_status_request_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_status_request_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_status_request_list_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_status_request_list_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_status_request_responder_ids_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.extensions_status_request_responder_ids_len"),
    },
    FieldDef {
        name: "tls.handshake.extensions_status_request_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.extensions_status_request_type"),
    },
    FieldDef {
        name: "tls.handshake.extensions_supported_groups",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.extensions_supported_groups"),
    },
    FieldDef {
        name: "tls.handshake.fragment",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.fragment"),
    },
    FieldDef {
        name: "tls.handshake.fragment.count",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.fragment.count"),
    },
    FieldDef {
        name: "tls.handshake.fragments",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.fragments"),
    },
    FieldDef {
        name: "tls.handshake.hint_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.hint_len"),
    },
    FieldDef {
        name: "tls.handshake.identity_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.identity_len"),
    },
    FieldDef {
        name: "tls.handshake.key_update.request_update",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.key_update.request_update"),
    },
    FieldDef {
        name: "tls.handshake.legacy_version",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.legacy_version"),
    },
    FieldDef {
        name: "tls.handshake.max_fragment_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.max_fragment_length"),
    },
    FieldDef {
        name: "tls.handshake.modulus_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.modulus_len"),
    },
    FieldDef {
        name: "tls.handshake.npn_padding_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.npn_padding_len"),
    },
    FieldDef {
        name: "tls.handshake.npn_selected_protocol",
        ty: FieldType::Str,
        source: Source::Direct("tls.handshake.npn_selected_protocol"),
    },
    FieldDef {
        name: "tls.handshake.npn_selected_protocol_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.npn_selected_protocol_len"),
    },
    FieldDef {
        name: "tls.handshake.ocsp_response_len",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.ocsp_response_len"),
    },
    FieldDef {
        name: "tls.handshake.ocsp_response_list_len",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.ocsp_response_list_len"),
    },
    FieldDef {
        name: "tls.handshake.session_ticket_age_add",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.handshake.session_ticket_age_add"),
    },
    FieldDef {
        name: "tls.handshake.session_ticket_nonce_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.session_ticket_nonce_length"),
    },
    FieldDef {
        name: "tls.handshake.sig_hash_algs",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.sig_hash_algs"),
    },
    FieldDef {
        name: "tls.handshake.status_request.undecoded",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.status_request.undecoded"),
    },
    FieldDef {
        name: "tls.handshake.trusted_ca.key",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.trusted_ca.key"),
    },
    FieldDef {
        name: "tls.handshake.trusted_ca.key_dname",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.trusted_ca.key_dname"),
    },
    FieldDef {
        name: "tls.handshake.trusted_ca.key_dname_len",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.trusted_ca.key_dname_len"),
    },
    FieldDef {
        name: "tls.handshake.trusted_ca.key_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.handshake.trusted_ca.key_type"),
    },
    FieldDef {
        name: "tls.handshake.trusted_ca.keys",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.trusted_ca.keys"),
    },
    FieldDef {
        name: "tls.handshake.trusted_ca.keys_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.handshake.trusted_ca.keys_length"),
    },
    FieldDef {
        name: "tls.handshake.verify_data",
        ty: FieldType::Bool,
        source: Source::Present("tls.handshake.verify_data"),
    },
    FieldDef {
        name: "tls.heartbeat_message",
        ty: FieldType::Bool,
        source: Source::Present("tls.heartbeat_message"),
    },
    FieldDef {
        name: "tls.heartbeat_message.payload_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.heartbeat_message.payload_length"),
    },
    FieldDef {
        name: "tls.heartbeat_message.payload_length.invalid",
        ty: FieldType::Bool,
        source: Source::Present("tls.heartbeat_message.payload_length.invalid"),
    },
    FieldDef {
        name: "tls.heartbeat_message.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.heartbeat_message.type"),
    },
    FieldDef {
        name: "tls.ignored_unknown_record",
        ty: FieldType::Bool,
        source: Source::Present("tls.ignored_unknown_record"),
    },
    FieldDef {
        name: "tls.malformed.buffer_too_small",
        ty: FieldType::Bool,
        source: Source::Present("tls.malformed.buffer_too_small"),
    },
    FieldDef {
        name: "tls.malformed.trailing_data",
        ty: FieldType::Bool,
        source: Source::Present("tls.malformed.trailing_data"),
    },
    FieldDef {
        name: "tls.malformed.vector_length",
        ty: FieldType::Bool,
        source: Source::Present("tls.malformed.vector_length"),
    },
    FieldDef {
        name: "tls.record",
        ty: FieldType::Bool,
        source: Source::Present("tls.record"),
    },
    FieldDef {
        name: "tls.record.length.invalid",
        ty: FieldType::Bool,
        source: Source::Present("tls.record.length.invalid"),
    },
    FieldDef {
        name: "tls.record_size_limit",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.record_size_limit"),
    },
    FieldDef {
        name: "tls.sct.sct_extensions",
        ty: FieldType::Bool,
        source: Source::Present("tls.sct.sct_extensions"),
    },
    FieldDef {
        name: "tls.sct.sct_extensions_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.sct.sct_extensions_length"),
    },
    FieldDef {
        name: "tls.sct.sct_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.sct.sct_length"),
    },
    FieldDef {
        name: "tls.sct.sct_signature_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.sct.sct_signature_length"),
    },
    FieldDef {
        name: "tls.sct.sct_version",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.sct.sct_version"),
    },
    FieldDef {
        name: "tls.sct.scts_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.sct.scts_length"),
    },
    FieldDef {
        name: "tls.stream",
        ty: FieldType::Uint(32),
        source: Source::Direct("tls.stream"),
    },
    FieldDef {
        name: "tls.esni.suite",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.esni.suite"),
    },
    FieldDef {
        name: "tls.esni.record_digest_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.esni.record_digest_length"),
    },
    FieldDef {
        name: "tls.esni.encrypted_sni_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("tls.esni.encrypted_sni_length"),
    },
    FieldDef {
        name: "tls.token_binding.key_parameter",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.token_binding.key_parameter"),
    },
    FieldDef {
        name: "tls.token_binding.key_parameters",
        ty: FieldType::Bool,
        source: Source::Present("tls.token_binding.key_parameters"),
    },
    FieldDef {
        name: "tls.token_binding.key_parameters_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.token_binding.key_parameters_length"),
    },
    FieldDef {
        name: "tls.token_binding.version_major",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.token_binding.version_major"),
    },
    FieldDef {
        name: "tls.token_binding.version_minor",
        ty: FieldType::Uint(8),
        source: Source::Direct("tls.token_binding.version_minor"),
    },
    FieldDef {
        name: "dccp.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("dccp.type"),
    },
    FieldDef {
        name: "dccp.port",
        ty: FieldType::Uint(16),
        source: Source::Union(&["dccp.srcport", "dccp.dstport"]),
    },
    FieldDef {
        name: "ospf.version",
        ty: FieldType::Uint(8),
        source: Source::Direct("ospf.version"),
    },
    FieldDef {
        name: "ospf.msg",
        ty: FieldType::Uint(8),
        source: Source::Direct("ospf.msg"),
    },
    FieldDef {
        name: "ospf.packet_length",
        ty: FieldType::Uint(16),
        source: Source::Direct("ospf.packet_length"),
    },
    FieldDef {
        name: "ospf.srcrouter",
        ty: FieldType::Ipv4,
        source: Source::Direct("ospf.srcrouter"),
    },
    FieldDef {
        name: "ospf.area_id",
        ty: FieldType::Ipv4,
        source: Source::Direct("ospf.area_id"),
    },
    FieldDef {
        name: "sctp.srcport",
        ty: FieldType::Uint(16),
        source: Source::Direct("sctp.srcport"),
    },
    FieldDef {
        name: "sctp.dstport",
        ty: FieldType::Uint(16),
        source: Source::Direct("sctp.dstport"),
    },
    FieldDef {
        name: "sctp.port",
        ty: FieldType::Uint(16),
        source: Source::Union(&["sctp.srcport", "sctp.dstport"]),
    },
    FieldDef {
        name: "sctp.verification_tag",
        ty: FieldType::Uint(32),
        source: Source::Direct("sctp.verification_tag"),
    },
    FieldDef {
        name: "vrrp.typever",
        ty: FieldType::Uint(8),
        source: Source::Direct("vrrp.typever"),
    },
    FieldDef {
        name: "vrrp.version",
        ty: FieldType::Uint(8),
        source: Source::Direct("vrrp.version"),
    },
    FieldDef {
        name: "vrrp.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("vrrp.type"),
    },
    FieldDef {
        name: "vrrp.virt_rtr_id",
        ty: FieldType::Uint(8),
        source: Source::Direct("vrrp.virt_rtr_id"),
    },
    FieldDef {
        name: "vrrp.prio",
        ty: FieldType::Uint(8),
        source: Source::Direct("vrrp.prio"),
    },
    FieldDef {
        name: "vrrp.addr_count",
        ty: FieldType::Uint(8),
        source: Source::Direct("vrrp.addr_count"),
    },
    FieldDef {
        name: "igmp.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("igmp.type"),
    },
    FieldDef {
        name: "igmp.version",
        ty: FieldType::Uint(8),
        source: Source::Direct("igmp.version"),
    },
    FieldDef {
        name: "igmp.maddr",
        ty: FieldType::Ipv4,
        source: Source::Direct("igmp.maddr"),
    },
    FieldDef {
        name: "esp.spi",
        ty: FieldType::Uint(32),
        source: Source::Direct("esp.spi"),
    },
    FieldDef {
        name: "esp.sequence",
        ty: FieldType::Uint(32),
        source: Source::Direct("esp.sequence"),
    },
    FieldDef {
        name: "ah.next_header",
        ty: FieldType::Uint(8),
        source: Source::Direct("ah.next_header"),
    },
    FieldDef {
        name: "ah.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("ah.length"),
    },
    FieldDef {
        name: "ah.reserved",
        ty: FieldType::Bytes,
        source: Source::Direct("ah.reserved"),
    },
    FieldDef {
        name: "ah.icv",
        ty: FieldType::Bytes,
        source: Source::Direct("ah.icv"),
    },
    FieldDef {
        name: "ah.spi",
        ty: FieldType::Uint(32),
        source: Source::Direct("ah.spi"),
    },
    FieldDef {
        name: "ah.sequence",
        ty: FieldType::Uint(32),
        source: Source::Direct("ah.sequence"),
    },
    FieldDef {
        name: "arp.opcode",
        ty: FieldType::Uint(16),
        source: Source::Direct("arp.opcode"),
    },
    FieldDef {
        name: "arp.src.hw_mac",
        ty: FieldType::Mac,
        source: Source::Direct("arp.src.hw_mac"),
    },
    FieldDef {
        name: "arp.src.proto_ipv4",
        ty: FieldType::Ipv4,
        source: Source::Direct("arp.src.proto_ipv4"),
    },
    FieldDef {
        name: "arp.dst.proto_ipv4",
        ty: FieldType::Ipv4,
        source: Source::Direct("arp.dst.proto_ipv4"),
    },
    FieldDef {
        name: "eth.fcs",
        ty: FieldType::Uint(32),
        source: Source::Direct("eth.fcs"),
    },
    FieldDef {
        name: "eth.fcs.status",
        ty: FieldType::Uint(8),
        source: Source::Direct("eth.fcs.status"),
    },
    FieldDef {
        name: "eth.padding",
        ty: FieldType::Bytes,
        source: Source::Direct("eth.padding"),
    },
    FieldDef {
        name: "eth.trailer",
        ty: FieldType::Bytes,
        source: Source::Direct("eth.trailer"),
    },
    FieldDef {
        name: "vlan.trailer",
        ty: FieldType::Str,
        source: Source::Direct("vlan.trailer"),
    },
    FieldDef {
        name: "eth.len",
        ty: FieldType::Uint(16),
        source: Source::Direct("eth.len"),
    },
    FieldDef {
        name: "eth.invalid_lentype",
        ty: FieldType::Uint(16),
        source: Source::Direct("eth.invalid_lentype"),
    },
    FieldDef {
        name: "eth.dst.oui",
        ty: FieldType::Uint(24),
        source: Source::Direct("eth.dst.oui"),
    },
    FieldDef {
        name: "eth.src.oui",
        ty: FieldType::Uint(24),
        source: Source::Direct("eth.src.oui"),
    },
    FieldDef {
        name: "eth.addr.oui",
        ty: FieldType::Uint(24),
        source: Source::Direct("eth.addr.oui"),
    },
    FieldDef {
        name: "eth.dst.ig",
        ty: FieldType::Bool,
        source: Source::Bits("eth.dst.oui", 0x1_0000, 16),
    },
    FieldDef {
        name: "eth.dst.lg",
        ty: FieldType::Bool,
        source: Source::Bits("eth.dst.oui", 0x2_0000, 17),
    },
    FieldDef {
        name: "eth.src.ig",
        ty: FieldType::Bool,
        source: Source::Bits("eth.src.oui", 0x1_0000, 16),
    },
    FieldDef {
        name: "eth.src.lg",
        ty: FieldType::Bool,
        source: Source::Bits("eth.src.oui", 0x2_0000, 17),
    },
    FieldDef {
        name: "eth.ig",
        ty: FieldType::Bool,
        source: Source::Bits("eth.addr.oui", 0x1_0000, 16),
    },
    FieldDef {
        name: "eth.lg",
        ty: FieldType::Bool,
        source: Source::Bits("eth.addr.oui", 0x2_0000, 17),
    },
    FieldDef {
        name: "vlan.priority",
        ty: FieldType::Uint(16),
        source: Source::Bits("vlan.tci", 0xe000, 13),
    },
    FieldDef {
        name: "vlan.dei",
        ty: FieldType::Bool,
        source: Source::Bits("vlan.tci", 0x1000, 12),
    },
    FieldDef {
        name: "vlan.id",
        ty: FieldType::Uint(16),
        source: Source::Bits("vlan.tci", 0xfff, 0),
    },
    FieldDef {
        name: "vlan.etype",
        ty: FieldType::Uint(16),
        source: Source::Direct("vlan.etype"),
    },
    FieldDef {
        name: "vlan.len",
        ty: FieldType::Uint(16),
        source: Source::Direct("vlan.len"),
    },
    FieldDef {
        name: "ieee8021ad.priority",
        ty: FieldType::Uint(16),
        source: Source::Bits("ieee8021ad.tci", 0xe000, 13),
    },
    FieldDef {
        name: "ieee8021ad.dei",
        ty: FieldType::Uint(16),
        source: Source::Bits("ieee8021ad.tci", 0x1000, 12),
    },
    FieldDef {
        name: "ieee8021ad.id",
        ty: FieldType::Uint(16),
        source: Source::Bits("ieee8021ad.itci", 0xfff, 0),
    },
    FieldDef {
        name: "ieee8021ad.svid",
        ty: FieldType::Uint(16),
        source: Source::Bits("ieee8021ad.stci", 0xfff, 0),
    },
    FieldDef {
        name: "ieee8021ad.cvid",
        ty: FieldType::Uint(16),
        source: Source::Bits("ieee8021ad.ctci", 0xfff, 0),
    },
    FieldDef {
        name: "arp.hw.type",
        ty: FieldType::Uint(16),
        source: Source::Direct("arp.hw.type"),
    },
    FieldDef {
        name: "arp.proto.type",
        ty: FieldType::Uint(16),
        source: Source::Direct("arp.proto.type"),
    },
    FieldDef {
        name: "arp.hw.size",
        ty: FieldType::Uint(8),
        source: Source::Direct("arp.hw.size"),
    },
    FieldDef {
        name: "arp.proto.size",
        ty: FieldType::Uint(8),
        source: Source::Direct("arp.proto.size"),
    },
    FieldDef {
        name: "arp.dst.hw_mac",
        ty: FieldType::Mac,
        source: Source::Direct("arp.dst.hw_mac"),
    },
    FieldDef {
        name: "arp.isgratuitous",
        ty: FieldType::Bool,
        source: Source::True("arp.isgratuitous"),
    },
    FieldDef {
        name: "arp.isprobe",
        ty: FieldType::Bool,
        source: Source::True("arp.isprobe"),
    },
    FieldDef {
        name: "arp.isannouncement",
        ty: FieldType::Bool,
        source: Source::True("arp.isannouncement"),
    },
    FieldDef {
        name: "ip.version",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.version"),
    },
    FieldDef {
        name: "ip.hdr_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.hdr_len"),
    },
    FieldDef {
        name: "ip.len",
        ty: FieldType::Uint(16),
        source: Source::Direct("ip.len"),
    },
    FieldDef {
        name: "ip.id",
        ty: FieldType::Uint(16),
        source: Source::Direct("ip.id"),
    },
    FieldDef {
        name: "ip.flags",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.flags"),
    },
    FieldDef {
        name: "ip.frag_offset",
        ty: FieldType::Uint(16),
        source: Source::Direct("ip.frag_offset"),
    },
    FieldDef {
        name: "ip.ttl",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.ttl"),
    },
    FieldDef {
        name: "ip.proto",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.proto"),
    },
    FieldDef {
        name: "ip.checksum",
        ty: FieldType::Uint(16),
        source: Source::Direct("ip.checksum"),
    },
    FieldDef {
        name: "ip.src",
        ty: FieldType::Ipv4,
        source: Source::Direct("ip.src"),
    },
    FieldDef {
        name: "ip.dst",
        ty: FieldType::Ipv4,
        source: Source::Direct("ip.dst"),
    },
    FieldDef {
        name: "ip.dsfield",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.dsfield"),
    },
    FieldDef {
        name: "ip.dsfield.dscp",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.dsfield.dscp"),
    },
    FieldDef {
        name: "ip.dsfield.ecn",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.dsfield.ecn"),
    },
    FieldDef {
        name: "ip.checksum.status",
        ty: FieldType::Uint(8),
        source: Source::Direct("ip.checksum.status"),
    },
    FieldDef {
        name: "ip.fragment.overlap",
        ty: FieldType::Bool,
        source: Source::Direct("ip.fragment.overlap"),
    },
    FieldDef {
        name: "ip.fragment.overlap.conflict",
        ty: FieldType::Bool,
        source: Source::Direct("ip.fragment.overlap.conflict"),
    },
    FieldDef {
        name: "ip.fragment.multipletails",
        ty: FieldType::Bool,
        source: Source::Direct("ip.fragment.multipletails"),
    },
    FieldDef {
        name: "ip.fragment.toolongfragment",
        ty: FieldType::Bool,
        source: Source::Direct("ip.fragment.toolongfragment"),
    },
    FieldDef {
        name: "ip.fragment.error",
        ty: FieldType::Uint(32),
        source: Source::Direct("ip.fragment.error"),
    },
    FieldDef {
        name: "ip.fragment.count",
        ty: FieldType::Uint(32),
        source: Source::Direct("ip.fragment.count"),
    },
    FieldDef {
        name: "ip.fragment",
        ty: FieldType::Uint(32),
        source: Source::Direct("ip.fragment"),
    },
    FieldDef {
        name: "ip.reassembled_in",
        ty: FieldType::Uint(32),
        source: Source::Direct("ip.reassembled_in"),
    },
    FieldDef {
        name: "ip.reassembled.length",
        ty: FieldType::Uint(32),
        source: Source::Direct("ip.reassembled.length"),
    },
    FieldDef {
        name: "ipv6.fragment.overlap",
        ty: FieldType::Bool,
        source: Source::Direct("ipv6.fragment.overlap"),
    },
    FieldDef {
        name: "ipv6.fragment.overlap.conflict",
        ty: FieldType::Bool,
        source: Source::Direct("ipv6.fragment.overlap.conflict"),
    },
    FieldDef {
        name: "ipv6.fragment.multipletails",
        ty: FieldType::Bool,
        source: Source::Direct("ipv6.fragment.multipletails"),
    },
    FieldDef {
        name: "ipv6.fragment.toolongfragment",
        ty: FieldType::Bool,
        source: Source::Direct("ipv6.fragment.toolongfragment"),
    },
    FieldDef {
        name: "ipv6.fragment.error",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.fragment.error"),
    },
    FieldDef {
        name: "ipv6.fragment.count",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.fragment.count"),
    },
    FieldDef {
        name: "ipv6.fragment",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.fragment"),
    },
    FieldDef {
        name: "ipv6.reassembled.in",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.reassembled.in"),
    },
    FieldDef {
        name: "ipv6.reassembled.length",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.reassembled.length"),
    },
    FieldDef {
        name: "ipv6.tclass",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.tclass"),
    },
    FieldDef {
        name: "ipv6.tclass.dscp",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.tclass.dscp"),
    },
    FieldDef {
        name: "ipv6.tclass.ecn",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.tclass.ecn"),
    },
    FieldDef {
        name: "ipv6.flow",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.flow"),
    },
    FieldDef {
        name: "ipv6.fraghdr.nxt",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.fraghdr.nxt"),
    },
    FieldDef {
        name: "ipv6.fraghdr.reserved_octet",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.fraghdr.reserved_octet"),
    },
    FieldDef {
        name: "ipv6.fraghdr.offset",
        ty: FieldType::Uint(16),
        source: Source::Direct("ipv6.fraghdr.offset"),
    },
    FieldDef {
        name: "ipv6.fraghdr.reserved_bits",
        ty: FieldType::Uint(16),
        source: Source::Direct("ipv6.fraghdr.reserved_bits"),
    },
    FieldDef {
        name: "ipv6.fraghdr.more",
        ty: FieldType::Bool,
        source: Source::Direct("ipv6.fraghdr.more"),
    },
    FieldDef {
        name: "ipv6.fraghdr.ident",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.fraghdr.ident"),
    },
    FieldDef {
        name: "ipv6.hopopts.nxt",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.hopopts.nxt"),
    },
    FieldDef {
        name: "ipv6.hopopts.len",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.hopopts.len"),
    },
    FieldDef {
        name: "ipv6.hopopts.len_oct",
        ty: FieldType::Uint(16),
        source: Source::Direct("ipv6.hopopts.len_oct"),
    },
    FieldDef {
        name: "ipv6.dstopts.nxt",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.dstopts.nxt"),
    },
    FieldDef {
        name: "ipv6.dstopts.len",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.dstopts.len"),
    },
    FieldDef {
        name: "ipv6.dstopts.len_oct",
        ty: FieldType::Uint(16),
        source: Source::Direct("ipv6.dstopts.len_oct"),
    },
    FieldDef {
        name: "ipv6.routing.nxt",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.routing.nxt"),
    },
    FieldDef {
        name: "ipv6.routing.len",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.routing.len"),
    },
    FieldDef {
        name: "ipv6.routing.len_oct",
        ty: FieldType::Uint(16),
        source: Source::Direct("ipv6.routing.len_oct"),
    },
    FieldDef {
        name: "ipv6.routing.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.routing.type"),
    },
    FieldDef {
        name: "ipv6.routing.segleft",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.routing.segleft"),
    },
    FieldDef {
        name: "ipv6.opt.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.opt.type"),
    },
    FieldDef {
        name: "ipv6.opt.type.action",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.opt.type.action"),
    },
    FieldDef {
        name: "ipv6.opt.type.change",
        ty: FieldType::Bool,
        source: Source::Direct("ipv6.opt.type.change"),
    },
    FieldDef {
        name: "ipv6.opt.type.rest",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.opt.type.rest"),
    },
    FieldDef {
        name: "ipv6.opt.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.opt.length"),
    },
    FieldDef {
        name: "ipv6.opt.router_alert",
        ty: FieldType::Uint(16),
        source: Source::Direct("ipv6.opt.router_alert"),
    },
    FieldDef {
        name: "ipv6.opt.jumbo",
        ty: FieldType::Uint(32),
        source: Source::Direct("ipv6.opt.jumbo"),
    },
    FieldDef {
        name: "ipv6.version",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.version"),
    },
    FieldDef {
        name: "ipv6.plen",
        ty: FieldType::Uint(16),
        source: Source::Direct("ipv6.plen"),
    },
    FieldDef {
        name: "ipv6.nxt",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.nxt"),
    },
    FieldDef {
        name: "ipv6.hlim",
        ty: FieldType::Uint(8),
        source: Source::Direct("ipv6.hlim"),
    },
    FieldDef {
        name: "ipv6.src",
        ty: FieldType::Ipv6,
        source: Source::Direct("ipv6.src"),
    },
    FieldDef {
        name: "ipv6.dst",
        ty: FieldType::Ipv6,
        source: Source::Direct("ipv6.dst"),
    },
    FieldDef {
        name: "icmp.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.type"),
    },
    FieldDef {
        name: "icmp.code",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.code"),
    },
    FieldDef {
        name: "icmp.checksum",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.checksum"),
    },
    FieldDef {
        name: "icmp.checksum.status",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.checksum.status"),
    },
    FieldDef {
        name: "icmp.checksum_bad",
        ty: FieldType::Bool,
        source: Source::Present("icmp.checksum_bad"),
    },
    FieldDef {
        name: "icmp.resp_in",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.resp_in"),
    },
    FieldDef {
        name: "icmp.no_resp",
        ty: FieldType::Bool,
        source: Source::Present("icmp.no_resp"),
    },
    FieldDef {
        name: "icmp.resp_to",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.resp_to"),
    },
    FieldDef {
        name: "icmp.resptime",
        ty: FieldType::Double,
        source: Source::Direct("icmp.resptime"),
    },
    FieldDef {
        name: "icmp.ident",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.ident"),
    },
    FieldDef {
        name: "icmp.ident_le",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.ident_le"),
    },
    FieldDef {
        name: "icmp.seq",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.seq"),
    },
    FieldDef {
        name: "icmp.seq_le",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.seq_le"),
    },
    FieldDef {
        name: "icmp.mtu",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.mtu"),
    },
    FieldDef {
        name: "icmp.pointer",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.pointer"),
    },
    FieldDef {
        name: "icmp.redir_gw",
        ty: FieldType::Ipv4,
        source: Source::Direct("icmp.redir_gw"),
    },
    FieldDef {
        name: "icmp.originate_timestamp",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.originate_timestamp"),
    },
    FieldDef {
        name: "icmp.receive_timestamp",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.receive_timestamp"),
    },
    FieldDef {
        name: "icmp.transmit_timestamp",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.transmit_timestamp"),
    },
    FieldDef {
        name: "icmp.address_mask",
        ty: FieldType::Ipv4,
        source: Source::Direct("icmp.address_mask"),
    },
    FieldDef {
        name: "icmp.num_addrs",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.num_addrs"),
    },
    FieldDef {
        name: "icmp.addr_entry_size",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.addr_entry_size"),
    },
    FieldDef {
        name: "icmp.lifetime",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.lifetime"),
    },
    FieldDef {
        name: "icmp.router_address",
        ty: FieldType::Ipv4,
        source: Source::Direct("icmp.router_address"),
    },
    FieldDef {
        name: "icmp.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.length"),
    },
    FieldDef {
        name: "icmp.length.original_datagram",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.length.original_datagram"),
    },
    FieldDef {
        name: "icmp.ext",
        ty: FieldType::Bool,
        source: Source::Present("icmp.ext"),
    },
    FieldDef {
        name: "icmp.ext.version",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.ext.version"),
    },
    FieldDef {
        name: "icmp.ext.res",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.ext.res"),
    },
    FieldDef {
        name: "icmp.ext.checksum",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.ext.checksum"),
    },
    FieldDef {
        name: "icmp.ext.checksum.status",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.ext.checksum.status"),
    },
    FieldDef {
        name: "icmp.ext.checksum_bad",
        ty: FieldType::Bool,
        source: Source::Present("icmp.ext.checksum_bad"),
    },
    FieldDef {
        name: "icmp.ext.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.ext.length"),
    },
    FieldDef {
        name: "icmp.ext.class",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.ext.class"),
    },
    FieldDef {
        name: "icmp.ext.ctype",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.ext.ctype"),
    },
    FieldDef {
        name: "icmp.mpls.label",
        ty: FieldType::Uint(24),
        source: Source::Direct("icmp.mpls.label"),
    },
    FieldDef {
        name: "icmp.mpls.exp",
        ty: FieldType::Uint(24),
        source: Source::Direct("icmp.mpls.exp"),
    },
    FieldDef {
        name: "icmp.mpls.ttl",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.mpls.ttl"),
    },
    FieldDef {
        name: "icmp.mpls.s",
        ty: FieldType::Bool,
        source: Source::Direct("icmp.mpls.s"),
    },
    FieldDef {
        name: "icmp.int_info.role",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.int_info.role"),
    },
    FieldDef {
        name: "icmp.int_info.ifindex",
        ty: FieldType::Bool,
        source: Source::Direct("icmp.int_info.ifindex"),
    },
    FieldDef {
        name: "icmp.int_info.ipaddr",
        ty: FieldType::Bool,
        source: Source::Direct("icmp.int_info.ipaddr"),
    },
    FieldDef {
        name: "icmp.int_info.name_present",
        ty: FieldType::Bool,
        source: Source::Direct("icmp.int_info.name_present"),
    },
    FieldDef {
        name: "icmp.int_info.mtu_present",
        ty: FieldType::Bool,
        source: Source::Direct("icmp.int_info.mtu_present"),
    },
    FieldDef {
        name: "icmp.int_info.reserved",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.int_info.reserved"),
    },
    FieldDef {
        name: "icmp.int_info.index",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.int_info.index"),
    },
    FieldDef {
        name: "icmp.int_info.afi",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.int_info.afi"),
    },
    FieldDef {
        name: "icmp.int_info.ipv4",
        ty: FieldType::Ipv4,
        source: Source::Direct("icmp.int_info.ipv4"),
    },
    FieldDef {
        name: "icmp.int_info.ipv6",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmp.int_info.ipv6"),
    },
    FieldDef {
        name: "icmp.int_info.name_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.int_info.name_length"),
    },
    FieldDef {
        name: "icmp.int_info.name",
        ty: FieldType::Str,
        source: Source::Direct("icmp.int_info.name"),
    },
    FieldDef {
        name: "icmp.int_info.mtu",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.int_info.mtu"),
    },
    FieldDef {
        name: "icmp.int_ident.name",
        ty: FieldType::Str,
        source: Source::Direct("icmp.int_ident.name"),
    },
    FieldDef {
        name: "icmp.int_ident.index",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmp.int_ident.index"),
    },
    FieldDef {
        name: "icmp.int_ident.afi",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmp.int_ident.afi"),
    },
    FieldDef {
        name: "icmp.int_ident.addr_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmp.int_ident.addr_length"),
    },
    FieldDef {
        name: "icmp.int_ident.ipv4",
        ty: FieldType::Ipv4,
        source: Source::Direct("icmp.int_ident.ipv4"),
    },
    FieldDef {
        name: "icmp.int_ident.ipv6",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmp.int_ident.ipv6"),
    },
    FieldDef {
        name: "icmpv6.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.type"),
    },
    FieldDef {
        name: "icmpv6.code",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.code"),
    },
    FieldDef {
        name: "icmpv6.checksum",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.checksum"),
    },
    FieldDef {
        name: "icmpv6.checksum.status",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.checksum.status"),
    },
    FieldDef {
        name: "icmpv6.checksum_bad.expert",
        ty: FieldType::Bool,
        source: Source::Present("icmpv6.checksum_bad.expert"),
    },
    FieldDef {
        name: "icmpv6.resp_in",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.resp_in"),
    },
    FieldDef {
        name: "icmpv6.no_resp",
        ty: FieldType::Bool,
        source: Source::Present("icmpv6.no_resp"),
    },
    FieldDef {
        name: "icmpv6.resp_to",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.resp_to"),
    },
    FieldDef {
        name: "icmpv6.resptime",
        ty: FieldType::Double,
        source: Source::Direct("icmpv6.resptime"),
    },
    FieldDef {
        name: "icmpv6.echo.identifier",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.echo.identifier"),
    },
    FieldDef {
        name: "icmpv6.echo.sequence_number",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.echo.sequence_number"),
    },
    FieldDef {
        name: "icmpv6.mtu",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.mtu"),
    },
    FieldDef {
        name: "icmpv6.pointer",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.pointer"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.cur_hop_limit",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.nd.ra.cur_hop_limit"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.nd.ra.flag"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag.m",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.ra.flag.m"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag.o",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.ra.flag.o"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag.h",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.ra.flag.h"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag.prf",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.nd.ra.flag.prf"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag.p",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.ra.flag.p"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag.s",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.ra.flag.s"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.flag.rsv",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.nd.ra.flag.rsv"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.router_lifetime",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.nd.ra.router_lifetime"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.reachable_time",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.nd.ra.reachable_time"),
    },
    FieldDef {
        name: "icmpv6.nd.ra.retrans_timer",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.nd.ra.retrans_timer"),
    },
    FieldDef {
        name: "icmpv6.nd.ns.target_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.nd.ns.target_address"),
    },
    FieldDef {
        name: "icmpv6.nd.na.flag",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.nd.na.flag"),
    },
    FieldDef {
        name: "icmpv6.nd.na.flag.r",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.na.flag.r"),
    },
    FieldDef {
        name: "icmpv6.nd.na.flag.s",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.na.flag.s"),
    },
    FieldDef {
        name: "icmpv6.nd.na.flag.o",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.nd.na.flag.o"),
    },
    FieldDef {
        name: "icmpv6.nd.na.flag.rsv",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.nd.na.flag.rsv"),
    },
    FieldDef {
        name: "icmpv6.nd.na.target_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.nd.na.target_address"),
    },
    FieldDef {
        name: "icmpv6.nd.rd.target_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.nd.rd.target_address"),
    },
    FieldDef {
        name: "icmpv6.rd.na.destination_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.rd.na.destination_address"),
    },
    FieldDef {
        name: "icmpv6.opt.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.type"),
    },
    FieldDef {
        name: "icmpv6.opt.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.length"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.prefix.length"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.flag",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.prefix.flag"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.flag.l",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.opt.prefix.flag.l"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.flag.a",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.opt.prefix.flag.a"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.flag.r",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.opt.prefix.flag.r"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.flag.p",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.opt.prefix.flag.p"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.flag.reserved",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.prefix.flag.reserved"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.valid_lifetime",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.opt.prefix.valid_lifetime"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix.preferred_lifetime",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.opt.prefix.preferred_lifetime"),
    },
    FieldDef {
        name: "icmpv6.opt.prefix",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.opt.prefix"),
    },
    FieldDef {
        name: "icmpv6.opt.route_info.flag",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.route_info.flag"),
    },
    FieldDef {
        name: "icmpv6.opt.route_info.flag.route_preference",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.route_info.flag.route_preference"),
    },
    FieldDef {
        name: "icmpv6.opt.route_info.flag.reserved",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.opt.route_info.flag.reserved"),
    },
    FieldDef {
        name: "icmpv6.opt.route_lifetime",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.opt.route_lifetime"),
    },
    FieldDef {
        name: "icmpv6.opt.mtu",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.opt.mtu"),
    },
    FieldDef {
        name: "icmpv6.opt.advertisement_interval",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.opt.advertisement_interval"),
    },
    FieldDef {
        name: "icmpv6.opt.home_agent_preference",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.opt.home_agent_preference"),
    },
    FieldDef {
        name: "icmpv6.opt.home_agent_lifetime",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.opt.home_agent_lifetime"),
    },
    FieldDef {
        name: "icmpv6.opt.rdnss.lifetime",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.opt.rdnss.lifetime"),
    },
    FieldDef {
        name: "icmpv6.opt.rdnss",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.opt.rdnss"),
    },
    FieldDef {
        name: "icmpv6.opt.dnssl.lifetime",
        ty: FieldType::Uint(32),
        source: Source::Direct("icmpv6.opt.dnssl.lifetime"),
    },
    FieldDef {
        name: "icmpv6.opt.dnssl",
        ty: FieldType::Str,
        source: Source::Direct("icmpv6.opt.dnssl"),
    },
    FieldDef {
        name: "icmpv6.opt.captive_portal",
        ty: FieldType::Str,
        source: Source::Direct("icmpv6.opt.captive_portal"),
    },
    FieldDef {
        name: "icmpv6.opt.pref64.scaled_lifetime",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.opt.pref64.scaled_lifetime"),
    },
    FieldDef {
        name: "icmpv6.opt.pref64.plc",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.opt.pref64.plc"),
    },
    FieldDef {
        name: "icmpv6.opt.pref64.prefix",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.opt.pref64.prefix"),
    },
    FieldDef {
        name: "icmpv6.mld.maximum_response_delay",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.mld.maximum_response_delay"),
    },
    FieldDef {
        name: "icmpv6.mld.multicast_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.mld.multicast_address"),
    },
    FieldDef {
        name: "icmpv6.mld.maximum_response_code",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.mld.maximum_response_code"),
    },
    FieldDef {
        name: "icmpv6.mld.flag",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.mld.flag"),
    },
    FieldDef {
        name: "icmpv6.mld.flag.s",
        ty: FieldType::Bool,
        source: Source::Direct("icmpv6.mld.flag.s"),
    },
    FieldDef {
        name: "icmpv6.mld.flag.qrv",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.mld.flag.qrv"),
    },
    FieldDef {
        name: "icmpv6.mld.flag.reserved",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.mld.flag.reserved"),
    },
    FieldDef {
        name: "icmpv6.mld.qqi",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.mld.qqi"),
    },
    FieldDef {
        name: "icmpv6.mld.nb_sources",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.mld.nb_sources"),
    },
    FieldDef {
        name: "icmpv6.mld.source_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.mld.source_address"),
    },
    FieldDef {
        name: "icmpv6.mldr.nb_mcast_records",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.mldr.nb_mcast_records"),
    },
    FieldDef {
        name: "icmpv6.mldr.mar.record_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.mldr.mar.record_type"),
    },
    FieldDef {
        name: "icmpv6.mldr.mar.aux_data_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("icmpv6.mldr.mar.aux_data_len"),
    },
    FieldDef {
        name: "icmpv6.mldr.mar.nb_sources",
        ty: FieldType::Uint(16),
        source: Source::Direct("icmpv6.mldr.mar.nb_sources"),
    },
    FieldDef {
        name: "icmpv6.mldr.mar.multicast_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.mldr.mar.multicast_address"),
    },
    FieldDef {
        name: "icmpv6.mldr.mar.source_address",
        ty: FieldType::Ipv6,
        source: Source::Direct("icmpv6.mldr.mar.source_address"),
    },
    FieldDef {
        name: "tcp.srcport",
        ty: FieldType::Uint(16),
        source: Source::Direct("tcp.srcport"),
    },
    FieldDef {
        name: "tcp.dstport",
        ty: FieldType::Uint(16),
        source: Source::Direct("tcp.dstport"),
    },
    FieldDef {
        name: "tcp.seq_raw",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.seq_raw"),
    },
    FieldDef {
        name: "tcp.ack_raw",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.ack_raw"),
    },
    FieldDef {
        name: "tcp.hdr_len",
        ty: FieldType::Uint(8),
        source: Source::Direct("tcp.hdr_len"),
    },
    FieldDef {
        name: "tcp.flags",
        ty: FieldType::Uint(16),
        source: Source::Direct("tcp.flags"),
    },
    FieldDef {
        name: "tcp.flags.str",
        ty: FieldType::Str,
        source: Source::Direct("tcp.flags.str"),
    },
    FieldDef {
        name: "tcp.window_size_value",
        ty: FieldType::Uint(16),
        source: Source::Direct("tcp.window_size_value"),
    },
    FieldDef {
        name: "tcp.checksum",
        ty: FieldType::Uint(16),
        source: Source::Direct("tcp.checksum"),
    },
    FieldDef {
        name: "tcp.checksum.status",
        ty: FieldType::Uint(8),
        source: Source::Direct("tcp.checksum.status"),
    },
    FieldDef {
        name: "tcp.urgent_pointer",
        ty: FieldType::Uint(16),
        source: Source::Direct("tcp.urgent_pointer"),
    },
    FieldDef {
        name: "tcp.stream",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.stream"),
    },
    FieldDef {
        name: "tcp.seq",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.seq"),
    },
    FieldDef {
        name: "tcp.ack",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.ack"),
    },
    FieldDef {
        name: "tcp.nxtseq",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.nxtseq"),
    },
    FieldDef {
        name: "tcp.window_size",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.window_size"),
    },
    FieldDef {
        name: "tcp.time_relative",
        ty: FieldType::Time,
        source: Source::Direct("tcp.time_relative"),
    },
    FieldDef {
        name: "tcp.payload",
        ty: FieldType::Bytes,
        source: Source::Direct("tcp.payload"),
    },
    FieldDef {
        name: "tcp.time_delta",
        ty: FieldType::Time,
        source: Source::Direct("tcp.time_delta"),
    },
    FieldDef {
        name: "tcp.analysis.acks_frame",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.analysis.acks_frame"),
    },
    FieldDef {
        name: "tcp.analysis.duplicate_ack_num",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.analysis.duplicate_ack_num"),
    },
    FieldDef {
        name: "tcp.analysis.duplicate_ack_frame",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.analysis.duplicate_ack_frame"),
    },
    FieldDef {
        name: "tcp.analysis.ack_rtt",
        ty: FieldType::Time,
        source: Source::Direct("tcp.analysis.ack_rtt"),
    },
    FieldDef {
        name: "tcp.analysis.initial_rtt",
        ty: FieldType::Time,
        source: Source::Direct("tcp.analysis.initial_rtt"),
    },
    FieldDef {
        name: "tcp.analysis.rto",
        ty: FieldType::Time,
        source: Source::Direct("tcp.analysis.rto"),
    },
    FieldDef {
        name: "tcp.analysis.rto_frame",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.analysis.rto_frame"),
    },
    FieldDef {
        name: "tcp.analysis.bytes_in_flight",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.analysis.bytes_in_flight"),
    },
    FieldDef {
        name: "tcp.analysis.push_bytes_sent",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.analysis.push_bytes_sent"),
    },
    FieldDef {
        name: "tcp.analysis.flags",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.flags"),
    },
    FieldDef {
        name: "tcp.analysis.reused_ports",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.reused_ports"),
    },
    FieldDef {
        name: "tcp.analysis.retransmission",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.retransmission"),
    },
    FieldDef {
        name: "tcp.analysis.fast_retransmission",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.fast_retransmission"),
    },
    FieldDef {
        name: "tcp.analysis.spurious_retransmission",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.spurious_retransmission"),
    },
    FieldDef {
        name: "tcp.analysis.out_of_order",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.out_of_order"),
    },
    FieldDef {
        name: "tcp.analysis.lost_segment",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.lost_segment"),
    },
    FieldDef {
        name: "tcp.analysis.ack_lost_segment",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.ack_lost_segment"),
    },
    FieldDef {
        name: "tcp.analysis.window_update",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.window_update"),
    },
    FieldDef {
        name: "tcp.analysis.window_full",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.window_full"),
    },
    FieldDef {
        name: "tcp.analysis.keep_alive",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.keep_alive"),
    },
    FieldDef {
        name: "tcp.analysis.keep_alive_ack",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.keep_alive_ack"),
    },
    FieldDef {
        name: "tcp.analysis.zero_window",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.zero_window"),
    },
    FieldDef {
        name: "tcp.analysis.zero_window_probe",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.zero_window_probe"),
    },
    FieldDef {
        name: "tcp.analysis.zero_window_probe_ack",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.zero_window_probe_ack"),
    },
    FieldDef {
        name: "tcp.analysis.duplicate_ack",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.duplicate_ack"),
    },
    FieldDef {
        name: "tcp.analysis.partial_ack",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.partial_ack"),
    },
    FieldDef {
        name: "tcp.analysis.ambiguous_ack",
        ty: FieldType::Bool,
        source: Source::Present("tcp.analysis.ambiguous_ack"),
    },
    FieldDef {
        name: "tcp.reassembled_in",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.reassembled_in"),
    },
    FieldDef {
        name: "tcp.reassembled.length",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.reassembled.length"),
    },
    FieldDef {
        name: "tcp.segment.count",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.segment.count"),
    },
    FieldDef {
        name: "tcp.segment",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.segment"),
    },
    FieldDef {
        name: "tcp.segments",
        ty: FieldType::Bool,
        source: Source::Present("tcp.segments"),
    },
    FieldDef {
        name: "tcp.len",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.len"),
    },
    FieldDef {
        name: "tcp.options.mss_val",
        ty: FieldType::Uint(16),
        source: Source::Direct("tcp.options.mss_val"),
    },
    FieldDef {
        name: "tcp.options.wscale.shift",
        ty: FieldType::Uint(8),
        source: Source::Direct("tcp.options.wscale.shift"),
    },
    FieldDef {
        name: "tcp.options.timestamp.tsval",
        ty: FieldType::Uint(32),
        source: Source::Direct("tcp.options.timestamp.tsval"),
    },
    FieldDef {
        name: "udp.srcport",
        ty: FieldType::Uint(16),
        source: Source::Direct("udp.srcport"),
    },
    FieldDef {
        name: "udp.dstport",
        ty: FieldType::Uint(16),
        source: Source::Direct("udp.dstport"),
    },
    FieldDef {
        name: "udp.payload",
        ty: FieldType::Bytes,
        source: Source::Direct("udp.payload"),
    },
    FieldDef {
        name: "udp.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("udp.length"),
    },
    FieldDef {
        name: "udp.checksum.status",
        ty: FieldType::Uint(8),
        source: Source::Direct("udp.checksum.status"),
    },
    FieldDef {
        name: "udp.stream",
        ty: FieldType::Uint(32),
        source: Source::Direct("udp.stream"),
    },
    FieldDef {
        name: "udp.checksum",
        ty: FieldType::Uint(16),
        source: Source::Direct("udp.checksum"),
    },
    FieldDef {
        name: "dns.id",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.id"),
    },
    FieldDef {
        name: "dns.flags",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.flags"),
    },
    FieldDef {
        name: "dns.count.queries",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.queries"),
    },
    FieldDef {
        name: "dns.count.answers",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.answers"),
    },
    FieldDef {
        name: "dns.qry.name",
        ty: FieldType::Str,
        source: Source::Direct("dns.qry.name"),
    },
    FieldDef {
        name: "dns.qry.type",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.qry.type"),
    },
    FieldDef {
        name: "dns.a",
        ty: FieldType::Ipv4,
        source: Source::Direct("dns.a"),
    },
    FieldDef {
        name: "dns.srv.instance",
        ty: FieldType::Str,
        source: Source::Direct("dns.srv.instance"),
    },
    FieldDef {
        name: "dns.srv.service",
        ty: FieldType::Str,
        source: Source::Direct("dns.srv.service"),
    },
    FieldDef {
        name: "dns.srv.proto",
        ty: FieldType::Str,
        source: Source::Direct("dns.srv.proto"),
    },
    FieldDef {
        name: "dns.srv.name",
        ty: FieldType::Str,
        source: Source::Direct("dns.srv.name"),
    },
    FieldDef {
        name: "dns.srv.priority",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.srv.priority"),
    },
    FieldDef {
        name: "dns.srv.weight",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.srv.weight"),
    },
    FieldDef {
        name: "dns.srv.port",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.srv.port"),
    },
    FieldDef {
        name: "dns.srv.target",
        ty: FieldType::Str,
        source: Source::Direct("dns.srv.target"),
    },
    FieldDef {
        name: "dns.flags.z",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x40,
            shift: 0,
            show_if: 0,
            not_llmnr: true,
        },
    },
    FieldDef {
        name: "dns.flags.authenticated",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x20,
            shift: 0,
            show_if: 0x8020,
            not_llmnr: true,
        },
    },
    FieldDef {
        name: "dns.flags.conflict",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x400,
            shift: 0,
            show_if: LLMNR_ONLY,
            not_llmnr: false,
        },
    },
    FieldDef {
        name: "dns.flags.tentative",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x100,
            shift: 0,
            show_if: LLMNR_ONLY,
            not_llmnr: false,
        },
    },
    FieldDef {
        name: "dns.qry.qu",
        ty: FieldType::Bool,
        source: Source::Direct("dns.qry.qu"),
    },
    FieldDef {
        name: "dns.resp.cache_flush",
        ty: FieldType::Bool,
        source: Source::Direct("dns.resp.cache_flush"),
    },
    FieldDef {
        name: "dns.flags.checkdisable",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x10,
            shift: 0,
            show_if: 0,
            not_llmnr: true,
        },
    },
    FieldDef {
        name: "dns.qry.class",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.qry.class"),
    },
    FieldDef {
        name: "dns.qry.name.len",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.qry.name.len"),
    },
    FieldDef {
        name: "dns.count.labels",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.labels"),
    },
    FieldDef {
        name: "dns.count.auth_rr",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.auth_rr"),
    },
    FieldDef {
        name: "dns.count.add_rr",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.add_rr"),
    },
    FieldDef {
        name: "dns.count.zones",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.zones"),
    },
    FieldDef {
        name: "dns.count.prerequisites",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.prerequisites"),
    },
    FieldDef {
        name: "dns.count.updates",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.count.updates"),
    },
    FieldDef {
        name: "dns.resp.name",
        ty: FieldType::Str,
        source: Source::Direct("dns.resp.name"),
    },
    FieldDef {
        name: "dns.resp.type",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.resp.type"),
    },
    FieldDef {
        name: "dns.resp.class",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.resp.class"),
    },
    FieldDef {
        name: "dns.resp.ttl",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.resp.ttl"),
    },
    FieldDef {
        name: "dns.resp.len",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.resp.len"),
    },
    FieldDef {
        name: "dns.resp.ext_rcode",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.resp.ext_rcode"),
    },
    FieldDef {
        name: "dns.resp.edns0_version",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.resp.edns0_version"),
    },
    FieldDef {
        name: "dns.resp.z",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.resp.z"),
    },
    FieldDef {
        name: "dns.resp.z.do",
        ty: FieldType::Bool,
        source: Source::Bits("dns.resp.z", 0x8000, 0),
    },
    FieldDef {
        name: "dns.resp.z.reserved",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.resp.z.reserved"),
    },
    FieldDef {
        name: "dns.rr.udp_payload_size",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.rr.udp_payload_size"),
    },
    FieldDef {
        name: "dns.aaaa",
        ty: FieldType::Ipv6,
        source: Source::Direct("dns.aaaa"),
    },
    FieldDef {
        name: "dns.cname",
        ty: FieldType::Str,
        source: Source::Direct("dns.cname"),
    },
    FieldDef {
        name: "dns.ns",
        ty: FieldType::Str,
        source: Source::Direct("dns.ns"),
    },
    FieldDef {
        name: "dns.mb",
        ty: FieldType::Str,
        source: Source::Direct("dns.mb"),
    },
    FieldDef {
        name: "dns.mg",
        ty: FieldType::Str,
        source: Source::Direct("dns.mg"),
    },
    FieldDef {
        name: "dns.mr",
        ty: FieldType::Str,
        source: Source::Direct("dns.mr"),
    },
    FieldDef {
        name: "dns.dname",
        ty: FieldType::Str,
        source: Source::Direct("dns.dname"),
    },
    FieldDef {
        name: "dns.ptr.domain_name",
        ty: FieldType::Str,
        source: Source::Direct("dns.ptr.domain_name"),
    },
    FieldDef {
        name: "dns.mx.preference",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.mx.preference"),
    },
    FieldDef {
        name: "dns.mx.mail_exchange",
        ty: FieldType::Str,
        source: Source::Direct("dns.mx.mail_exchange"),
    },
    FieldDef {
        name: "dns.txt",
        ty: FieldType::Str,
        source: Source::Direct("dns.txt"),
    },
    FieldDef {
        name: "dns.txt.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.txt.length"),
    },
    FieldDef {
        name: "dns.soa.mname",
        ty: FieldType::Str,
        source: Source::Direct("dns.soa.mname"),
    },
    FieldDef {
        name: "dns.soa.rname",
        ty: FieldType::Str,
        source: Source::Direct("dns.soa.rname"),
    },
    FieldDef {
        name: "dns.soa.serial_number",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.soa.serial_number"),
    },
    FieldDef {
        name: "dns.soa.refresh_interval",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.soa.refresh_interval"),
    },
    FieldDef {
        name: "dns.soa.retry_interval",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.soa.retry_interval"),
    },
    FieldDef {
        name: "dns.soa.expire_limit",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.soa.expire_limit"),
    },
    FieldDef {
        name: "dns.soa.minimum_ttl",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.soa.minimum_ttl"),
    },
    FieldDef {
        name: "dns.naptr.order",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.naptr.order"),
    },
    FieldDef {
        name: "dns.naptr.preference",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.naptr.preference"),
    },
    FieldDef {
        name: "dns.naptr.flags_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.naptr.flags_length"),
    },
    FieldDef {
        name: "dns.naptr.flags",
        ty: FieldType::Str,
        source: Source::Direct("dns.naptr.flags"),
    },
    FieldDef {
        name: "dns.naptr.service_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.naptr.service_length"),
    },
    FieldDef {
        name: "dns.naptr.service",
        ty: FieldType::Str,
        source: Source::Direct("dns.naptr.service"),
    },
    FieldDef {
        name: "dns.naptr.regex_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.naptr.regex_length"),
    },
    FieldDef {
        name: "dns.naptr.regex",
        ty: FieldType::Str,
        source: Source::Direct("dns.naptr.regex"),
    },
    FieldDef {
        name: "dns.naptr.replacement_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.naptr.replacement_length"),
    },
    FieldDef {
        name: "dns.naptr.replacement",
        ty: FieldType::Str,
        source: Source::Direct("dns.naptr.replacement"),
    },
    FieldDef {
        name: "dns.hinfo.cpu_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.hinfo.cpu_length"),
    },
    FieldDef {
        name: "dns.hinfo.cpu",
        ty: FieldType::Str,
        source: Source::Direct("dns.hinfo.cpu"),
    },
    FieldDef {
        name: "dns.hinfo.os_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.hinfo.os_length"),
    },
    FieldDef {
        name: "dns.hinfo.os",
        ty: FieldType::Str,
        source: Source::Direct("dns.hinfo.os"),
    },
    FieldDef {
        name: "dns.wks.address",
        ty: FieldType::Ipv4,
        source: Source::Direct("dns.wks.address"),
    },
    FieldDef {
        name: "dns.wks.protocol",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.wks.protocol"),
    },
    FieldDef {
        name: "dns.wks.bits",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.wks.bits"),
    },
    FieldDef {
        name: "dns.minfo.r",
        ty: FieldType::Str,
        source: Source::Direct("dns.minfo.r"),
    },
    FieldDef {
        name: "dns.minfo.e",
        ty: FieldType::Str,
        source: Source::Direct("dns.minfo.e"),
    },
    FieldDef {
        name: "dns.caa.flags",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.caa.flags"),
    },
    FieldDef {
        name: "dns.caa.flags.issuer_critical",
        ty: FieldType::Bool,
        source: Source::Bits("dns.caa.flags", 0x80, 0),
    },
    FieldDef {
        name: "dns.caa.issue",
        ty: FieldType::Str,
        source: Source::Direct("dns.caa.issue"),
    },
    FieldDef {
        name: "dns.caa.issuewild",
        ty: FieldType::Str,
        source: Source::Direct("dns.caa.issuewild"),
    },
    FieldDef {
        name: "dns.caa.iodef",
        ty: FieldType::Str,
        source: Source::Direct("dns.caa.iodef"),
    },
    FieldDef {
        name: "dns.caa.unknown",
        ty: FieldType::Str,
        source: Source::Direct("dns.caa.unknown"),
    },
    FieldDef {
        name: "dns.caa.tag_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.caa.tag_length"),
    },
    FieldDef {
        name: "dns.caa.tag",
        ty: FieldType::Str,
        source: Source::Direct("dns.caa.tag"),
    },
    FieldDef {
        name: "dns.caa.value",
        ty: FieldType::Str,
        source: Source::Direct("dns.caa.value"),
    },
    FieldDef {
        name: "dns.rrsig.type_covered",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.rrsig.type_covered"),
    },
    FieldDef {
        name: "dns.rrsig.algorithm",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.rrsig.algorithm"),
    },
    FieldDef {
        name: "dns.rrsig.labels",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.rrsig.labels"),
    },
    FieldDef {
        name: "dns.rrsig.original_ttl",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.rrsig.original_ttl"),
    },
    FieldDef {
        name: "dns.rrsig.key_tag",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.rrsig.key_tag"),
    },
    FieldDef {
        name: "dns.rrsig.signers_name",
        ty: FieldType::Str,
        source: Source::Direct("dns.rrsig.signers_name"),
    },
    FieldDef {
        name: "dns.dnskey.flags",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.dnskey.flags"),
    },
    FieldDef {
        name: "dns.dnskey.flags.zone_key",
        ty: FieldType::Bool,
        source: Source::Bits("dns.dnskey.flags", 0x100, 0),
    },
    FieldDef {
        name: "dns.dnskey.flags.key_revoked",
        ty: FieldType::Bool,
        source: Source::Bits("dns.dnskey.flags", 0x80, 0),
    },
    FieldDef {
        name: "dns.dnskey.protocol",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.dnskey.protocol"),
    },
    FieldDef {
        name: "dns.dnskey.algorithm",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.dnskey.algorithm"),
    },
    FieldDef {
        name: "dns.dnskey.key_id",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.dnskey.key_id"),
    },
    FieldDef {
        name: "dns.ds.key_id",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.ds.key_id"),
    },
    FieldDef {
        name: "dns.ds.algorithm",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.ds.algorithm"),
    },
    FieldDef {
        name: "dns.ds.digest_type",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.ds.digest_type"),
    },
    FieldDef {
        name: "dns.nsec.next_domain_name",
        ty: FieldType::Str,
        source: Source::Direct("dns.nsec.next_domain_name"),
    },
    FieldDef {
        name: "dns.nsec3.algo",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.nsec3.algo"),
    },
    FieldDef {
        name: "dns.nsec3.flags",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.nsec3.flags"),
    },
    FieldDef {
        name: "dns.nsec3.flags.opt_out",
        ty: FieldType::Bool,
        source: Source::Bits("dns.nsec3.flags", 0x1, 0),
    },
    FieldDef {
        name: "dns.nsec3.iterations",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.nsec3.iterations"),
    },
    FieldDef {
        name: "dns.nsec3.salt_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.nsec3.salt_length"),
    },
    FieldDef {
        name: "dns.nsec3.hash_length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.nsec3.hash_length"),
    },
    FieldDef {
        name: "dns.nsec3.hash_value",
        ty: FieldType::Str,
        source: Source::Direct("dns.nsec3.hash_value"),
    },
    FieldDef {
        name: "dns.svcb.svcpriority",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.svcb.svcpriority"),
    },
    FieldDef {
        name: "dns.svcb.targetname",
        ty: FieldType::Str,
        source: Source::Direct("dns.svcb.targetname"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.key",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.svcb.svcparam.key"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.value.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.svcb.svcparam.value.length"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.mandatory.key",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.svcb.svcparam.mandatory.key"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.alpn.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.svcb.svcparam.alpn.length"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.alpn",
        ty: FieldType::Str,
        source: Source::Direct("dns.svcb.svcparam.alpn"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.port",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.svcb.svcparam.port"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.ipv4hint.ip",
        ty: FieldType::Ipv4,
        source: Source::Direct("dns.svcb.svcparam.ipv4hint.ip"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.ipv6hint.ip",
        ty: FieldType::Ipv6,
        source: Source::Direct("dns.svcb.svcparam.ipv6hint.ip"),
    },
    FieldDef {
        name: "dns.svcb.svcparam.dohpath",
        ty: FieldType::Str,
        source: Source::Direct("dns.svcb.svcparam.dohpath"),
    },
    FieldDef {
        name: "dns.opt.code",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.opt.code"),
    },
    FieldDef {
        name: "dns.opt.len",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.opt.len"),
    },
    FieldDef {
        name: "dns.opt.dau",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.opt.dau"),
    },
    FieldDef {
        name: "dns.opt.dhu",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.opt.dhu"),
    },
    FieldDef {
        name: "dns.opt.n3u",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.opt.n3u"),
    },
    FieldDef {
        name: "dns.opt.client.family",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.opt.client.family"),
    },
    FieldDef {
        name: "dns.opt.client.netmask",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.opt.client.netmask"),
    },
    FieldDef {
        name: "dns.opt.client.scope",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.opt.client.scope"),
    },
    FieldDef {
        name: "dns.opt.client.addr4",
        ty: FieldType::Ipv4,
        source: Source::Direct("dns.opt.client.addr4"),
    },
    FieldDef {
        name: "dns.opt.client.addr6",
        ty: FieldType::Ipv6,
        source: Source::Direct("dns.opt.client.addr6"),
    },
    FieldDef {
        name: "dns.opt.edns_tcp_keepalive.timeout",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.opt.edns_tcp_keepalive.timeout"),
    },
    FieldDef {
        name: "dns.opt.chain.fqdn",
        ty: FieldType::Str,
        source: Source::Direct("dns.opt.chain.fqdn"),
    },
    FieldDef {
        name: "dns.opt.ext_error.info_code",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.opt.ext_error.info_code"),
    },
    FieldDef {
        name: "dns.opt.ext_error.extra_text",
        ty: FieldType::Str,
        source: Source::Direct("dns.opt.ext_error.extra_text"),
    },
    FieldDef {
        name: "dns.opt.agent_domain",
        ty: FieldType::Str,
        source: Source::Direct("dns.opt.agent_domain"),
    },
    FieldDef {
        name: "dns.opt.zoneversion.labelcount",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.opt.zoneversion.labelcount"),
    },
    FieldDef {
        name: "dns.opt.zoneversion.type",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.opt.zoneversion.type"),
    },
    FieldDef {
        name: "dns.opt.zoneversion.soa",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.opt.zoneversion.soa"),
    },
    FieldDef {
        name: "dns.length",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.length"),
    },
    FieldDef {
        name: "dns.unsolicited",
        ty: FieldType::Bool,
        source: Source::Direct("dns.unsolicited"),
    },
    FieldDef {
        name: "dns.response_to",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.response_to"),
    },
    FieldDef {
        name: "dns.time",
        ty: FieldType::Time,
        source: Source::Direct("dns.time"),
    },
    FieldDef {
        name: "dns.retransmission",
        ty: FieldType::Bool,
        source: Source::True("dns.retransmission"),
    },
    FieldDef {
        name: "dns.retransmit_request_in",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.retransmit_request_in"),
    },
    FieldDef {
        name: "dns.retransmit_response_in",
        ty: FieldType::Uint(32),
        source: Source::Direct("dns.retransmit_response_in"),
    },
    FieldDef {
        name: "dns.retransmit_request",
        ty: FieldType::Bool,
        source: Source::Present("dns.retransmit_request"),
    },
    FieldDef {
        name: "dns.retransmit_response",
        ty: FieldType::Bool,
        source: Source::Present("dns.retransmit_response"),
    },
    FieldDef {
        name: "dns.spf",
        ty: FieldType::Str,
        source: Source::Direct("dns.spf"),
    },
    FieldDef {
        name: "dns.spf.length",
        ty: FieldType::Uint(8),
        source: Source::Direct("dns.spf.length"),
    },
    FieldDef {
        name: "dns.a.ch.domain",
        ty: FieldType::Str,
        source: Source::Direct("dns.a.ch.domain"),
    },
    FieldDef {
        name: "dns.a.ch.addr",
        ty: FieldType::Uint(16),
        source: Source::Direct("dns.a.ch.addr"),
    },
    FieldDef {
        name: "dns.a.class.undecoded",
        ty: FieldType::Bool,
        source: Source::Present("dns.a.class.undecoded"),
    },
    FieldDef {
        name: "http.request.method",
        ty: FieldType::Str,
        source: Source::Direct("http.request.method"),
    },
    FieldDef {
        name: "http.request.full_uri",
        ty: FieldType::Str,
        source: Source::Direct("http.request.full_uri"),
    },
    FieldDef {
        name: "http.request.uri",
        ty: FieldType::Str,
        source: Source::Direct("http.request.uri"),
    },
    FieldDef {
        name: "http.request.uri.path",
        ty: FieldType::Str,
        source: Source::Direct("http.request.uri.path"),
    },
    FieldDef {
        name: "http.request.uri.path.segment",
        ty: FieldType::Str,
        source: Source::Direct("http.request.uri.path.segment"),
    },
    FieldDef {
        name: "http.request.uri.query",
        ty: FieldType::Str,
        source: Source::Direct("http.request.uri.query"),
    },
    FieldDef {
        name: "http.request.uri.query.parameter",
        ty: FieldType::Str,
        source: Source::Direct("http.request.uri.query.parameter"),
    },
    FieldDef {
        name: "http.request.version",
        ty: FieldType::Str,
        source: Source::Direct("http.request.version"),
    },
    FieldDef {
        name: "http.response.code",
        ty: FieldType::Uint(16),
        source: Source::Direct("http.response.code"),
    },
    FieldDef {
        name: "http.host",
        ty: FieldType::Str,
        source: Source::Direct("http.host"),
    },
    FieldDef {
        name: "http.content_length",
        ty: FieldType::Uint(64),
        source: Source::Direct("http.content_length"),
    },
    FieldDef {
        name: "http.user_agent",
        ty: FieldType::Str,
        source: Source::Direct("http.user_agent"),
    },
    FieldDef {
        name: "http.content_type",
        ty: FieldType::Str,
        source: Source::Direct("http.content_type"),
    },
    FieldDef {
        name: "http.server",
        ty: FieldType::Str,
        source: Source::Direct("http.server"),
    },
    FieldDef {
        name: "http.referer",
        ty: FieldType::Str,
        source: Source::Direct("http.referer"),
    },
    FieldDef {
        name: "http.cookie",
        ty: FieldType::Str,
        source: Source::Direct("http.cookie"),
    },
    FieldDef {
        name: "http.set_cookie",
        ty: FieldType::Str,
        source: Source::Direct("http.set_cookie"),
    },
    FieldDef {
        name: "http.location",
        ty: FieldType::Str,
        source: Source::Direct("http.location"),
    },
    FieldDef {
        name: "http.content_encoding",
        ty: FieldType::Str,
        source: Source::Direct("http.content_encoding"),
    },
    FieldDef {
        name: "http.date",
        ty: FieldType::Str,
        source: Source::Direct("http.date"),
    },
    FieldDef {
        name: "http.authorization",
        ty: FieldType::Str,
        source: Source::Direct("http.authorization"),
    },
    FieldDef {
        name: "http.x_forwarded_for",
        ty: FieldType::Str,
        source: Source::Direct("http.x_forwarded_for"),
    },
    FieldDef {
        name: "http.accept",
        ty: FieldType::Str,
        source: Source::Direct("http.accept"),
    },
    FieldDef {
        name: "http.accept_encoding",
        ty: FieldType::Str,
        source: Source::Direct("http.accept_encoding"),
    },
    FieldDef {
        name: "http.accept_language",
        ty: FieldType::Str,
        source: Source::Direct("http.accept_language"),
    },
    FieldDef {
        name: "http.connection",
        ty: FieldType::Str,
        source: Source::Direct("http.connection"),
    },
    FieldDef {
        name: "http.transfer_encoding",
        ty: FieldType::Str,
        source: Source::Direct("http.transfer_encoding"),
    },
    FieldDef {
        name: "http.cache_control",
        ty: FieldType::Str,
        source: Source::Direct("http.cache_control"),
    },
    FieldDef {
        name: "http.last_modified",
        ty: FieldType::Str,
        source: Source::Direct("http.last_modified"),
    },
    FieldDef {
        name: "http.upgrade",
        ty: FieldType::Str,
        source: Source::Direct("http.upgrade"),
    },
    FieldDef {
        name: "http.range",
        ty: FieldType::Str,
        source: Source::Direct("http.range"),
    },
    FieldDef {
        name: "http.content_range",
        ty: FieldType::Str,
        source: Source::Direct("http.content_range"),
    },
    FieldDef {
        name: "http.proxy_authenticate",
        ty: FieldType::Str,
        source: Source::Direct("http.proxy_authenticate"),
    },
    FieldDef {
        name: "http.proxy_authorization",
        ty: FieldType::Str,
        source: Source::Direct("http.proxy_authorization"),
    },
    FieldDef {
        name: "http.www_authenticate",
        ty: FieldType::Str,
        source: Source::Direct("http.www_authenticate"),
    },
    FieldDef {
        name: "http.sec_websocket_accept",
        ty: FieldType::Str,
        source: Source::Direct("http.sec_websocket_accept"),
    },
    FieldDef {
        name: "http.sec_websocket_extensions",
        ty: FieldType::Str,
        source: Source::Direct("http.sec_websocket_extensions"),
    },
    FieldDef {
        name: "http.sec_websocket_key",
        ty: FieldType::Str,
        source: Source::Direct("http.sec_websocket_key"),
    },
    FieldDef {
        name: "http.sec_websocket_protocol",
        ty: FieldType::Str,
        source: Source::Direct("http.sec_websocket_protocol"),
    },
    FieldDef {
        name: "http.sec_websocket_version",
        ty: FieldType::Str,
        source: Source::Direct("http.sec_websocket_version"),
    },
    FieldDef {
        name: "http.request",
        ty: FieldType::Bool,
        source: Source::Direct("http.request"),
    },
    FieldDef {
        name: "http.response",
        ty: FieldType::Bool,
        source: Source::Direct("http.response"),
    },
    FieldDef {
        name: "eth.addr",
        ty: FieldType::Mac,
        source: Source::Union(&["eth.src", "eth.dst"]),
    },
    FieldDef {
        name: "ip.addr",
        ty: FieldType::Ipv4,
        source: Source::Union(&["ip.src", "ip.dst"]),
    },
    FieldDef {
        name: "ipv6.addr",
        ty: FieldType::Ipv6,
        source: Source::Union(&["ipv6.src", "ipv6.dst"]),
    },
    FieldDef {
        name: "tcp.port",
        ty: FieldType::Uint(16),
        source: Source::Union(&["tcp.srcport", "tcp.dstport"]),
    },
    FieldDef {
        name: "udp.port",
        ty: FieldType::Uint(16),
        source: Source::Union(&["udp.srcport", "udp.dstport"]),
    },
    FieldDef {
        name: "tcp.flags.res",
        ty: FieldType::Bool,
        source: Source::Bits("tcp.flags", 0xe00, 0),
    },
    FieldDef {
        name: "tcp.flags.ace",
        ty: FieldType::Uint(8),
        source: Source::Direct("tcp.flags.ace"),
    },
    FieldDef {
        name: "tcp.flags.ae",
        ty: FieldType::Bool,
        source: Source::TcpFlagBit(0x100),
    },
    FieldDef {
        name: "tcp.flags.fin",
        ty: FieldType::Bool,
        source: Source::Bits("tcp.flags", 0x1, 0),
    },
    FieldDef {
        name: "tcp.flags.syn",
        ty: FieldType::Bool,
        source: Source::Bits("tcp.flags", 0x2, 0),
    },
    FieldDef {
        name: "tcp.flags.reset",
        ty: FieldType::Bool,
        source: Source::Bits("tcp.flags", 0x4, 0),
    },
    FieldDef {
        name: "tcp.flags.push",
        ty: FieldType::Bool,
        source: Source::Bits("tcp.flags", 0x8, 0),
    },
    FieldDef {
        name: "tcp.flags.ack",
        ty: FieldType::Bool,
        source: Source::Bits("tcp.flags", 0x10, 0),
    },
    FieldDef {
        name: "tcp.flags.urg",
        ty: FieldType::Bool,
        source: Source::Bits("tcp.flags", 0x20, 0),
    },
    FieldDef {
        name: "tcp.flags.ece",
        ty: FieldType::Bool,
        source: Source::TcpFlagBit(0x40),
    },
    FieldDef {
        name: "tcp.flags.cwr",
        ty: FieldType::Bool,
        source: Source::TcpFlagBit(0x80),
    },
    FieldDef {
        name: "ip.flags.rb",
        ty: FieldType::Bool,
        source: Source::Bits("ip.flags", 0x4, 0),
    },
    FieldDef {
        name: "ip.flags.df",
        ty: FieldType::Bool,
        source: Source::Bits("ip.flags", 0x2, 0),
    },
    FieldDef {
        name: "ip.flags.mf",
        ty: FieldType::Bool,
        source: Source::Bits("ip.flags", 0x1, 0),
    },
    FieldDef {
        name: "dns.flags.response",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x8000,
            shift: 0,
            show_if: 0,
            not_llmnr: false,
        },
    },
    FieldDef {
        name: "dns.flags.authoritative",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x400,
            shift: 0,
            show_if: 0x8000,
            not_llmnr: true,
        },
    },
    FieldDef {
        name: "dns.flags.truncated",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x200,
            shift: 0,
            show_if: 0,
            not_llmnr: false,
        },
    },
    FieldDef {
        name: "dns.flags.recdesired",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x100,
            shift: 0,
            show_if: 0,
            not_llmnr: true,
        },
    },
    FieldDef {
        name: "dns.flags.recavail",
        ty: FieldType::Bool,
        source: Source::DnsBits {
            mask: 0x80,
            shift: 0,
            show_if: 0x8000,
            not_llmnr: true,
        },
    },
    FieldDef {
        name: "dns.flags.opcode",
        ty: FieldType::Uint(8),
        source: Source::DnsBits {
            mask: 0x7800,
            shift: 11,
            show_if: 0,
            not_llmnr: false,
        },
    },
    FieldDef {
        name: "dns.flags.rcode",
        ty: FieldType::Uint(8),
        source: Source::DnsBits {
            mask: 0xf,
            shift: 0,
            show_if: 0x8000,
            not_llmnr: false,
        },
    },
];

/// Visit each filter completion as (name, type, space-separated operators).
pub fn completions(mut add: impl FnMut(&'static str, &'static str, &'static str)) {
    for protocol in PROTOCOLS {
        add(protocol, "protocol", "");
    }
    complete_fields(fields(), add);
}

/// Also offer pcapng options in clients that provide them at evaluation time.
pub fn completions_with_options(mut add: impl FnMut(&'static str, &'static str, &'static str)) {
    completions(&mut add);
    complete_fields(&PACKET_FIELDS, add);
}

fn complete_fields(
    defs: &[FieldDef],
    mut add: impl FnMut(&'static str, &'static str, &'static str),
) {
    for field in defs {
        let (kind, ops) = match field.ty {
            // Only the name alone is a test.
            _ if field.has_no_value() => ("presence", ""),
            FieldType::Int8 => ("integer", "== != < <= > >= in"),
            FieldType::Double => ("number", "== != < <= > >= in"),
            FieldType::Uint(_) => ("integer", "== != < <= > >= in &"),
            FieldType::Bool => ("boolean", "== !="),
            FieldType::Str => ("string", "== != < <= > >= in contains matches"),
            FieldType::Bytes => ("bytes", "== != < <= > >= in contains matches"),
            FieldType::Mac => ("mac", "== != < <= > >= in & contains matches"),
            FieldType::Ipv4 => ("ipv4", "== != < <= > >= in &"),
            FieldType::Ipv6 => ("ipv6", "== != < <= > >= in &"),
            FieldType::Time => ("time", "== != < <= > >= in"),
        };
        add(field.name, kind, ops);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_known_to_core() {
        for (i, f) in fields().iter().enumerate() {
            assert!(
                FIELDS.iter().skip(i + 1).all(|g| g.name != f.name),
                "duplicate {}",
                f.name
            );
            let names: Vec<&str> = match f.source {
                // (a protocol is no field)
                Source::FrameNumber | Source::Layer(_) => vec![],
                Source::Direct(n)
                | Source::Present(n)
                | Source::True(n)
                | Source::Bits(n, _, _) => vec![n],
                Source::TcpFlagBit(_) => vec!["tcp.flags", "tcp.flags.ace"],
                Source::DnsBits { .. } => vec!["dns.flags"],
                Source::Union(l) => l.to_vec(),
            };
            for n in names {
                assert!(
                    oxishark_core::table::is_supported_field(n)
                        || oxishark_core::table::HIDDEN.contains(&n),
                    "{} reads {n}, which the dissector does not emit",
                    f.name
                );
            }
        }
    }

    #[test]
    fn lookup_and_bits() {
        assert!(lookup("ip.src").is_some());
        assert!(lookup("nosuch.field").is_none());
        let mut f = Fields::default();
        f.0.push(("dns.flags", "0x8183".to_string()));
        let rcode = lookup("dns.flags.rcode").map(|d| d.values(1, &f));
        assert_eq!(rcode, Some(vec![Value::Uint(3)]));
        let resp = lookup("dns.flags.response").map(|d| d.values(1, &f));
        assert_eq!(resp, Some(vec![Value::Bool(true)]));
        let op = lookup("dns.flags.opcode").map(|d| d.values(1, &f));
        assert_eq!(op, Some(vec![Value::Uint(0)]));
    }
}

#[cfg(test)]
mod presence_tests {
    use super::protocol_present;
    use oxishark_core::{Compat, Fields, Frame, dissect::dissect_into};

    #[test]
    fn fieldless_headers_do_not_create_columns_or_leak_between_frames() {
        let mut fields = Fields::default();
        for (kind, size, proto, expected) in [
            (0x0806u16, 2, "arp", true),
            (0x0806, 1, "arp", false),
            (0x86dd, 0, "ipv6", true),
            (0x0806, 0, "ipv6", false),
        ] {
            let mut packet = vec![0u8; 12];
            packet.extend(kind.to_be_bytes());
            packet.resize(14 + size, 0);
            let frame = Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len: 60,
                linktype: 1,
                data: &packet,
            };
            dissect_into(&frame, Compat::V46, &mut fields, false);
            assert_eq!(protocol_present(proto, &fields), expected);
            // ARP shows its hardware type as soon as two bytes are there.
            assert!(proto == "arp" || !super::has_prefix(&fields, proto));
        }
    }

    #[test]
    fn radiotap_length_must_include_the_first_presence_word() {
        let mut fields = Fields::default();
        let mut data = [0u8; 18];
        data[8] = 0xd4; // A complete ten-byte ACK follows the eight-byte header.
        for compat in [Compat::V42, Compat::V46] {
            for len in 0..=8 {
                data[2] = len;
                let frame = Frame {
                    number: 1,
                    ts_sec: 0,
                    ts_nsec: 0,
                    orig_len: 18,
                    linktype: 127,
                    data: &data,
                };
                dissect_into(&frame, compat, &mut fields, false);
                assert_eq!(protocol_present("_ws.malformed", &fields), len < 8);
                assert!(!protocol_present("_ws.short", &fields));
                assert!(!fields.chain().contains(&"_ws.malformed"));
            }
        }
    }

    #[test]
    fn cooked_llc_distinguishes_missing_bytes_from_capture_cuts() {
        let mut fields = Fields::default();
        for (linktype, header, protocol) in [(113, 16, 14), (276, 20, 0)] {
            let mut data = vec![0u8; header];
            data[protocol + 1] = 4;
            data.extend([0, 0, 3]); // Null SAPs and an unnumbered information control.
            for compat in [Compat::V42, Compat::V46] {
                for wire in 0..=3 {
                    for cap in 0..=wire {
                        let frame = Frame {
                            number: 1,
                            ts_sec: 0,
                            ts_nsec: 0,
                            orig_len: (header + wire) as u32,
                            linktype,
                            data: &data[..header + cap],
                        };
                        dissect_into(&frame, compat, &mut fields, false);
                        let malformed = protocol_present("_ws.malformed", &fields);
                        let short = protocol_present("_ws.short", &fields);
                        assert_eq!(malformed, wire < 3);
                        assert_eq!(short, wire == 3 && cap < 3);
                    }
                }
            }
        }
    }

    /// Expert items of the group "malformed" and exceptions, each measured with four releases
    /// (`tools/oracle/malformed_items.py` has all lengths).
    #[test]
    fn malformed_items_of_headers_and_options() {
        fn ip(protocol: u8, payload: &[u8]) -> Vec<u8> {
            let mut data = vec![0u8; 20];
            (data[0], data[3], data[9]) = (0x45, 20 + payload.len() as u8, protocol);
            (data[15], data[19]) = (1, 2);
            data.extend(payload);
            data
        }
        fn ipv6(protocol: u8, payload: &[u8]) -> Vec<u8> {
            let mut data = vec![0u8; 40];
            (data[0], data[5], data[6]) = (0x60, payload.len() as u8, protocol);
            (data[23], data[39]) = (1, 2);
            data.extend(payload);
            data
        }
        fn tcp(words: u8, options: &[u8]) -> Vec<u8> {
            let mut data = vec![0u8; 20];
            (data[0], data[2], data[12], data[13]) = (0x20, 0x21, words << 4, 0x10);
            data.extend(options);
            data
        }
        let quoted = ipv6(17, &[0x20, 1, 0x20, 2, 0, 8, 0, 0]);
        let error = |n: usize| ipv6(58, &[&[1, 4, 0, 0, 0, 0, 0, 0], &quoted[..n]].concat());
        let solicit = |option: &[u8]| {
            let mut data = vec![0u8; 24];
            data[0] = 135;
            data.extend(option);
            data.resize(24 + usize::from(option[1]).max(1) * 8, 0);
            ipv6(58, &data)
        };
        let report = |records: usize| {
            let mut data = vec![143, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0, 0xff, 2];
            data.resize(28, 1);
            data.resize(8 + records, 0);
            ipv6(58, &data)
        };
        let sack = |n: u8| ip(6, &tcp(8, &[1, 1, 5, n, 0, 0, 0, 9, 0, 0, 0, 10]));
        let mut fields = Fields::default();
        // (packet, bytes that are not captured, malformed, short)
        for (k, (data, cut, malformed, short)) in [
            (error(48), 0, false, false),
            (error(40), 0, false, false),
            (error(39), 0, true, false), // Less than an IPv6 header is quoted.
            (error(1), 0, true, false),
            (error(0), 0, true, false), // Nothing is.
            (sack(10), 0, false, false),
            (sack(9), 0, true, false), // Ends inside a block.
            (sack(5), 0, true, false),
            (ip(6, &tcp(6, &[])), 0, true, false), // The header is longer than the segment.
            (ip(6, &tcp(4, &[])), 0, false, false),
            (ip(6, &tcp(4, &[])[..15]), 0, true, false),
            (solicit(&[1, 1]), 0, false, false),
            (solicit(&[1, 0]), 0, true, false),
            (solicit(&[5, 1]), 0, false, false),
            (solicit(&[5, 2]), 0, true, false), // An MTU option has eight bytes.
            (report(20), 0, false, false),
            (report(20), 1, false, true),
            (report(21), 0, true, false), // A second record of one byte.
            (ipv6(17, &[0x20, 1, 0x20, 2, 0, 0, 0, 0]), 0, false, false),
            (ip(47, &[0, 0, 0x86, 0xdd]), 0, false, false), // GRE without a packet.
        ]
        .into_iter()
        .enumerate()
        {
            for compat in [Compat::V42, Compat::V46Early, Compat::V46] {
                let frame = Frame {
                    number: 1,
                    ts_sec: 0,
                    ts_nsec: 0,
                    orig_len: data.len() as u32,
                    linktype: 101,
                    data: &data[..data.len() - cut],
                };
                dissect_into(&frame, compat, &mut fields, false);
                let got = ["_ws.malformed", "_ws.short"].map(|n| protocol_present(n, &fields));
                assert_eq!(got, [malformed, short], "packet {k}, {compat:?}");
            }
        }
    }

    /// A UDP length below eight is malformed in the quote of an ICMP error too, one beyond the
    /// packet is not (#869); `tools/oracle/quoted.py` compares more of them.
    #[test]
    fn quoted_udp_length() {
        let udp = |len: u8| [0xef, 0x32, 0xea, 0x60, 0, len, 0, 0, 1, 2, 3, 4];
        let v4 = |protocol: u8, content: &[u8]| {
            let mut data = vec![
                0x45,
                0,
                0,
                20 + content.len() as u8,
                0,
                1,
                0,
                0,
                64,
                protocol,
            ];
            data.extend([0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
            data.extend(content);
            data
        };
        let v6 = |protocol: u8, content: &[u8]| {
            let mut data = vec![0x60, 0, 0, 0, 0, content.len() as u8, protocol, 64];
            data.extend([0; 32]);
            data.extend(content);
            data
        };
        let mut fields = Fields::default();
        for (len, malformed) in [(0, true), (7, true), (8, false), (12, false), (200, false)] {
            for inner6 in [false, true] {
                let quote = if inner6 { v6 } else { v4 }(17, &udp(len));
                let over4 = v4(1, &[&[3, 3, 0, 0, 0, 0, 0, 0], &quote[..]].concat());
                let over6 = v6(58, &[&[1, 4, 0, 0, 0, 0, 0, 0], &quote[..]].concat());
                // (An ICMPv6 error quotes no IPv4 packet.)
                for data in [over4, over6].iter().take(1 + usize::from(inner6)) {
                    let frame = Frame {
                        number: 1,
                        ts_sec: 0,
                        ts_nsec: 0,
                        orig_len: data.len() as u32,
                        linktype: 101,
                        data,
                    };
                    dissect_into(&frame, Compat::V42, &mut fields, false);
                    // Zero is a jumbogram over IPv6.
                    let malformed = malformed && !(inner6 && len == 0);
                    assert_eq!(
                        protocol_present("_ws.malformed", &fields),
                        malformed,
                        "{len}"
                    );
                    let status = (!malformed).then_some("3");
                    assert_eq!(fields.get("udp.checksum.status"), status, "{len}");
                }
            }
        }
    }

    /// Routing headers whose length is wrong for their type (#892) or whose contents take more
    /// than they have, by captured bytes; `tools/oracle/ipv6_extensions.py` has all of them.
    #[test]
    fn malformed_routing_headers() {
        let packet = |kind: u8, units: u8, left: u8, fill: u8| {
            let mut data = vec![0u8; 40];
            (data[0], data[5], data[6]) = (0x60, 16 + units * 8, 43);
            (data[23], data[39]) = (1, 2);
            data.extend([17, units, kind, left]);
            data.resize(48 + usize::from(units) * 8, fill);
            data.extend([0x20, 1, 0x20, 2, 0, 8, 0, 0]);
            data
        };
        let mut fields = Fields::default();
        let mut marks = |data: &[u8], cap: usize, compat: Compat| {
            let frame = Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len: data.len() as u32,
                linktype: 101,
                data: &data[..cap],
            };
            dissect_into(&frame, compat, &mut fields, false);
            let [malformed, short] =
                ["_ws.malformed", "_ws.short"].map(|n| protocol_present(n, &fields));
            (malformed, short, fields.chain().contains(&"udp"))
        };
        for compat in [Compat::V42, Compat::V46Early, Compat::V46] {
            // (type, length, malformed, whether UDP follows)
            for (kind, units, malformed, udp) in [
                (0, 0, false, true),
                (0, 1, true, true),
                (0, 2, false, true),
                (0, 3, true, true),
                (2, 1, true, false),
                (2, 2, false, true),
                (2, 3, true, true),
                (4, 1, true, false),
                (4, 2, false, true),
            ] {
                let data = packet(kind, units, 0, 0);
                let got = marks(&data, data.len(), compat);
                assert_eq!(got, (malformed, false, udp), "{kind} {units} {compat:?}");
                // Seven bytes do not say it yet; after eight the exception does not wait for the
                // rest, which the length alone does.
                assert_eq!(marks(&data, 47, compat), (false, true, false));
                if units > 0 {
                    let short = !malformed || udp;
                    assert_eq!(marks(&data, 48, compat), (malformed, short, false));
                }
            }
            // Three identifiers of four bytes, none of them zero: up to 4.6.9 tshark looks for a
            // zero one behind them (#1049).
            let data = packet(6, 1, 2, 9);
            let before = compat != Compat::V46;
            assert_eq!(marks(&data, data.len(), compat), (before, false, !before));
            let data = packet(6, 1, 3, 9);
            assert_eq!(marks(&data, data.len(), compat), (true, false, false));
        }
    }

    #[test]
    fn malformed_sack_precedes_a_cut_in_the_rest_of_the_tcp_header() {
        let mut data = [0u8; 52];
        data[0] = 0x45;
        data[3] = 52;
        data[9] = 6;
        data[31] = 6; // ACK number
        data[32] = 0x80; // 32-byte TCP header
        data[33] = 0x18;
        data[40..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let mut fields = Fields::default();
        for compat in [Compat::V42, Compat::V46Early, Compat::V46] {
            for cap in 46..=52 {
                let frame = Frame {
                    number: 1,
                    ts_sec: 0,
                    ts_nsec: 0,
                    orig_len: 52,
                    linktype: 228,
                    data: &data[..cap],
                };
                // The six-byte SACK is complete at byte 50, two bytes before the header ends.
                dissect_into(&frame, compat, &mut fields, false);
                assert_eq!(protocol_present("_ws.malformed", &fields), cap >= 50);
                assert_eq!(protocol_present("_ws.short", &fields), cap < 50);
            }
        }
    }

    #[test]
    fn short_icmp_quote_requires_a_capture_cut() {
        let mut fields = Fields::default();
        let mut data = [0u8; 56];
        data[0] = 0x45;
        data[9] = 1;
        data[20] = 3; // Destination unreachable quoting IPv4 and UDP.
        data[28] = 0x45;
        data[31] = 28;
        data[37] = 17;
        data[53] = 8;
        for taps in [false, true] {
            for cap in 28..=56 {
                // The same prefix can be the entire wire packet or a snapshot of a longer one.
                for wire in [56, cap] {
                    data[3] = wire as u8;
                    let frame = Frame {
                        number: 1,
                        ts_sec: 0,
                        ts_nsec: 0,
                        orig_len: wire as u32,
                        linktype: 228,
                        data: &data[..cap],
                    };
                    dissect_into(&frame, Compat::V46, &mut fields, taps);
                    assert_eq!(protocol_present("_ws.short", &fields), cap < wire);
                    assert_eq!(fields.io_tap_skipped(), taps && cap < wire);
                    assert!(!fields.chain().contains(&"_ws.short"));
                }
            }
        }

        // A redirect without a quote misses the tap even though it is fully captured.
        data[3] = 28;
        data[20] = 5;
        let redirect = Frame {
            number: 1,
            ts_sec: 0,
            ts_nsec: 0,
            orig_len: 28,
            linktype: 228,
            data: &data[..28],
        };
        dissect_into(&redirect, Compat::V46, &mut fields, true);
        assert!(fields.io_tap_skipped());
        assert!(!protocol_present("_ws.short", &fields));
    }

    #[test]
    fn idp_length_includes_the_fixed_header() {
        let mut fields = Fields::default();
        let mut data = [0u8; 114];
        for (kind, len, cap, malformed) in [
            (0x0600u16, 0u16, 114, true),
            (0x0600, 29, 114, true),
            (0x0600, 30, 114, false),
            (0x0600, 100, 114, false),
            (0x0600, 0, 17, false), // Only one length byte captured.
            (0x0600, 30, 18, false),
            (0x0601, 0, 114, false),
        ] {
            data[12..14].copy_from_slice(&kind.to_be_bytes());
            data[16..18].copy_from_slice(&len.to_be_bytes());
            let frame = Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len: 114,
                linktype: 1,
                data: &data[..cap],
            };
            dissect_into(&frame, Compat::V42, &mut fields, false);
            assert_eq!(protocol_present("_ws.malformed", &fields), malformed);
            assert!(!fields.chain().contains(&"_ws.malformed"));
        }
    }

    #[test]
    fn vlan_length_uses_the_wire_payload_after_the_tag() {
        let mut fields = Fields::default();
        let mut data = [0u8; 54];
        data[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        data[16..18].copy_from_slice(&40u16.to_be_bytes());
        for (orig_len, malformed) in [(54, true), (58, false), (60, false)] {
            let frame = Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len,
                linktype: 1,
                data: &data,
            };
            dissect_into(&frame, Compat::V42, &mut fields, false);
            assert_eq!(protocol_present("_ws.malformed", &fields), malformed);
            assert!(!fields.chain().contains(&"_ws.malformed"));
        }
    }

    /// `tools/oracle/malformed_items.py` has all sizes ("802.3" and "Ethernet trailers").
    #[test]
    fn marks_of_802_3_frames_and_ethernet_trailers() {
        fn frame(tags: &[u8], kind: u16, payload: &[u8]) -> Vec<u8> {
            let mut data = vec![2u8; 12];
            data.extend(tags);
            data.extend(kind.to_be_bytes());
            data.extend(payload);
            data
        }
        let mut stp = vec![0x42, 0x42, 3];
        stp.resize(60, 0);
        let mut udp = [0u8; 42];
        udp[0] = 0x45;
        udp[3] = 28;
        udp[9] = 17;
        udp[20..26].copy_from_slice(&[0xc0, 1, 0xc0, 2, 0, 8]);
        udp[28..].fill(1);
        let (vlan, service) = ([0x81, 0, 0, 5], [0x88, 0xa8, 0, 5]);
        // The frame, how many bytes behind the length or type are captured, malformed on 4.2 and
        // on 4.6, short.
        let cases = [
            (frame(&[], 38, &stp[..38]), 38, false, false, false),
            (frame(&[], 37, &stp[..37]), 37, true, true, false),
            (frame(&vlan, 37, &stp[..37]), 37, true, true, false),
            (frame(&service, 37, &stp[..37]), 37, false, false, false),
            (frame(&[], 39, &stp[..38]), 38, true, false, false),
            (frame(&[], 38, &stp[..38]), 37, false, false, true),
            (frame(&[], 38, &stp[..45]), 40, false, false, false),
            (frame(&[], 38, &stp[..55]), 54, false, false, true),
            (frame(&[], 0x800, &udp[..30]), 30, false, false, false),
            (frame(&[], 0x800, &udp[..31]), 31, false, true, false),
            (frame(&[], 0x800, &udp[..31]), 30, false, false, false),
            (frame(&[], 0x800, &udp[..36]), 36, false, false, false),
            (frame(&[], 0x800, &udp[..36]), 35, false, false, true),
        ];
        let mut fields = Fields::default();
        for (number, (data, captured, old, new, short)) in cases.into_iter().enumerate() {
            let header = if data[12] > 0x80 { 18 } else { 14 };
            let frame = Frame {
                number: number as u64 + 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len: data.len() as u32,
                linktype: 1,
                data: &data[..header + captured],
            };
            for (compat, malformed) in [(Compat::V42, old), (Compat::V46, new)] {
                dissect_into(&frame, compat, &mut fields, false);
                let marks = ["_ws.malformed", "_ws.short"].map(|m| protocol_present(m, &fields));
                assert_eq!(marks, [malformed, short], "case {number} {compat:?}");
            }
        }
    }

    #[test]
    fn udp_length_uses_the_ipv4_payload_not_the_snapshot_or_fragment() {
        let mut fields = Fields::default();
        let mut data = [0u8; 36];
        data[0] = 0x45;
        data[3] = 36;
        data[9] = 17;
        data[20..24].copy_from_slice(&[0xc0, 1, 0xc0, 2]);
        for (total, len, cap, orig_len, flags, malformed) in [
            (36, 0u16, 36, 36, 0, true),
            (36, 7, 36, 36, 0, true),
            (36, 8, 36, 36, 0, false),
            (36, 16, 36, 36, 0, false),
            (36, 17, 36, 36, 0, true),
            (36, 16, 30, 36, 0, false),
            // The IP and UDP lengths agree even on a short wire frame.
            // A reported wire payload shorter than the declared IP/UDP payload is malformed.
            (36, 16, 34, 34, 0, true),
            (36, 24, 36, 36, 0x20, false), // More fragments.
            // The size of the frame stands for an IP length of zero (TSO).
            (0, 7, 36, 36, 0, true),
            (0, 16, 36, 36, 0, false),
            (0, 17, 36, 36, 0, true),
            (0, 16, 30, 36, 0, false),
            (0, 17, 30, 36, 0, true),
        ] {
            data[3] = total;
            data[6] = flags;
            data[24..26].copy_from_slice(&len.to_be_bytes());
            let frame = Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len,
                linktype: 228,
                data: &data[..cap],
            };
            dissect_into(&frame, Compat::V42, &mut fields, false);
            assert_eq!(protocol_present("_ws.malformed", &fields), malformed);
            assert!(!fields.chain().contains(&"_ws.malformed"));
        }
    }

    #[test]
    fn udp_length_uses_the_ipv6_payload_after_extensions() {
        let mut fields = Fields::default();
        // An eight-byte extension header followed by a sixteen-byte UDP datagram.
        let mut data = [0u8; 64];
        data[0] = 0x60;
        data[5] = 24;
        data[40] = 17;
        data[48..52].copy_from_slice(&[0xc0, 1, 0xc0, 2]);
        for (next, more, len, cap, malformed) in [
            (60, 0, 0u16, 64, false), // UDP length zero over IPv6.
            (60, 0, 7, 64, true),
            (60, 0, 8, 64, false),
            (60, 0, 16, 64, false),
            (60, 0, 17, 64, true),
            (60, 0, 16, 58, false), // Snapshot cuts the data.
            (60, 0, 17, 53, false), // Only one length byte.
            (44, 0, 24, 64, true),  // Atomic fragment.
            (44, 1, 24, 64, false), // First of several fragments.
        ] {
            data[6] = next;
            data[43] = more;
            data[52..54].copy_from_slice(&len.to_be_bytes());
            let frame = Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len: 64,
                linktype: 229,
                data: &data[..cap],
            };
            dissect_into(&frame, Compat::V42, &mut fields, false);
            assert_eq!(protocol_present("_ws.malformed", &fields), malformed);
            assert!(!fields.chain().contains(&"_ws.malformed"));
        }
    }

    #[test]
    fn bogus_ipv6_version_is_malformed_without_a_hierarchy_exception() {
        let mut fields = Fields::default();
        for compat in [Compat::V42, Compat::V46] {
            for first in [0x45, 0x60] {
                let mut data = [0u8; 40];
                data[0] = first;
                data[6] = 59; // No Next Header
                let frame = Frame {
                    number: 1,
                    ts_sec: 0,
                    ts_nsec: 0,
                    orig_len: 40,
                    linktype: 229,
                    data: &data,
                };
                dissect_into(&frame, compat, &mut fields, false);
                assert_eq!(protocol_present("_ws.malformed", &fields), first == 0x45);
                assert!(!protocol_present("_ws.short", &fields));
                assert!(!fields.chain().contains(&"_ws.malformed"));
            }
        }
    }

    #[test]
    fn complete_ipv6_header_can_select_icmpv6_without_its_type() {
        for (next, options, expected) in [
            (58, &[][..], true),
            (60, &[58, 0, 1, 4, 0, 0, 0, 0], true),
            (60, &[58, 0, 1, 4, 0, 0, 0], false),
            (60, &[58, 0, 0, 0, 0, 0, 0, 0], false),
        ] {
            let mut data = vec![0x60, 0, 0, 0, 0, 16, next, 64];
            data.resize(40, 0);
            data.extend_from_slice(options);
            let fields = oxishark_core::dissect(&Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                orig_len: 56,
                linktype: 229,
                data: &data,
            });
            assert_eq!(protocol_present("icmpv6", &fields), expected);
            assert_eq!(fields.get("icmpv6.type"), None);
        }
    }
}
