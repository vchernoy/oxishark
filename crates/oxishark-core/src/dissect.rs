//! Dissectors for stage 0: `Ethernet` (with `802.1Q`), `ARP`, `IPv4`, `IPv6`, `ICMP`, `ICMPv6`,
//! `TCP` and `UDP`.
//!
//! Field names and value formats follow tshark so that results can be compared cell by cell.
//! Rule for malformed input: emit every field whose bytes are all present, stop at the first
//! structural problem. This mirrors what tshark does (see `docs/tshark-behaviour.md`).

use crate::capture::Frame;
use crate::flow::{Addr, TcpSeg};
use crate::nametable::{NameTable, name_hash};
use crate::protoports::Waits;
use crate::text::{Text, hex_number};
use std::sync::Arc;

#[cfg(test)]
mod address_tests;
#[cfg(test)]
mod ah_tests;
#[cfg(test)]
mod cut_udp_payload_tests;
mod icmp;
mod link;
mod tcp;
mod tcp_ports;
mod udp;
use tcp::tcp;
use udp::{check_udp_length, heuristics_need, udp};
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod mpls_tests;
#[cfg(test)]
mod openvpn_tests;
#[cfg(test)]
mod quoted_fragment_tests;
#[cfg(test)]
mod reassembled_extensions_tests;
#[cfg(test)]
mod reuse_tests;
#[cfg(test)]
mod short_payload_tests;
#[cfg(test)]
mod tcp_tests;
mod udp_ports;
#[cfg(test)]
mod udp_tests;

/// Whether a packet sits inside an ICMP error, and in which IP version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    No,
    InV4,
    InV6,
}

/// Which tshark release to imitate where the two disagree (see `docs/tshark-behaviour.md`,
/// "Differences between tshark versions"). The default is the newest release the oracle knows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Compat {
    /// tshark 4.0.x uses unsigned NTP poll and precision fields.
    V40,
    /// tshark 4.2.x (Ubuntu 24.04's own package): 4.2 dissection and 4.2 command line.
    V42,
    /// tshark 4.4.x (Debian 13): the dissection of 4.2, but the command line of 4.6 (`-e field#N`,
    /// escaping in `-T fields`; the exit code of a truncated capture is still 2).
    V44,
    /// tshark 4.6.10 and newer (the Wireshark stable PPA).
    #[default]
    V46,
    /// tshark 4.6.0 to 4.6.9 (what Ubuntu 26.04 ships, and so what CI installs): as `V46`, except
    /// that three 4.2 behaviours survive until 4.6.10 (see `docs/tshark-behaviour.md`).
    V46Early,
}

impl Compat {
    /// Parses release families and patch versions such as `4.0.17` and `4.2.2`.
    /// The 4.0 family selects `V40`. Other versions before 4.3 select
    /// `V42`, 4.3 to 4.5 is `V44`, `4.6.0` to `4.6.9` is `V46Early`, and `4.6.10` on (or a bare
    /// `4.6`, the newest) is `V46`. `None` for text that is not a version.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut it = text.trim().split('.');
        let major: u32 = it.next()?.parse().ok()?;
        let minor: u32 = it.next()?.parse().ok()?;
        let patch: Option<u32> = it.next().and_then(|p| p.parse().ok());
        Some(if (major, minor) == (4, 0) {
            Self::V40
        } else if (major, minor) < (4, 3) {
            Self::V42
        } else if (major, minor) < (4, 6) {
            Self::V44
        } else if (major, minor) == (4, 6) && patch.is_some_and(|p| p < 10) {
            Self::V46Early
        } else {
            Self::V46
        })
    }

    /// A release that somebody chooses in an option: `4.0`, `4.2`, `4.4` or `4.6`, also with a patch
    /// version. `None` for all others: [`Compat::parse`] gives them the release next to them.
    #[must_use]
    pub fn release(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let known = parts.next() == Some("4")
            && matches!(parts.next(), Some("0" | "2" | "4" | "6"))
            && parts
                .next()
                .is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            && parts.next().is_none();
        known.then(|| Self::parse(text)).flatten()
    }

    /// Whether the dissection follows 4.2 where 4.2 and 4.6 disagree (`V40`, `V42`, and `V44`, which was
    /// measured to dissect like 4.2.x apart from `ip.dst` with truncated options, a DNS record
    /// whose data runs past the capture and the UDP ports that other dissectors claim, which are
    /// handled separately).
    pub(crate) fn is_46(self) -> bool {
        matches!(self, Self::V46 | Self::V46Early)
    }

    pub(crate) fn dissects_like_42(self) -> bool {
        matches!(self, Self::V40 | Self::V42 | Self::V44)
    }

    /// How the JA3/JA4 fingerprints behave: 0 for 4.0 (no JA4), 1 for 4.2, 2 for 4.4 (an empty
    /// list hashes to zeros), 3 from 4.6.10 (GREASE is dropped from the signature algorithms; 4.6.4 is still level 2).
    #[must_use]
    pub(crate) fn ja_level(self) -> u8 {
        match self {
            Self::V40 => 0,
            Self::V42 => 1,
            Self::V44 | Self::V46Early => 2,
            Self::V46 => 3,
        }
    }

    /// Shared behavior before 4.4.
    #[must_use]
    pub fn is_40_or_42(self) -> bool {
        matches!(self, Self::V40 | Self::V42)
    }

    /// Whether the command line follows 4.2 (`-e` taken literally, no escaping in `-T fields`,
    /// exit code 2 on a truncated capture): `V40` and `V42`; 4.4 already has the 4.6 behaviour, except
    /// for the exit code of a truncated capture (see [`Self::truncated_exit_code`]).
    #[must_use]
    pub fn legacy_cli(self) -> bool {
        self.is_40_or_42()
    }

    /// The exit code for a capture cut short in the middle of a record: 2 up to 4.4, 14 from 4.6.
    #[must_use]
    pub fn truncated_exit_code(self) -> u8 {
        if matches!(self, Self::V40 | Self::V42 | Self::V44) {
            2
        } else {
            14
        }
    }

    /// Whether the endpoint tables use the layout of 4.6 (byte counts with units, other column
    /// widths); the conversation tables are the same in every release.
    pub(crate) fn wide_endpoints(self) -> bool {
        matches!(self, Self::V46 | Self::V46Early)
    }

    /// Whether a TCP segment whose options throw (or are cut short) still reaches the statistics
    /// taps: 4.4 and 4.6 still count it in the statistics, 4.2 does not.
    pub(crate) fn taps_unfinished_tcp(self) -> bool {
        !self.is_40_or_42()
    }

    /// Releases before 4.6.10 read the identifiers of a compact routing header up to a zero one
    /// (#1049; 4.6.4 still does).
    pub(crate) fn reads_compact_ids_to_zero(self) -> bool {
        self != Self::V46
    }

    /// Releases before 4.6.10 unpack an ICMP error quoted inside an error, to any depth. (All do
    /// so for `ICMPv6`.)
    pub(crate) fn follows_nested_errors(self) -> bool {
        self != Self::V46
    }
}

/// The fields to keep of each frame: a value no one reads is not rendered. The default keeps
/// everything. Cheap to clone.
#[derive(Clone, Debug, Default)]
pub struct FieldPlan(
    Option<Arc<Selection>>,
    Unread,
    /// Keep the texts of the packet list too (see [`Fields::note_line`]).
    bool,
    /// Keep taps enabled without promoting a narrow statistics plan to all fields.
    bool,
    Asked,
);

/// What is made only for an output or a filter that has it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Asked {
    /// The fields of [`ON_REQUEST`] are left out: nothing reads them.
    fewer: bool,
    /// A filter reads the bytes of protocols (see [`crate::layers`]).
    layers: bool,
    /// Nothing reads `frame.protocols`: the layers that its chain has and the hierarchy has not are
    /// not written down.
    no_protocols: bool,
}

/// The field of the layers of a frame, the only one that is not made by a dissector.
pub const PROTOCOLS: &str = "frame.protocols";

/// What a conversation adds to nearly every TCP segment and neither a statistic nor the summary of a
/// frame reads, the payload of a segment and the parts of a request URI: their texts are only made
/// for an output or a filter that has one of them.
const ON_REQUEST: [&str; 8] = [
    "tcp.window_size",
    "tcp.time_relative",
    "tcp.time_delta",
    "tcp.payload",
    "http.request.uri.path",
    "http.request.uri.path.segment",
    "http.request.uri.query",
    "http.request.uri.query.parameter",
];

/// The hashes of field names, made when the program is built.
#[allow(clippy::indexing_slicing)] // (a loop over the fixed length of both arrays)
pub(crate) const fn hashes<const N: usize>(names: &[&str; N]) -> [u32; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = name_hash(names[i]);
        i += 1;
    }
    out
}

/// What a [`FieldPlan`] leaves out although it keeps everything else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Unread {
    #[default]
    Nothing,
    /// Nothing, but certificates are marked and not read (see [`FieldPlan::certificates_later`]).
    Later,
    Certificates,
    /// All fields of TLS, those of certificates too.
    Tls,
}

/// The names behind a [`FieldPlan`].
#[derive(Debug)]
struct Selection {
    fields: NameTable,
    /// Protocol names (the part before the first dot) whose fields are all kept, for a display
    /// filter that tests a bare protocol.
    protocols: NameTable,
    /// One bit for each hash of `fields`: settles nearly every field that is not kept.
    bits: [u64; 64],
    /// The fields of TLS that none of the names needs.
    unread: Unread,
    /// Made on first use: see [`FieldPlan::letters`].
    letters: std::sync::OnceLock<u64>,
}

impl Selection {
    fn new(fields: NameTable, protocols: NameTable) -> Self {
        let mut bits = [0; 64];
        let mut unread = if protocols.number("tls").is_some() {
            Unread::Certificates
        } else {
            Unread::Tls
        };
        for name in fields.iter() {
            if crate::tls::in_certificate(name) {
                unread = Unread::Nothing;
            } else if crate::tls::is_field(name) {
                unread = unread.min(Unread::Certificates);
            }
            let hash = name_hash(name);
            if let Some(word) = bits.get_mut((hash >> 6 & 63) as usize) {
                *word |= 1 << (hash & 63);
            }
        }
        Self {
            fields,
            protocols,
            bits,
            unread,
            letters: std::sync::OnceLock::new(),
        }
    }

    fn keeps(&self, hash: u32, name: &str) -> bool {
        self.fields.find(hash, name).is_some()
            || (!self.protocols.is_empty()
                // (long to write, and never the only field of its protocol)
                && !matches!(name, "tcp.payload" | "udp.payload")
                && self
                    .protocols
                    .number(name.split('.').next().unwrap_or(name))
                    .is_some())
    }
}

/// Whether only the certificates of a TLS handshake can give the field `name`.
#[must_use]
pub fn depends_on_certificates(name: &str) -> bool {
    crate::tls::in_certificate(name)
}

impl FieldPlan {
    /// Compile once for all frames of a capture. Keeps the request method and the response code
    /// too: the HTTP dissector and the reassembly read them back.
    #[must_use]
    pub fn new<'a>(names: impl Iterator<Item = &'a str>) -> Self {
        Self::with_protocols(names, std::iter::empty())
    }

    /// Like [`FieldPlan::new`], and also keeps every field of the protocols in `protocols`
    /// (`tcp` keeps `tcp.*`, but not `tcp.payload`): what a bare protocol name in a display filter
    /// needs, since it is true when the frame has any field of that protocol.
    #[must_use]
    pub fn with_protocols<'a>(
        names: impl Iterator<Item = &'a str>,
        protocols: impl Iterator<Item = &'a str>,
    ) -> Self {
        let internal = ["http.request.method", "http.response.code"];
        let selection = Selection::new(
            NameTable::new(names.chain(internal)),
            NameTable::new(protocols),
        );
        let asked = ON_REQUEST
            .iter()
            .any(|name| selection.keeps(name_hash(name), name));
        let layers = selection.fields.iter().any(crate::layers::is_note);
        let no_protocols = !selection.keeps(name_hash(PROTOCOLS), PROTOCOLS);
        Self(
            Some(Arc::new(selection)),
            Unread::Nothing,
            false,
            false,
            Asked {
                fewer: !asked,
                layers,
                no_protocols,
            },
        )
    }

    /// Keeps what either plan keeps.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let (Some(a), Some(b)) = (&self.0, &other.0) else {
            return Self::default().with_layers(self.4.layers || other.4.layers);
        };
        Self::with_protocols(
            a.fields.iter().chain(b.fields.iter()),
            a.protocols.iter().chain(b.protocols.iter()),
        )
    }

    /// False only for a field that is not kept. With a literal name this is a test of one bit.
    #[inline(always)]
    #[allow(clippy::inline_always)] // the hash of a literal is computed at compile time
    fn may_want(&self, hash: u32) -> bool {
        match &self.0 {
            None => true,
            Some(s) => {
                !s.protocols.is_empty()
                    || s.bits
                        .get((hash >> 6 & 63) as usize)
                        .is_some_and(|word| word >> (hash & 63) & 1 != 0)
            }
        }
    }

    /// The bits (the second of each pair) of the fields whose hash is given and that are kept, joined,
    /// made once for a plan, not for each message.
    pub(crate) fn letters(&self, names: &[(u32, u64)]) -> u64 {
        let Some(s) = &self.0 else { return !0 };
        *s.letters.get_or_init(|| {
            if !s.protocols.is_empty() {
                return !0;
            }
            names
                .iter()
                .filter(|&&(hash, _)| self.may_want(hash))
                .fold(0, |all, &(_, bit)| all | bit)
        })
    }

    fn keeps(&self, hash: u32, name: &str) -> bool {
        match &self.0 {
            // The bytes of a protocol (see `crate::layers`) are no field.
            None => self.4.layers || name.as_bytes().last() != Some(&b'@'),
            Some(s) => s.keeps(hash, name),
        }
    }

    #[inline]
    pub(crate) fn wants(&self, name: &str) -> bool {
        let hash = name_hash(name);
        self.may_want(hash) && self.keeps(hash, name)
    }

    /// Whether the plan has no list of the fields to keep.
    #[must_use]
    pub fn keeps_everything(&self) -> bool {
        self.0.is_none()
    }

    /// The fields of TLS that the plan does not keep.
    fn unread(&self) -> Unread {
        self.0.as_ref().map_or(self.1, |s| s.unread)
    }

    /// Whether certificates have to be read for the fields that are kept.
    pub(crate) fn wants_certificates(&self) -> bool {
        self.unread() <= Unread::Later
    }

    /// See [`FieldPlan::certificates_later`].
    pub(crate) fn reads_later(&self) -> bool {
        self.unread() == Unread::Later
    }

    /// The plan for a conversation table whose notes are kept ([`crate::Flows::set_plan`]). It keeps
    /// every field, but a note does not hold those of a certificate, which take much more room than
    /// the certificate: [`crate::Note::apply`] reads them when the frame's plan keeps them, with the
    /// same result. The notes also hold the bytes of the DNS messages over TCP (see
    /// [`crate::layers`]), as a display filter may come later and the segments are not at hand then.
    #[must_use]
    pub fn certificates_later() -> Self {
        Self(None, Unread::Later, false, false, Asked::default())
    }

    /// Whether a field of TLS is kept.
    pub(crate) fn wants_tls(&self) -> bool {
        self.unread() != Unread::Tls
    }

    /// Whether the plan keeps a field of [`ON_REQUEST`].
    pub(crate) fn wants_on_request(&self) -> bool {
        !self.4.fewer
    }

    /// The plan for the summary of a frame. It keeps every field but those of certificates (see
    /// [`depends_on_certificates`]), which take longer to read than all the rest of a handshake, and
    /// the scaled window and the times of a TCP segment.
    #[must_use]
    pub fn for_summary() -> Self {
        let asked = Asked {
            fewer: true,
            layers: false,
            no_protocols: true,
        };
        Self(None, Unread::Certificates, false, false, asked)
    }

    /// The plan that keeps every field, those of TLS only when one of `readers` keeps any, and those
    /// of certificates only when one of them does; the scaled window and the times of a TCP segment
    /// likewise. For what reads other fields than the plans say, but none of these (statistics do).
    #[must_use]
    pub fn all_but_unread(readers: impl IntoIterator<Item = Self>) -> Self {
        let start = Asked {
            fewer: true,
            layers: false,
            no_protocols: true,
        };
        let (unread, asked) =
            (readers.into_iter()).fold((Unread::Tls, start), |(unread, asked), plan| {
                let asked = Asked {
                    fewer: asked.fewer && !plan.wants_on_request(),
                    layers: asked.layers || plan.4.layers,
                    no_protocols: asked.no_protocols && plan.4.no_protocols,
                };
                (unread.min(plan.unread()), asked)
            });
        Self(None, unread, false, false, asked)
    }

    /// The same plan that also keeps the bytes of protocols (see [`crate::layers`]) if `on`.
    fn with_layers(mut self, on: bool) -> Self {
        self.4.layers = on;
        self
    }

    /// The same plan for a run that prints the packet list ([`crate::info`]).
    #[must_use]
    pub fn with_lines(mut self) -> Self {
        self.2 = true;
        // The list shows what the records of TLS are, and whether a certificate is broken.
        self.1 = Unread::Nothing;
        self
    }

    /// See [`FieldPlan::with_lines`].
    pub(crate) fn has_lines(&self) -> bool {
        self.2
    }

    /// Mark the narrow io,phs plan: taps remain enabled, but unused fields are not rendered.
    #[must_use]
    pub fn with_narrow_stats(mut self) -> Self {
        self.3 = true;
        self
    }

    /// Whether both are the same plan object (or keep everything).
    fn same(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => {
                (self.1, self.2, self.3, self.4) == (other.1, other.2, other.3, other.4)
            }
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) && (self.2, self.3) == (other.2, other.3),
            _ => false,
        }
    }

    /// Extract only for plain named columns. Layer selectors, filters,
    /// conversation analysis and taps require complete dissection.
    pub fn extract(
        &self,
        frame: &Frame<'_>,
        compat: Compat,
        fields: &mut Fields,
        collect_stats: bool,
    ) {
        self.extract_with_dns_port(frame, compat, fields, collect_stats, None);
    }

    /// Extract fields with an optional UDP Decode As override for DNS.
    /// Applies to either endpoint, before static assignments and heuristics.
    pub fn extract_with_dns_port(
        &self,
        frame: &Frame<'_>,
        compat: Compat,
        fields: &mut Fields,
        collect_stats: bool,
        dns_port: Option<u16>,
    ) {
        self.extract_with_dns_ports(
            frame,
            compat,
            fields,
            collect_stats,
            dns_port.map(|port| DnsPorts::new(port, port)),
        );
    }

    /// Apply a set of UDP Decode As overrides to either endpoint.
    pub fn extract_with_dns_ports(
        &self,
        frame: &Frame<'_>,
        compat: Compat,
        fields: &mut Fields,
        collect_stats: bool,
        dns_ports: Option<DnsPorts>,
    ) {
        self.extract_with_udp_ports(frame, compat, fields, collect_stats, dns_ports);
    }

    /// Apply a set of UDP Decode As overrides to either endpoint.
    pub fn extract_with_udp_ports(
        &self,
        frame: &Frame<'_>,
        compat: Compat,
        fields: &mut Fields,
        collect_stats: bool,
        udp_ports: Option<UdpPorts>,
    ) {
        self.extract_record(frame, compat, fields, collect_stats, udp_ports, None);
    }

    /// Use the packet flags to bound Ethernet payloads while preserving
    /// the original bytes and lengths for frame fields, taps and saving.
    pub fn extract_record(
        &self,
        frame: &Frame<'_>,
        compat: Compat,
        fields: &mut Fields,
        collect_stats: bool,
        udp_ports: Option<UdpPorts>,
        info: Option<&crate::capture::RecordInfo<'_>>,
    ) {
        prepare(fields, compat, collect_stats);
        self.fill(
            frame,
            fields,
            collect_stats,
            udp_ports,
            info.map_or(0, crate::capture::RecordInfo::packet_flags),
            info.is_none_or(|info| info.precision.is_some()),
        );
    }

    /// Dissect with a decoded pcapng packet flags word (zero when absent).
    /// This also works after the original packet block has been discarded.
    pub fn extract_with_flags(
        &self,
        frame: &Frame<'_>,
        compat: Compat,
        fields: &mut Fields,
        collect_stats: bool,
        udp_ports: Option<UdpPorts>,
        flags: u32,
    ) {
        prepare(fields, compat, collect_stats);
        self.fill(frame, fields, collect_stats, udp_ports, flags, true);
    }

    /// The dissection remembers positions in the list of fields: what must not be there is left out here.
    fn fill(
        &self,
        frame: &Frame<'_>,
        fields: &mut Fields,
        collect_stats: bool,
        udp_ports: Option<UdpPorts>,
        flags: u32,
        timed: bool,
    ) {
        fields.10 = udp_ports.map(|ports| UdpBinding {
            ports,
            matched: None,
        });
        // The plan stays in the buffer from frame to frame.
        if collect_stats && !self.2 && !self.3 {
            fields.8 = Self(None, Unread::Nothing, false, false, self.4);
        } else if !fields.8.same(self) {
            fields.8 = self.clone();
        }
        fill(frame, fields, ((flags >> 5) & 15) as usize, timed);
    }
}

/// Ordered (name, value) pairs for one frame, plus the tshark release being imitated.
#[derive(Debug, Default, Clone)]
pub struct Fields(
    pub Vec<(&'static str, String)>,
    pub(crate) Compat,
    /// The TCP segment of this frame, for the conversation table.
    pub(crate) Option<Box<TcpSeg>>,
    /// Addresses of the innermost IP header seen.
    pub(crate) Option<(Addr, Addr)>,
    /// SSDP ports when HTTP hands the datagram to HTTP/2 (see #96).
    pub(crate) Option<(u16, u16)>,
    /// What tshark's statistics taps would see in this frame.
    pub(crate) Taps,
    /// What the packet list shows of the conversation besides fields.
    pub(crate) ListHint,
    /// Whether the HTTP in this payload hands the conversation to another protocol.
    pub(crate) crate::http::Switch,
    FieldPlan,
    HeaderPresence,
    /// Per-dissection UDP port override, reset by prepare.
    Option<UdpBinding>,
    /// The protocols of the frame, outermost first (what `-z io,phs` counts).
    pub(crate) Vec<&'static str>,
    /// The reported length of the application payload being dissected.
    pub(crate) usize,
    /// Only allocated when rendering IP protocol columns.
    Option<Box<IpLabels>>,
    Option<ArpOperation>,
    /// How many fields the plan left out: they still count for `tree_full`.
    usize,
    /// A message that continues in later segments: how many of its bytes this one carries.
    pub(crate) Option<usize>,
    /// The TCP segment's allocation of the frame before, to be filled again.
    Option<Box<TcpSeg>>,
);

/// What the packet list (see [`crate::info`]) and filters need from the conversation that no field
/// holds.
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ListHint {
    /// The shift that turns the window field into the window, 0 for a SYN.
    pub(crate) scale: u8,
    /// The flags AE, CWR and ECE are a counter (accurate ECN).
    pub(crate) counts_ce: bool,
    /// The segment belongs to a message that later segments complete.
    pub(crate) waits: bool,
    /// Its data belongs to a message of several segments, or the segment is in a CONNECT tunnel.
    pub(crate) joined: bool,
    pub(crate) tunnel: bool,
    /// The conversation is one of TLS.
    pub(crate) tls: bool,
    /// The conversation may be known in part only.
    pub(crate) unsure: bool,
    /// The message has segments that were lost, repeated or out of order.
    pub(crate) messy: bool,
    /// So had an earlier message of the conversation.
    pub(crate) was_messy: bool,
    /// The address of the TCP options, or of what is behind the header of an ICMP echo, and their
    /// length, while the frame is there.
    pub(crate) options: (usize, usize),
    /// How many nanoseconds an echo reply took; up to 4.4 the field does not show all digits.
    pub(crate) took: Option<i64>,
}

/// Operation shown for a complete ARP packet, including RFC 5227 cases.
#[derive(Clone, Copy, Debug)]
pub enum ArpOperation {
    /// The ordinary name of this opcode.
    Opcode(u16),
    /// A request testing whether an address is in use.
    Probe,
    /// An announcement with matching protocol addresses.
    Announcement,
    /// Other gratuitous request.
    GratuitousRequest,
    /// Gratuitous reply.
    GratuitousReply,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IpLabels(Vec<(&'static str, String)>);

impl IpLabels {
    fn addresses(&mut self, d: &[u8], v6: bool, destination: Option<usize>) {
        use std::fmt::Write as _;
        let Some((_, label)) = self.0.last_mut() else {
            return;
        };
        if v6 {
            if let (Some(src), Some(dst)) = (slice(d, 8, 16), slice(d, 24, 16)) {
                *label = format!(
                    "Internet Protocol Version 6, Src: {}, Dst: {}",
                    ipv6_addr(src),
                    ipv6_addr(dst)
                );
            }
        } else if let Some(src) = slice(d, 12, 4) {
            *label = format!("Internet Protocol Version 4, Src: {}", ipv4_addr(src));
            if let Some(at) = destination {
                if let Some(dst) = slice(d, at, 4) {
                    let _ = write!(label, ", Dst: {}", ipv4_addr(dst));
                    if let Some(via) = slice(d, 16, 4).filter(|_| at != 16) {
                        let _ = write!(label, ", Via: {}", ipv4_addr(via));
                    }
                }
            }
        }
    }
}

pub(crate) use tcp::{flags_text, reads_on, tunnelled};
pub use udp_ports::{DnsPorts, UdpPorts, UdpProtocol};

#[derive(Debug, Clone)]
struct UdpBinding {
    ports: UdpPorts,
    matched: Option<&'static str>,
}

/// Protocols which can match a bare filter without any output fields.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HeaderPresence(u16);

impl HeaderPresence {
    const ARP: u16 = 1;
    const ESP: u16 = 1 << 1;
    const IPV6: u16 = 1 << 2;
    const ICMPV6: u16 = 1 << 3;
    const VRRP: u16 = 1 << 4;
    const LLDP: u16 = 1 << 5;
    const DHCP: u16 = 1 << 6;
    const AD: u16 = 1 << 7;
    const MALFORMED: u16 = 1 << 8;
    const SHORT: u16 = 1 << 9;
    /// Like `MALFORMED`, but by TLS, whose fields the conversation of the segment may replace.
    const TLS_MALFORMED: u16 = 1 << 10;

    fn mark(&mut self, flag: u16) {
        self.0 |= flag;
    }

    fn contains(self, name: &str) -> bool {
        let flag = match name {
            "arp" => Self::ARP,
            "esp" => Self::ESP,
            "ipv6" => Self::IPV6,
            "icmpv6" => Self::ICMPV6,
            "vrrp" => Self::VRRP,
            "lldp" => Self::LLDP,
            "dhcp" => Self::DHCP,
            "ieee8021ad" => Self::AD,
            "_ws.malformed" => Self::MALFORMED | Self::TLS_MALFORMED,
            "_ws.short" => Self::SHORT,
            _ => return false,
        };
        self.0 & flag != 0
    }
}

/// A packet queued for the IP taps. `error`: it is the copy quoted in an ICMP error, which the
/// conversation and endpoint tables leave out. `cut`: the header ends before its tap, and is here
/// for its addresses alone.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TapIp {
    pub(crate) ttl: u8,
    pub(crate) src: Addr,
    pub(crate) dst: Addr,
    pub(crate) error: bool,
    pub(crate) cut: bool,
}

/// A datagram queued for the UDP taps; `error` as for [`TapIp`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct TapUdp {
    pub(crate) payload_at: usize,
    pub(crate) payload_len: usize,
    pub(crate) src: Addr,
    pub(crate) dst: Addr,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    pub(crate) error: bool,
    pub(crate) ssdp: Ssdp,
}

/// What a datagram means for SSDP in its conversation (#1327).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Ssdp {
    #[default]
    No,
    /// It has a message that makes the conversation SSDP from the next datagram on.
    Starts,
    /// It starts no message, and is SSDP in such a conversation only.
    Data(SsdpData),
}

/// What tshark objects to in such data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SsdpData {
    /// The blank line in front of it.
    blank: bool,
    /// That the capture ends in it.
    short: bool,
}

impl SsdpData {
    /// The datagram is in a conversation of SSDP.
    pub(crate) fn apply(self, f: &mut Fields) {
        // (without the conversation the dissection can have ended here)
        if f.11.last() == Some(&"_ws.short") {
            f.11.pop();
        }
        f.proto("ssdp");
        if self.blank {
            f.malformed_item();
        }
        if self.short {
            f.exception(true);
        }
    }
}

/// A stretch of a dissection: the lengths of its fields, chain and labels where it begins or ends.
pub(crate) type Span = ((usize, usize, usize), (usize, usize, usize));

/// The packets the statistics taps of tshark (`-z conv,*`, `-z endpoints,*`) receive from one frame.
/// A dissector queues its packet only once it got past the header checks that can throw.
#[derive(Debug, Default, Clone)]
pub(crate) struct Taps {
    disabled: bool,
    /// Source and destination of every IP header (IPv4 or IPv6, by address length) that reached its
    /// tap, the ones quoted in ICMP errors included, in dissection order.
    pub(crate) ip: Vec<TapIp>,
    /// Source, destination, ports of every UDP header that reached its tap.
    pub(crate) udp: Vec<TapUdp>,
    pub(crate) echo: Option<crate::stats::icmp::Echo>,
    /// The lengths of the fields, the chain and the labels where the upper layers of a quoted whole
    /// first fragment begin and end.
    pub(crate) quoted_fragment: Option<Span>,
    /// Where the upper layers of the outermost quoted whole first fragment of this dissection began
    /// (see `ip_layers`, which ends the span once the layers of a tunnel are dissected too).
    quoted_start: Option<(usize, usize, usize)>,
    /// The DNS messages of the frame, for the pairing of requests and responses.
    pub(crate) dns: Vec<crate::dns_match::Tx>,
    /// The HTTP messages of the frame, for the matching of responses with requests.
    pub(crate) http: Vec<crate::http::Msg>,
    pub(crate) fragment: Option<crate::stats::fragments::Fragment>,
    /// The outermost IPv4 and IPv6 fragments this frame carries, for the defragmentation.
    /// Boxed: few frames have any, and every frame moves this struct.
    pub(crate) defrag: [Option<Box<crate::ipdefrag::Header>>; 2],
    /// The ID of the outermost VLAN tag (0 without one): part of the IPv4 fragment key.
    pub(crate) vlan_id: u16,
    /// The UDP header of this frame, for the UDP conversation table.
    pub(crate) udp_hdr: Option<crate::udpconv::Header>,
    pub(crate) pending_extension: Option<usize>,
    /// The layers so far that tshark counts but the protocol chain leaves out: `EtherType`, LLC
    /// and the IPv6 extension headers (see [`Fields::depth`]).
    pub(crate) unlisted: u16,
    /// The same layers by name and the length of the chain where each stands, for `frame.protocols`
    /// (only written down when a plan asks for it).
    pub(crate) unlisted_names: Vec<(u16, &'static str)>,
    /// Source and destination of every Ethernet header whose 14 bytes were captured.
    pub(crate) eth: Vec<(Addr, Addr)>,
    /// The frame is an ICMP error whose quoted packet the capture cut short: tshark's `io,stat` tap
    /// does not see such a frame (see `docs/tshark-behaviour.md`).
    pub(crate) io_skipped: bool,
    /// The frame is an ICMP error whose length of the quote points past its end (#1242): malformed
    /// behind all that is quoted, whatever becomes of that.
    pub(crate) past_end: bool,
    /// The SCTP port type is known before the common header fields.
    pub(crate) sctp_destination: Option<u16>,
}

/// The most items tshark puts in the tree of one frame.
const MAX_TREE_ITEMS: usize = 1_000_000;
/// Tree items of a frame that are not fields (headers of subtrees, text lines): the measured
/// difference on a frame of one question-less message of records with a hint list.
const ITEM_SLACK: usize = 127;

impl Fields {
    /// A frame without a time (a pcapng Simple Packet Block) has no `frame.time_epoch`.
    /// [`FieldPlan::extract_record`] knows it. Others call this at the end: the notes of the
    /// conversations refer to positions in the list.
    pub fn remove_time(&mut self) {
        self.0.retain(|(name, _)| *name != "frame.time_epoch");
    }

    /// The ARP operation label is absent until all addresses are captured.
    #[must_use]
    pub fn arp_operation(&self) -> Option<ArpOperation> {
        self.14
    }

    /// Collect numeric IP labels for this and subsequent extractions into this buffer.
    /// Kept apart from the field list until after filtering.
    pub fn collect_ip_labels(&mut self) {
        self.13.get_or_insert_with(Box::default);
    }

    /// Move the current frame's labels into its output fields.
    pub fn append_ip_labels(&mut self) {
        if let Some(labels) = &mut self.13 {
            self.0.append(&mut labels.0);
        }
    }

    /// How many IP layers have a label so far.
    pub(crate) fn labels_len(&self) -> usize {
        self.13.as_ref().map_or(0, |labels| labels.0.len())
    }

    /// Replaces the labels after the first `len` by those of a reassembled datagram.
    pub(crate) fn splice_labels(&mut self, len: usize, from: Option<&IpLabels>) {
        if let Some(labels) = &mut self.13 {
            labels.0.truncate(len);
            if let Some(from) = from {
                labels.0.extend_from_slice(&from.0);
            }
        }
    }

    /// Empty field selection retaining the UDP Decode As decision of this frame.
    #[must_use]
    pub fn empty_selection(&self) -> Self {
        Self {
            10: self.10.clone(),
            ..Self::default()
        }
    }

    /// Whether UDP controls selected ordinary DNS.
    #[must_use]
    pub fn forced_dns(&self) -> bool {
        self.forced_dns_kind() == Some("dns")
    }

    /// DNS protocol selected under UDP controls, including fallback after disabling mDNS or LLMNR.
    #[must_use]
    pub fn forced_dns_kind(&self) -> Option<&'static str> {
        self.10.as_ref()?.matched
    }

    /// Whether tshark's `io,stat` tap would miss this frame (an ICMP error with a quote the capture cut).
    #[must_use]
    pub fn io_tap_skipped(&self) -> bool {
        self.5.io_skipped
    }

    /// Additional protocol matches when a header produces no named fields.
    #[must_use]
    pub fn fieldless_protocol(&self, name: &str) -> bool {
        self.9.contains(name)
            || name == "_ws.malformed" && self.get(crate::http::MALFORMED).is_some()
    }

    /// Notes an `ICMPv6` message of which not even the type is there.
    fn empty_icmpv6(&mut self) {
        self.9.mark(HeaderPresence::ICMPV6);
        self.note_layer("icmpv6.@", 0, &[]);
    }

    /// Puts `frame.protocols` among the fields, if the plan reads it: call it when everything
    /// that changes the chain (the conversations, see [`crate::Note::apply`]) is done.
    #[inline]
    pub fn add_protocols(&mut self) {
        if !self.8.4.no_protocols {
            self.add_protocols_slow();
        }
    }

    #[cold]
    #[inline(never)]
    fn add_protocols_slow(&mut self) {
        if self.0.iter().any(|(n, _)| *n == PROTOCOLS) {
            return;
        }
        let text = self.protocols_text();
        self.0.push((PROTOCOLS, text));
    }

    /// Whether `frame.protocols` may list other layers than [`Fields::protocols_text`] does, for a
    /// reason that the dissection knows: the body of an HTTP message (which tshark gives to the
    /// dissector of its type), several messages in one segment, the protocols of a certificate and
    /// what an ICMP error quotes beyond a header and a segment. It is no judgement of the
    /// protocols that another dissector may take the data for (see [`crate::info::Claims`]).
    #[must_use]
    pub fn protocols_unsure(&self) -> bool {
        let body = |name: &str| {
            name.starts_with("(http.")
                || name.starts_with("x509")
                || name.starts_with("tls.handshake.cert")
        };
        if self.0.iter().any(|(name, _)| body(name)) {
            return true;
        }
        // (a layer twice in a row: several messages in one segment)
        let text = self.protocols_text();
        let mut layers = text.split(':');
        let mut last = layers.next();
        for layer in layers {
            if last == Some(layer) {
                return true;
            }
            last = Some(layer);
        }
        // A datagram put together from fragments: its layers come from the reassembly.
        if self.get("ip.reassembled.length").is_some()
            || self.get("ipv6.reassembled.length").is_some()
        {
            return true;
        }
        // A quote of an ICMP error: its layers are not all known, and a message of another kind
        // than an echo may carry data.
        let kind = |name: &str| self.get(name).and_then(|v| v.parse::<u8>().ok());
        // From 4.4 on, a payload that a dissector wants more of is shown as TCP alone, and data that
        // a heuristic dissector takes is not `data`.
        if !self.compat().is_40_or_42() && text.ends_with(":tcp:data") {
            return true;
        }
        // A TLS record on a port that a dissector other than TLS is registered for: tshark often
        // shows `tcp` alone (or `tcp:tds:tls` on 1433), as the dissector of the port takes the stream.
        // Which ports, and which records, differs by release and by the bytes, so every `tcp:tls`
        // on a port of the decode tables of 4.0 to 5.0 is marked (the table, not the exact
        // behaviour). A record with no handshake in the frame (application data, an alert) is not
        // found by the TLS dissector on any port but its own. (The no-handshake test looks
        // redundant: a mutant without it gave no difference on any of the 65,535 ports on 4.0.17,
        // 4.2.2 and 4.6.4 and the oracle did not fail; see #1604.)
        if text.ends_with(":tcp:tls") {
            let port = |name| self.get(name).and_then(|v| v.parse::<u16>().ok());
            let owned = [port("tcp.srcport"), port("tcp.dstport")]
                .into_iter()
                .flatten()
                .any(|p| tcp_ports::TCP_DECODE_PORTS.binary_search(&p).is_ok());
            if owned || self.get("tls.handshake.type").is_none() {
                return true;
            }
        }
        // (4.6 lets the heuristic dissectors look at the data of an echo)
        let echo_data = self.compat().is_46() && text.ends_with(":data");
        if self.11.contains(&"icmp") {
            return echo_data || !matches!(kind("icmp.type"), Some(0 | 8));
        }
        if self.11.contains(&"icmpv6") {
            return echo_data || kind("icmpv6.type").is_none_or(|kind| kind < 128 || kind == 134);
        }
        false
    }

    /// The colon-separated layers of the frame as tshark's `frame.protocols` lists them: the chain
    /// of the hierarchy statistics plus the layers that only this list has (see
    /// `Taps::unlisted_names`).
    #[must_use]
    pub fn protocols_text(&self) -> String {
        let mut out = String::new();
        let mut extra = self.5.unlisted_names.iter().peekable();
        let add = |out: &mut String, name: &str| {
            if !out.is_empty() {
                out.push(':');
            }
            out.push_str(name);
        };
        // (the exceptions and the reassembly are no layers of the list)
        let listed = |name: &str| !name.starts_with("_ws.") && name != "tcp.segments";
        for (i, name) in self.11.iter().enumerate() {
            while let Some((_, n)) = extra.next_if(|(at, _)| usize::from(*at) <= i) {
                add(&mut out, n);
            }
            if listed(name) {
                add(&mut out, name);
            }
        }
        for (_, n) in extra {
            add(&mut out, n);
        }
        out
    }

    /// The protocols of the frame, outermost first, as tshark's protocol hierarchy statistics see
    /// them (`frame` is not part of it).
    #[must_use]
    pub fn chain(&self) -> &[&'static str] {
        &self.11
    }

    /// tshark stops a frame that would put more than a million items in its tree ("possible
    /// infinite loop"), by an exception at the item that would be one too many. The count here
    /// is the fields set, asked for or not; `ITEM_SLACK` stands for the tree items that are no fields.
    pub(crate) fn tree_full(&self) -> bool {
        self.0.len() + self.15 + ITEM_SLACK >= MAX_TREE_ITEMS
    }

    /// Records the exception tshark adds to the tree when a dissector reads past the data: `short`
    /// when the capture ended first, malformed when the frame did.
    pub(crate) fn exception(&mut self, short: bool) {
        if self.thrown() {
            return;
        }
        self.11
            .push(if short { "_ws.short" } else { "_ws.malformed" });
    }

    /// Notes an expert item of TLS in the group "malformed", which `_ws.malformed` matches although
    /// the protocol hierarchy does not show it.
    pub(crate) fn tls_malformed(&mut self) {
        self.9.mark(HeaderPresence::TLS_MALFORMED);
    }

    /// Whether there is an item of [`Fields::tls_malformed`].
    pub(crate) fn is_tls_malformed(&self) -> bool {
        self.9.0 & HeaderPresence::TLS_MALFORMED != 0
    }

    /// Forgets the items of [`Fields::tls_malformed`].
    pub(crate) fn forget_tls_malformed(&mut self) {
        self.9.0 &= !HeaderPresence::TLS_MALFORMED;
    }

    /// Notes an expert item in the group "malformed" among the fields, with which it moves to
    /// another frame (see [`crate::http::MALFORMED`]).
    pub(crate) fn malformed_item(&mut self) {
        self.0.push((crate::http::MALFORMED, String::new()));
    }

    /// Like [`Fields::exception`], for data that ends because the rest is in another segment or IP
    /// fragment, which is not put together with this one.
    pub(crate) fn unreassembled(&mut self) {
        self.proto("_ws.unreassembled");
    }

    /// What is above TCP from the layer `at` on ran off its data, and no reassembly will bring the
    /// rest: tshark calls that unreassembled whatever is wrong with the data.
    pub(crate) fn unreassembled_from(&mut self, at: usize) {
        for name in self.11.iter_mut().skip(at) {
            if *name == "_ws.malformed" {
                *name = "_ws.unreassembled";
            }
        }
    }

    /// A dissector is called with `cap` captured and `rep` reported bytes. It shows up in the
    /// chain once `enter` bytes are captured, and throws when `need` bytes are not there: a
    /// malformed packet when the frame itself ends first, a short one when the capture does.
    /// Returns whether the header is complete.
    pub(crate) fn layer(
        &mut self,
        name: &'static str,
        (cap, rep): (usize, usize),
        enter: usize,
        need: usize,
    ) -> bool {
        if self.thrown() {
            return false;
        }
        if cap < enter {
            self.exception(rep >= enter);
            return false;
        }
        self.11.push(name);
        self.check((cap, rep), need)
    }

    /// An exception ends the dissection of the frame: nothing is added to the chain after it.
    pub(crate) fn thrown(&self) -> bool {
        self.11.last().is_some_and(|n| n.starts_with("_ws."))
    }

    /// Whether `need` bytes of the current layer are there; throws like [`Fields::layer`] if not.
    #[inline]
    pub(crate) fn check(&mut self, sizes: (usize, usize), need: usize) -> bool {
        (need <= sizes.0 && need <= sizes.1) || self.lacks(sizes, need)
    }

    /// The `len` bytes at `at` of an application payload `d`; throws if they are not all there.
    pub(crate) fn take<'a>(&mut self, d: &'a [u8], at: usize, len: usize) -> Option<&'a [u8]> {
        self.check((d.len(), self.12), at + len)
            .then(|| slice(d, at, len))?
    }

    /// [`Fields::check`] for each of the lengths that a dissector reads up to, one after the other:
    /// which one is missing first decides whether the packet is short or malformed.
    fn reads(&mut self, sizes: (usize, usize), steps: &[usize]) -> bool {
        steps.iter().all(|need| self.check(sizes, *need))
    }

    /// [`Fields::reads`] for a protocol that the frame enters when the first `enter` bytes are there.
    fn header(
        &mut self,
        name: &'static str,
        sizes: (usize, usize),
        (enter, steps): (usize, &[usize]),
    ) -> bool {
        let first = steps.iter().take_while(|need| **need <= enter).count();
        let (before, behind) = steps.split_at(first);
        if self.thrown() || !self.reads(sizes, before) {
            return false;
        }
        self.proto(name);
        self.reads(sizes, behind)
    }

    /// [`Fields::check`] when a byte may be missing.
    #[cold]
    fn lacks(&mut self, (cap, rep): (usize, usize), need: usize) -> bool {
        if self
            .16
            .is_some_and(|wire| need > wire && (wire < rep || cap < wire))
        {
            self.unreassembled();
            false
        } else if need > rep {
            self.exception(false);
            false
        } else if need > cap {
            self.exception(true);
            false
        } else {
            true
        }
    }

    /// The payload of a datagram no dissector wants. The heuristic dissectors look at it first, so
    /// a capture that cuts it below what one of them reads throws.
    fn udp_data(&mut self, payload: &[u8], rep: usize) {
        let dns = !self
            .10
            .as_ref()
            .is_some_and(|binding| binding.ports.dns_heuristic_disabled());
        let needed = heuristics_need(payload, rep, dns, self.compat());
        if self.thrown() {
            return;
        }
        if payload.len() < rep && payload.len() < needed {
            self.exception(true);
        } else {
            self.11.push("data");
        }
    }

    /// Bytes no dissector wants: the `data` dissector shows them (nothing for an empty payload).
    pub(crate) fn unclaimed(&mut self, cap: usize, rep: usize) {
        if self.thrown() {
            return;
        }
        if cap > 0 {
            self.11.push("data");
        } else if rep > 0 {
            self.exception(true);
        }
    }

    /// Records that the frame enters protocol `name`.
    pub(crate) fn proto(&mut self, name: &'static str) {
        if !self.thrown() {
            self.11.push(name);
        }
    }

    /// See [`FieldPlan::wants_tls`].
    pub(crate) fn wants_tls(&self) -> bool {
        self.8.wants_tls()
    }

    /// See [`FieldPlan::wants_on_request`].
    pub(crate) fn wants_on_request(&self) -> bool {
        self.8.wants_on_request()
    }

    /// Whether a filter reads the bytes of protocols (see [`crate::layers`]).
    pub(crate) fn reads_layers(&self) -> bool {
        self.8.4.layers
    }

    /// Notes a text for the packet list among the fields, when the plan is for one. No field has a
    /// name like that, and it is no item of the tree.
    pub(crate) fn note_line(&mut self, name: &'static str, render: impl FnOnce() -> String) {
        if self.8.2 {
            self.0.push((name, render()));
        }
    }

    /// Whether the plan is for the packet list (see [`Self::note_line`]).
    pub(crate) fn has_lines(&self) -> bool {
        self.8.2
    }

    /// Notes where the data of an ICMP echo is.
    fn note_echo(&mut self, data: &[u8]) {
        self.6.options = (data.as_ptr() as usize, data.len());
    }

    /// See [`ListHint`].
    pub(crate) fn list_hint(&self) -> ListHint {
        self.6
    }

    /// Counts an item of the tree whose field is not kept.
    pub(crate) fn skip_item(&mut self) {
        self.15 += 1;
    }

    /// See [`FieldPlan::reads_later`].
    pub(crate) fn reads_later(&self) -> bool {
        self.8.reads_later()
    }

    /// See [`FieldPlan::wants_certificates`].
    pub(crate) fn wants_certificates(&self) -> bool {
        self.8.wants_certificates()
    }

    /// How many layers `frame.protocols` of tshark lists up to here (without `frame`).
    fn depth(&self) -> usize {
        self.11.len() + usize::from(self.5.unlisted)
    }

    /// Notes a layer that `frame.protocols` lists and the chain does not have (those of an ICMP
    /// error's quote, which the hierarchy does not count), if a plan reads it.
    #[inline]
    pub(crate) fn listed_layer(&mut self, name: &'static str) {
        if !self.8.4.no_protocols {
            self.push_listed(name);
        }
    }

    #[cold]
    #[inline(never)]
    fn push_listed(&mut self, name: &'static str) {
        let at = u16::try_from(self.11.len()).unwrap_or(u16::MAX);
        self.5.unlisted_names.push((at, name));
    }

    /// Counts a layer that is not in the chain, and notes its name for `frame.protocols` if a plan
    /// reads that. `at` is the length of the chain that is in front of it.
    #[inline(never)]
    fn unlisted_layer(&mut self, name: &'static str, at: usize) {
        self.5.unlisted = self.5.unlisted.saturating_add(1);
        if !self.8.4.no_protocols {
            let at = u16::try_from(at).unwrap_or(u16::MAX);
            self.5.unlisted_names.push((at, name));
        }
    }

    /// Whether the messages read are noted for the matching of responses with requests: the
    /// release puts the URI on responses. Not by the plan: the requests of the frames the plan
    /// leaves out are in the state all the same (#64).
    pub(crate) fn tracks_uris(&self) -> bool {
        !self.1.is_40_or_42()
    }

    /// Whether the field plan keeps field `name`.
    pub(crate) fn wants_field(&self, name: &str) -> bool {
        self.8.wants(name)
    }

    /// Removes the fields, the chain entries and the labels of one stretch of the dissection.
    pub(crate) fn cut_span(&mut self, start: (usize, usize, usize), end: (usize, usize, usize)) {
        // A span comes from a dissection that may have kept more than this one: clamp it.
        let range = |at: usize, to: usize, len: usize| {
            let at = at.min(len);
            at..to.min(len).max(at)
        };
        self.0.drain(range(start.0, end.0, self.0.len()));
        self.11.drain(range(start.1, end.1, self.11.len()));
        if let Some(labels) = &mut self.13 {
            labels.0.drain(range(start.2, end.2, labels.0.len()));
        }
        self.clear_upper_layers();
    }
    pub(crate) fn truncate_chain(&mut self, len: usize) {
        self.11.truncate(len);
    }
    /// Forgets the protocols without fields that were found since `presence` was read.
    pub(crate) fn restore_presence(&mut self, presence: HeaderPresence) {
        self.9 = presence;
    }
    pub(crate) fn extend_chain(&mut self, names: &[&'static str]) {
        self.11.extend_from_slice(names);
    }
    /// Forgets what the layers above IP left besides the fields and the chain.
    pub(crate) fn clear_upper_layers(&mut self) {
        self.2 = None;
        self.5.udp.clear();
        self.5.echo = None;
        self.5.pending_extension = None;
        self.5.io_skipped = false;
        self.5.fragment = None;
    }
    /// The release whose quirks this dissection follows.
    #[must_use]
    pub fn compat(&self) -> Compat {
        self.1
    }
    /// The TCP segment found in this frame, if any.
    /// An empty list for a dissection of a piece of a payload (the reassembly's).
    /// The same for the fields `plan` keeps.
    pub(crate) fn scratch_for(compat: Compat, plan: &FieldPlan) -> Self {
        Self {
            8: plan.clone(),
            ..Self::scratch(compat)
        }
    }
    pub(crate) fn scratch(compat: Compat) -> Self {
        Self(
            Vec::new(),
            compat,
            None,
            None,
            None,
            Taps::default(),
            ListHint::default(),
            crate::http::Switch::default(),
            FieldPlan::default(),
            HeaderPresence::default(),
            None,
            Vec::new(),
            0,
            None,
            None,
            0,
            None,
            None,
        )
    }
    /// Records the TCP segment of this frame, in the allocation of the one before when there is one.
    pub(crate) fn put_segment(&mut self, seg: TcpSeg) {
        self.2 = Some(match self.17.take() {
            Some(mut spare) => {
                *spare = seg;
                spare
            }
            None => Box::new(seg),
        });
    }
    pub(crate) fn segment(&self) -> Option<&TcpSeg> {
        self.2.as_deref()
    }
    fn set_addrs(&mut self, src: Option<&[u8]>, dst: Option<&[u8]>) {
        self.3 = src.and_then(Addr::new).zip(dst.and_then(Addr::new));
    }
    /// The IP header just dissected reached its tap.
    fn tap_ip(&mut self, error: bool, ttl: u8) {
        if self.5.disabled {
            return;
        }
        if self.5.ip.last().is_some_and(|ip| ip.cut) {
            self.5.ip.pop();
        }
        if let Some((src, dst)) = self.3 {
            self.5.ip.push(TapIp {
                ttl,
                src,
                dst,
                error,
                cut: false,
            });
        }
    }
    /// The addresses of an IP header inside another one, before its tap: a packet that ends there
    /// has those that are captured, and the other one of the header around it.
    fn inner_addrs(&mut self, src: Option<&[u8]>, dst: Option<&[u8]>) {
        let outer = self.5.ip.iter().rev().find(|ip| !ip.error);
        let Some(outer) = outer.filter(|_| src.is_some()) else {
            return;
        };
        let inner = TapIp {
            ttl: 0,
            src: src.and_then(Addr::new).unwrap_or(outer.src),
            dst: dst.and_then(Addr::new).unwrap_or(outer.dst),
            error: false,
            cut: true,
        };
        self.5.ip.push(inner);
    }
    #[inline(always)]
    #[allow(clippy::inline_always, clippy::needless_pass_by_value)] // see `FieldPlan::may_want`
    pub(crate) fn set(&mut self, name: &'static str, value: impl Text) {
        let hash = name_hash(name);
        if self.8.may_want(hash) {
            self.put(name, hash, || value.text());
        } else {
            self.15 += 1;
        }
    }
    pub(crate) fn wants(&self, name: &str) -> bool {
        self.8.wants(name)
    }
    pub(crate) fn letters(&self, names: &[(u32, u64)]) -> u64 {
        self.8.letters(names)
    }

    #[inline(always)]
    #[allow(clippy::inline_always)] // see `FieldPlan::may_want`
    pub(crate) fn set_text(&mut self, name: &'static str, render: impl FnOnce() -> String) {
        let hash = name_hash(name);
        if self.8.may_want(hash) {
            self.put(name, hash, render);
        } else {
            self.15 += 1;
        }
    }
    #[inline(never)]
    fn put(&mut self, name: &'static str, hash: u32, render: impl FnOnce() -> String) {
        if self.8.keeps(hash, name) {
            self.0.push((name, render()));
        } else {
            self.15 += 1;
        }
    }
    /// First value recorded under `name`, if any.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
    /// Every value recorded under `name`, in dissection order. A field repeats when a packet is
    /// quoted inside an ICMP error: tshark prints `4|4` for `ip.version`.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) fn byte(d: &[u8], o: usize) -> Option<u8> {
    d.get(o).copied()
}
pub(crate) fn be16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(o)?, *d.get(o.checked_add(1)?)?]))
}
pub(crate) fn be32(d: &[u8], o: usize) -> Option<u32> {
    let s: [u8; 4] = d.get(o..o.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(s))
}
pub(crate) fn slice(d: &[u8], o: usize, n: usize) -> Option<&[u8]> {
    d.get(o..o.checked_add(n)?)
}

pub(crate) fn mac(bytes: &[u8]) -> String {
    fn hex(nibble: u8) -> char {
        char::from(if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        })
    }
    let mut out = crate::text::take_string(17);
    for &byte in bytes {
        if !out.is_empty() {
            out.push(':');
        }
        out.push(hex(byte >> 4));
        out.push(hex(byte & 15));
    }
    out
}

pub(crate) fn ipv4_addr(bytes: &[u8]) -> String {
    let mut out = crate::text::take_string(15);
    for &byte in bytes {
        if !out.is_empty() {
            out.push('.');
        }
        if byte >= 100 {
            out.push(char::from(b'0' + byte / 100));
        }
        if byte >= 10 {
            out.push(char::from(b'0' + byte / 10 % 10));
        }
        out.push(char::from(b'0' + byte % 10));
    }
    out
}

/// RFC 5952 text form: lowercase, no leading zeros, longest zero run (>= 2 groups) as `::`.
///
/// Like `inet_ntop`, an address with exactly six leading zero groups (or `::ffff:` followed by
/// two groups) is printed with a dotted IPv4 tail. Verified against tshark output.
#[must_use]
pub fn ipv6_addr(b: &[u8]) -> String {
    let groups: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes(c.try_into().unwrap_or([0, 0])))
        .collect();
    let (mut best_start, mut best_len) = (0usize, 0usize);
    let (mut run_start, mut run_len) = (0usize, 0usize);
    for (idx, &group) in groups.iter().enumerate() {
        if group == 0 {
            if run_len == 0 {
                run_start = idx;
            }
            run_len += 1;
            if run_len > best_len {
                (best_start, best_len) = (run_start, run_len);
            }
        } else {
            run_len = 0;
        }
    }
    if best_start == 0 && (best_len == 6 || (best_len == 5 && groups.get(5) == Some(&0xffff))) {
        if let Some(tail) = b.get(12..16).filter(|_| b.len() == 16) {
            let v4 = ipv4_addr(tail);
            return if best_len == 5 {
                format!("::ffff:{v4}")
            } else {
                format!("::{v4}")
            };
        }
    }
    let hex = |s: &[u16]| {
        s.iter()
            .map(|x| format!("{x:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best_len >= 2 {
        let (head, rest) = groups.split_at(best_start.min(groups.len()));
        let tail = rest.get(best_len..).unwrap_or(&[]);
        format!("{}::{}", hex(head), hex(tail))
    } else {
        hex(&groups)
    }
}

/// Dissects one frame into tshark-named fields, following the newest tshark ([`Compat::V46`]).
#[must_use]
pub fn dissect(frame: &Frame<'_>) -> Fields {
    dissect_as(frame, Compat::default())
}

/// Dissects one frame like the given tshark release does.
#[must_use]
pub fn dissect_as(frame: &Frame<'_>, compat: Compat) -> Fields {
    let mut f = Fields::scratch(compat);
    fill(frame, &mut f, 0, true);
    f
}

/// Dissect into a reusable output buffer. Enable taps when passing the result
/// to statistics tables. All previous packet state is discarded.
pub fn dissect_into(frame: &Frame<'_>, compat: Compat, fields: &mut Fields, collect_stats: bool) {
    FieldPlan::default().extract(frame, compat, fields, collect_stats);
}

fn prepare(fields: &mut Fields, compat: Compat, collect_stats: bool) {
    // Reset in place so the whole Fields struct is not copied on every frame.
    let Fields(
        pairs,
        cur_compat,
        tcp_seg,
        addrs,
        ssdp,
        Taps {
            disabled,
            ip,
            udp,
            echo,
            quoted_fragment,
            quoted_start,
            dns,
            http,
            fragment,
            defrag,
            vlan_id,
            udp_hdr,
            pending_extension,
            unlisted,
            unlisted_names,
            eth,
            io_skipped,
            past_end,
            sctp_destination,
        },
        list_hint,
        http_switch,
        _plan,
        headers,
        udp_override,
        chain,
        payload_len,
        labels,
        arp_op,
        skipped,
        continues,
        spare_seg,
    ) = fields;
    for (_, value) in pairs.drain(..) {
        crate::text::recycle(value);
    }
    *cur_compat = compat;
    if let Some(seg) = tcp_seg.take() {
        *spare_seg = Some(seg);
    }
    *addrs = None;
    *ssdp = None;
    *disabled = !collect_stats;
    ip.clear();
    udp.clear();
    *echo = None;
    *quoted_fragment = None;
    *quoted_start = None;
    dns.clear();
    http.clear();
    *fragment = None;
    *defrag = [None, None];
    *vlan_id = 0;
    *udp_hdr = None;
    *pending_extension = None;
    *unlisted = 0;
    unlisted_names.clear();
    eth.clear();
    *io_skipped = false;
    *past_end = false;
    *sctp_destination = None;
    *http_switch = crate::http::Switch::default();
    *headers = HeaderPresence::default();
    *udp_override = None;
    chain.clear();
    *payload_len = 0;
    if let Some(labels) = labels {
        labels.0.clear();
    }
    *arp_op = None;
    *skipped = 0;
    *continues = None;
    *list_hint = ListHint::default();
}

fn fill(frame: &Frame<'_>, f: &mut Fields, fcs: usize, timed: bool) {
    f.set("frame.len", frame.orig_len);
    f.set("frame.cap_len", frame.data.len());
    if timed {
        f.set_text("frame.time_epoch", || {
            crate::text::seconds(frame.ts_sec, frame.ts_nsec)
        });
    }
    let rem = frame.orig_len as usize;
    // Behind these link headers there is a layer for the EtherType or LLC (radiotap lists its LLC).
    f.5.unlisted = u16::from(matches!(frame.linktype, 1 | 113 | 276));
    match frame.linktype {
        0 | 108 => link::loopback(frame.data, rem, frame.linktype == 108, f),
        1 => link::ethernet(frame.data, rem, fcs, f),
        127 => link::radiotap(frame.data, rem, f),
        9 => link::ppp(frame.data, rem, f),
        113 | 276 => link::cooked(frame.data, rem, frame.linktype == 276, f),
        // DLT_RAW (12 and 14 on different BSDs) and LINKTYPE_RAW: the version nibble picks the
        // dissector, any other version (and an empty frame) gives no fields beyond `frame.*`.
        // tshark's raw dissector also ignores a frame with fewer than 8 captured bytes.
        12 | 14 | 101 => {
            if f.layer("raw", (frame.data.len(), rem), 0, 8) {
                match frame.data.first().map(|b| b >> 4) {
                    Some(4) => ipv4(frame.data, rem, false, f),
                    Some(6) => ipv6(frame.data, rem, false, f),
                    _ => f.proto("data"),
                }
            }
        }
        // LINKTYPE_IPV4 goes directly to IPv6 for a version 6 packet
        // before 4.6. In 4.6 the IPv4 layer runs first and hands it over.
        228 => {
            let version = frame.data.first().map(|b| b >> 4);
            if f.compat().is_46() {
                f.proto("raw");
                ipv4(frame.data, rem, false, f);
            } else if version == Some(6) {
                f.unlisted_layer("ip", 0); // tshark's chain is `ip:ipv6`
                ipv6(frame.data, rem, false, f);
            } else {
                ipv4(frame.data, rem, false, f);
                if let (Some(labels), Some(v)) = (&mut f.13, version.filter(|v| *v != 4)) {
                    if let Some((_, label)) = labels.0.first_mut() {
                        *label = format!("Internet Protocol, bogus version ({v})");
                    }
                }
            }
        }
        // LINKTYPE_IPV6: always the IPv6 dissector, whatever the version nibble says.
        229 => {
            if f.compat().is_46() {
                f.proto("raw");
            }
            ipv6(frame.data, rem, false, f);
        }
        _ => {}
    }
    if let Some(fragment) = &mut f.5.fragment {
        fragment.at = fragment.at.wrapping_sub(frame.data.as_ptr() as usize);
    }
    for h in f.5.defrag.iter_mut().flatten() {
        h.data_at = h.data_at.wrapping_sub(frame.data.as_ptr() as usize);
    }
    for udp in &mut f.5.udp {
        udp.payload_at = udp.payload_at.wrapping_sub(frame.data.as_ptr() as usize);
    }
    // The payload's position in the frame, from where its slice lies in memory.
    if let Some(sg) = f.2.as_deref_mut() {
        let base = frame.data.as_ptr() as usize;
        sg.payload_at = sg.payload_at.wrapping_sub(base);
        sg.data_at = sg.data_at.wrapping_sub(base);
        if sg.follow && sg.data_at.saturating_add(sg.data_len) > frame.data.len() {
            sg.follow = false;
        }
        if !sg.app || sg.payload_at.saturating_add(sg.payload_len) > frame.data.len() {
            sg.app = false;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptionWalk {
    Done,
    Cut,
    Malformed,
}

/// Every `ip.dst` tshark shows for an IPv4 header (usually one, none when it throws, sometimes two).
///
/// When the first loose/strict source route option has a valid pointer, the packet's destination
/// is the *last address of the route*, shown in place of the header's address. Otherwise the
/// header's address (offset 16) is shown. Then every route option with a valid pointer adds its
/// last address as another `ip.dst`.
/// A read past the captured bytes (or an option dissector given too few bytes) throws: what was added
/// so far stays, nothing above IP is dissected (the second value gives the outcome).
fn ipv4_dst(d: &[u8], hl: usize, compat: Compat) -> (Dsts<'_>, OptionWalk, usize) {
    // First pass: find the first loose/strict source route and check its pointer.
    let mut route = None;
    let mut pos = 20usize;
    while pos < hl {
        let Some(kind) = byte(d, pos) else {
            return (Dsts::default(), OptionWalk::Cut, 16);
        };
        match kind {
            0 => break,
            1 => {
                pos += 1;
                continue;
            }
            _ => {}
        }
        if pos + 1 >= hl {
            break;
        }
        let Some(len) = byte(d, pos + 1).map(usize::from) else {
            return (Dsts::default(), OptionWalk::Cut, 16);
        };
        if len < 2 || pos + len > hl {
            break;
        }
        if kind == 131 || kind == 137 {
            let Some(ptr) = byte(d, pos + 2).map(usize::from) else {
                return (Dsts::default(), OptionWalk::Cut, 16);
            };
            if ptr >= 4 && ptr % 4 == 0 && ptr <= len {
                route = Some(pos + len - 4);
            }
            break;
        }
        pos += len;
    }
    let at = route.unwrap_or(16);
    let Some(addr) = slice(d, at, 4) else {
        return (Dsts::default(), OptionWalk::Cut, at);
    };
    let mut out = Dsts::default();
    if route.is_none() {
        out.push(addr);
    }
    if hl <= 20 {
        return (out, OptionWalk::Done, at);
    }
    if compat.is_40_or_42() && d.len() < hl {
        return (out, OptionWalk::Cut, at);
    }
    let status = route_options(d, hl, &mut out);
    (out, status, at)
}

/// The `ip.dst` values of one header, in order. The usual one value needs no allocation.
#[derive(Default)]
struct Dsts<'a> {
    first: Option<&'a [u8]>,
    more: Vec<&'a [u8]>,
}

impl<'a> Dsts<'a> {
    fn push(&mut self, addr: &'a [u8]) {
        if self.first.is_none() {
            self.first = Some(addr);
        } else {
            self.more.push(addr);
        }
    }

    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
}

impl<'a> IntoIterator for Dsts<'a> {
    type Item = &'a [u8];
    type IntoIter = std::iter::Chain<std::option::IntoIter<&'a [u8]>, std::vec::IntoIter<&'a [u8]>>;

    fn into_iter(self) -> Self::IntoIter {
        self.first.into_iter().chain(self.more)
    }
}

/// Whether tshark skips the IP statistics tap for an IPv4 header cut short inside its options.
/// Written from the observation table in `docs/tshark-behaviour.md` ("Cut-short IPv4 headers with
/// options"), which comes from black-box experiments (`tools/oracle/ipopt_tap_matrix.py`).
/// `d` holds the captured bytes, `hl` is the header length from the IHL field, `d.len() < hl`.
/// For 4.4 and newer. Earlier releases never tap a cut-short header.
fn ip_tap_skipped(d: &[u8], hl: usize, compat: Compat) -> bool {
    let cap = d.len();
    let mut pos = 20;
    loop {
        let Some(&kind) = d.get(pos) else {
            return true; // the captured bytes ended between options
        };
        match kind {
            0 => return false, // end of options: the walk finished
            1 => {
                pos += 1;
                continue;
            }
            _ => {}
        }
        let Some(&len) = d.get(pos + 1) else {
            return true; // the length byte is not captured
        };
        let len = usize::from(len);
        if len < 2 {
            return false; // a bad length ends the walk
        }
        if pos + len > hl {
            // The option claims more than the header has: 4.6.10 taps at once, 4.4 and 4.6.0-4.6.9
            // only a header missing at most two bytes.
            return compat != Compat::V46 && cap + 2 < hl;
        }
        let min = d
            .get(pos + 2)
            .and_then(|&first| ip_option_min_len(kind, Some(first), compat));
        if min.is_some_and(|min| len < min) {
            return true; // the option's own dissector throws
        }
        if pos + len > cap {
            // Cut inside the option. Only 4.4 taps an unknown option that ends exactly at the end
            // of the header.
            let known = ip_option_min_len(kind, Some(0x40), Compat::V44).is_some() || kind == 149;
            return !(compat == Compat::V44 && !known && pos + len == hl);
        }
        pos += len;
    }
}

/// The least length at which the dissector of an IPv4 option accepts it, `None` for other kinds.
/// `first` is the byte after the length (for quality-of-service options it holds the function).
fn ip_option_min_len(kind: u8, first: Option<u8>, compat: Compat) -> Option<usize> {
    match kind {
        7 | 130 | 131 | 133 | 137 => Some(3),
        68 | 136 | 11 | 12 | 148 => Some(4),
        134 => Some(6),
        82 => Some(12),
        25 => Some(match first {
            Some(b) if matches!(b >> 4, 0 | 8) => 8,
            _ => 3,
        }),
        154 if compat != Compat::V44 => Some(8),
        _ => None,
    }
}

/// Second walk over the options: each route option with a valid pointer adds its last address.
/// A complete but undersized option can fail before a later snapshot cut.
fn route_options<'a>(d: &'a [u8], hl: usize, out: &mut Dsts<'a>) -> OptionWalk {
    let (mut pos, mut length) = (20usize, hl - 20);
    while length > 0 {
        let Some(opt) = byte(d, pos) else {
            return OptionWalk::Cut;
        };
        length -= 1;
        if opt > 1 {
            if length == 0 {
                return OptionWalk::Done; // "length byte past end of options": expert info only
            }
            let Some(optlen) = byte(d, pos + 1).map(usize::from) else {
                return OptionWalk::Cut;
            };
            length -= 1;
            if optlen < 2 || optlen - 2 > length {
                return OptionWalk::Done; // bogus length: expert info only
            }
            match opt {
                131 | 137 => {
                    // Even an invalid pointer does not exempt the rest of a
                    // source route from the capture-length check (#101).
                    if pos + optlen > d.len() {
                        return OptionWalk::Cut;
                    }
                    if optlen < 3 {
                        return OptionWalk::Malformed;
                    }
                    let Some(ptr) = byte(d, pos + 2).map(usize::from) else {
                        return OptionWalk::Cut;
                    };
                    if ptr >= 4 && ptr.trailing_zeros() >= 2 {
                        // Addresses from offset 3 on; the one at `optlen - 4` is the destination
                        // (none if the length is not 3 + 4n, or the pointer is past the option).
                        if ptr <= optlen && (optlen - 3) % 4 == 0 && optlen >= 7 {
                            match slice(d, pos + optlen - 4, 4) {
                                Some(a) => out.push(a),
                                None => return OptionWalk::Cut,
                            }
                        }
                    }
                }
                // Options with their own dissector read all their bytes, and the shortest ones
                // read fixed fields: an option shorter than that, or cut, throws.
                7 | 68 | 130 | 133 | 134 | 136 | 11 | 12 | 82 | 148 | 149 | 25 => {
                    let least = match opt {
                        // Quick-Start reads rate, TTL and nonce when its function is a rate
                        // request (0) or report (8): 8 bytes.
                        25 if byte(d, pos + 2).is_some_and(|b| matches!(b >> 4, 0 | 8)) => 8,
                        7 | 130 | 133 | 25 => 3,
                        68 | 136 | 11 | 12 | 148 => 4,
                        134 => 6,
                        82 => 12,
                        _ => 2,
                    };
                    if pos + optlen > d.len() {
                        return OptionWalk::Cut;
                    }
                    if optlen < least {
                        return OptionWalk::Malformed;
                    }
                }
                _ => {}
            }
            pos += optlen;
            length -= optlen - 2;
        } else {
            pos += 1;
        }
        if opt == 0 {
            return OptionWalk::Done;
        }
    }
    OptionWalk::Done
}

/// `quoted`: this packet is the copy inside an ICMP error, which tshark dissects in a reduced way.
fn ipv4(d: &[u8], rem: usize, quoted: bool, f: &mut Fields) {
    ip_layers(d, rem, false, quoted, f);
}

fn ipv6(d: &[u8], rem: usize, quoted: bool, f: &mut Fields) {
    ip_layers(d, rem, true, quoted, f);
}

// Protocols 4 and 41 can alternate. Each tunnel consumes at least 20
// bytes of the bounded outer payload without growing the call stack.
fn ip_layers(mut d: &[u8], mut rem: usize, mut v6: bool, quoted: bool, f: &mut Fields) {
    // Only the call that saw the start of a quoted fragment ends its span: a quote nested in it
    // (an ICMP error inside the quote) is inside the span anyway.
    let outer = f.5.quoted_start.is_none();
    loop {
        // IPv4 needs its first byte to enter. IPv6 can have an empty layer.
        if let Some(labels) = &mut f.13 {
            if v6 || !d.is_empty() {
                let name = if v6 { "ipv6" } else { "ip" };
                labels.0.push((name, name.to_owned()));
            }
        }
        let next = if v6 {
            ipv6_layer(d, rem, quoted, f)
        } else {
            ipv4_layer(d, rem, quoted, f)
        };
        let Some((inner, remaining, inner_v6)) = next else {
            break;
        };
        (d, rem, v6) = (inner, remaining, inner_v6);
    }
    if outer {
        if let Some(start) = f.5.quoted_start.take() {
            f.5.quoted_fragment = Some((start, (f.0.len(), f.11.len(), f.labels_len())));
        }
    }
}

// RFC 2784 and RFC 2890. The checksum (with its reserved half), key
// and sequence number each occupy four bytes. Routing and GREv1 use
// different layouts. Only IPv4 and IPv6 continue the IP loop.
fn gre<'a>(d: &'a [u8], rem: usize, f: &mut Fields) -> Option<(&'a [u8], usize, bool)> {
    let flags = be16(d, 0)?;
    if flags & 0x4007 != 0 {
        return None;
    }
    let offset = 4 + 4 * (flags & 0xb000).count_ones() as usize;
    let payload = d.get(offset..)?;
    let remaining = rem.checked_sub(offset).filter(|&n| n > 0)?;
    match be16(d, 2)? {
        0x0800 => Some((payload, remaining, false)),
        0x86dd => Some((payload, remaining, true)),
        0x6558 => {
            link::ethernet_header(payload, f);
            None
        }
        _ => None,
    }
}

// RFC 4340 section 5.1. The first nine bytes precede both sequence formats.
fn dccp_header(data: &[u8], f: &mut Fields) {
    let (Some(src), Some(dst)) = (be16(data, 0), be16(data, 2)) else {
        return;
    };
    f.set("dccp.srcport", src);
    f.set("dccp.dstport", dst);
    if let Some(offset) = data.get(4) {
        f.set("dccp.data_offset", *offset);
    }
    if let Some(bits) = data.get(5) {
        f.set("dccp.ccval", bits >> 4);
        f.set("dccp.cscov", bits & 15);
    }
    if let Some(sum) = be16(data, 6) {
        f.set_text("dccp.checksum", || hex_number(sum, 4));
    }
    if let Some(bits) = data.get(8) {
        f.set("dccp.type", (bits >> 1) & 15);
    }
}

// RFC 2328 A.3.1 and RFC 5340 A.3.1. Both IDs are 32 bits even over IPv6.
fn ospf_header(data: &[u8], f: &mut Fields) {
    let [version, kind, hi, lo, ..] = data else {
        return;
    };
    f.set("ospf.version", *version);
    f.set("ospf.msg", *kind);
    f.set("ospf.packet_length", u16::from_be_bytes([*hi, *lo]));
    if let Some(router) = data.get(4..8) {
        f.set_text("ospf.srcrouter", || ipv4_addr(router));
    }
    if let Some(area) = data.get(8..12) {
        f.set_text("ospf.area_id", || ipv4_addr(area));
    }
}

// RFC 9260 section 3.1. Wait for the full common header, including
// the four checksum bytes, before exposing either endpoint.
fn sctp_header(data: &[u8], quoted: bool, f: &mut Fields) {
    if !f.5.disabled && data.len() >= 4 && (!quoted || f.compat().is_40_or_42()) {
        f.5.sctp_destination = be16(data, 2);
    }
    if data.len() < 12 {
        return;
    }
    if let (Some(src), Some(dst), Some(tag)) = (be16(data, 0), be16(data, 2), be32(data, 4)) {
        f.set("sctp.srcport", src);
        f.set("sctp.dstport", dst);
        f.set_text("sctp.verification_tag", || hex_number(tag, 8));
    }
}

// RFC 3768 and RFC 9568 share this prefix. TShark exposes the
// protocol after one byte, but waits for all four before adding fields.
fn vrrp_header(data: &[u8], f: &mut Fields) {
    let [first, router, priority, count, ..] = data else {
        if !data.is_empty() {
            f.9.mark(HeaderPresence::VRRP);
        }
        return;
    };
    f.set("vrrp.typever", *first);
    f.set("vrrp.version", first >> 4);
    f.set("vrrp.type", first & 15);
    f.set("vrrp.virt_rtr_id", *router);
    f.set("vrrp.prio", *priority);
    f.set("vrrp.addr_count", *count);
}

/// What has the protocol number 2: the membership messages of RFC 1112, RFC 2236 and RFC 3376,
/// those of version 0 (RFC 988), multicast traceroute, and types that nobody knows, which have
/// nothing but the type. Measured, see docs/tshark-behaviour.md.
fn igmp_message(data: &[u8], reported: usize, quoted: bool, f: &mut Fields) {
    let sizes = (data.len(), reported);
    let Some(kind) = byte(data, 0) else {
        f.check(sizes, 1);
        return;
    };
    // The version, where the group address is, and up to where each field is read: the first that is
    // not there decides whether the message is short or malformed.
    let (version, group, ends): (_, _, &[usize]) = match kind {
        0..=0x0f => (Some(0), Some(8), &[2, 4, 8, 12, 20]),
        // The type of a query waits for the response time, which tells v1 from v2, unless the
        // length alone says that it is a v3 query. That has its group only when its fixed part
        // is there.
        0x11 if reported >= 12 => (Some(3), (data.len() >= 12).then_some(4), &[2, 4, 8, 12]),
        0x11 => match byte(data, 1) {
            None => {
                f.check(sizes, 2);
                return;
            }
            Some(0) => (Some(1), Some(4), &[2, 4, 8]),
            Some(_) => (Some(2), Some(4), &[2, 4, 8]),
        },
        0x12 => (Some(1), Some(4), &[2, 4, 8]),
        0x16 | 0x17 => (Some(2), Some(4), &[2, 4, 8]),
        0x1e | 0x1f => (None, Some(4), &[2, 4, 8, 12, 16, 20, 21, 24]),
        0x22 => (Some(3), None, &[2, 4, 6, 8]),
        _ => match other_protocol(kind, f) {
            Some(name) => {
                if !quoted {
                    f.proto(name);
                }
                return;
            }
            None => (None, None, &[2]),
        },
    };
    if !quoted {
        f.proto("igmp");
    }
    f.set_text("igmp.type", || hex_number(kind, 2));
    if let Some(version) = version {
        f.set("igmp.version", version);
    }
    if let Some(group) = group.and_then(|at| slice(data, at, 4)) {
        f.set_text("igmp.maddr", || ipv4_addr(group));
    }
    if !ends.iter().all(|&end| f.check(sizes, end)) {
        return;
    }
    if kind == 0x22 {
        igmp_group_records(data, reported, f);
    } else if version == Some(3) {
        f.check(sizes, listed(12, be16(data, 10).unwrap_or(0), sizes));
    }
}

/// How many bytes are needed for the `count` addresses of a list that starts at `at`. They are read
/// one by one, so it is the end of the first one that is not there, or that of the list.
fn listed(at: usize, count: u16, (cap, rep): (usize, usize)) -> usize {
    let there = cap.min(rep).saturating_sub(at) / 4;
    at + 4 * usize::from(count).min(there + 1)
}

/// The protocol of a message whose type belongs to one that shares the number with IGMP: DVMRP,
/// PIM 1, IGAP, and MSNIP and RGMP by their destination. They are not read here.
fn other_protocol(kind: u8, f: &Fields) -> Option<&'static str> {
    let to = |last| f.3.map(|(_, to)| to) == Addr::new(&[224, 0, 0, last]);
    match kind {
        0x13 => Some("dvmrp"),
        0x14 => Some("pim"),
        0x40..=0x42 => Some("igap"),
        0x23..=0x25 if to(22) => Some("msnip"),
        0xfc..=0xff if to(25) => Some("rgmp"),
        _ => None,
    }
}

// RFC 3376 section 4.2: a v3 report holds a record count at offset 6 and then
// one record per group (type, auxiliary data length in words, source count,
// group address, sources, auxiliary data). Each group address repeats
// `igmp.maddr`, and a record only counts once its address is captured.
fn igmp_group_records(data: &[u8], reported: usize, f: &mut Fields) {
    let sizes = (data.len(), reported);
    let mut pos = 8;
    for _ in 0..be16(data, 6).unwrap_or(0) {
        if let Some(group) = slice(data, pos + 4, 4) {
            f.set_text("igmp.maddr", || ipv4_addr(group));
        }
        if ![1, 4, 8].iter().all(|end| f.check(sizes, pos + end)) {
            return;
        }
        let (Some(aux), Some(sources)) = (byte(data, pos + 1), be16(data, pos + 2)) else {
            return;
        };
        if !f.check(sizes, listed(pos + 8, sources, sizes)) {
            return;
        }
        pos += 8 + 4 * usize::from(sources) + 4 * usize::from(aux);
        if !f.check(sizes, pos) {
            return;
        }
    }
}

// RFC 4303 section 2. Read only the fixed eight-byte public header.
fn esp_header(data: &[u8], f: &mut Fields) {
    let Some(spi) = be32(data, 0) else {
        f.9.mark(HeaderPresence::ESP);
        return;
    };
    f.set_text("esp.spi", || hex_number(spi, 8));
    if let Some(seq) = be32(data, 4) {
        f.set("esp.sequence", seq);
    }
}

/// The authentication headers in front of the protocol they protect: what follows them, or `None`
/// when one is cut short. A quoted packet shows only the fields of the first.
fn ah_chain<'a>(
    mut proto: u8,
    mut payload: &'a [u8],
    mut reported: Option<usize>,
    quoted: bool,
    v6: bool,
    f: &mut Fields,
) -> Option<(u8, &'a [u8], Option<usize>)> {
    // An empty payload behind an IPv4 header selects nothing; behind IPv6 it is malformed.
    let mut inside = v6;
    while proto == 51 {
        if !quoted {
            let sizes = (payload.len(), reported.unwrap_or(payload.len()));
            if (inside || sizes.1 > 0) && !f.reads(sizes, &[1, 2]) {
                return None;
            }
            f.proto("ah");
        }
        inside = true;
        let (next, size) = authentication_header(payload, reported, Some(quoted), f)?;
        proto = next;
        payload = payload.get(size..).unwrap_or_default();
        reported = reported.map(|r| r.saturating_sub(size));
    }
    Some((proto, payload, reported))
}

// RFC 4302 section 2. The first two fields appear together. The header is
// `(length + 2) * 4` bytes: the fixed twelve and the integrity check value, and the
// protocol it names follows. `chain`: `None` for the fields alone, else whether the header is in a
// quote (no exceptions). Returns that protocol and the size of the header when the
// payload is to be dissected next (not in a quote); a header cut short throws.
fn authentication_header(
    data: &[u8],
    reported: Option<usize>,
    chain: Option<bool>,
    f: &mut Fields,
) -> Option<(u8, usize)> {
    let sizes = (data.len(), reported.unwrap_or(data.len()));
    let quoted = chain == Some(true);
    if chain == Some(false) && sizes.1 > 0 && !f.reads(sizes, &[1, 2]) {
        return None;
    }
    let (Some(next), Some(length)) = (byte(data, 0), byte(data, 1)) else {
        return None;
    };
    f.set("ah.next_header", next);
    f.set("ah.length", length);
    if let Some(reserved) = slice(data, 2, 2) {
        f.set_text("ah.reserved", || hex_text(reserved));
    }
    if let Some(spi) = be32(data, 4) {
        f.set_text("ah.spi", || hex_number(spi, 8));
    }
    if let Some(seq) = be32(data, 8) {
        f.set("ah.sequence", seq);
    }
    chain?;
    // The fixed twelve bytes are read whatever the length says; a header announced as shorter
    // overlaps the start of the payload (length 0) and has an empty check value.
    let size = (usize::from(length) + 2) * 4;
    if let Some(icv) = slice(data, 12, size.saturating_sub(12)) {
        // An empty byte string reads <MISSING> in `-T fields`.
        f.set_text("ah.icv", || {
            if icv.is_empty() {
                "<MISSING>".to_string()
            } else {
                hex_text(icv)
            }
        });
    }
    // (one field after the other: the capture can end in one that the packet still holds)
    if quoted {
        // A quote that ends inside the header is no error of the message.
        return (data.len() >= size.max(12)).then_some((next, size));
    }
    [4, 8, 12, size.max(12)]
        .into_iter()
        .all(|need| f.check(sizes, need))
        .then_some((next, size))
}

fn ipv4_taps(d: &[u8], rem: usize, hl: usize, quoted: bool, total: Option<u16>, f: &mut Fields) {
    // A header cut short inside its options: whether the tap is reached depends on the release
    // ("Cut-short IPv4 headers with options" in docs/tshark-behaviour.md).
    let cut = d.len() < hl;
    let skip = cut
        && match f.compat() {
            Compat::V40 | Compat::V42 => true,
            Compat::V44 | Compat::V46Early | Compat::V46 => ip_tap_skipped(d, hl, f.compat()),
        };
    if !skip {
        f.tap_ip(quoted, byte(d, 8).unwrap_or_default());
    }
    // An authentication header is followed through to the UDP header behind it (#1114).
    let Some(protocol @ (17 | 51)) = byte(d, 9) else {
        return;
    };
    if quoted || f.5.disabled {
        return;
    }
    let (Some(id), Some(word), Some(size)) = (be16(d, 4), be16(d, 6), total) else {
        return;
    };
    let offset = word & 0x1fff;
    let more = word & 0x2000 != 0;
    if offset == 0 && !more {
        return;
    }
    let size = usize::from(size);
    // A short capture leaves the original UDP hit on the first fragment.
    if size > d.len().min(rem) {
        return;
    }
    let Some(fragment) = d.get(hl..size) else {
        return;
    };
    let len = fragment.len();
    f.5.fragment = Some(crate::stats::fragments::Fragment {
        cut: false,
        at: fragment.as_ptr() as usize,
        id: crate::stats::fragments::Identification::V4(id),
        offset,
        len: len as u16,
        more,
        protocol,
    });
}

#[allow(clippy::too_many_lines)]
fn ipv4_layer<'a>(
    d: &'a [u8],
    rem: usize,
    quoted: bool,
    f: &mut Fields,
) -> Option<(&'a [u8], usize, bool)> {
    // A bogus version or IHL ends the hierarchy after just the first byte.
    if quoted {
        f.listed_layer("ip");
    } else {
        f.layer("ip", (d.len(), rem), 1, 1);
    }
    let b0 = byte(d, 0)?;
    if f.reads_layers() {
        f.note_ipv4(d, quoted);
    }
    f.set("ip.version", b0 >> 4);
    if b0 >> 4 == 6 && !quoted {
        // Ethernet type 0x0800 carrying an IPv6 packet: the `ip` dissector hands it over to `ipv6`.
        return Some((d, rem, true));
    }
    if b0 >> 4 != 4 {
        return None; // "Bogus IPv4 version": tshark emits only the version
    }
    let hl = ((b0 & 0x0f) as usize) * 4;
    f.set("ip.hdr_len", hl);
    if hl < 20 {
        return None; // "Bogus IP header length": tshark stops here
    }
    // A cut header still shows the captured fields. Check the base header
    // before options to distinguish a short snapshot from a bad IHL.
    let base_cut = !quoted && !f.check((d.len(), rem), 20);
    // `ip.len` of 0 is read as TCP segmentation offload: tshark shows the reported length of the
    // packet instead (as a 16-bit value), skips the "Bogus IP length" check and carries on.
    if let Some(v) = byte(d, 1) {
        f.set_text("ip.dsfield", || hex_number(v, 2));
        f.set("ip.dsfield.dscp", v >> 2);
        f.set("ip.dsfield.ecn", v & 3);
    }
    let raw_total = be16(d, 2);
    let tso = raw_total == Some(0);
    let total = if tso {
        Some((rem & 0xffff) as u16)
    } else {
        raw_total
    };
    if let Some(v) = total {
        f.set("ip.len", v);
        if !tso && (v as usize) < hl {
            return None; // "Bogus IP length": nothing after ip.len
        }
    }
    if let Some(v) = be16(d, 4) {
        f.set_text("ip.id", || hex_number(v, 4));
    }
    let word = be16(d, 6); // flags and fragment offset are one 16-bit field
    if let Some(v) = word {
        f.set_text("ip.flags", || hex_number(v >> 13, 2));
    }
    let frag = word.map(|v| v & 0x1fff);
    if let Some(v) = frag {
        f.set("ip.frag_offset", v);
    }
    let more_fragments = word.is_some_and(|v| v & 0x2000 != 0);
    if let Some(v) = byte(d, 8) {
        f.set("ip.ttl", v);
    }
    let proto = byte(d, 9);
    if let Some(v) = proto {
        f.set("ip.proto", v);
    }
    if let Some(v) = be16(d, 10) {
        f.set_text("ip.checksum", || hex_number(v, 4));
        // Checksum verification is off by default: tshark reports "Unverified".
        f.set("ip.checksum.status", 2);
    }
    if let Some(a) = slice(d, 12, 4) {
        f.set_text("ip.src", || ipv4_addr(a));
    }
    let (dsts, options, dst_at) = ipv4_dst(d, hl, f.compat());
    if let Some(labels) = &mut f.13 {
        labels.addresses(
            d,
            false,
            (dst_at != 16 || !dsts.is_empty()).then_some(dst_at),
        );
    }
    // With a source route the destination, as far as TCP, UDP and the statistics go, is the last
    // address of the route.
    f.set_addrs(slice(d, 12, 4), slice(d, dst_at, 4));
    if !quoted {
        let dst = slice(d, dst_at, 4).filter(|_| !dsts.is_empty());
        f.inner_addrs(slice(d, 12, 4), dst);
    }
    for a in dsts {
        f.set_text("ip.dst", || ipv4_addr(a));
    }
    if options != OptionWalk::Done {
        if !quoted && !base_cut {
            f.exception(options == OptionWalk::Cut && rem >= hl && d.len() < hl);
        }
        return None;
    }
    let cut = base_cut || (!quoted && hl > 20 && !f.check((d.len(), rem), hl));
    ipv4_taps(d, rem, hl, quoted, total, f);
    if cut {
        return None;
    }
    if !quoted && (frag != Some(0) || more_fragments) && f.5.defrag[0].is_none() {
        if let (Some(total), Some(id), Some(proto), Some(src), Some(dst)) = (
            total,
            be16(d, 4),
            byte(d, 9),
            slice(d, 12, 4).and_then(|s| <[u8; 4]>::try_from(s).ok()),
            slice(d, 16, 4).and_then(|s| <[u8; 4]>::try_from(s).ok()),
        ) {
            let end = (total as usize).min(rem).min(d.len());
            let wide = |a: [u8; 4]| {
                let mut w = [0u8; 16];
                w[..4].copy_from_slice(&a);
                w
            };
            let h = crate::ipdefrag::Header {
                src: wide(src),
                dst: wide(dst),
                v6: false,
                id: u32::from(id ^ u16::from(proto) ^ f.5.vlan_id),
                proto,
                offset: usize::from(frag.unwrap_or(0)) * 8,
                more: more_fragments,
                data_at: d.get(hl..).map_or(0, |p| p.as_ptr() as usize),
                cap: end.saturating_sub(hl),
                // An ip.len beyond the frame makes the fragment unfit for reassembly.
                rep: if total as usize > rem {
                    usize::MAX
                } else {
                    (total as usize).saturating_sub(hl)
                },
                labels_len: f.labels_len(),
                presence: f.9,
                fields_len: f.0.len(),
                chain_len: f.11.len(),
                depth: f.depth(),
            };
            // A fragment the capture cut short takes no part: it is dissected as it stands.
            f.5.defrag[0] = (h.cap == h.rep).then(|| Box::new(h));
        }
    }
    if frag != Some(0) {
        // Non-first fragment: no upper layer without reassembly, the rest is plain data.
        if !quoted {
            let end = total.map_or(d.len(), |t| (t as usize).min(rem).min(d.len()));
            let cap = end.saturating_sub(hl);
            let rep = total.map_or(0, |t| (t as usize).min(rem).saturating_sub(hl));
            // Nothing captured after the header shows nothing, not even a short frame (4.2.2).
            if cap > 0 {
                f.unclaimed(cap, rep);
            }
        }
        return None;
    }
    let (Some(proto), Some(total)) = (proto, total) else {
        return None;
    };
    // tshark reassembles a first fragment only when the frame holds all of it (captured and on the
    // wire, like the UDP fragment tap); otherwise the upper layer gets the piece as it is.
    let whole_fragment = more_fragments && (total as usize) <= d.len().min(rem);
    // tshark trusts ip.len only as far as the frame really extends.
    let total = (total as usize).min(rem);
    let end = if total >= hl {
        total.min(d.len())
    } else {
        d.len()
    };
    let payload = d.get(hl..end).unwrap_or(&[]);
    let reported = total.checked_sub(hl);
    // A quoted copy of a complete first fragment is not dissected above IP when IPv4 defragmentation
    // is on (the default): tshark shows plain data, which the protocol hierarchy does not count
    // (#888, #693). The dissection is complete here; `Flows::defrag` cuts it back, or not.
    if quoted && whole_fragment && f.5.quoted_start.is_none() {
        f.5.quoted_start = Some((f.0.len(), f.11.len(), f.labels_len()));
    }
    if !quoted && reported == Some(0) && matches!(proto, 1 | 6 | 17) {
        return None;
    }
    let raw_total = usize::from(raw_total?);
    // A bad UDP length is a Malformed expert item, not a hierarchy exception (#726).
    // Use the reported wire payload, not the snapshot. A fragment or an ICMP
    // quote need not contain the original datagram (`udp` looks at the length
    // of a quoted one). With an IP length of zero (TSO) the frame gives the size.
    if proto == 17 && !quoted && !more_fragments {
        check_udp_length(payload, reported, false, f);
    }
    let whole = d.len() >= raw_total;
    let depth = f.11.len();
    let next = ipv4_upper(
        proto,
        payload,
        reported,
        (whole, more_fragments, d.len() >= hl, whole_fragment),
        quoted,
        f,
    );
    if more_fragments {
        first_fragment_lacks(depth, f);
    }
    next
}

/// What a first fragment lacks is in the other fragments, unless the capture lost it: an exception
/// above IP, behind the first `depth` layers, is no malformed packet.
fn first_fragment_lacks(depth: usize, f: &mut Fields) {
    if f.11.len() > depth {
        if let Some(last) = f.11.last_mut().filter(|last| **last == "_ws.malformed") {
            *last = "_ws.unreassembled";
        }
    }
}

/// What the payload of a reassembled datagram holds.
pub(crate) struct Reassembled {
    pub(crate) fields: Vec<(&'static str, String)>,
    pub(crate) chain: Vec<&'static str>,
    pub(crate) udp: Option<crate::udpconv::Header>,
    /// The labels of the IP layers inside, when they are collected.
    pub(crate) labels: Option<Box<IpLabels>>,
    /// An ICMP or `ICMPv6` echo message in the datagram, for the pairing with its request or reply.
    pub(crate) echo: Option<crate::stats::icmp::Echo>,
}

/// Dissects the payload of a reassembled IP datagram: its fields and its protocol chain.
/// `on`: which of IPv4 and IPv6 defragmentation is switched on.
pub(crate) fn dissect_reassembled(
    like: &Fields,
    (proto, v6): (u8, bool),
    on: [bool; 2],
    data: &[u8],
) -> Reassembled {
    let plan = FieldPlan::default().with_layers(like.8.4.layers);
    let mut f = Fields::scratch_for(like.1, &plan);
    f.13 = like.13.as_ref().map(|_| Box::default());
    f.10.clone_from(&like.10);
    f.3 = like.3;
    f.5.disabled = true;
    let next = if v6 {
        // Extension headers at the start of the fragmentable part come before the upper layer.
        match reassembled_extensions(proto, data, &mut f) {
            Some((nh, rest)) => ipv6_upper(
                nh,
                rest,
                Some(rest.len()),
                (false, false, false, false),
                &mut f,
            ),
            None => None,
        }
    } else {
        ipv4_upper(
            proto,
            data,
            Some(data.len()),
            (true, false, true, false),
            false,
            &mut f,
        )
    };
    if let Some((d, rem, v6)) = next {
        ip_layers(d, rem, v6, false, &mut f);
    }
    // A whole first fragment quoted in an ICMP error of the datagram shows as data.
    if on[0] {
        if let Some((start, end)) = f.5.quoted_fragment.take() {
            f.cut_span(start, end);
        }
    }
    // A fragment inside: its own datagram is not reassembled, so nothing above it is known.
    if let Some(note) = crate::ipdefrag::Note::inner(&f, on) {
        f.5.udp_hdr = None;
        note.apply(&mut f);
    }
    // The mark of an odd header has no place of its own in the result: it goes with the fields.
    if f.9.0 & HeaderPresence::MALFORMED != 0 {
        f.malformed_item();
    }
    Reassembled {
        udp: f.5.udp_hdr,
        echo: f.5.echo,
        fields: f.0,
        chain: f.11,
        labels: f.13,
    }
}

/// The extension headers (hop-by-hop, routing, destination options) at the start of a reassembled
/// IPv6 payload, walked like those of an unfragmented packet; returns the protocol behind them and
/// the bytes of it, or `None` when the walk ended in an exception. A routing header with segments
/// left changes the destination that the upper layer is checked and paired against.
fn reassembled_extensions<'a>(proto: u8, data: &'a [u8], f: &mut Fields) -> Option<(u8, &'a [u8])> {
    let (mut nh, mut rest) = (proto, data);
    let mut hop = None;
    while matches!(nh, 0 | 43 | 60) {
        ipv6_ext_head(nh, rest, f);
        let sizes = (rest.len(), rest.len());
        if !f.check(sizes, 2) {
            return None;
        }
        let size = (usize::from(byte(rest, 1)?) + 1) * 8;
        ipv6_ext_fields(nh, rest, size, f);
        if nh == 43 {
            if odd_routing_length(rest) {
                f.9.mark(HeaderPresence::MALFORMED);
            }
            if routing_overrun(rest, size, f.1) {
                f.exception(false);
                return None;
            }
        }
        if !f.check(sizes, size) {
            return None;
        }
        if nh == 43 {
            let header = rest.get(..size)?;
            let dst = hop.or_else(|| f.3.map(|(_, dst)| dst));
            hop = dst.and_then(|dst| routing_hop(header, dst)).or(hop);
        } else if !check_ipv6_options(rest, rest.len(), size, f) {
            return None;
        }
        let this = nh;
        nh = byte(rest, 0)?;
        rest = rest.get(size..)?;
        f.unlisted_layer(ext_name(this), f.11.len());
    }
    if let (Some(hop), Some((_, dst))) = (hop, f.3.as_mut()) {
        *dst = hop;
    }
    Some((nh, rest))
}

/// The protocol an IPv4 packet carries, given its payload (`reported` bytes long on the wire).
/// `whole`: the packet was captured completely; `header`: so was its header. Returns the packet inside a tunnel.
fn ipv4_upper<'a>(
    proto: u8,
    payload: &'a [u8],
    reported: Option<usize>,
    (whole, more_fragments, header, whole_fragment): (bool, bool, bool, bool),
    quoted: bool,
    f: &mut Fields,
) -> Option<(&'a [u8], usize, bool)> {
    // A packet without data goes to no dissector.
    if !quoted && reported == Some(0) {
        return None;
    }
    let outer = proto;
    let (proto, payload, reported) = ah_chain(proto, payload, reported, quoted, false, f)?;
    if outer == 51 && proto == 17 && !more_fragments && !quoted {
        check_udp_length(payload, reported, false, f);
    }
    let sizes = (payload.len(), reported.unwrap_or(0));
    match proto {
        0 | 43 | 44 | 60 if !quoted => {
            if more_fragments && whole {
                f.5.pending_extension = Some(f.11.len());
            }
            ipv4_extension(proto, payload, reported?, f);
        }
        0 | 43 | 44 | 60 if quoted => {
            if proto == 44 {
                ipv6_fraghdr_fields(payload, f);
            } else {
                ipv6_ext_head(proto, payload, f);
                let size = (usize::from(byte(payload, 1).unwrap_or(0)) + 1) * 8;
                ipv6_ext_fields(proto, payload, size, f);
            }
        }
        // (tshark reads either ICMP behind either version of IP)
        1 | 58 => {
            let behind = outer == 51 || !quoted && reported.is_some_and(|n| n > 0);
            if proto == 58 && payload.is_empty() && behind && !f.thrown() {
                f.empty_icmpv6();
            }
            let context = (quoted, more_fragments, whole_fragment);
            icmp(payload, reported, context, f, proto == 58);
        }
        2 if reported.is_some_and(|n| n > 0) => {
            igmp_message(payload, reported.unwrap_or(0), quoted, f);
        }
        4 | 41 => return Some((payload, reported.filter(|&n| n > 0)?, proto == 41)),
        47 => {
            if !quoted && !f.header("gre", sizes, (4, &[2, 4])) {
                return None;
            }
            return gre(payload, reported?, f);
        }
        51 => {
            if !quoted {
                f.proto("ah");
            }
            authentication_header(payload, reported, None, f);
        }
        50 if header && (outer == 51 || sizes.1 > 0) => plain_header(50, payload, sizes, quoted, f),
        6 => {
            tcp(
                payload,
                reported,
                more_fragments,
                if quoted { Quote::InV4 } else { Quote::No },
                f,
            );
            if let Some(sg) = f.2.as_deref_mut().filter(|_| whole_fragment && !quoted) {
                sg.first_fragment = true;
            }
        }
        17 => udp(payload, reported, (false, quoted), f),
        33 | 89 | 112 | 132 => plain_header(proto, payload, sizes, quoted, f),
        _ if !quoted => ip_other(proto, sizes.0, sizes.1, f),
        _ if !payload.is_empty() => f.listed_layer("data"),
        _ => {}
    }
    None
}

// In IPv4 these headers have their own hierarchy nodes.
fn ipv4_extension(proto: u8, d: &[u8], reported: usize, f: &mut Fields) {
    let sizes = (d.len(), reported);
    let size = if proto == 44 {
        8
    } else {
        (usize::from(byte(d, 1).unwrap_or(0)) + 1) * 8
    };
    // What is read before the header is there, and behind it.
    let (name, before, behind): (_, &[usize], &[usize]) = match proto {
        0 => ("ipv6.hopopts", &[1, 2], &[]),
        43 => ("ipv6.routing", &[], &[1, 2, 3, 4, size]),
        44 => ("ipv6.fraghdr", &[1, 4, 8], &[]),
        _ => ("ipv6.dstopts", &[1, 2], &[]),
    };
    if f.thrown() || !f.reads(sizes, before) {
        return;
    }
    f.proto(name);
    if proto == 44 {
        ipv6_fraghdr_fields(d, f);
    } else {
        ipv6_ext_head(proto, d, f);
        ipv6_ext_fields(proto, d, size, f);
    }
    let complete = match proto {
        0 | 60 => check_ipv6_options(d, reported, size, f),
        _ => f.reads(sizes, behind),
    };
    if complete {
        let rest = d.get(size..).unwrap_or_default();
        match byte(d, 0) {
            Some(17) => udp(rest, Some(reported - size), (false, false), f),
            _ if !rest.is_empty() => f.proto("data"),
            _ => {}
        }
    }
}

/// How `-T fields` prints a boolean: tshark 4.0 prints 1 and 0, later releases True and False.
pub(crate) fn bool_text(v: bool, compat: Compat) -> &'static str {
    match (compat == Compat::V40, v) {
        (true, true) => "1",
        (true, false) => "0",
        (false, true) => "True",
        (false, false) => "False",
    }
}

fn ipv6_fraghdr_fields(h: &[u8], f: &mut Fields) {
    if let (Some(n), Some(word), Some(id)) = (byte(h, 0), be16(h, 2), be32(h, 4)) {
        f.set("ipv6.fraghdr.nxt", n);
        f.set_text("ipv6.fraghdr.reserved_octet", || {
            format!("0x{:02x}", byte(h, 1).unwrap_or(0))
        });
        f.set("ipv6.fraghdr.offset", word >> 3);
        f.set("ipv6.fraghdr.reserved_bits", (word >> 1) & 3);
        f.set("ipv6.fraghdr.more", bool_text(word & 1 != 0, f.compat()));
        f.set_text("ipv6.fraghdr.ident", || hex_number(id, 8));
    }
}

/// The name that `frame.protocols` gives an IPv6 extension header.
fn ext_name(nh: u8) -> &'static str {
    match nh {
        0 => "ipv6.hopopts",
        43 => "ipv6.routing",
        44 => "ipv6.fraghdr",
        _ => "ipv6.dstopts",
    }
}

fn ipv6_ext_head(nh: u8, h: &[u8], f: &mut Fields) {
    let (nxt, len, oct) = match nh {
        0 => (
            "ipv6.hopopts.nxt",
            "ipv6.hopopts.len",
            "ipv6.hopopts.len_oct",
        ),
        43 => (
            "ipv6.routing.nxt",
            "ipv6.routing.len",
            "ipv6.routing.len_oct",
        ),
        _ => (
            "ipv6.dstopts.nxt",
            "ipv6.dstopts.len",
            "ipv6.dstopts.len_oct",
        ),
    };
    // Nothing is shown until the length octet is there too.
    if let (Some(&n), Some(&l)) = (h.first(), h.get(1)) {
        f.set(nxt, n);
        f.set(len, l);
        f.set(oct, (usize::from(l) + 1) * 8);
    }
}

/// Fields of the body of a hop-by-hop, destination options or routing header (`h` starts at its
/// next-header octet and may be cut short by the capture).
fn ipv6_ext_fields(nh: u8, h: &[u8], size: usize, f: &mut Fields) {
    if nh == 43 {
        if let (Some(t), Some(s)) = (byte(h, 2), byte(h, 3)) {
            f.set("ipv6.routing.type", t);
            f.set("ipv6.routing.segleft", s);
        }
        return;
    }
    let mut pos = 2;
    while pos < size {
        // The length octet is read before anything is shown, even for Pad1.
        let (Some(&t), Some(&l)) = (h.get(pos), h.get(pos + 1)) else {
            return;
        };
        f.set_text("ipv6.opt.type", || hex_number(t, 2));
        if t == 0 {
            pos += 1;
            continue;
        }
        let l = usize::from(l);
        f.set("ipv6.opt.type.action", t >> 6);
        f.set("ipv6.opt.type.change", bool_text(t & 0x20 != 0, f.compat()));
        f.set_text("ipv6.opt.type.rest", || format!("0x{:02x}", t & 0x1f));
        f.set("ipv6.opt.length", l);
        // The values are read at the option's start whatever its declared length is.
        match t {
            5 => {
                if let Some(v) = be16(h, pos + 2) {
                    f.set("ipv6.opt.router_alert", v);
                }
            }
            0xc2 => {
                if let Some(v) = be32(h, pos + 2) {
                    f.set("ipv6.opt.jumbo", v);
                }
            }
            _ => {}
        }
        pos += 2 + l;
    }
}

/// How many bytes of a routing header `h` of `size` bytes tshark reads; more than that is an
/// exception (swept on 4.2.2, 4.4.7 and 4.6.4 for lengths, segments left and contents).
fn routing_need(h: &[u8], size: usize, compat: Compat) -> usize {
    let first = usize::from(byte(h, 4).unwrap_or(0));
    match byte(h, 2) {
        Some(2) => 24,
        Some(3) => rpl_last(h, size).map_or(0, |(at, kept)| at + kept),
        // RFC 8754: as many segments as the last entry says.
        Some(4) => 8 + 16 * (first + 1),
        // RFC 9631: 2 or 4 byte segment identifiers up to the current one; before 4.6.10 up to a
        // zero one as well.
        Some(kind @ (5 | 6)) => {
            let size = if kind == 5 { 2 } else { 4 };
            let ids = h.get(4..).unwrap_or_default().chunks_exact(size);
            let count = if compat.reads_compact_ids_to_zero() {
                ids.take_while(|id| id.iter().any(|&b| b != 0)).count()
            } else {
                0
            };
            4 + size * (count.max(usize::from(byte(h, 3).unwrap_or(0))) + 1)
        }
        _ => 0,
    }
}

/// Whether the length of a routing header is wrong for its type: an address of type 0 takes two
/// units and type 2 has exactly one (#892). That matches `_ws.malformed` without an exception, once
/// the first eight bytes are captured, also in the quote of an ICMP error.
fn odd_routing_length(h: &[u8]) -> bool {
    h.first_chunk::<8>()
        .is_some_and(|[_, units, kind, ..]| match kind {
            0 => units % 2 == 1,
            2 => *units != 2,
            _ => false,
        })
}

/// Whether tshark leaves the routing header of `size` bytes at the start of `h`, which ends with the
/// capture, because its contents take more: they are read in order, so the capture must reach the
/// first address that does not fit.
fn routing_overrun(h: &[u8], size: usize, compat: Compat) -> bool {
    let first = match byte(h, 2) {
        Some(2) => 8,
        Some(3) => rpl_last(h, size).map_or(size, |(at, _)| at),
        Some(4) => 8 + size.saturating_sub(8) / 16 * 16,
        _ => size,
    };
    h.len() >= first.max(8) && routing_need(h.get(..size).unwrap_or(h), size, compat) > size
}

/// Where the last address of a type 3 header of `size` bytes lies and how many bytes of it are there
/// (RFC 6554), if there is one. The addresses in front of the last one leave out another number of bytes.
fn rpl_last(h: &[u8], size: usize) -> Option<(usize, usize)> {
    let (shared, missing) = (byte(h, 4)? >> 4, byte(h, 4)? & 0x0f);
    let (step, kept) = (16 - i32::from(shared), 16 - i32::from(missing));
    let room = i32::try_from(size).ok()? - 8;
    // The rounding is towards zero: a header with too little room for the padding and the last
    // address still has one if less than another address is missing.
    let before = (room - i32::from(byte(h, 5)? >> 4) - kept) / step;
    if room == 0 || before < 0 {
        return None;
    }
    Some((
        usize::try_from(8 + before * step).ok()?,
        usize::try_from(kept).ok()?,
    ))
}

/// The destination the transport protocols see behind a routing header `h` with segments left: the
/// last address of types 0 and 3, the first one of types 2 and 4 (#671, observed on 4.2.2, 4.4.7
/// and 4.6.4). `dst` is the destination in front of the header, which completes the shortened
/// addresses of type 3.
fn routing_hop(h: &[u8], dst: Addr) -> Option<Addr> {
    let kind = byte(h, 2)?;
    if byte(h, 3)? == 0 {
        return None;
    }
    match kind {
        0 => Addr::new(h.get(8..)?.chunks_exact(16).last()?),
        2 | 4 => Addr::new(slice(h, 8, 16)?),
        3 => {
            let (at, kept) = rpl_last(h, h.len())?;
            let mut full = dst.bytes().get(..16 - kept)?.to_vec();
            full.extend(slice(h, at, kept)?);
            Addr::new(&full)
        }
        _ => None,
    }
}

// The length octet is read even for Pad1. An option can consume bytes
// past the declared extension, but the next header still starts at size.
fn check_ipv6_options(d: &[u8], reported: usize, size: usize, f: &mut Fields) -> bool {
    let mut pos = 2;
    while pos < size {
        if !f.reads((d.len(), reported), &[pos + 1, pos + 2]) {
            return false;
        }
        match byte(d, pos) {
            Some(0) => pos += 1,
            // RFC 6553: flags, instance ID and sender rank are read
            // before validating the full declared option length.
            Some(0x63) if !f.check((d.len(), reported), pos + 6) => return false,
            _ => pos += 2 + usize::from(byte(d, pos + 1).unwrap_or(0)),
        }
        if !f.check((d.len(), reported), pos) {
            return false;
        }
    }
    true
}

/// The IP protocols tshark has a dissector for besides the ones handled above; any other payload goes
/// to `data`. With the name of each, from how many bytes on it is there, and the lengths up to which
/// tshark reads one after the other whatever the content is. What the header announces is not read.
const IP_PROTOS: &[(u8, &str, usize, &[usize])] = &[
    (2, "igmp", 1, &[1, 2]),
    (9, "igrp", 1, &[1, 2, 4, 6, 8, 10, 12]),
    (36, "xtp", 32, &[32]),
    (46, "rsvp", 8, &[2, 8]),
    (48, "dsr", 0, &[4]),
    (53, "swipe", 2, &[2, 4, 8]),
    (54, "nhrp", 18, &[18]),
    (62, "mipv6", 2, &[2, 3, 4, 6]),
    (80, "clnp", 1, &[1]),
    (83, "vines_frp", 0, &[1, 2, 6, 7, 14, 20]),
    (88, "eigrp", 16, &[2, 16, 18, 20]),
    (93, "ax25", 0, &[7, 14]),
    (97, "etherip", 2, &[2, 8, 14, 16]),
    (103, "pim", 2, &[1, 2, 4]),
    (106, "lwl4", 0, &[38]),
    (108, "ipcomp", 1, &[1, 2, 4]),
    (113, "pgm", 0, &[16, 20]),
    (115, "l2tp", 4, &[4]),
    (134, "rsvp", 8, &[2, 8]),
    (135, "mipv6", 2, &[2, 3, 4, 6]),
    (136, "udplite", 4, &[2, 4, 6, 8]),
    (137, "mpls", 4, &[1, 2, 3, 4, 5]),
    (139, "hip", 8, &[2, 3, 4, 6, 8, 24, 40]),
    (140, "shim6", 3, &[3]),
    (143, "eth", 14, &[6, 12, 14]),
    (173, "ax4000", 0, &[1, 2, 3, 4, 10, 14, 16]),
    (224, "ncs", 0, &[4, 8, 12]),
];

fn ip_other(proto: u8, cap: usize, rep: usize, f: &mut Fields) {
    let known = IP_PROTOS
        .binary_search_by_key(&proto, |e| e.0)
        .ok()
        .and_then(|at| IP_PROTOS.get(at));
    // Some leave a packet that is too short for them to others.
    let least = match proto {
        36 => 32,
        48 => 4,
        106 => 38,
        113 => 18,
        _ => 0,
    };
    let compat = f.compat();
    match (known, proto) {
        (Some(_), _) if rep < least => shown_as_data(cap, f),
        (Some(&(_, name, enter, steps)), _) => {
            let enter = match proto {
                103 if compat.is_40_or_42() => 1,
                113 if compat == Compat::V40 => 20,
                _ => enter,
            };
            // (behind the header of EIGRP stands a list, which may be empty)
            if f.header(name, (cap, rep), (enter, steps)) && proto == 88 && rep > 20 {
                f.reads((cap, rep), &[22, 24]);
            }
        }
        (None, 145) if compat.is_46() => {
            f.header("nsh", (cap, rep), (0, &[2, 3, 4, 7, 8]));
        }
        (None, 147) if compat.is_46() => {
            f.header("ple", (cap, rep), (0, &[4, 5]));
        }
        _ => shown_as_data(cap, f),
    }
}

/// The protocols above IP of which only a header is read here: with any content, tshark reads these
/// lengths one after the other, on all releases.
fn plain_header(proto: u8, data: &[u8], sizes: (usize, usize), quoted: bool, f: &mut Fields) {
    let (name, steps): (_, (usize, &[usize])) = match proto {
        33 => ("dccp", (4, &[2, 4, 5, 6, 8, 9])),
        50 => ("esp", (0, &[4, 8])),
        89 => ("ospf", (4, &[1, 2, 4, 8, 12, 14])),
        112 => ("vrrp", (1, &[1, 3, 4, 5, 6, 8])),
        // (an SCTP packet may have no chunk)
        _ if sizes.1 == 12 => ("sctp", (12, &[2, 4, 8, 12])),
        _ => ("sctp", (12, &[2, 4, 8, 12, 16])),
    };
    if !quoted {
        f.header(name, sizes, steps);
    }
    match proto {
        33 => dccp_header(data, f),
        50 => esp_header(data, f),
        89 => ospf_header(data, f),
        112 => vrrp_header(data, f),
        _ => sctp_header(data, quoted, f),
    }
}

/// The payload of a protocol number without a dissector: no heuristic looks at it, so a capture that
/// has none of it is not a short frame.
fn shown_as_data(cap: usize, f: &mut Fields) {
    if cap > 0 {
        f.proto("data");
    }
}

#[allow(clippy::too_many_lines)]
/// What the IPv6 defragmentation needs to know of the fragment whose header is at `off`.
fn ipv6_fragment(
    d: &[u8],
    (off, end, plen): (usize, usize, usize),
    word: u16,
    f: &Fields,
) -> Option<crate::ipdefrag::Header> {
    Some(crate::ipdefrag::Header {
        src: slice(d, 8, 16)?.try_into().ok()?,
        dst: slice(d, 24, 16)?.try_into().ok()?,
        v6: true,
        id: be32(d, off + 4)?,
        proto: byte(d, off)?,
        offset: usize::from(word >> 3) * 8,
        more: word & 1 != 0,
        data_at: d.get(off + 8..).map_or(0, |p| p.as_ptr() as usize),
        cap: end.saturating_sub(off + 8),
        // A length beyond the frame makes the fragment unfit for reassembly.
        rep: (40 + plen).saturating_sub(off + 8),
        labels_len: f.labels_len(),
        presence: f.9,
        fields_len: f.0.len(),
        chain_len: f.11.len(),
        depth: f.depth(),
    })
}

fn ipv6_layer<'a>(
    d: &'a [u8],
    rem: usize,
    quoted: bool,
    f: &mut Fields,
) -> Option<(&'a [u8], usize, bool)> {
    let mut first_fragment = None;
    if quoted {
        f.listed_layer("ipv6");
    }
    let inner = ipv6_headers(d, rem, quoted, &mut first_fragment, f);
    // (a header behind the fragment header can end in the next fragment, like the upper layer)
    if let Some(depth) = first_fragment {
        first_fragment_lacks(depth, f);
    }
    inner
}

/// `first_fragment`: the number of layers in front of the piece, when the packet is a first
/// fragment that is dissected as it is.
#[allow(clippy::too_many_lines)]
fn ipv6_headers<'a>(
    d: &'a [u8],
    rem: usize,
    quoted: bool,
    first_fragment: &mut Option<usize>,
    f: &mut Fields,
) -> Option<(&'a [u8], usize, bool)> {
    if d.is_empty() {
        f.9.mark(HeaderPresence::IPV6);
    }
    // A directly selected IPv6 dissector can reject the version after
    // one byte. Only the older bare LINKTYPE_IPV6 path stops without data.
    if quoted {
        if rem < 40 && !d.is_empty() {
            f.9.mark(HeaderPresence::MALFORMED); // (an expert item; the quote ends there)
        }
    } else if d.first().is_some_and(|b| b >> 4 != 6) && matches!(f.chain(), [] | ["raw" | "eth"]) {
        // Bogus IPv6 version is a Malformed expert item, not a thrown exception.
        // It matches the display filter without changing the io,phs chain (#726).
        f.9.mark(HeaderPresence::MALFORMED);
        let bare = f.chain().is_empty();
        f.proto("ipv6");
        if !bare {
            f.proto("data");
        }
    } else {
        f.layer("ipv6", (d.len(), rem), 0, 40);
    }
    if f.reads_layers() {
        f.note_ipv6(d, rem, quoted);
    }
    let b0 = byte(d, 0)?;
    f.set("ipv6.version", b0 >> 4);
    f.set("ip.version", b0 >> 4); // tshark also sets this generated field for IPv6
    if b0 >> 4 != 6 {
        return None;
    }
    if let Some(w) = be32(d, 0) {
        f.set_text("ipv6.tclass", || format!("0x{:08x}", (w >> 20) & 0xff));
        f.set("ipv6.tclass.dscp", (w >> 22) & 0x3f);
        f.set("ipv6.tclass.ecn", (w >> 20) & 3);
        f.set_text("ipv6.flow", || format!("0x{:06x}", w & 0xfffff));
    }
    let nxt = byte(d, 6);
    // tshark adds payload length and next header together: neither shows up in a header cut
    // before byte 7 (verified on quoted headers of 1..49 bytes).
    let plen = be16(d, 4).filter(|_| nxt.is_some());
    if let Some(v) = plen {
        f.set("ipv6.plen", v);
    }
    if let Some(v) = nxt {
        f.set("ipv6.nxt", v);
    }
    if let Some(v) = byte(d, 7) {
        f.set("ipv6.hlim", v);
    }
    if let Some(a) = slice(d, 8, 16) {
        f.set_text("ipv6.src", || ipv6_addr(a));
    }
    if let Some(a) = slice(d, 24, 16) {
        f.set_text("ipv6.dst", || ipv6_addr(a));
    }
    if let Some(labels) = &mut f.13 {
        labels.addresses(d, true, None);
    }
    f.set_addrs(slice(d, 8, 16), slice(d, 24, 16));
    if !quoted {
        f.inner_addrs(slice(d, 8, 16), slice(d, 24, 16));
    }
    let (Some(plen), Some(mut nh)) = (plen, nxt) else {
        return None;
    };
    let claimed = (40 + plen as usize).min(rem);
    let end = claimed.min(d.len());
    // Walk extension headers (hop-by-hop, routing, destination options, fragment).
    let (mut off, mut ext) = (40usize, 0usize);
    let mut options_only = true;
    let mut had_ah = false;
    let mut tapped = false;
    let mut hop = None;
    loop {
        let step = match nh {
            0 | 43 | 60 => {
                ipv6_ext_head(nh, d.get(off..).unwrap_or_default(), f);
                if !quoted && !f.reads((end, claimed), &[off + 1, off + 2]) {
                    return None;
                }
                let size = (usize::from(byte(d, off + 1)?) + 1) * 8;
                if let Some(h) = d.get(off..) {
                    ipv6_ext_fields(nh, h, size, f);
                }
                if nh == 43 {
                    // (a quote may say that it ends before the header)
                    let header = d.get(off..end).unwrap_or_default();
                    let over = !quoted && routing_overrun(header, size, f.1);
                    // (the overrun is malformed in a first fragment too, where the exception is not)
                    if over || odd_routing_length(header) {
                        f.9.mark(HeaderPresence::MALFORMED);
                    }
                    if over {
                        f.exception(false);
                        return None;
                    }
                }
                // (the options of the other two are read one by one)
                if nh == 43 && !quoted {
                    if !f.reads((end, claimed), &[off + 3, off + 4, off + size]) {
                        return None;
                    }
                    let header = d.get(off..off + size)?;
                    let dst = hop.or_else(|| Addr::new(d.get(24..40)?));
                    hop = dst.and_then(|dst| routing_hop(header, dst)).or(hop);
                }
                if !quoted
                    && matches!(nh, 0 | 60)
                    && !check_ipv6_options(d.get(off..end)?, claimed - off, size, f)
                {
                    return None;
                }
                size
            }
            44 => {
                // A fragment header is eight bytes. Only atomic fragments
                // continue to the next protocol, and those without data.
                // A real fragment shows data once a byte is captured.
                if !quoted && !f.reads((end, claimed), &[off + 1, off + 4, off + 8]) {
                    return None;
                }
                let word = be16(d, off + 2)?;
                ipv6_fraghdr_fields(d.get(off..).unwrap_or_default(), f);
                if word & 0xfff9 != 0 {
                    if !quoted && f.5.defrag[1].is_none() && usize::from(plen) > ext + 8 {
                        f.5.defrag[1] =
                            ipv6_fragment(d, (off, end, usize::from(plen)), word, f).map(Box::new);
                    }
                    // RFC 8200 section 4.5. A cut initial fragment can still
                    // supply UDP bytes when IPv6 defragmentation is off.
                    let protocol = byte(d, off).filter(|next| matches!(next, 17 | 51));
                    if let Some(protocol) =
                        protocol.filter(|_| !quoted && !f.5.disabled && options_only)
                    {
                        let body = d.get(off + 8..end)?;
                        f.5.fragment = Some(crate::stats::fragments::Fragment {
                            cut: end != 40 + usize::from(plen),
                            at: body.as_ptr() as usize,
                            id: crate::stats::fragments::Identification::V6(be32(d, off + 4)?),
                            offset: word >> 3,
                            more: word & 1 != 0,
                            len: body.len() as u16,
                            protocol,
                        });
                    }
                    // Without statistics the first fragment is dissected as a whole: the
                    // defragmentation then replaces the upper layers (as it does for IPv4).
                    let first = word & 0xfff8 == 0 && word & 1 != 0;
                    if first && !quoted && f.5.disabled && f.5.defrag[1].is_some() {
                        *first_fragment = Some(f.11.len());
                    } else if quoted || usize::from(plen) != ext + 8 {
                        f.listed_layer("ipv6.fraghdr");
                        if !quoted && end > off + 8 {
                            f.proto("data");
                        }
                        return None;
                    }
                }
                8
            }
            51 => {
                // Record the IP tap before AH so a truncated AH still counts, and continue the
                // extension loop so destination/hop-by-hop/routing headers behind AH are read
                // (#1264, RFC 4302). A quote shows the header and what is behind it (#1112).
                let payload = d.get(off..end).unwrap_or(&[]);
                let reported = claimed.checked_sub(off);
                if !quoted {
                    if !tapped && off <= d.len() {
                        f.tap_ip(quoted, byte(d, 7).unwrap_or_default());
                        tapped = true;
                    }
                    if !f.reads((payload.len(), reported.unwrap_or(payload.len())), &[1, 2]) {
                        return None;
                    }
                    f.proto("ah");
                }
                let (after, size) = authentication_header(payload, reported, Some(quoted), f)?;
                options_only = false;
                had_ah = true;
                nh = after;
                off += size;
                ext += size;
                continue;
            }
            _ => break,
        };
        // Keep routing and nested Fragment headers outside UDP Follow.
        options_only &= matches!(nh, 0 | 60);
        let this = nh;
        nh = byte(d, off)?;
        off += step;
        ext += step;
        f.unlisted_layer(ext_name(this), f.11.len());
    }
    // An extension header cut short by the end of the capture throws before the tap.
    if !tapped && off <= d.len() {
        f.tap_ip(quoted, byte(d, 7).unwrap_or_default());
    }
    // The IP tables keep the destination of the header; what the packet carries has the address of
    // the routing header.
    if let (Some(hop), Some((_, dst))) = (hop, f.3.as_mut()) {
        *dst = hop;
    }
    let payload = d.get(off..end).unwrap_or(&[]);
    let reported = claimed.checked_sub(40 + ext);
    if nh == 17 && !quoted && first_fragment.is_none() {
        // The reported size excludes extension headers and is bounded by the wire.
        check_udp_length(payload, reported, true, f);
    }
    ipv6_upper(
        nh,
        payload,
        reported,
        (quoted, off > end, first_fragment.is_some(), had_ah),
        f,
    )
}

/// The protocol after the IPv6 headers: `payload` is what the capture holds of it.
fn ipv6_upper<'a>(
    nh: u8,
    payload: &'a [u8],
    reported: Option<usize>,
    (quoted, past_end, fragmented, had_ah): (bool, bool, bool, bool),
    f: &mut Fields,
) -> Option<(&'a [u8], usize, bool)> {
    let outer = if had_ah { 51 } else { nh };
    let (nh, payload, reported) = ah_chain(nh, payload, reported, quoted, true, f)?;
    if outer == 51 && nh == 17 && !quoted && !had_ah {
        check_udp_length(payload, reported, true, f);
    }
    let sizes = (payload.len(), reported.unwrap_or(0));
    match nh {
        4 | 41 => return Some((payload, reported?, nh == 41)),
        47 => {
            if !quoted && !f.header("gre", sizes, (4, &[2, 4])) {
                return None;
            }
            return gre(payload, reported?, f);
        }
        51 => {
            if !quoted {
                f.proto("ah");
            }
            authentication_header(payload, reported, None, f);
        }
        50 if !past_end => plain_header(50, payload, sizes, quoted, f),
        6 => tcp(
            payload,
            reported,
            fragmented,
            if quoted { Quote::InV6 } else { Quote::No },
            f,
        ),
        17 => udp(payload, reported, (true, quoted), f),
        58 => {
            // A complete header can select ICMPv6 before even the type byte arrives.
            if payload.is_empty() && !past_end && !f.thrown() {
                f.empty_icmpv6();
            }
            let context = (quoted, fragmented, fragmented);
            icmp(payload, reported, context, f, true);
        }
        1 => {
            let context = (quoted, fragmented, fragmented);
            icmp(payload, reported, context, f, false);
        }
        // (tshark reads IGMP behind either version of IP)
        2 if reported.is_some_and(|n| n > 0) => {
            igmp_message(payload, reported.unwrap_or(0), quoted, f);
        }
        33 | 89 | 112 | 132 => plain_header(nh, payload, sizes, quoted, f),
        // (the mobility and the Shim6 header are extension headers, which have no node in IPv6)
        135 if !quoted => {
            f.reads(sizes, &[2, 3, 4, 6]);
        }
        140 if !quoted => {
            f.reads(sizes, &[3]);
        }
        _ if !quoted => ip_other(nh, sizes.0, sizes.1, f),
        _ if !payload.is_empty() => f.listed_layer("data"),
        _ => {}
    }
    None
}

/// The IP packet quoted by an ICMP error (tshark calls the `ip` dissector on it, which hands
/// version 6 over to `ipv6`; any other version leaves only `ip.version`).
fn quoted_packet(d: &[u8], rem: usize, v6_error: bool, f: &mut Fields) {
    let depth = f.11.len();
    let is_v6 = byte(d, 0).is_some_and(|b| b >> 4 == 6);
    if is_v6 {
        // (an ICMP error of IPv4 hands a packet of version 6 over)
        if !v6_error {
            f.listed_layer("ip");
        }
        ipv6(d, rem, true, f);
    } else if !v6_error {
        ipv4(d, rem, true, f);
    }
    // The capture ends in what the quoted packet carries: the statistics do not see the frame, as
    // when a header of it is cut (#1345).
    if !f.5.disabled && f.11.iter().skip(depth).any(|&name| name == "_ws.short") {
        f.5.io_skipped = true;
    }
    // An error quotes the start of a packet, so its lengths may well point past the end. tshark
    // ends the quoted packet there and does not call the frame malformed (#650).
    if f.11.len() > depth && matches!(f.11.last(), Some(&("_ws.malformed" | "_ws.unreassembled"))) {
        f.11.pop();
    }
}

/// How many bytes tshark reads of an ICMP or `ICMPv6` message before it looks at the rest: messages
/// with a fixed body are read to its end.
fn icmp_reads(d: &[u8], v6: bool) -> usize {
    match (v6, byte(d, 0)) {
        // (three times of four bytes, one after the other)
        (false, Some(13 | 14)) => (d.len() / 4 * 4 + 4).clamp(12, 20),
        (false, Some(17 | 18)) => 12,
        // (nothing behind the header is read of a type without a body)
        (false, Some(1 | 2 | 6 | 7 | 10 | 19..=41 | 44..=255)) => 6,
        (true, Some(130..=132)) => 24,
        // (what tshark has no dissector for needs one byte)
        (true, Some(0 | 5..=127 | 162..=255)) => 5,
        (true, Some(152 | 153)) => 4,
        _ => 8,
    }
}

/// `context`: the message is quoted in an error, it is the first piece of a fragmented packet, and
/// all of that piece is there.
#[allow(clippy::too_many_lines)]
fn icmp(d: &[u8], reported: Option<usize>, context: (bool, bool, bool), f: &mut Fields, v6: bool) {
    let (quoted, fragmented, _) = context;
    if quoted {
        f.listed_layer(if v6 { "icmpv6" } else { "icmp" });
    }
    // tshark: ICMP shorter than 6 bytes is Malformed with no fields at all; ICMPv6 starts
    // yielding the type with the first byte (verified by truncating every length).
    if !quoted {
        let need = icmp_reads(d, v6);
        let sizes = (d.len(), reported.unwrap_or(d.len()));
        if v6 {
            f.header("icmpv6", sizes, (0, &[1, 2, 4, need.clamp(4, 8), need]));
        } else {
            f.header("icmp", sizes, (6, &[1, 2, 6, need.min(8), need]));
        }
    }
    if d.len() < if v6 { 1 } else { 6 } {
        return;
    }
    let (tn, cn) = if v6 {
        ("icmpv6.type", "icmpv6.code")
    } else {
        ("icmp.type", "icmp.code")
    };
    f.note_layer(if v6 { "icmpv6.@" } else { "icmp.@" }, d.len(), d);
    let kind = byte(d, 0);
    if let Some(v) = kind {
        f.set(tn, v);
    }
    if let Some(v) = byte(d, 1) {
        f.set(cn, v);
    }
    if v6 {
        icmp::message_v6(d, reported.unwrap_or(d.len()), (quoted, fragmented), f);
    } else {
        icmp::message(d, reported.unwrap_or(d.len()), (quoted, fragmented), f);
    }
    // Also without taps: the conversation table pairs echo replies with their requests.
    if !quoted && matches!((v6, kind), (false, Some(0 | 8)) | (true, Some(128 | 129))) {
        if let (Some(pair), Some(ty), Some(sum), Some(id), Some(seq)) =
            (f.3, kind, be16(d, 2), be16(d, 4), be16(d, 6))
        {
            f.5.echo = Some(crate::stats::icmp::Echo::new(pair, ty, sum, id, seq));
        }
    }
    if let (true, Some(kind @ 133..=137), false) = (v6, kind, f.thrown()) {
        icmp::neighbor_options(d, reported.unwrap_or(d.len()), kind, f);
    }
    let carries_packet = matches!(
        (v6, kind),
        (true, Some(1..=4)) | (false, Some(3 | 4 | 5 | 11 | 12))
    );
    let quote = d.get(8..).unwrap_or_default();
    // The length of the quote (RFC 4884) is used once the quote is dissected, so a capture that cuts
    // the quote is short. Which cuts of it tshark notices is not known for every protocol: only a
    // whole quote is decided here.
    let past_end = !quoted
        && d.len() >= 8
        && reported.is_some_and(|n| {
            icmp::length_past_end(d, n, v6, f.compat())
                && (d.len() >= n || icmp::quote_is_whole(quote, v6))
        });
    // The statistics do not see a source quench of six or seven bytes.
    if !quoted && !v6 && kind == Some(4) && d.len() < 8 && !f.5.disabled {
        f.5.io_skipped = true;
    }
    // An error quoted inside an error is unpacked too, to any depth. From 4.6.10 on that is so for
    // ICMPv6 only: in ICMP the rest is data.
    if carries_packet && !quoted && d.len() >= 8 {
        let misses_tap = (!past_end || quote.is_empty())
            && quote_cut_short(
                quote,
                reported.map(|r| r.saturating_sub(8)),
                v6,
                kind,
                f.compat(),
            );
        if !f.5.disabled {
            f.5.io_skipped = misses_tap;
        }
        // The snapshot can end inside the quote without a hierarchy exception (#726).
        // An empty on-wire redirect or ICMPv6 error also skips the tap but is not a cut.
        if misses_tap && reported.is_some_and(|n| n > d.len()) {
            f.9.mark(HeaderPresence::SHORT);
        }
    }
    if (v6 || kind == Some(5)) && carries_packet && !quoted && reported == Some(8) {
        f.exception(false); // (an error without a quote)
    }
    if quoted && carries_packet && !v6 && nested_error_item(d, reported, context, f.compat()) {
        f.9.mark(HeaderPresence::MALFORMED);
    }
    if carries_packet && (!quoted || v6 || f.compat().follows_nested_errors()) {
        if let Some(inner) = d.get(8..).filter(|i| !i.is_empty()) {
            let mut rem = reported.map_or(0, |r| r.saturating_sub(8));
            let mut inner = inner;
            if let Some(cut) = quote_shown(inner, kind, byte(d, 5)).filter(|_| !v6) {
                inner = inner.get(..cut).unwrap_or(inner);
                rem = rem.min(cut);
            }
            quoted_packet(inner, rem, v6, f);
        }
    }
    if !quoted && !v6 {
        icmp_extension(d, reported.unwrap_or(d.len()), f);
    }
    if past_end {
        // (quoted DNS over TCP leaves an exception for each of its messages)
        while matches!(f.11.last(), Some(&("_ws.malformed" | "_ws.unreassembled"))) {
            f.11.pop();
        }
        behind_quote(f.11.len(), f);
        f.exception(false);
    } else if v6 && !quoted && matches!(kind, Some(1 | 3)) && d.get(4).is_some_and(|&n| n > 127) {
        // tshark takes such a length for a negative one and goes on in the wrong place: the line of
        // the packet list then names no message.
        f.note_line("(odd)", String::new);
    }
}

/// The extension structure of an ICMP error, which comes behind the quoted packet.
fn icmp_extension(d: &[u8], reported: usize, f: &mut Fields) {
    let quote_ends = f.11.len();
    icmp::extension(d, reported, f);
    if f.11.len() > quote_ends {
        behind_quote(quote_ends, f);
    }
}

/// Notes that the exception of an ICMP error is behind its quote, which ends at `end` in the chain:
/// it is no part of a quoted fragment, and stays in the hierarchy when the quote goes.
fn behind_quote(end: usize, f: &mut Fields) {
    if let Some((_, fragment)) = &mut f.5.quoted_fragment {
        fragment.1 = fragment.1.min(end);
    }
    f.5.past_end = true;
}

/// Whether an ICMP error quoted in an ICMP error has the expert item "ICMP error message nested
/// inside an ICMP error message". A redirect needs something quoted for it. Behind a length the
/// total length of the quote is read first: malformed as well when the message ends before it, but
/// not when the capture does or a whole first fragment. `context`: see [`icmp`].
fn nested_error_item(
    d: &[u8],
    reported: Option<usize>,
    (_, fragmented, whole_fragment): (bool, bool, bool),
    compat: Compat,
) -> bool {
    if compat.follows_nested_errors() {
        return false;
    }
    let ended = if fragmented {
        !whole_fragment
    } else {
        reported.is_none_or(|n| d.len() >= n)
    };
    match (byte(d, 0), byte(d, 5)) {
        _ if d.len() < 8 => false,
        (Some(5), _) => d.len() > 8,
        (_, length) => length == Some(0) || d.len() >= 12 || ended,
    }
}

/// How many bytes of the packet quoted in an ICMP error tshark shows, if not all. A redirect quotes
/// a header and 8 bytes. For the others `words` is the length of the quote (RFC 4884), which counts
/// from behind the header here, and matters when it is less than the total length that the quoted
/// packet states (#1274). Both read an IPv4 header, whatever the version really is.
fn quote_shown(quote: &[u8], kind: Option<u8>, words: Option<u8>) -> Option<usize> {
    let header = usize::from(quote.first()? & 0x0f) * 4;
    if kind == Some(5) {
        return Some(header + 8);
    }
    let end = header + usize::from(words.filter(|&n| n > 0)?) * 4;
    (usize::from(be16(quote, 2)?) > end).then_some(end)
}

/// Whether the capture ended inside the packet an ICMP error quotes, in a place where tshark's
/// dissection of the quote fails, so that the frame never reaches the `io,stat` tap. Observed: an
/// error cut by the snap length is lost from the moment the quote starts until the whole frame is
/// there (for an IPv4 or IPv6 packet quoted in ICMP, an IPv6 one in `ICMPv6`; any other version
/// nibble is fine), except that a quote whose inner IP header is complete and carries a protocol tshark has
/// no dissector for (here: 147 and above) is fine. A frame that is short on the wire counts,
/// except an `ICMPv6` error or an ICMP redirect with no quote at all.
fn quote_cut_short(
    quote: &[u8],
    reported: Option<usize>,
    v6: bool,
    kind: Option<u8>,
    compat: Compat,
) -> bool {
    let Some(reported) = reported else {
        return false;
    };
    if quote.is_empty() && reported == 0 {
        return v6 || kind == Some(5);
    }
    if quote.len() >= reported {
        return false;
    }
    let needed = match quote.first() {
        Some(b) if b >> 4 == 6 => quote_needed_v6(quote, reported, compat),
        Some(b) if b >> 4 == 4 && !v6 => {
            let header = usize::from(b & 0x0f) * 4;
            // Non-initial fragments carry no transport header at this offset.
            if be16(quote, 6).is_some_and(|flags| flags & 0x1fff != 0) {
                Some(header)
            } else {
                quote.get(9).map(|&p| {
                    let body = quote.get(header..).unwrap_or_default();
                    let sizes = (reported.saturating_sub(header), 4);
                    header + transport_min(p, body, sizes, compat)
                })
            }
        }
        None => return true,
        // An IPv4 packet quoted in ICMPv6, or any other version nibble: fine.
        _ => return false,
    };
    needed.is_none_or(|n| quote.len() < n)
}

/// How much of a quoted IPv6 packet must be there for tshark's dissection to succeed (`None`: the
/// chain of headers is itself cut).
fn quote_needed_v6(quote: &[u8], reported: usize, compat: Compat) -> Option<usize> {
    // A naturally short quote ends at the last complete IPv6 field.
    if reported < 40 {
        return Some(match reported {
            1..=3 => 1,
            4 | 5 => 4,
            8..=23 => 8,
            24..=39 => 24,
            _ => reported,
        });
    }
    let mut at = 40;
    let mut next = *quote.get(6)?;
    while matches!(next, 0 | 43 | 60) {
        next = *quote.get(at)?;
        at += (usize::from(*quote.get(at + 1)?) + 1) * 8;
    }
    if next == 44 {
        next = *quote.get(at)?;
        at += 8;
    }
    let body = quote.get(at..).unwrap_or_default();
    let sizes = (reported.saturating_sub(at), 16);
    Some(at + transport_min(next, body, sizes, compat))
}

/// The bytes of a header tshark must see to dissect the protocol without an exception;
/// `usize::MAX / 2` for the protocols whose whole packet it wants (an approximation), 0 for one it
/// has no dissector for (swept over every captured length for all 256 numbers on 4.2.2, 4.4.7 and
/// 4.6.4; 145 and 147 have one from 4.6 on). `d`: what is there of the packet, `reported`: its
/// length, `address`: the size of the addresses of its IP version.
fn transport_min(
    proto: u8,
    d: &[u8],
    (reported, address): (usize, usize),
    compat: Compat,
) -> usize {
    const WHOLE: usize = usize::MAX / 2;
    let first = byte(d, 0).unwrap_or(0);
    match proto {
        6 => 20,
        17 | 1 | 50 | 58 => 8,
        // DCCP: the header, as long as its data offset says; one that is too small ends it.
        33 => match byte(d, 4).map_or(0, |words| usize::from(words) * 4) {
            0..=11 => 9,
            end => end,
        },
        // OSPF and PIM: the whole packet of a known version.
        89 if !matches!(first, 2 | 3) => 14,
        103 if first >> 4 != 2 => 4,
        108 => 4,
        // VRRP: the addresses it counts.
        112 => {
            let count = usize::from(byte(d, 3).unwrap_or(0));
            8 + count.min(reported.saturating_sub(8) / address) * address
        }
        // L2TPv3: the session ID of data, or a control message.
        115 if be32(d, 0) != Some(0) => 4,
        115 if byte(d, 4).is_none_or(|flags| flags & 0x80 == 0) => 18,
        // SCTP: a chunk of no length ends the packet.
        132 if be16(d, 14) == Some(0) => 16,
        173 => 16,
        224 => 12,
        145 | 147 if compat.is_46() => WHOLE,
        // The authentication header, then what the protocol behind it wants (#1112).
        51 => match (byte(d, 0), byte(d, 1)) {
            (Some(next), Some(words)) => {
                let size = ((usize::from(words) + 2) * 4).max(12);
                let rest = d.get(size..).unwrap_or_default();
                size + transport_min(next, rest, (reported.saturating_sub(size), address), compat)
            }
            _ => WHOLE,
        },
        0 | 4 | 41 | 43 | 44 | 47 | 60 | 89 | 115 | 132 => WHOLE,
        _ if IP_PROTOS.iter().any(|&(known, ..)| known == proto) => WHOLE,
        _ => 0,
    }
}

/// `v6`: the enclosing packet is IPv6, where a length of 0 means "up to the end of the packet"
/// (jumbogram).
/// Bytes as plain lowercase hex, the way `-T fields` prints a byte-string field.
pub(crate) fn hex_text(bytes: &[u8]) -> String {
    const PAIRS: [[u8; 2]; 256] = {
        let digits = b"0123456789abcdef";
        let mut pairs = [[0; 2]; 256];
        let mut i = 0;
        #[allow(clippy::indexing_slicing)] // evaluated at compile time
        while i < 256 {
            pairs[i] = [digits[i >> 4], digits[i & 15]];
            i += 1;
        }
        pairs
    };
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.extend_from_slice(PAIRS.get(usize::from(b)).unwrap_or(&[b'0'; 2]));
    }
    String::from_utf8(out).unwrap_or_default()
}
