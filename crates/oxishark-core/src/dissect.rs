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

mod icmp;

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
    /// The fields of [`ON_REQUEST`] are left out: nothing reads them.
    bool,
);

/// What a conversation adds to nearly every TCP segment and neither a statistic nor the summary of a
/// frame reads: their texts are only made for an output or a filter that has one of them.
const ON_REQUEST: [&str; 3] = ["tcp.window_size", "tcp.time_relative", "tcp.time_delta"];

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
        }
    }

    fn keeps(&self, hash: u32, name: &str) -> bool {
        self.fields.find(hash, name).is_some()
            || (!self.protocols.is_empty()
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
    /// (`tcp` keeps `tcp.*`): what a bare protocol name in a display filter needs, since it
    /// is true when the frame has any field of that protocol.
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
        Self(
            Some(Arc::new(selection)),
            Unread::Nothing,
            false,
            false,
            !asked,
        )
    }

    /// Keeps what either plan keeps.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let (Some(a), Some(b)) = (&self.0, &other.0) else {
            return Self::default();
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

    fn keeps(&self, hash: u32, name: &str) -> bool {
        self.0.as_ref().is_none_or(|s| s.keeps(hash, name))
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
    /// same result.
    #[must_use]
    pub fn certificates_later() -> Self {
        Self(None, Unread::Later, false, false, false)
    }

    /// Whether a field of TLS is kept.
    pub(crate) fn wants_tls(&self) -> bool {
        self.unread() != Unread::Tls
    }

    /// Whether the plan keeps a field of [`ON_REQUEST`].
    pub(crate) fn wants_on_request(&self) -> bool {
        !self.4
    }

    /// The plan for the summary of a frame. It keeps every field but those of certificates (see
    /// [`depends_on_certificates`]), which take longer to read than all the rest of a handshake, and
    /// the scaled window and the times of a TCP segment.
    #[must_use]
    pub fn for_summary() -> Self {
        Self(None, Unread::Certificates, false, false, true)
    }

    /// The plan that keeps every field, those of TLS only when one of `readers` keeps any, and those
    /// of certificates only when one of them does; the scaled window and the times of a TCP segment
    /// likewise. For what reads other fields than the plans say, but none of these (statistics do).
    #[must_use]
    pub fn all_but_unread(readers: impl IntoIterator<Item = Self>) -> Self {
        let (unread, asked) =
            readers
                .into_iter()
                .fold((Unread::Tls, false), |(unread, asked), plan| {
                    let asked = asked || plan.wants_on_request();
                    (unread.min(plan.unread()), asked)
                });
        Self(None, unread, false, false, !asked)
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

/// What the packet list (see [`crate::info`]) needs from the conversation that no field holds.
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

#[derive(Debug, Clone)]
struct UdpBinding {
    ports: UdpPorts,
    matched: Option<&'static str>,
}

/// Original name for callers using only DNS overrides.
pub type DnsPorts = UdpPorts;

/// Applications supported by UDP Decode As rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpProtocol {
    /// Treat the payload as uninterpreted bytes.
    Data,
    /// Ordinary unicast DNS.
    Dns,
    /// Multicast DNS.
    Mdns,
    /// Link-local multicast name resolution.
    Llmnr,
    /// `DHCPv4` and BOOTP.
    Dhcp,
    /// Network Time Protocol.
    Ntp,
    /// Simple Service Discovery Protocol.
    Ssdp,
    /// VXLAN inner Ethernet header.
    Vxlan,
}

/// Inclusive UDP Decode As ranges. Clones share the lookup table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpPorts {
    first: Option<(std::ops::RangeInclusive<u16>, UdpProtocol)>,
    disabled_mask: u32,
    no_dns_heuristic: bool,
    extra: Option<std::sync::Arc<Vec<Option<UdpProtocol>>>>,
}

impl UdpPorts {
    /// A single inclusive DNS range needs no allocation.
    #[must_use]
    pub fn new(start: u16, end: u16) -> Self {
        Self::binding(start, end, UdpProtocol::Dns)
    }

    /// Bind a single inclusive range without allocating a table.
    #[must_use]
    pub fn binding(start: u16, end: u16, protocol: UdpProtocol) -> Self {
        Self {
            first: Some((start..=end, protocol)),
            ..Self::default()
        }
    }

    /// Include additional DNS ports. Reversed ranges have no effect.
    pub fn include(&mut self, start: u16, end: u16) {
        self.bind(start, end, UdpProtocol::Dns);
    }

    /// A later rule replaces any earlier binding on overlapping ports.
    pub fn bind(&mut self, start: u16, end: u16, protocol: UdpProtocol) {
        if self.first.is_none() {
            self.first = Some((start..=end, protocol));
            return;
        }
        let ports = self
            .extra
            .get_or_insert_with(|| std::sync::Arc::new(vec![None; 65536]));
        if let Some(range) =
            std::sync::Arc::make_mut(ports).get_mut(usize::from(start)..=usize::from(end))
        {
            range.fill(Some(protocol));
        }
    }

    /// Enable or disable VXLAN on the default ports and on explicit Decode As bindings.
    pub fn set_vxlan(&mut self, enabled: bool) {
        self.set_enabled(UdpProtocol::Vxlan, enabled);
    }

    /// Enable or disable `DHCPv4` and BOOTP on UDP 67, 68 and explicit bindings.
    pub fn set_dhcp(&mut self, enabled: bool) {
        self.set_enabled(UdpProtocol::Dhcp, enabled);
    }

    /// Enable or disable NTP for port dispatch and explicit UDP bindings.
    pub fn set_ntp(&mut self, enabled: bool) {
        self.set_enabled(UdpProtocol::Ntp, enabled);
    }

    /// Enable or disable SSDP on port 1900 and explicit UDP bindings.
    pub fn set_ssdp(&mut self, enabled: bool) {
        self.set_enabled(UdpProtocol::Ssdp, enabled);
    }

    /// Enable or disable mDNS on UDP 5353 and explicit bindings.
    pub fn set_mdns(&mut self, enabled: bool) {
        self.set_enabled(UdpProtocol::Mdns, enabled);
    }

    /// Enable or disable LLMNR on UDP 5355 and explicit bindings.
    pub fn set_llmnr(&mut self, enabled: bool) {
        self.set_enabled(UdpProtocol::Llmnr, enabled);
    }

    /// Disable only payload-based DNS detection on unclaimed UDP ports.
    pub fn disable_dns_heuristic(&mut self) {
        self.no_dns_heuristic = true;
    }

    fn set_enabled(&mut self, protocol: UdpProtocol, enabled: bool) {
        let mask = 1 << protocol as u32;
        if enabled {
            self.disabled_mask &= !mask;
        } else {
            self.disabled_mask |= mask;
        }
    }

    fn disabled(&self, protocol: UdpProtocol) -> bool {
        self.disabled_mask & (1 << protocol as u32) != 0
    }

    fn skip_port(&self, port: u16) -> bool {
        if let Some(protocol) = self.lookup(port) {
            return self.disabled(protocol);
        }
        match port {
            67 | 68 => self.disabled(UdpProtocol::Dhcp),
            123 => self.disabled(UdpProtocol::Ntp),
            5353 => self.disabled(UdpProtocol::Mdns),
            5355 => self.disabled(UdpProtocol::Llmnr),
            1900 => self.disabled(UdpProtocol::Ssdp),
            4789 | 8472 => self.disabled(UdpProtocol::Vxlan),
            _ => false,
        }
    }

    /// Whether SSDP conversation tracking may be needed. Check once at startup.
    #[must_use]
    pub fn has_ssdp(&self) -> bool {
        if self.disabled(UdpProtocol::Ssdp) {
            return false;
        }
        matches!(self.first, Some((_, UdpProtocol::Ssdp)))
            || self
                .extra
                .as_ref()
                .is_some_and(|ports| ports.contains(&Some(UdpProtocol::Ssdp)))
    }

    fn selected(&self, a: u16, b: u16) -> Option<UdpProtocol> {
        [a.min(b), a.max(b)]
            .into_iter()
            .filter_map(|port| self.lookup(port))
            .find(|p| !self.disabled(*p))
    }

    fn lookup(&self, port: u16) -> Option<UdpProtocol> {
        self.extra
            .as_ref()
            .and_then(|ports| ports.get(usize::from(port)))
            .copied()
            .flatten()
            .or_else(|| {
                let (range, protocol) = self.first.as_ref()?;
                range.contains(&port).then_some(*protocol)
            })
    }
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
/// conversation and endpoint tables leave out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TapIp {
    pub(crate) ttl: u8,
    pub(crate) src: Addr,
    pub(crate) dst: Addr,
    pub(crate) error: bool,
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
            .is_some_and(|binding| binding.ports.no_dns_heuristic);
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

    /// Counts a layer that is not in the chain.
    fn unlisted_layer(&mut self) {
        self.5.unlisted = self.5.unlisted.saturating_add(1);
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
        if let Some((src, dst)) = self.3 {
            self.5.ip.push(TapIp {
                ttl,
                src,
                dst,
                error,
            });
        }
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
        0 | 108 => loopback(frame.data, rem, frame.linktype == 108, f),
        1 => ethernet(frame.data, rem, fcs, f),
        127 => radiotap(frame.data, rem, f),
        9 => ppp(frame.data, rem, f),
        113 | 276 => cooked(frame.data, rem, frame.linktype == 276, f),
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
                f.unlisted_layer(); // tshark's chain is `ip:ipv6`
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

/// `rem` = bytes remaining according to the *reported* frame length (may exceed `d.len()`
/// when the capture was truncated, may be less than `d.len()` never).
fn ethernet(d: &[u8], rem: usize, fcs: usize, f: &mut Fields) {
    let _ = f.layer("eth", (d.len(), rem), 14, 14);
    // The FCS is at the reported end, possibly beyond the snapshot.
    // Keep the Ethernet header intact on very short frames.
    let end = if rem >= 14 + fcs { rem - fcs } else { rem };
    if let Some(kind) = ethernet_header(d, f) {
        eth_payload(d.get(..end).unwrap_or(d), end, kind, 14, f);
        if matches!(fcs, 0 | 4) {
            eth_trailer(d, rem, end, payload_end(d, kind, 14), f);
        }
        // The four-byte Ethernet FCS is read after the payload. A partial
        // trailer can therefore follow a payload exception in io,phs.
        if fcs == 4 && d.len() > end && d.len() < rem {
            f.11.push("_ws.short");
        }
    } else if let Some(len) = be16(d, 12).filter(|t| (1..=1500).contains(t)) {
        // 802.3 with LLC. Only the SNAP encapsulation of an EtherType (OUI 0) is followed.
        let snap = d.get(14..20) == Some(&[0xaa, 0xaa, 3, 0, 0, 0][..]);
        if let Some(kind) = be16(d, 20).filter(|_| snap) {
            eth_payload(d.get(..end).unwrap_or(d), end, kind, 22, f);
        }
        let stop = 14 + usize::from(len);
        logical_link(d, end, 14, len, f);
        // Up to 4.2 a length beyond the frame is an expert item that the filter finds.
        if stop > end && f.compat().is_40_or_42() {
            f.9.mark(HeaderPresence::MALFORMED);
        }
        if matches!(fcs, 0 | 4) {
            eth_trailer(d, rem, end, Some((stop, Tag::None, 0)), f);
        }
    }
}

/// Marks a frame of `end` bytes whose LLC header at `at`, or spanning tree message, ends early.
/// tshark reads all bytes that the 802.3 length counts, and these are the marks alone: the
/// protocols are not in the hierarchy yet (#550).
fn logical_link(d: &[u8], end: usize, at: usize, len: u16, f: &mut Fields) {
    let reported = usize::from(len).min(end.saturating_sub(at));
    let data = d.get(at..).unwrap_or(&[]);
    if crate::llc::ends_early(data.get(..reported).unwrap_or(data), reported) {
        f.9.mark(HeaderPresence::MALFORMED);
    }
    if data.len() < reported {
        f.9.mark(HeaderPresence::SHORT);
    }
}

/// From 4.4 on tshark looks for the six bytes of a redundancy control trailer (IEC 62439-3) at
/// the end of every trailer: the sequence number, the LAN (0xa or 0xb) and size, the suffix
/// 0x88fb. `size`: how many bytes the frame has there. `fcs`: the last four may be a frame check
/// sequence. Three bytes that are left are too few even to look for it. Returns whether it is
/// there and whether the trailer ends too early.
fn redundancy_control(trailer: &[u8], size: usize, fcs: bool) -> (bool, bool) {
    let found =
        |bytes: &[u8]| matches!(bytes, [.., lan, _, 0x88, 0xfb] if matches!(lan >> 4, 0xa | 0xb));
    if trailer.len() == size && found(trailer) {
        return (true, size < 6);
    }
    let Some(rest) = trailer.get(..size - if fcs { 4 } else { 0 }) else {
        return (false, false);
    };
    let found = found(rest);
    (found, rest.len() == 3 || (found && rest.len() < 6))
}

/// What tshark says about the bytes behind the payload and its padding: `trailer` are the captured
/// ones and how many the frame has. `fcs`: the last four are a frame check sequence. `cut`: the
/// capture ends before the frame does.
fn behind_payload(
    (trailer, size): (&[u8], usize),
    fcs: bool,
    cut: bool,
    lengthy: bool,
    f: &mut Fields,
) {
    let (found, early) = if f.compat().is_40_or_42() {
        (false, false)
    } else {
        redundancy_control(trailer, size, fcs)
    };
    if found && !lengthy {
        f.11.push("prp");
    }
    // A trailer of these sizes may be one of a monitoring switch, which tshark tells by its first
    // eight bytes.
    let monitoring = matches!(size, 8 | 9 | 12 | 13) && trailer.len() < 8;
    if early || cut && (fcs || monitoring) {
        trailer_ends(!early, lengthy, f);
    }
}

/// tshark reads past the end behind the payload of an Ethernet frame. In the hierarchy that
/// stands below the payload, whatever happened there. `lengthy`: behind an 802.3 length the
/// layers of the payload are missing (#550), and the marks have to do.
fn trailer_ends(short: bool, lengthy: bool, f: &mut Fields) {
    if !lengthy {
        f.11.push(if short { "_ws.short" } else { "_ws.malformed" });
    } else if short {
        f.9.mark(HeaderPresence::SHORT);
    } else {
        f.9.mark(HeaderPresence::MALFORMED);
    }
}

/// The last VLAN tag in front of a payload decides where tshark puts the bytes after it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    None,
    /// 802.1Q (and 0x9100): the bytes after the payload are `vlan.trailer`.
    Vlan,
    /// 802.1ad: the bytes after the payload are not shown.
    Ad,
}

/// Where the payload of an Ethernet frame ends, from the length the IPv4, IPv6 or ARP header
/// (or an 802.3 length behind a VLAN tag) states, and the last tag in front of it. `None` when
/// the length is missing, inconsistent or beyond the frame: tshark then shows no trailer.
fn payload_end(d: &[u8], mut t: u16, mut off: usize) -> Option<(usize, Tag, usize)> {
    let mut tag = Tag::None;
    let mut tags = 0;
    while matches!(t, 0x8100 | 0x88a8 | 0x9100) {
        tags += 1;
        tag = if t == 0x88a8 { Tag::Ad } else { Tag::Vlan };
        t = be16(d, off + 2)?;
        off += 4;
    }
    let end = match t {
        1..=1500 if tag != Tag::None => off + usize::from(t),
        0x0800 => {
            let first = byte(d, off)?;
            let header = usize::from(first & 15) * 4;
            let total = usize::from(be16(d, off + 2)?);
            if first >> 4 != 4 || header < 20 || total < header {
                return None;
            }
            off + total
        }
        0x86dd => off + 40 + usize::from(be16(d, off + 4)?),
        // XNS IDP: the length at byte 2 counts the whole datagram.
        0x0600 => off + usize::from(be16(d, off + 2)?),
        0x0806 => off + 8 + 2 * (usize::from(byte(d, off + 4)?) + usize::from(byte(d, off + 5)?)),
        _ => return None,
    };
    Some((end, tag, tags))
}

/// Bytes between the end of the payload and the end of the frame: zero padding up to the
/// 60 byte minimum, a trailer and a frame check sequence that is never verified (observed with
/// tshark 4.2.2, see docs/tshark-behaviour.md). `rem` is the reported frame length, `limit` the
/// length without a declared FCS and `end` where the payload stops.
fn eth_trailer(
    d: &[u8],
    rem: usize,
    limit: usize,
    end: Option<(usize, Tag, usize)>,
    f: &mut Fields,
) {
    // A declared FCS (pcapng packet flags) is the last four bytes, shown once all are captured.
    let declared = rem - limit == 4;
    let fcs = |f: &mut Fields| {
        if let Some(sum) = be32(d, rem - 4).filter(|_| d.len() >= rem) {
            f.set_text("eth.fcs", || hex_number(sum, 8));
            f.set("eth.fcs.status", 2);
        }
    };
    let Some((end, tag, tags)) = end else {
        if declared {
            fcs(f);
        }
        return;
    };
    let legacy = f.compat().is_40_or_42();
    // A payload that claims more than the frame holds ends where the frame does; from 4.4 on
    // that still leaves a declared FCS and what is in front of it to be shown.
    let end = if end > limit && declared && !legacy {
        limit
    } else if end > limit {
        if declared {
            fcs(f);
        }
        return;
    } else {
        end
    };
    let total = rem.saturating_sub(end);
    if total == 0 {
        return;
    }
    let seen = d.get(end..rem.min(d.len())).unwrap_or(&[]);
    let lengthy = be16(d, 12 + 4 * tags).is_some_and(|t| t <= 1500);
    // It does not follow a length behind an 802.1ad tag; a declared FCS is not measured.
    let silent = declared || (lengthy && tag == Tag::Ad);
    // tshark looks behind the payload once the capture reaches a byte there, and behind an 802.3
    // length always.
    let looks = !silent && d.len() < rem && (lengthy || !seen.is_empty());
    // The minimum frame: 60 bytes, and from 4.4 on four more for every VLAN tag.
    let minimum = 60 + if legacy { 0 } else { 4 * tags };
    let need = minimum.saturating_sub(end);
    // Zero padding behind a tag with a declared FCS follows a rule not worked out yet.
    if declared
        && legacy
        && tag != Tag::None
        && need > 0
        && rem >= minimum
        && !seen.iter().take(need).any(|&b| b != 0)
    {
        fcs(f);
        return;
    }
    // A frame of 60 bytes or more that stops short of that minimum carries zero padding up
    // to it; the capture must reach the end of the padding to tell, and any other byte means
    // the tail is a trailer. With a declared FCS there must be four bytes after the payload.
    let mut padding = 0;
    if need > 0 && rem >= minimum && (!declared || total >= 4) {
        let first = seen.get(..need).unwrap_or(seen);
        let zeros = first.iter().take_while(|&&b| b == 0).count();
        if zeros < first.len() {
            // From 4.4 on the leading zeros are padding even when another byte follows.
            if !legacy {
                padding = zeros;
            }
        } else if first.len() < need {
            // The zeros may go on: the padding is read up to its end.
            if looks {
                trailer_ends(true, lengthy, f);
            }
            return;
        } else {
            padding = need;
        }
    }
    let left = total - padding;
    if padding > 0 {
        f.set_text("eth.padding", || {
            hex_text(seen.get(..padding).unwrap_or(seen))
        });
    }
    // The last four bytes are an FCS when declared, or on a plain frame of 64 bytes or more;
    // a VLAN tag moves everything after the payload to its trailer.
    let carve = declared || (tag == Tag::None && rem >= 64 && left >= 4);
    if !silent {
        let trailer = (seen.get(padding..).unwrap_or(&[]), left);
        behind_payload(trailer, carve, looks, lengthy, f);
    }
    // Padding leaving less than four bytes for the declared FCS shows nothing after it, except
    // for three bytes (a 63 byte frame) cut by the capture: those are shown as captured.
    let short = declared && padding > 0 && left < 4;
    if short && (d.len() >= rem || left != 3) {
        return;
    }
    if carve && !short {
        fcs(f);
    }
    let shown = if carve && !short {
        left.saturating_sub(4)
    } else {
        left
    };
    let rest = seen.get(padding..).unwrap_or(&[]);
    let rest = rest.get(..shown).unwrap_or(rest);
    if rest.is_empty() {
        return;
    }
    match tag {
        Tag::None => f.set_text("eth.trailer", || hex_text(rest)),
        Tag::Vlan => f.set_text("vlan.trailer", || hex_text(rest)),
        Tag::Ad => {}
    }
}

// Ethernet bridges expose their inner MAC pair to the same tap. Keep
// this header-only path separate to avoid recursive tunnel dispatch.
fn ethernet_header(d: &[u8], f: &mut Fields) -> Option<u16> {
    // tshark emits no eth.* field at all for a header shorter than 14 bytes.
    let dst = slice(d, 0, 6)?;
    let src = slice(d, 6, 6)?;
    let t = be16(d, 12)?;
    if !f.5.disabled {
        if let Some(pair) = Addr::new(src).zip(Addr::new(dst)) {
            f.5.eth.push(pair);
        }
    }
    f.set_text("eth.dst", || mac(dst));
    f.set_text("eth.src", || mac(src));
    // The first three bytes of an address, with the group (0x010000) and local (0x020000)
    // bits in place: `eth.ig` and `eth.lg` are derived from them.
    let oui = |a: &[u8]| be32(a, 0).unwrap_or(0) >> 8;
    f.set("eth.dst.oui", oui(dst));
    f.set("eth.src.oui", oui(src));
    f.set("eth.addr.oui", oui(dst));
    f.set("eth.addr.oui", oui(src));
    match t {
        // tshark shows a zero type/length as an Ethernet II type, whatever the frame size.
        0 => {
            f.set_text("eth.type", || "0x0000".to_owned());
            None
        }
        // 802.3 length field: LLC follows, which is not handled.
        1..=1500 => {
            f.set("eth.len", t);
            None
        }
        // Neither a valid length nor a type.
        1501..=1535 => {
            f.set_text("eth.invalid_lentype", || hex_number(t, 4));
            None
        }
        _ => {
            f.set_text("eth.type", || hex_number(t, 4)); // outer type, as tshark reports it
            Some(t)
        }
    }
}

/// Radiotap integers are little endian. Skip all presence words before the
/// optional aligned TSFT and flags. Other metadata ends at the stated length.
fn radiotap(data: &[u8], rem: usize, f: &mut Fields) {
    f.layer("radiotap", (data.len(), rem), 4, 4);
    let (Some(version), Some(length)) = (byte(data, 0), be16(data, 2)) else {
        return;
    };
    let length = usize::from(length.swap_bytes());
    f.set("radiotap.version", version);
    f.set("radiotap.length", length);
    f.check((data.len(), rem), length);
    let Some(header) = data.get(..length) else {
        return;
    };
    let Some(first) = be32(header, 4).map(u32::swap_bytes) else {
        // The declared header fits the capture but cannot hold the first presence word.
        // Report the malformed length without changing the protocol hierarchy (#726).
        f.9.mark(HeaderPresence::MALFORMED);
        return;
    };
    let mut offset = 8;
    let mut word = first;
    while word & 0x8000_0000 != 0 {
        let Some(next) = be32(header, offset) else {
            return;
        };
        word = next.swap_bytes();
        offset += 4;
    }
    if first & 1 != 0 {
        offset = offset.next_multiple_of(8) + 8;
    }
    let flags = if first & 2 != 0 {
        let Some(bits) = byte(header, offset) else {
            return;
        };
        f.set_text("radiotap.flags", || hex_number(bits, 2));
        bits
    } else {
        0
    };
    let len = rem
        .saturating_sub(length)
        .saturating_sub(if flags & 16 != 0 { 4 } else { 0 });
    if let Some(payload) = data.get(length..) {
        f.proto("wlan_radio");
        wlan(
            payload.get(..len).unwrap_or(payload),
            len,
            flags & 32 != 0,
            f,
        );
    }
}

// A beacon has twelve fixed bytes after the MAC header. The first
// tagged parameter is required, then each tag carries its own length.
fn beacon(data: &[u8], rem: usize, f: &mut Fields) {
    if !f.compat().is_46() {
        f.proto("wlan.mgt");
    }
    let mut pos = 36;
    loop {
        if !f.check((data.len(), rem), pos + 2) {
            return;
        }
        pos += 2 + usize::from(byte(data, pos + 1).unwrap_or(0));
        if !f.check((data.len(), rem), pos) || pos >= rem {
            return;
        }
    }
}

// The radio layer reads QoS control before entering the WLAN dissector.
// Independently keep any address fields available in partial headers.
fn wlan_header(data: &[u8], rem: usize, f: &mut Fields) {
    let fc = byte(data, 0).unwrap_or(0);
    let kind = (fc >> 2) & 3;
    let subtype = fc >> 4;
    let four = kind == 2 && byte(data, 1).is_some_and(|b| b & 3 == 3);
    let header = if four { 30 } else { 24 };
    let enter = if kind == 2 && subtype & 8 != 0 {
        header + 2
    } else {
        2
    };
    let need = match (kind, subtype) {
        (1, 12 | 13) => 10,
        (1, _) => 16,
        _ => header,
    };
    if f.layer("wlan", (data.len(), rem), enter, need) && kind == 0 && subtype == 8 {
        beacon(data, rem, f);
    }
}

fn wlan(data: &[u8], rem: usize, padded: bool, f: &mut Fields) {
    wlan_header(data, rem, f);
    let (Some(fc), Some(flags)) = (byte(data, 0), byte(data, 1)) else {
        return;
    };
    let kind = (fc >> 2) & 3;
    let subtype = fc >> 4;
    f.set("wlan.fc.type", kind);
    f.set("wlan.fc.subtype", subtype);
    let Some(receiver) = slice(data, 4, 6) else {
        return;
    };
    f.set_text("wlan.ra", || mac(receiver));
    let Some(sender) = slice(data, 10, 6) else {
        return;
    };
    if kind == 1 {
        if matches!(subtype,2..=5|8..=11|15) {
            f.set_text("wlan.ta", || mac(sender));
        }
        match subtype {
            10 => f.set_text("wlan.bssid", || mac(receiver)),
            14 => f.set_text("wlan.bssid", || mac(sender)),
            _ => {}
        }
        return;
    }
    if kind == 3 {
        return;
    }
    let direction = if kind == 2 { flags & 3 } else { 0 };
    let mut offset = if direction == 3 { 30usize } else { 24 };
    if data.len() < offset {
        return;
    }
    let Some(third) = slice(data, 16, 6) else {
        return;
    };
    let (dst, src, bss) = match direction {
        0 => (receiver, sender, Some(third)),
        1 => (third, sender, Some(receiver)),
        2 => (receiver, third, Some(sender)),
        _ => {
            let Some(fourth) = slice(data, 24, 6) else {
                return;
            };
            (third, fourth, None)
        }
    };
    f.set_text("wlan.ta", || mac(sender));
    f.set_text("wlan.da", || mac(dst));
    f.set_text("wlan.sa", || mac(src));
    if let Some(bssid) = bss {
        f.set_text("wlan.bssid", || mac(bssid));
    }
    // Do not treat protected, null data, later fragments or aggregates as SNAP.
    if kind != 2 || subtype & 4 != 0 || byte(data, 22).is_some_and(|v| v & 15 != 0) {
        return;
    }
    if subtype & 8 != 0 {
        if byte(data, offset).is_some_and(|v| v & 0x80 != 0) {
            return;
        }
        offset += if flags & 0x80 != 0 { 6 } else { 2 };
    }
    if padded {
        offset = offset.next_multiple_of(4);
    }
    if flags & 0x40 != 0 {
        // A complete four-byte WEP trailer alone is not payload.
        let start = offset + 4;
        let trailer_only =
            byte(data, offset + 3).is_some_and(|v| v & 0x20 == 0) && rem == start + 4;
        if f.check((data.len(), rem), start) && data.len() > start && !trailer_only {
            f.proto("data");
        }
        return;
    }
    let payload = data.get(offset..).unwrap_or_default();
    let enter = usize::from(!f.compat().is_46());
    let need = if payload.first() == Some(&0xaa) { 8 } else { 3 };
    f.layer(
        "llc",
        (payload.len(), rem.saturating_sub(offset)),
        enter,
        need,
    );
    if slice(data, offset, 6) == Some(&[0xaa, 0xaa, 3, 0, 0, 0]) {
        if let Some(protocol) = be16(data, offset + 6) {
            eth_payload(data, rem, protocol, offset + 8, f);
        }
    }
}

fn loopback(data: &[u8], rem: usize, network_order: bool, f: &mut Fields) {
    let _ = f.layer("null", (data.len(), rem), 4, 4);
    let Some(mut family) = be32(data, 0) else {
        return;
    };
    if !network_order {
        // LINKTYPE_NULL uses host byte order. tshark also recognizes an
        // Ethernet type above 1500 and small swapped family values.
        if family.trailing_zeros() >= 16 {
            family = family.swap_bytes();
        }
        if family > 1500 {
            let kind = u16::try_from(family & 0xffff).unwrap_or_default();
            f.set_text("null.type", || hex_number(kind, 4));
            eth_payload(data, rem, kind, 4, f);
            return;
        }
        if family.trailing_zeros() >= 8 {
            family >>= 8;
        }
    }
    f.set("null.family", family);
    let Some(payload) = data.get(4..) else { return };
    match family {
        2 => ipv4(payload, rem.saturating_sub(4), false, f),
        24 | 28 | 30 => ipv6(payload, rem.saturating_sub(4), false, f),
        _ => f.unclaimed(payload.len(), rem.saturating_sub(4)),
    }
}

// RFC 1661 sections 6.5 and 6.6: the address/control pair can be absent,
// and an odd first protocol octet is the complete compressed protocol.
fn ppp(data: &[u8], rem: usize, f: &mut Fields) {
    let _ = f.layer("ppp", (data.len(), rem), 1, 1);
    let mut offset = 0;
    if data.first() == Some(&0xff) {
        f.set("ppp.address", "0xff");
        let Some(control) = byte(data, 1) else {
            f.exception(rem > data.len());
            return;
        };
        f.set_text("ppp.control", || hex_number(control, 2));
        offset = 2;
    }
    let Some(first) = byte(data, offset) else {
        f.exception(rem > data.len());
        return;
    };
    let kind = if first & 1 == 1 {
        offset += 1;
        u16::from(first)
    } else {
        let Some(kind) = be16(data, offset) else {
            f.exception(rem > data.len());
            return;
        };
        offset += 2;
        kind
    };
    f.set_text("ppp.protocol", || hex_number(kind, 4));
    let Some(payload) = data.get(offset..) else {
        return;
    };
    match kind {
        0x21 => ipv4(payload, rem.saturating_sub(offset), false, f),
        0x57 => ipv6(payload, rem.saturating_sub(offset), false, f),
        _ => f.unclaimed(payload.len(), rem.saturating_sub(offset)),
    }
}

/// Linux cooked capture. tshark reads packet type and hardware type before
/// emitting either. SLL2 also reads the protocol and interface index up front.
fn cooked(data: &[u8], rem: usize, v2: bool, f: &mut Fields) {
    let header = if v2 { 20 } else { 16 };
    let v2_enter = if f.compat() == Compat::V46 { 11 } else { 12 };
    let enter = if v2 { v2_enter } else { 4 };
    let _ = f.layer("sll", (data.len(), rem), enter, header);
    let (addr, len, protocol) = if v2 {
        let (Some(kind), Some(index), Some(hardware), Some(packet)) =
            (be16(data, 0), be32(data, 4), be16(data, 8), byte(data, 10))
        else {
            return;
        };
        if data.len() < enter {
            return;
        }
        cooked_protocol(kind, f);
        f.set("sll.ifindex", index);
        f.set("sll.hatype", hardware);
        f.set("sll.pkttype", packet);
        (12, byte(data, 11).map(u16::from), Some(kind))
    } else {
        let (Some(packet), Some(hardware)) = (be16(data, 0), be16(data, 2)) else {
            return;
        };
        f.set("sll.pkttype", packet);
        f.set("sll.hatype", hardware);
        (6, be16(data, 4), be16(data, 14))
    };
    let Some(len) = len else { return };
    f.set("sll.halen", len);
    match len {
        4 => {
            if let Some(ip) = slice(data, addr, 4) {
                f.set_text("sll.src.ipv4", || ipv4_addr(ip));
            }
        }
        6 => {
            if let Some(eth) = slice(data, addr, 6) {
                f.set_text("sll.src.eth", || mac(eth));
            }
        }
        _ => {}
    }
    let Some(kind) = protocol else { return };
    if !v2 {
        cooked_protocol(kind, f);
    }
    if kind == 0x0004 {
        // ETH_P_802_2 promises at least DSAP, SSAP and a control octet (#726).
        // Check the wire and snapshot lengths separately, even for an empty payload.
        f.check((data.len(), rem), header + 3);
    } else if kind > 0x0600 {
        eth_payload(data, rem, kind, header, f);
    }
}

fn cooked_protocol(kind: u16, f: &mut Fields) {
    f.set(
        if kind > 0x0600 {
            "sll.etype"
        } else {
            "sll.ltype"
        },
        format_args!("0x{kind:04x}"),
    );
}

fn eth_payload(d: &[u8], rem: usize, mut t: u16, mut off: usize, f: &mut Fields) {
    let (mut alone, mut vlans) = (false, 0);
    while matches!(t, 0x8100 | 0x88a8 | 0x9100) {
        let (name, tci) = if t == 0x88a8 {
            ("ieee8021ad", "ieee8021ad.tci")
        } else {
            ("vlan", "vlan.tci")
        };
        let left = (d.len().saturating_sub(off), rem.saturating_sub(off));
        if name == "vlan" {
            // tshark reads 20 VLAN tags, names the next one and stops (4.2.2, 4.4.7, 4.6.4).
            if vlans == 20 {
                let _ = f.layer(name, left, 2, 2);
                return;
            }
            vlans += 1;
        }
        // An 802.1ad tag matches a bare filter once two bytes of it are captured.
        if name == "ieee8021ad" && d.len() >= off + 2 {
            f.9.mark(HeaderPresence::AD);
        }
        let pair_second = alone && t == 0x88a8;
        if pair_second {
            // Two 802.1ad tags in a row are one layer, a third one starts the next.
            alone = false;
            if !f.thrown() {
                f.check(left, 4);
            }
        } else {
            alone = t == 0x88a8;
            let _ = f.layer(name, left, 2, 4);
        }
        // The tag control information: priority, drop eligible and VLAN ID. A VLAN tag shows
        // them once these two bytes are captured; an 802.1ad tag only with its whole header.
        let inner = be16(d, off + 2);
        if let Some(control) = be16(d, off).filter(|_| name == "vlan" || inner.is_some()) {
            f.set(tci, control);
            if name == "vlan" && vlans == 1 {
                f.5.vlan_id = control & 0xfff;
            }
            if name == "ieee8021ad" {
                // The ID is `svid` and `cvid` in a pair of tags and `id` in a lone one.
                f.set(
                    match (pair_second, inner) {
                        (true, _) => "ieee8021ad.ctci",
                        (false, Some(0x88a8)) => "ieee8021ad.stci",
                        _ => "ieee8021ad.itci",
                    },
                    control,
                );
            }
        }
        let Some(inner) = inner else {
            return;
        };
        if name == "vlan" {
            match inner {
                0..=1500 => {
                    f.set("vlan.len", inner);
                    // Compare with the wire payload after this tag, not the snapshot (#726).
                    if usize::from(inner) > left.1.saturating_sub(4) {
                        f.9.mark(HeaderPresence::MALFORMED);
                    }
                    if inner > 0 {
                        logical_link(d, off + left.1, off + 4, inner, f);
                    }
                }
                _ => f.set_text("vlan.etype", || hex_number(inner, 4)),
            }
        }
        f.unlisted_layer();
        t = inner;
        off += 4;
    }
    let Some(rest) = d.get(off..) else { return };
    let rem = rem.saturating_sub(off);
    match t {
        0x0800 => ipv4(rest, rem, false, f),
        0x86dd => ipv6(rest, rem, false, f),
        0x0806 => arp(rest, rem, f),
        0x88cc | 0x8942 => lldp(rest, f),
        0x8847 | 0x8848 => mpls(rest, f),
        // Nothing captured of an unknown payload is no exception here.
        _ if rest.is_empty() && (t > 1500 || alone) => {}
        _ => {
            // XNS IDP counts its 30-byte header in the datagram length (#726).
            // Only diagnose a length we actually captured. Keep the opaque payload.
            if t == 0x0600 && be16(rest, 2).is_some_and(|len| len < 30) {
                f.9.mark(HeaderPresence::MALFORMED);
            }
            f.unclaimed(rest.len(), rem);
        }
    }
}

// IEEE 802.1AB: chassis ID, port ID, then TTL. A TLV starts with
// seven type bits and a nine-bit length excluding the two header bytes.
fn lldp(mut data: &[u8], f: &mut Fields) {
    f.proto("lldp");
    // Through 4.2 the entire ID TLV must be captured before its subtype.
    let legacy = f.compat().is_40_or_42();
    let id = |bytes: &[u8], kind| {
        let header = be16(bytes, 0)?;
        let len = usize::from(header & 0x1ff);
        if header >> 9 != kind || len < 2 || (legacy && bytes.len() < 2 + len) {
            return None;
        }
        Some((byte(bytes, 2)?, len))
    };
    for (kind, field) in [(1u16, "lldp.chassis.subtype"), (2, "lldp.port.subtype")] {
        let Some((subtype, len)) = id(data, kind) else {
            if kind == 1 {
                f.9.mark(HeaderPresence::LLDP);
            }
            return;
        };
        f.set(field, subtype);
        let Some(rest) = data.get(2 + len..) else {
            return;
        };
        data = rest;
    }
    if be16(data, 0) == Some(0x0602) {
        if let Some(seconds) = be16(data, 2) {
            f.set("lldp.time_to_live", seconds);
        }
    }
}

// RFC 3032 section 2.1. Bound the number of repeated fields even
// on a long malformed stack with no bottom bit.
fn mpls(data: &[u8], f: &mut Fields) {
    f.proto("mpls");
    for entry in data.chunks_exact(4).take(64) {
        let Some(word) = be32(entry, 0) else { break };
        let bottom = (word >> 8) & 1;
        f.set("mpls.label", word >> 12);
        f.set("mpls.exp", (word >> 9) & 7);
        f.set("mpls.bottom", bottom);
        f.set("mpls.ttl", word & 255);
        if bottom != 0 {
            break;
        }
    }
}

fn arp_operation(d: &[u8], hw: usize, proto: usize, compat: Compat) -> Option<ArpOperation> {
    let opcode = be16(d, 6)?;
    let sender = 8 + hw;
    let target = sender + proto;
    let same = proto != 0 && slice(d, sender, proto)? == slice(d, target + hw, proto)?;
    let zero_target = slice(d, target, 6) == Some(&[0; 6]);
    Some(match opcode {
        1 if same && zero_target => ArpOperation::Announcement,
        1 if same => ArpOperation::GratuitousRequest,
        2 if same => ArpOperation::GratuitousReply,
        1 if (compat.is_46() || zero_target) && slice(d, sender, 4)? == [0; 4] => {
            ArpOperation::Probe
        }
        _ => ArpOperation::Opcode(opcode),
    })
}

fn arp(d: &[u8], rem: usize, f: &mut Fields) {
    let need = match (byte(d, 4), byte(d, 5)) {
        (Some(h), Some(p)) => 8 + 2 * (usize::from(h) + usize::from(p)),
        _ => 8,
    };
    // A cut packet still shows what is there; the exception is already in the chain.
    let _ = f.layer("arp", (d.len(), rem), 2, need);
    // The hardware type suffices for -Y arp. Our first column is the opcode.
    if (2..8).contains(&d.len()) {
        f.9.mark(HeaderPresence::ARP);
    }
    // Each fixed field appears as soon as its bytes are captured.
    if let Some(v) = be16(d, 0) {
        f.set("arp.hw.type", v);
    }
    if let Some(v) = be16(d, 2) {
        f.set_text("arp.proto.type", || hex_number(v, 4));
    }
    if let Some(v) = byte(d, 4) {
        f.set("arp.hw.size", v);
    }
    if let Some(v) = byte(d, 5) {
        f.set("arp.proto.size", v);
    }
    if let Some(v) = be16(d, 6) {
        f.set("arp.opcode", v);
    }
    // tshark emits addresses only once the *whole* ARP packet is present.
    let (hln, pln) = (byte(d, 4), byte(d, 5));
    if let (Some(hln), Some(pln)) = (hln, pln) {
        let (hln, pln) = (usize::from(hln), usize::from(pln));
        let whole = d.len() >= 8 + 2 * (hln + pln);
        // Observed with tshark 4.2.2 (see docs/tshark-behaviour.md): a packet that ends inside
        // the addresses shows the first one only from a length that depends on the opcode.
        let need = match be16(d, 6) {
            Some(1 | 2 | 4 | 6) => 8 + 2 * (hln + pln),
            Some(3 | 5 | 8) => 8 + 2 * hln + pln,
            Some(9 | 11..=23) => 8 + hln + pln,
            _ => 8 + hln,
        };
        if d.len() < need {
            return;
        }
        if whole {
            f.14 = arp_operation(d, hln, pln, f.compat());
        }
        // 4.0 prints a set flag as 1.
        let on = if f.compat() == Compat::V40 {
            "1"
        } else {
            "True"
        };
        match f.14 {
            Some(ArpOperation::Probe) => f.set("arp.isprobe", on),
            Some(ArpOperation::Announcement) => {
                f.set("arp.isannouncement", on);
                f.set("arp.isgratuitous", on);
            }
            Some(ArpOperation::GratuitousRequest | ArpOperation::GratuitousReply) => {
                f.set("arp.isgratuitous", on);
            }
            _ => {}
        }
        // Ethernet and IEEE 802 hardware addresses are shown as MACs, others as bytes.
        let mac_hw = matches!(be16(d, 0), Some(1 | 6)) && hln == 6;
        let ipv4 = be16(d, 2) == Some(0x0800) && pln == 4;
        let (src_hw, src_p) = (8, 8 + hln);
        let (dst_hw, dst_p) = (8 + hln + pln, 8 + 2 * hln + pln);
        for (hw, name_mac, name_raw) in [
            (src_hw, "arp.src.hw_mac", "arp.src.hw"),
            (dst_hw, "arp.dst.hw_mac", "arp.dst.hw"),
        ] {
            if let Some(a) = slice(d, hw, hln).filter(|a| !a.is_empty()) {
                if mac_hw {
                    f.set_text(name_mac, || mac(a));
                } else {
                    f.set_text(name_raw, || hex_text(a));
                }
            }
        }
        for (p, name_ip, name_raw) in [
            (src_p, "arp.src.proto_ipv4", "arp.src.proto"),
            (dst_p, "arp.dst.proto_ipv4", "arp.dst.proto"),
        ] {
            if let Some(a) = slice(d, p, pln).filter(|a| !a.is_empty()) {
                if ipv4 {
                    f.set_text(name_ip, || ipv4_addr(a));
                } else {
                    f.set_text(name_raw, || hex_text(a));
                }
            }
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
            ethernet_header(payload, f);
            None
        }
        _ => None,
    }
}

// RFC 4340 section 5.1. The first nine bytes precede both sequence formats.
fn dccp_header(data: &[u8], quoted: bool, f: &mut Fields) {
    if !quoted {
        f.proto("dccp");
    }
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
fn ospf_header(data: &[u8], quoted: bool, f: &mut Fields) {
    if !quoted {
        f.proto("ospf");
    }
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
    if !quoted {
        f.proto("sctp");
    }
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
fn vrrp_header(data: &[u8], quoted: bool, f: &mut Fields) {
    if !quoted {
        f.proto("vrrp");
    }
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

// Membership messages (RFC 1112 and RFC 2236). A query needs its
// response time byte to distinguish v1 from v2 unless its reported
// length already identifies the longer v3 query header.
fn igmp_membership(data: &[u8], reported: usize, f: &mut Fields) {
    let Some(kind) = byte(data, 0) else { return };
    let version = match kind {
        0x11 if reported >= 12 => 3,
        0x11 => match byte(data, 1) {
            None => return,
            Some(0) => 1,
            Some(_) => 2,
        },
        0x12 => 1,
        0x16 | 0x17 => 2,
        0x22 => 3,
        _ => return,
    };
    f.set_text("igmp.type", || hex_number(kind, 2));
    f.set("igmp.version", version);
    // A v3 report carries group records instead of a fixed group address.
    // A v3 query exposes the group only after its 12-byte fixed part.
    if kind != 0x22 && (version != 3 || data.len() >= 12) {
        if let Some(group) = data.get(4..8) {
            f.set_text("igmp.maddr", || ipv4_addr(group));
        }
    }
    if kind == 0x22 {
        igmp_group_records(data, f);
    }
}

// RFC 3376 section 4.2: a v3 report holds a record count at offset 6 and then
// one record per group (type, auxiliary data length in words, source count,
// group address, sources, auxiliary data). Each group address repeats
// `igmp.maddr`, and a record only counts once its address is captured.
fn igmp_group_records(data: &[u8], f: &mut Fields) {
    let Some(count) = be16(data, 6) else { return };
    let mut pos = 8;
    for _ in 0..count {
        let Some(group) = slice(data, pos + 4, 4) else {
            return;
        };
        f.set_text("igmp.maddr", || ipv4_addr(group));
        let (Some(aux), Some(sources)) = (byte(data, pos + 1), be16(data, pos + 2)) else {
            return;
        };
        pos += 8 + 4 * usize::from(sources) + 4 * usize::from(aux);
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
    while proto == 51 && !quoted {
        f.proto("ah");
        if inside && !f.check((payload.len(), reported.unwrap_or(payload.len())), 2) {
            return None;
        }
        inside = true;
        let (next, size) = authentication_header(payload, reported, true, f)?;
        proto = next;
        payload = payload.get(size..).unwrap_or_default();
        reported = reported.map(|r| r.saturating_sub(size));
    }
    Some((proto, payload, reported))
}

// RFC 4302 section 2. The first two fields appear together. The header is
// `(length + 2) * 4` bytes: the fixed twelve and the integrity check value, and the
// protocol it names follows. Returns that protocol and the size of the header when the
// payload is to be dissected next (not in a quote); a header cut short throws.
fn authentication_header(
    data: &[u8],
    reported: Option<usize>,
    chain: bool,
    f: &mut Fields,
) -> Option<(u8, usize)> {
    let sizes = (data.len(), reported.unwrap_or(data.len()));
    if chain && sizes.1 > 0 && !(f.check(sizes, 1) && f.check(sizes, 2)) {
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
    if !chain {
        return None;
    }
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
    if quoted || f.5.disabled || byte(d, 9) != Some(17) {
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
    if !quoted {
        f.layer("ip", (d.len(), rem), 1, 1);
    }
    let b0 = byte(d, 0)?;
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
    let mut f = Fields::scratch(like.1);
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
                false,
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
        nh = byte(rest, 0)?;
        rest = rest.get(size..)?;
        f.unlisted_layer();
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
    let outer = proto;
    let (proto, payload, reported) = ah_chain(proto, payload, reported, quoted, false, f)?;
    if outer == 51 && proto == 17 && !more_fragments && !quoted {
        check_udp_length(payload, reported, false, f);
    }
    match proto {
        0 | 43 | 44 | 60 if !quoted && reported.is_some_and(|n| n > 0) => {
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
            if proto == 58 && !quoted && payload.is_empty() && reported.is_some_and(|n| n > 0) {
                f.9.mark(HeaderPresence::ICMPV6);
            }
            let context = (quoted, more_fragments, whole_fragment);
            icmp(payload, reported, context, f, proto == 58);
        }
        2 if reported.is_some_and(|n| n > 0) => {
            if !quoted {
                f.proto("igmp");
            }
            igmp_membership(payload, reported.unwrap_or(0), f);
        }
        4 | 41 => return Some((payload, reported.filter(|&n| n > 0)?, proto == 41)),
        47 => {
            if !quoted && reported != Some(0) {
                f.proto("gre");
            }
            return gre(payload, reported?, f);
        }
        51 => {
            if !quoted {
                f.proto("ah");
            }
            authentication_header(payload, reported, false, f);
        }
        50 if header && reported.is_some_and(|n| n > 0) => {
            if !quoted {
                f.proto("esp");
            }
            esp_header(payload, f);
        }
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
        33 => dccp_header(payload, quoted, f),
        89 => ospf_header(payload, quoted, f),
        112 => vrrp_header(payload, quoted, f),
        132 => sctp_header(payload, quoted, f),
        // Behind an authentication header a cut payload of such a protocol is not a short frame.
        _ if !quoted => {
            let rep = if outer == 51 {
                payload.len()
            } else {
                reported.unwrap_or(0)
            };
            ip_other(proto, payload.len(), rep, f);
        }
        _ => {}
    }
    None
}

// In IPv4 these headers have their own hierarchy nodes.
fn ipv4_extension(proto: u8, d: &[u8], reported: usize, f: &mut Fields) {
    let (name, enter) = match proto {
        0 => ("ipv6.hopopts", 2),
        43 => ("ipv6.routing", 0),
        44 => ("ipv6.fraghdr", 8),
        _ => ("ipv6.dstopts", 2),
    };
    let size = if proto == 44 {
        8
    } else {
        (usize::from(byte(d, 1).unwrap_or(0)) + 1) * 8
    };
    let entered = !f.thrown() && d.len() >= enter;
    let complete = f.layer(name, (d.len(), reported), enter, size);
    if entered {
        if proto == 44 {
            ipv6_fraghdr_fields(d, f);
        } else {
            ipv6_ext_head(proto, d, f);
            ipv6_ext_fields(proto, d, size, f);
        }
    }
    if complete {
        if matches!(proto, 0 | 60) {
            check_ipv6_options(d, reported, size, f);
        }
        if !f.thrown() {
            let rest = d.get(size..).unwrap_or_default();
            match byte(d, 0) {
                Some(17) => udp(rest, Some(reported - size), (false, false), f),
                _ if !rest.is_empty() => f.proto("data"),
                _ => {}
            }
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
        if !f.check((d.len(), reported), pos + 2) {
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

/// The IP protocols tshark has a dissector for (besides the ones handled above); any other
/// payload goes to `data`.
const IP_PROTOS: &[(u8, &str)] = &[
    (2, "igmp"),
    (9, "igrp"),
    (36, "xtp"),
    (46, "rsvp"),
    (48, "dsr"),
    (50, "esp"),
    (53, "swipe"),
    (54, "nhrp"),
    (62, "mipv6"),
    (80, "clnp"),
    (83, "vines_frp"),
    (88, "eigrp"),
    (93, "ax25"),
    (97, "etherip"),
    (103, "pim"),
    (106, "lwl4"),
    (108, "ipcomp"),
    (113, "pgm"),
    (115, "l2tp"),
    (134, "rsvp"),
    (135, "mipv6"),
    (136, "udplite"),
    (137, "mpls"),
    (139, "hip"),
    (140, "shim6"),
    (143, "eth"),
    (173, "ax4000"),
    (224, "ncs"),
];

fn ip_other(proto: u8, cap: usize, rep: usize, f: &mut Fields) {
    match IP_PROTOS.binary_search_by_key(&proto, |e| e.0) {
        Ok(at) => {
            if let Some(&(_, name)) = IP_PROTOS.get(at) {
                f.proto(name);
            }
        }
        Err(_) => f.unclaimed(cap, rep),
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
                if !quoted && !f.check((end, claimed), off + 2) {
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
                if !quoted && !f.check((end, claimed), off + size) {
                    return None;
                }
                if nh == 43 && !quoted {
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
                // continue to the next protocol. A real fragment must have
                // payload on the wire, and shows data once a byte is captured.
                if !quoted && !f.check((end, claimed), off + 8) {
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
                    if !quoted && !f.5.disabled && options_only && byte(d, off) == Some(17) {
                        let body = d.get(off + 8..end)?;
                        f.5.fragment = Some(crate::stats::fragments::Fragment {
                            cut: end != 40 + usize::from(plen),
                            at: body.as_ptr() as usize,
                            id: crate::stats::fragments::Identification::V6(be32(d, off + 4)?),
                            offset: word >> 3,
                            more: word & 1 != 0,
                            len: body.len() as u16,
                        });
                    }
                    // Without statistics the first fragment is dissected as a whole: the
                    // defragmentation then replaces the upper layers (as it does for IPv4).
                    let first = word & 0xfff8 == 0 && word & 1 != 0;
                    if first && !quoted && f.5.disabled && f.5.defrag[1].is_some() {
                        *first_fragment = Some(f.11.len());
                    } else {
                        if !quoted {
                            if usize::from(plen) == ext + 8 {
                                f.exception(false);
                            } else if end > off + 8 {
                                f.proto("data");
                            }
                        }
                        return None;
                    }
                }
                8
            }
            51 if !quoted => {
                // Record the IP tap before AH so a truncated AH still counts, and continue the
                // extension loop so destination/hop-by-hop/routing headers behind AH are read
                // (#1264, RFC 4302).
                if !tapped && off <= d.len() {
                    f.tap_ip(quoted, byte(d, 7).unwrap_or_default());
                    tapped = true;
                }
                f.proto("ah");
                let payload = d.get(off..end).unwrap_or(&[]);
                let reported = claimed.checked_sub(off);
                if !f.check((payload.len(), reported.unwrap_or(payload.len())), 2) {
                    return None;
                }
                let (after, size) = authentication_header(payload, reported, true, f)?;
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
        nh = byte(d, off)?;
        off += step;
        ext += step;
        f.unlisted_layer();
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
    // A complete header can select ICMPv6 before even the type byte arrives. Limit extension
    // handling to the observed case of one destination header filled with a single PadN option.
    let icmp_presence = payload.is_empty()
        && off == end
        && (ext == 0
            || (nxt == Some(60)
                && byte(d, 40) == Some(58)
                && byte(d, 42) == Some(1)
                && byte(d, 43).is_some_and(|n| usize::from(n) + 4 == ext)));
    ipv6_upper(
        nh,
        payload,
        reported,
        (quoted, off > end, first_fragment.is_some(), had_ah),
        icmp_presence,
        f,
    )
}

/// The protocol after the IPv6 headers: `payload` is what the capture holds of it.
fn ipv6_upper<'a>(
    nh: u8,
    payload: &'a [u8],
    reported: Option<usize>,
    (quoted, past_end, fragmented, had_ah): (bool, bool, bool, bool),
    icmp_presence: bool,
    f: &mut Fields,
) -> Option<(&'a [u8], usize, bool)> {
    let outer = if had_ah { 51 } else { nh };
    let (nh, payload, reported) = ah_chain(nh, payload, reported, quoted, true, f)?;
    if outer == 51 && nh == 17 && !quoted && !had_ah {
        check_udp_length(payload, reported, true, f);
    }
    match nh {
        4 | 41 => return Some((payload, reported?, nh == 41)),
        47 => {
            if !quoted {
                f.proto("gre");
            }
            return gre(payload, reported?, f);
        }
        51 => {
            if !quoted {
                f.proto("ah");
            }
            authentication_header(payload, reported, false, f);
        }
        50 if !past_end => {
            if !quoted {
                f.proto("esp");
            }
            esp_header(payload, f);
        }
        6 => tcp(
            payload,
            reported,
            fragmented,
            if quoted { Quote::InV6 } else { Quote::No },
            f,
        ),
        17 => udp(payload, reported, (true, quoted), f),
        58 => {
            if icmp_presence || (outer == 51 && payload.is_empty()) {
                f.9.mark(HeaderPresence::ICMPV6);
            }
            let context = (quoted, fragmented, fragmented);
            icmp(payload, reported, context, f, true);
        }
        1 => {
            let context = (quoted, fragmented, fragmented);
            icmp(payload, reported, context, f, false);
        }
        33 => dccp_header(payload, quoted, f),
        89 => ospf_header(payload, quoted, f),
        112 => vrrp_header(payload, quoted, f),
        132 => sctp_header(payload, quoted, f),
        _ if !quoted => {
            let rep = if outer == 51 {
                payload.len()
            } else {
                reported.unwrap_or(0)
            };
            ip_other(nh, payload.len(), rep, f);
        }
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
fn icmp(d: &[u8], reported: Option<usize>, context: (bool, bool, bool), f: &mut Fields, v6: bool) {
    let (quoted, fragmented, _) = context;
    // tshark: ICMP shorter than 6 bytes is Malformed with no fields at all; ICMPv6 starts
    // yielding the type with the first byte (verified by truncating every length).
    if !quoted {
        let name = if v6 { "icmpv6" } else { "icmp" };
        let need = icmp_reads(d, v6);
        let sizes = (d.len(), reported.unwrap_or(d.len()));
        if f.layer(name, sizes, if v6 { 0 } else { 6 }, need.min(8)) {
            f.check(sizes, need);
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

/// How many bytes the heuristic dissectors read of a UDP payload of `n` bytes that begins with
/// `payload` and that no dissector wants. Observed on 4.2.2, 4.4.19, 4.6.4 and 4.6.10 for every first
/// and third byte and lengths up to 200 (#1355); `frame.protocols` names the dissector that a cut
/// payload stops: `wg` reads 4 bytes, `dns` see [`crate::dns::heuristic_need`], `wol` 6 of 102 and
/// more, `dtls` more behind a first byte of 0x20 to 0x3f from 4.4 on. `dns`: whether that heuristic is
/// on. Some contents need more (a DTLS record or an RTCP packet); those cuts are not found.
fn heuristics_need(payload: &[u8], n: usize, dns: bool, compat: Compat) -> usize {
    if n < 4 {
        return 1;
    }
    let start = byte(payload, 0).unwrap_or(0);
    let needed = if !compat.is_40_or_42() && (0x20..=0x3f).contains(&start) {
        let third = byte(payload, 2).unwrap_or(0);
        let mut rest = payload.iter().take(16).enumerate();
        let zero = rest.all(|(i, &b)| b == 0 || i == 0 || i == 2);
        dtls_need(n, start, (zero, third))
    } else if dns {
        crate::dns::heuristic_need(payload, n)
    } else {
        0
    };
    needed.max(if n < 102 { 4 } else { 6 })
}

/// [`heuristics_need`] for a first byte of 0x20 to 0x3f from 4.4 on (observed on 4.4.19 and 4.6.10,
/// #204), in groups of four values. Only the first byte, the third byte and whether the other bytes
/// are zero were varied.
fn dtls_need(n: usize, start: u8, (rest_zero, third): (bool, u8)) -> usize {
    if !rest_zero {
        return match start & 0x0c {
            0x04 => 4,
            0x0c => n.min(5),
            _ => n.min(13),
        };
    }
    match start & 0x0c {
        0x04 if third != 0 => 4,
        0x04 => match n {
            4 | 5 => n,
            6 => 5,
            7 | 8 => 7,
            9..=14 => 9,
            15 | 16 => 15,
            _ => 16,
        },
        0x0c => match n {
            4..=6 => n,
            7 => 6,
            8 | 9 => 8,
            10..=15 => 10,
            _ => 16,
        },
        _ => n.min(16),
    }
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
        0 | 4 | 41 | 43 | 44 | 47 | 51 | 60 | 89 | 115 | 132 => WHOLE,
        _ if IP_PROTOS.iter().any(|&(known, _)| known == proto) => WHOLE,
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

// Compare the UDP length with the enclosing reported payload size, not the
// captured size. IPv6 UDP length zero takes its size from the enclosing packet
// (RFC 2675 section 4).
fn check_udp_length(payload: &[u8], reported: Option<usize>, v6: bool, f: &mut Fields) {
    if be16(payload, 4)
        .zip(reported)
        .filter(|&(len, limit)| !v6 || len != 0 || limit < 8)
        .is_some_and(|(len, limit)| len < 8 || usize::from(len) > limit)
    {
        f.9.mark(HeaderPresence::MALFORMED);
    }
}

fn udp(d: &[u8], on_wire: Option<usize>, (v6, quoted): (bool, bool), f: &mut Fields) {
    let length = be16(d, 4);
    let jumbo = v6 && length == Some(0);
    if quoted {
        // Only a length that is too small is odd here: a quote ends early anyway. The mark stands
        // among the fields, so that it goes with a quoted first fragment that shows as data (#869).
        let least = if jumbo {
            on_wire
        } else {
            length.map(usize::from)
        };
        if least.is_some_and(|n| n < 8) {
            f.malformed_item();
        }
    } else {
        // First read the length. A bad length ends dissection before the
        // checksum. For IPv6 zero the enclosing length takes its place.
        let reported = on_wire.unwrap_or(d.len());
        let checksum = length.is_some_and(|n| n >= 8) || (jumbo && reported >= 8);
        f.layer("udp", (d.len(), reported), 4, if checksum { 8 } else { 6 });
    }
    // Like TCP, the ports show up together: neither is emitted from a 2 or 3 byte header.
    let ports = be16(d, 0).zip(be16(d, 2));
    if let Some((src, dst)) = ports {
        f.set("udp.srcport", src);
        f.set("udp.dstport", dst);
    }
    if let Some(v) = length {
        f.set("udp.length", v);
    }
    // A length below 8 is "Bad length": tshark stops after the field, with no checksum and no
    // application protocol. (IPv6 reads 0 as a jumbogram: the datagram runs to the packet's end.)
    if length.is_some_and(|l| l < 8) && !jumbo {
        return;
    }
    if let Some(v) = be16(d, 6) {
        f.set_text("udp.checksum", || hex_number(v, 4));
        // 3 is "Not present" (a zero checksum over IPv4 or in a quote), 4 "Illegal" (over IPv6).
        f.set(
            "udp.checksum.status",
            if v != 0 {
                2
            } else if v6 && !quoted {
                4
            } else {
                3
            },
        );
    }
    let Some((src, dst)) = ports else { return };
    let end = length.filter(|_| !jumbo).map_or(d.len(), usize::from);
    let payload = d.get(8..end.min(d.len()));
    if !f.5.disabled && length.is_some() && be16(d, 6).is_some() {
        if let Some((a, b)) = f.3 {
            f.5.udp.push(TapUdp {
                payload_at: payload.map_or(0, |p| p.as_ptr() as usize),
                payload_len: payload.map_or(0, <[u8]>::len),
                src: a,
                dst: b,
                sport: src,
                dport: dst,
                error: quoted,
                ssdp: Ssdp::No,
            });
        }
    }
    // Everything the packet carries after the header, whatever udp.length says, unless the
    // datagram claims to have no data.
    let shown = d.get(8..).filter(|p| !p.is_empty() && length != Some(8));
    if let (Some((a, b)), Some(_)) = (f.3, be16(d, 6)) {
        f.5.udp_hdr = Some(crate::udpconv::Header {
            src: (a, src),
            dst: (b, dst),
            quoted,
            // 4.0 to 4.2 leave the times off a datagram that says it has no data.
            timed: length != Some(8) || !f.compat().is_40_or_42(),
            ssdp: Ssdp::No,
        });
    }
    if let Some(p) = shown {
        f.set_text("udp.payload", || hex_text(p));
    }
    // The application protocol sees only what udp.length covers.
    if let Some(payload) = payload {
        // What the datagram claims, but no more than the packet that carries it really has.
        let carried = on_wire.map_or(payload.len(), |r| r.saturating_sub(8));
        let reported = if jumbo {
            carried
        } else {
            usize::from(length.unwrap_or(0))
                .saturating_sub(8)
                .min(carried)
        };
        let cut = reported > payload.len();
        if length == Some(8) || (jumbo && carried == 0) {
            return;
        }
        if reported == 0 {
            return f.exception(false);
        }
        // Of a quoted datagram the capture has to hold one byte of data at least.
        if quoted && payload.is_empty() {
            return;
        }
        let depth = f.11.len();
        udp_app(payload, reported, cut, (src, dst), f);
        // Older profiles show unclaimed UDP data even inside an ICMP quote.
        if quoted && f.compat().is_46() && matches!(f.11.get(depth..), Some(["data"])) {
            f.11.truncate(depth);
        }
    }
}

// RFC 8415 sections 8 and 9. Relay envelopes have a hop count and
// two addresses instead of the three-byte transaction identifier.
fn dhcpv6_header(data: &[u8], f: &mut Fields) {
    f.proto("dhcpv6");
    let Some(kind) = byte(data, 0) else {
        return;
    };
    f.set("dhcpv6.msgtype", kind);
    if !matches!(kind, 12 | 13) {
        if let Some([a, b, c]) = data.get(1..4) {
            f.set_text("dhcpv6.xid", || format!("0x{a:02x}{b:02x}{c:02x}"));
        }
    }
}

/// Where the first read of a DHCP message ends that needs more than the captured bytes, up to the
/// options (every pair of captured and reported length on 4.2.2, 4.4.19, 4.6.4 and 4.6.10, #1349).
/// tshark looks at the hardware address of a request before anything else.
fn dhcp_header_need(data: &[u8], compat: Compat) -> usize {
    const FIELDS: &[usize] = &[4, 8, 10, 12, 16, 20, 24, 28];
    let cap = data.len();
    if cap < 3 {
        return cap + 1;
    }
    let address = 28 + usize::from(byte(data, 2).unwrap_or(0));
    if dhcp_names_late(data) {
        if let Some(end) = [28, address].into_iter().find(|&end| end > cap) {
            return end;
        }
    }
    // (up to 4.4 the server name is read before the first byte of the file name)
    let names: &[usize] = if compat.is_46() {
        &[44, 109, 236]
    } else {
        &[44, 45, 108, 109, 236]
    };
    let address = Some(address).filter(|&end| end < 44);
    let fields = FIELDS.iter().copied().chain(address);
    let mut ends = fields.chain(names.iter().copied());
    ends.find(|&end| end > cap)
        .unwrap_or_else(|| dhcp_options_start(data))
}

/// Where the options start: behind the magic cookie, or behind 64 bytes of vendor data without it.
fn dhcp_options_start(data: &[u8]) -> usize {
    match data.get(236..240) {
        Some(&[99, 130, 83, 99]) => 240,
        _ => 300,
    }
}

/// A request with a hardware address: tshark names the protocol once it has that address.
fn dhcp_names_late(data: &[u8]) -> bool {
    byte(data, 0) == Some(1) && byte(data, 2).is_some_and(|len| len != 0)
}

// RFC 2131 section 2 and RFC 2132. A cut while locating the
// message type can leave just protocol presence.
// Skip option bodies by length, stopping at the end marker.
fn dhcp_options_cut(data: &[u8], reported: usize) -> bool {
    if data.len() >= reported {
        return false;
    }
    let mut pos = dhcp_options_start(data);
    while pos < reported {
        match byte(data, pos) {
            None => return true,
            Some(255) => return false,
            Some(0) => pos += 1,
            Some(_) => {
                let Some(len) = byte(data, pos + 1) else {
                    return true;
                };
                pos += 2 + usize::from(len);
            }
        }
    }
    false
}

fn dhcp_header(data: &[u8], reported: usize, f: &mut Fields) {
    let sizes = (data.len(), reported);
    let need = dhcp_header_need(data, f.compat());
    let Some(hw_len) = byte(data, 2) else {
        f.check(sizes, need);
        return;
    };
    if dhcp_names_late(data) && data.len() < 28 + usize::from(hw_len) {
        f.check(sizes, need);
        return;
    }
    f.proto("dhcp");
    if dhcp_options_cut(data, reported) {
        f.9.mark(HeaderPresence::DHCP);
        f.exception(true);
        return;
    }
    if let Some(op) = byte(data, 0) {
        f.set("dhcp.type", op);
    }
    if let Some(hw) = byte(data, 1) {
        f.set_text("dhcp.hw.type", || hex_number(hw, 2));
    }
    f.set("dhcp.hw.len", hw_len);
    if let Some(hops) = byte(data, 3) {
        f.set("dhcp.hops", hops);
    }
    if let Some(id) = be32(data, 4) {
        f.set_text("dhcp.id", || hex_number(id, 8));
    }
    for (offset, name) in [
        (12, "dhcp.ip.client"),
        (16, "dhcp.ip.your"),
        (20, "dhcp.ip.server"),
        (24, "dhcp.ip.relay"),
    ] {
        if let Some(ip) = slice(data, offset, 4) {
            f.set_text(name, || ipv4_addr(ip));
        }
    }
    crate::dhcp::header(data, f);
    // The hardware address shows as a MAC only for Ethernet-like six-byte addresses.
    if hw_len == 6 && matches!(byte(data, 1), Some(1 | 6)) {
        if let Some(address) = slice(data, 28, 6) {
            f.set_text("dhcp.hw.mac_addr", || mac(address));
        }
    }
    if f.check(sizes, need) {
        crate::dhcp::options(data, need, reported, f);
        f.check(sizes, reported);
    }
}

// A single payload byte suffices, even on a short message (#292).
fn ntp_header(payload: &[u8], f: &mut Fields) {
    if let Some(&flags) = payload.first() {
        let mode = flags & 7;
        f.set_text("ntp.flags", || hex_number(flags, 2));
        // Private messages use the high bits for response and more.
        if mode != 7 {
            f.set("ntp.flags.li", flags >> 6);
        }
        f.set("ntp.flags.vn", (flags >> 3) & 7);
        f.set("ntp.flags.mode", mode);
        // Control and private modes use a different layout after the flags.
        if mode < 6 {
            if let Some(&stratum) = payload.get(1) {
                f.set("ntp.stratum", stratum);
            }
            // RFC 5905 section 7.3: signed log2 seconds, not durations.
            for (offset, name) in [(2, "ntp.ppoll"), (3, "ntp.precision")] {
                if let Some(&octet) = payload.get(offset) {
                    if f.compat() == Compat::V40 {
                        f.set(name, octet);
                    } else {
                        f.set(name, i8::from_be_bytes([octet]));
                    }
                }
            }
        }
    }
}

// The hierarchy sees the first octet even if the rest of the header
// is missing. Control and private NTP messages have shorter headers.
fn ntp_udp(payload: &[u8], reported: usize, f: &mut Fields) {
    let need = crate::ntp::need(payload, reported, f.compat());
    f.layer("ntp", (payload.len(), reported), 1, need);
    ntp_header(payload, f);
}

fn ssdp_udp(payload: &[u8], cut: bool, ports: (u16, u16), f: &mut Fields) {
    if payload.starts_with(b"PRI * HTTP/2.0\r\n") {
        f.4 = Some(ports);
        return f.proto("http2");
    }
    // SSDP is HTTP over UDP (a datagram the capture cut short gives no HTTP object)
    f.7.udp = !cut;
    let at = f.11.len();
    crate::http::dissect(payload, true, cut, f);
    let message = payload.strip_prefix(b"\r\n").unwrap_or(payload);
    // The port alone does not add SSDP. A recognized request,
    // status line or header contributes the HTTP layer here.
    let recognized = f.11.get(at) == Some(&"http");
    f.11.truncate(at);
    let mut data = SsdpData {
        blank: f.7.read.blank,
        short: false,
    };
    let mut ssdp = Ssdp::Data(data);
    if recognized {
        ssdp = if f.7.read.begins {
            Ssdp::Starts
        } else {
            Ssdp::No
        };
        f.proto("ssdp");
        if f.7.broken {
            f.exception(cut);
        }
    } else if cut {
        // (how long the datagram has to be: swept for a few of the shortest messages)
        let (blank, reported) = (message.len() < payload.len(), f.12);
        let throws = match message {
            [] => !blank || reported >= 4,
            [b] if blank => matches!(b, 0x20..0x7f) && reported >= 22,
            [_] => reported >= 4,
            [0x20..0x7f, ..] => crate::http::ends_in_first_line(message, f.compat()),
            _ => false,
        };
        if throws {
            f.exception(true);
            // One byte behind a blank line is enough in a conversation of SSDP.
            data.short = true;
            ssdp = if blank && message.len() == 1 {
                Ssdp::Data(data)
            } else {
                Ssdp::No
            };
        }
    }
    if let Some(header) = &mut f.5.udp_hdr {
        header.ssdp = ssdp;
    }
    if let Some(tap) = f.5.udp.last_mut() {
        tap.ssdp = ssdp;
    }
}

fn vxlan_udp(payload: &[u8], f: &mut Fields) {
    if let Some(inner) = payload.get(8..) {
        ethernet_header(inner, f);
    }
}

/// tshark's choice of application dissector for a datagram: the lower port first, then the
/// higher one, then the heuristics. A port owned by some other dissector ends the search
/// (that dissector is not implemented here, so nothing is added).
fn udp_app(payload: &[u8], reported: usize, cut: bool, (src, dst): (u16, u16), f: &mut Fields) {
    f.12 = reported;
    if let Some(binding) = &mut f.10 {
        // Explicit overrides precede ordinary registrations on either port.
        match binding.ports.selected(src, dst) {
            Some(UdpProtocol::Ssdp) => return ssdp_udp(payload, cut, (src, dst), f),
            Some(UdpProtocol::Data) => return f.unclaimed(payload.len(), reported),
            Some(UdpProtocol::Vxlan) => return vxlan_udp(payload, f),
            Some(kind @ (UdpProtocol::Dns | UdpProtocol::Mdns | UdpProtocol::Llmnr)) => {
                let mdns = kind == UdpProtocol::Mdns;
                let name = match kind {
                    UdpProtocol::Mdns => "mdns",
                    UdpProtocol::Llmnr => "llmnr",
                    _ => "dns",
                };
                binding.matched = Some(name);
                return dns_udp(payload, name, mdns, f);
            }
            Some(UdpProtocol::Dhcp) => return dhcp_header(payload, reported, f),
            Some(UdpProtocol::Ntp) => return ntp_udp(payload, reported, f),
            None => {}
        }
    }
    let response = byte(payload, 2).is_some_and(|b| b & 0x80 != 0);
    let mut order = [(src, false), (dst, true)];
    if dst < src {
        order.swap(0, 1);
    }
    for (port, is_dst) in order {
        // A disabled override still replaces the original registration.
        // Try the opposite port, then the ordinary payload heuristics.
        if f.10
            .as_ref()
            .is_some_and(|binding| binding.ports.skip_port(port))
        {
            continue;
        }
        match port {
            4789 | 8472 if crate::ports::claimed(port, is_dst, response, reported, f.compat()) => {
                return vxlan_udp(payload, f);
            }
            67 | 68 => return dhcp_header(payload, reported, f),
            546 | 547 => return dhcpv6_header(payload, f),
            123 => return ntp_udp(payload, reported, f),
            1900 => return ssdp_udp(payload, cut, (src, dst), f),
            53 | 5353 | 5355 => {
                let name = match port {
                    5353 => "mdns",
                    5355 => "llmnr",
                    _ => "dns",
                };
                return dns_udp(payload, name, port == 5353, f);
            }
            _ if crate::ports::claimed(port, is_dst, response, reported, f.compat()) => {
                return match crate::protoports::name(
                    crate::protoports::UDP,
                    port,
                    is_dst,
                    f.compat(),
                ) {
                    Some("openvpn") => openvpn_udp(payload, reported, f),
                    Some("who") => who_udp(payload, reported, f),
                    Some(name) => {
                        let all = crate::protoports::reads_all(name, false, f.compat());
                        let need = if all { reported } else { 1 };
                        f.layer(name, (payload.len(), reported), 1, need);
                    }
                    None => f.udp_data(payload, reported),
                };
            }
            _ => {}
        }
    }
    if !f
        .10
        .as_ref()
        .is_some_and(|binding| binding.ports.no_dns_heuristic)
        && crate::dns::heuristic(payload, reported)
    {
        dns_udp(payload, "dns", false, f);
    } else {
        f.udp_data(payload, reported);
    }
}

/// A packet of `rwhod`: 60 bytes, and 24 for each of up to 42 users. One that ends inside a field
/// is malformed, and short if only the capture ends there (swept over every length up to 140 bytes
/// and every cut on 4.2.2, 4.4.19, 4.6.4 and 4.6.10, #1301).
fn who_udp(payload: &[u8], reported: usize, f: &mut Fields) {
    let users = (0..42).map(|user| 60 + 24 * user);
    let ends = [1, 2, 4, 8, 12, 44, 48, 52, 56, 60].into_iter().chain(
        users
            .take_while(|&start| start < reported)
            .flat_map(|start| [8, 16, 20, 24].map(|end| start + end)),
    );
    let need = ends.into_iter().find(|&end| end > payload.len());
    f.layer("who", (payload.len(), reported), 1, need.unwrap_or(1));
}

/// The initial opcode/key and session-ID boundary, plus the measured complete
/// control-reset V2 (7) complete-wire and snapshot read-order boundaries (#726).
/// Other opcodes and later reads remain unmodelled; no authentication is verified.
fn openvpn_udp(payload: &[u8], reported: usize, f: &mut Fields) {
    if f.thrown() {
        return;
    }
    let sizes = (payload.len(), reported);
    let needs = match payload.first() {
        None => 1,
        Some(first) if matches!(first >> 3, 7 | 16) => 9,
        Some(_) => {
            f.proto("openvpn");
            return;
        }
    };
    if f.layer("openvpn", sizes, 1, needs)
        && f.compat().is_46()
        && f.16.is_none()
        && byte(payload, 0).is_some_and(|first| first >> 3 == 7)
    {
        if let Some(short) = openvpn_ack_exception(payload, reported) {
            f.exception(short);
        }
    }
    // The shared initial boundary check gives reported length precedence over
    // captured length and can also select an unreassembled fragment.
    match f.11.last() {
        Some(&"_ws.malformed") => f.9.mark(HeaderPresence::MALFORMED),
        Some(&"_ws.short") => f.9.mark(HeaderPresence::SHORT),
        _ => {}
    }
}

/// Measured alternate prefix, not an authentication or format detector.
fn openvpn_alternate_prefix(payload: &[u8]) -> bool {
    byte(payload, 9).is_some_and(|count| count != 0)
        && payload
            .get(10..13)
            .is_some_and(|id| id.iter().filter(|&&b| b != 0).count() >= 2)
}

/// 4.6.4 observations: the measured alternate prefix selects count offset 37;
/// otherwise offset 9. The second value is the end of the declared ACK array.
fn openvpn_ack_bounds(payload: &[u8]) -> Option<(usize, usize)> {
    if payload.len() < 38 {
        return None;
    }
    let alternate = openvpn_alternate_prefix(payload);
    let offset = if alternate { 37 } else { 9 };
    let count = byte(payload, offset)?;
    let start = offset + 1;
    Some((start, start + 4 * usize::from(count)))
}

/// Bounded exception model: complete array overrun or measured snapshot
/// read-order, not authentication or full dissection. See tshark-behaviour.md.
fn openvpn_ack_exception(payload: &[u8], reported: usize) -> Option<bool> {
    let captured = payload.len();
    if captured == reported {
        // Complete short-wire controls in the 4.6.4 matrices: a missing
        // count after the session ID, an overlong plain ACK array, or
        // the measured alternate-prefix cuts through 32 payload bytes except the complete 29-byte HMAC.
        // Do not infer the unmeasured alternate tail at lengths 33–36;
        // the measured complete 37-byte controls select neither exception.
        if (9..37).contains(&captured) {
            let malformed = match byte(payload, 9) {
                None => true,
                Some(_) if openvpn_alternate_prefix(payload) => captured != 29 && captured <= 32,
                Some(count) => 10 + 4 * usize::from(count) > reported,
            };
            return malformed.then_some(false);
        }
        return openvpn_ack_bounds(payload)
            .filter(|&(_, end)| end > reported)
            .map(|_| false);
    }
    if captured >= reported || captured < 9 || reported < 38 {
        return None;
    }
    // For a snapshot, an earlier uncaptured ACK element wins over a later
    // wire overrun. Only test its endpoint when the array extends past cap;
    // the declared array end is bounded by the single-byte count.
    if let Some((start, _)) = openvpn_ack_bounds(payload).filter(|&(_, end)| end > captured) {
        let next_end = start + 4 * ((captured - start) / 4 + 1);
        if next_end > reported {
            return Some(false);
        }
    }
    // Later field layout is not inferred. All remaining measured snapshots
    // in this scope stopped with a capture truncation.
    Some(true)
}

/// The DNS dissector, under the name of the protocol that owns the port.
fn dns_udp(payload: &[u8], name: &'static str, mdns: bool, f: &mut Fields) {
    // The filter cannot infer the fallback protocol from the original ports.
    if let Some(binding) = &mut f.10 {
        if binding.ports.disabled(UdpProtocol::Mdns) || binding.ports.disabled(UdpProtocol::Llmnr) {
            binding.matched = Some(name);
        }
    }
    // The transaction ID and flags precede the protocol node.
    let sizes = (payload.len(), f.12);
    if [1, 2, 4].into_iter().any(|need| !f.check(sizes, need)) {
        return;
    }
    let at = f.11.len();
    crate::dns::dissect(payload, mdns, f);
    if let Some(slot) = f.11.get_mut(at) {
        *slot = name;
    }
}

/// Whether the dissector of ports 30013 and 30015 takes a payload: 14 bytes, or a header of 32 with
/// zeros at 23 and from 28 on (swept byte by byte on 4.2.2).
fn saphdb_takes(d: &[u8]) -> bool {
    d.len() == 14 || (d.len() >= 32 && byte(d, 23) == Some(0) && be32(d, 28) == Some(0))
}

/// Hands a TCP payload to TLS; the flow table redoes this with the conversation's state.
/// `wire`: its bytes before the capture cut it.
fn tls_payload(payload: &[u8], wire: usize, registered: bool, ports: (u16, u16), f: &mut Fields) {
    let app_port = [ports.0, ports.1]
        .into_iter()
        .find(|&p| registered && crate::tls::port_app(p).is_some())
        .unwrap_or(0);
    if let Some(sg) = f.2.as_deref_mut() {
        sg.tls = Some(registered);
        sg.tls_app = app_port;
    }
    let mut state = crate::tls::State::on_port(app_port, f.compat());
    state.alone = true;
    let short = crate::tls::dissect(
        payload,
        wire,
        &mut state,
        crate::tls::Origin {
            dir: 0,
            server: registered.then_some(usize::from(app_port != ports.0)),
            frame: 0,
        },
        &mut crate::tls::Sink::Frame(f),
    );
    if let Some(short) = short {
        f.exception(short);
    }
}

/// What a port says about the protocol of a payload.
#[derive(PartialEq, Eq)]
enum PortOwner {
    Named(&'static str),
    /// A dissector whose name was not observed.
    Unnamed,
    None,
}

/// The protocol the first port of a segment that has one selects, if a port selects any: a port
/// that another dissector owns without a known name ends the search.
fn tcp_name(src: u16, dst: u16, compat: Compat, ntp: bool) -> PortOwner {
    let order = if src < dst {
        [(src, false), (dst, true)]
    } else {
        [(dst, true), (src, false)]
    };
    for (port, is_dst) in order {
        if port == 123 && !ntp {
            continue;
        }
        if let Some(name) = crate::protoports::name(crate::protoports::TCP, port, is_dst, compat) {
            return PortOwner::Named(name);
        }
        if crate::http::claimed(port, is_dst, compat) {
            return PortOwner::Unnamed;
        }
    }
    PortOwner::None
}

/// The SACK blocks (left edge, right edge) tshark has kept for a segment; four at most.
#[derive(Default)]
struct Sack(Vec<(u32, u32)>);

/// A SACK option (`opt` is the whole option, `len` its length byte). tshark reads the blocks, then
/// shows a "D-SACK" if the first block ends at or before the ACK number (or lies inside the second
/// one); that reads the first eight data bytes, which throws when the option is shorter than 10.
fn sack_throws(opt: &[u8], len: usize, ack: u32, st: &mut Sack) -> bool {
    let (mut at, mut left) = (2usize, len - 2);
    while left >= 4 {
        let Some(l) = be32(opt, at) else { return true };
        left -= 4;
        if left < 4 {
            break;
        }
        let Some(r) = be32(opt, at + 4) else {
            return true;
        };
        left -= 4;
        if st.0.len() < 4 {
            st.0.push((l, r));
        }
        at += 8;
    }
    // Sequence numbers compare modulo 2^32.
    let before = |a: u32, b: u32| a.wrapping_sub(b) >> 31 != 0;
    let first_right = st.0.first().map_or(0, |b| b.1);
    let inside_second = match st.0.get(1) {
        Some(&(l, r)) => before(l, first_right) && !before(r, first_right),
        None => false,
    };
    (!before(ack, first_right) || inside_second) && len < 10
}

/// Where the fields end that tshark reads in a TCP option, in the order of reading, from the first
/// byte of the option on: `len` is its length byte, `opt` what there is of it. The first one behind
/// `len` is an exception, and so is one behind the captured bytes. An option with a length that its
/// kind does not have only gets a note, and nothing in it is read (#1289; every kind and length, cut
/// at every byte, 4.2.2 to 4.6.10). SACK (5) has rules of its own.
fn option_fields(kind: u8, len: usize, opt: &[u8], compat: Compat) -> [usize; 6] {
    let layouts: &[usize] = match kind {
        3 => &[3],
        2 | 20 | 28 => &[4],
        4 | 22 | 23 => &[],
        21 if len == 6 && compat != Compat::V46 => return [6, 7, 7, 7, 7, 7],
        6 | 7 | 11..=13 | 21 => &[6],
        8 => &[10],
        19 => &[18],
        // (an experiment has a number of two bytes)
        29 | 253 | 254 if len < 4 => return [2; 6],
        27 => return [if len == 8 { 4 } else { 2 }; 6],
        30 => return multipath_fields(len, opt),
        76 => return probe_fields(len, opt),
        78 => &[16],
        172 | 174 => &[5, 8, 11],
        _ => return [len; 6],
    };
    [if layouts.contains(&len) { len } else { 2 }; 6]
}

/// [`option_fields`] for Multipath TCP (30), whose subtype is the high half of the third byte.
fn multipath_fields(len: usize, opt: &[u8]) -> [usize; 6] {
    let Some(first) = byte(opt, 2) else {
        return [3; 6];
    };
    let (layouts, other): (&[usize], _) = match first >> 4 {
        0 => (&[4, 12, 20, 22, 24], 4),
        1 => (&[12, 16, 24], 3),
        2 => {
            // The flags of a data sequence signal announce the numbers in it.
            let Some(flags) = byte(opt, 3) else {
                return [4; 6];
            };
            let number = |there: u8, wide: u8| match (flags & there, flags & wide) {
                (0, _) => 0,
                (_, 0) => 4,
                _ => 8,
            };
            let ack = 4 + number(1, 2);
            let data = ack + number(4, 8);
            if data == ack {
                return [4, ack, ack, ack, ack, ack];
            }
            let checksum = if len >= data + 10 { 8 } else { 6 };
            return [4, ack, data, data + 4, data + 6, data + checksum];
        }
        3 => (&[8, 10, 16, 18, 20, 22, 28, 30], 4),
        4 => return [len.max(3); 6],
        5 => (&[4], 3),
        6 | 7 => return [4, 12, 12, 12, 12, 12],
        8 => return [4; 6],
        _ => return [3; 6],
    };
    [if layouts.contains(&len) { len } else { other }; 6]
}

/// [`option_fields`] for Riverbed's probe (76), by the version and the type in the third byte.
fn probe_fields(len: usize, opt: &[u8]) -> [usize; 6] {
    let end = match byte(opt, 2) {
        _ if len < 3 => len,
        Some(0x0c | 0x0e | 0x14) => 4,
        Some(0x10 | 0x12) => 8,
        Some(first) if first & 1 == 1 => match first >> 4 {
            0 | 3 | 4 => 10,
            1 => 14,
            5 => 18,
            6..=10 => 8,
            _ => 3,
        },
        _ => 3,
    };
    [4, 8, 12, 16, end, end].map(|at: usize| at.min(end))
}

/// Whether tshark notes that a SACK option of `olen` bytes ends inside a block ("suboption would go
/// past end of option", which `_ws.malformed` matches), and whether it leaves the option there, so
/// that a capture which ends behind that is not short (all lengths and four places to cut each).
fn sack_remainder(opt: &[u8], olen: usize) -> (bool, bool) {
    let blocks = olen.saturating_sub(2);
    let (rest, at) = (blocks % 8, 2 + blocks / 8 * 8);
    let have = opt.len().min(olen).saturating_sub(at);
    // The left edge of the block is read when it is there, and then the right one is missing.
    let edge = rest >= 4 && have >= 4;
    // (a rest of one to three bytes is noted when the capture ends in front of it, too)
    let noted = (1..4).contains(&rest) && opt.len() >= at;
    (edge || noted, edge)
}

/// Keep the SACK blocks read before an exception for the bytes-in-flight calculation.
fn sack_option(opt: &[u8], olen: usize, ack: u32, sack: &mut Sack, f: &mut Fields) -> bool {
    let first = sack.0.len();
    let threw = sack_throws(opt, olen, ack, sack);
    // 4.2 keeps three blocks, 4.6 four.
    let keep = if f.compat().is_40_or_42() { 3 } else { 4 };
    if let Some(sg) = f.2.as_deref_mut() {
        sg.sack_option = true;
        sg.sack = sack
            .0
            .get(first..)
            .unwrap_or(&[])
            .iter()
            .copied()
            .take(keep)
            .collect();
    }
    threw
}

/// A malformed option can end dissection even when the snapshot cuts a later option.
fn tcp_options(d: &[u8], hl: usize, reported: usize, f: &mut Fields) -> OptionWalk {
    let opts = d.get(20..hl.min(d.len())).unwrap_or(&[]);
    let mut pos = 0usize;
    let mut sack = Sack::default();
    let declared = hl - 20;
    let mut eol = false;
    // A note over bytes that are not there throws before 4.6.10.
    let notes_throw = f.compat() != Compat::V46;
    let quoted = f.2.as_deref().is_some_and(|sg| sg.in_error);
    // Reading a byte that the header declares but the capture does not hold throws.
    while pos < declared {
        let Some(&kind) = opts.get(pos) else {
            // (an option that ends behind the segment is no fault of the capture)
            return if 20 + pos <= reported {
                OptionWalk::Cut
            } else {
                OptionWalk::Malformed
            };
        };
        if eol && kind != 0 {
            // "Non-zero header padding" is noted over the whole rest of the options: a capture
            // that ends before them throws.
            if notes_throw && opts.len() < declared {
                return OptionWalk::Cut;
            }
            break;
        }
        match kind {
            0 => {
                eol = true;
                pos += 1;
            }
            1 => pos += 1,
            _ => {
                if pos + 1 >= declared {
                    break; // the length byte lies past the end of the options
                }
                let Some(&olen) = opts.get(pos + 1) else {
                    return OptionWalk::Cut;
                };
                let olen = usize::from(olen);
                // Too short, or reaching past the end of the header's option area: tshark notes
                // it and stops reading options (no exception).
                if olen < 2 {
                    break;
                }
                if pos + olen > declared {
                    // Noted over the rest of the options except the two bytes read: a capture
                    // that ends before that throws.
                    if notes_throw && opts.len() + 2 < declared {
                        return OptionWalk::Cut;
                    }
                    break;
                }
                // The option's own bytes are cut off: its fields are read as far as they go, then
                // the dissector throws.
                let opt = opts.get(pos..).unwrap_or(&[]);
                let (threw, cut) = if kind == 5 {
                    let (noted, left) = sack_remainder(opt, olen);
                    if noted {
                        f.9.mark(HeaderPresence::MALFORMED);
                    }
                    let threw = sack_option(opt, olen, be32(d, 8).unwrap_or(0), &mut sack, f);
                    (threw, olen > opt.len() && !left)
                } else {
                    let fields = option_fields(kind, olen, opt, f.compat());
                    let missing = fields.into_iter().find(|&end| end > olen.min(opt.len()));
                    let threw = missing.is_some_and(|end| end > olen);
                    (threw, missing.is_some() && !threw)
                };
                // (in a header quoted in an ICMP error only the end of the capture stops it)
                if threw && (cut || !quoted) {
                    return if cut && 20 + pos + olen <= reported {
                        OptionWalk::Cut
                    } else {
                        OptionWalk::Malformed
                    };
                }
                if kind == 78 && olen == 16 {
                    // Riverbed's option throws, but only in the check that follows the options:
                    // the sequence analysis is still shown, the payload is only `data`.
                    if let Some(sg) = f.2.as_deref_mut() {
                        sg.late_throw = true;
                    }
                }
                match (kind, olen) {
                    (2, 4) => {
                        if let Some(val) = be16(opt, 2) {
                            f.set("tcp.options.mss_val", val);
                        }
                    }
                    (3, 3) => {
                        if let Some(val) = byte(opt, 2) {
                            f.set("tcp.options.wscale.shift", val);
                            if let Some(sg) = f.2.as_deref_mut() {
                                sg.wscale = Some(val.min(14));
                            }
                        }
                    }
                    (8, 10) => {
                        if let Some(val) = be32(opt, 2) {
                            f.set("tcp.options.timestamp.tsval", val);
                        }
                    }
                    _ => {}
                }
                if cut {
                    return OptionWalk::Cut;
                }
                pos += olen;
            }
        }
    }
    OptionWalk::Done
}

/// Records where the conversation fields go: right after the TCP ones.
fn mark_end(f: &mut Fields) {
    let (at, chain_at) = (f.0.len(), f.11.len());
    if let Some(sg) = f.2.as_deref_mut() {
        sg.at = at;
        sg.chain_at = chain_at;
    }
}

/// `fragmented`: IPv4 first fragment (MF set) -- tshark cannot know the segment length then.
#[allow(clippy::too_many_lines)]
fn tcp(d: &[u8], reported: Option<usize>, fragmented: bool, quote: Quote, f: &mut Fields) {
    if quote == Quote::No {
        let rep = reported.unwrap_or(d.len());
        // A cut header still shows the fields it has; the exception is already in the chain. A
        // header length below 20 ends the dissection before the rest of the header is read, and
        // one that is not all there is an exception only if an option needs the missing bytes.
        let end = if byte(d, 12).is_some_and(|b| b >> 4 < 5) {
            if f.compat().is_46() { 14 } else { 16 }
        } else {
            20
        };
        // Where the reads of the header end: the first one that does not fit tells a cut
        // capture from a segment that is too short.
        let need = if d.len() >= 20 {
            end
        } else {
            [2, 4, 8, 12, 13, 14, 16, 18]
                .into_iter()
                .find(|&at| at > d.len())
                .map_or(end, |at| at.min(end))
        };
        f.layer("tcp", (d.len(), rep), 4, need);
    }
    if let (Some(src), Some(dst)) = (be16(d, 0), be16(d, 2)) {
        f.set("tcp.srcport", src);
        f.set("tcp.dstport", dst);
    }
    // A TCP header quoted in an IPv4 error shows its sequence number right away (as it is, the
    // conversation does not exist for it unless the quote is long enough, see below).
    if quote == Quote::InV4 {
        if let Some(v) = be32(d, 4) {
            f.set("tcp.seq", v);
        }
    }
    // 4.2 reads the window (bytes 14-16) before it adds seq/ack: ports only below 16 bytes.
    // 4.6 gets as far as the flags with 14 bytes.
    let least = if f.compat().dissects_like_42() {
        16
    } else {
        14
    };
    if d.len() < least {
        return;
    }
    // From here on there is a conversation (and so a stream number) for the segment.
    if let (Some((src, dst)), Some(sport), Some(dport)) = (f.3, be16(d, 0), be16(d, 2)) {
        let mut seg = TcpSeg::new(
            src,
            dst,
            (sport, dport),
            (be32(d, 4).unwrap_or(0), be32(d, 8).unwrap_or(0)),
            be16(d, 12).map_or(0, |v| v & 0x0fff),
            be16(d, 14),
            quote == Quote::InV4,
        );
        seg.compat = f.compat();
        seg.has_window = d.len() >= 16;
        seg.in_error = quote != Quote::No;
        f.put_segment(seg);
    }
    // tshark leaves the raw sequence number out of a TCP segment quoted inside an IPv4 packet.
    if let Some(v) = be32(d, 4).filter(|_| quote != Quote::InV4) {
        f.set("tcp.seq_raw", v);
    }
    let hl = byte(d, 12).map(|b| ((b >> 4) as usize) * 4);
    // "Short segment": the header is longer than the segment, whatever part of it is captured. An
    // expert item, which leaves the hierarchy as it is (#726). Not for a fragment.
    if quote == Quote::No && !fragmented && reported.zip(hl).is_some_and(|(r, h)| h > r) {
        f.9.mark(HeaderPresence::MALFORMED);
    }
    let tcp_len = |hl: usize| {
        reported
            .and_then(|r| r.checked_sub(hl))
            .filter(|_| !fragmented && quote == Quote::No)
    };
    // A header length below 20 is "bogus": tshark stops right after the field (but has already
    // worked out the segment length), without ack, flags, window, checksum and the rest.
    if let Some(h) = hl.filter(|h| *h < 20) {
        if let Some(r) = tcp_len(h) {
            f.set("tcp.len", r);
        }
        f.set("tcp.hdr_len", h);
        if let Some(sg) = f.2.as_deref_mut() {
            sg.bogus_header = true;
            sg.seglen = tcp_len(h).and_then(|r| u32::try_from(r).ok());
        }
        mark_end(f);
        return;
    }
    if let Some(sg) = f.2.as_deref_mut() {
        sg.seglen = hl.and_then(tcp_len).and_then(|r| u32::try_from(r).ok());
    }
    if let Some(v) = be32(d, 8) {
        f.set("tcp.ack_raw", v);
    }
    if let Some(h) = hl {
        f.set("tcp.hdr_len", h);
    }
    if let Some(v) = be16(d, 12) {
        f.set_text("tcp.flags", || hex_number(v & 0x0fff, 4));
    }
    if let Some(v) = be16(d, 14) {
        f.set("tcp.window_size_value", v);
    }
    if let Some(v) = be16(d, 16) {
        f.set_text("tcp.checksum", || hex_number(v, 4));
    }
    if let Some(v) = be16(d, 18) {
        f.set("tcp.urgent_pointer", v);
        if let Some(sg) = f.2.as_deref_mut() {
            sg.timed = true;
        }
    }
    let Some(hl) = hl else {
        mark_end(f);
        return;
    };
    if let Some(r) = tcp_len(hl) {
        f.set("tcp.len", r);
    }
    // An exception in the options (also one from the end of the capture) means the sequence
    // analysis, which is shown after them, and the payload dissectors are not reached.
    if d.len() < 20 {
        mark_end(f);
        return;
    }
    let area = d.get(20..hl).unwrap_or_default();
    f.6.options = (area.as_ptr() as usize, area.len());
    let options = tcp_options(d, hl, reported.unwrap_or(d.len()), f);
    if options != OptionWalk::Done {
        let cut =
            options == OptionWalk::Cut && d.len() < hl && reported.is_some_and(|r| r > d.len());
        if quote == Quote::No {
            f.exception(cut);
        } else if cut {
            // The statistics do not see the frame, as when its fixed header is cut (#1345).
            f.5.io_skipped = !f.5.disabled;
            f.9.mark(HeaderPresence::SHORT);
        }
        mark_end(f);
        return;
    }
    if let Some(sg) = f.2.as_deref_mut() {
        sg.options_ok = true;
    }
    mark_end(f);
    if f.segment().is_some_and(|sg| sg.late_throw) {
        // The payload is there, for no application protocol.
        if quote == Quote::No && d.len() > hl {
            f.proto("data");
        }
        return;
    }
    if let (Some(data), Some(sg)) = (d.get(hl..), f.2.as_deref_mut()) {
        // What the follow tap sees: every captured byte after the header, RST included.
        sg.follow = true;
        sg.data_at = data.as_ptr() as usize;
        sg.data_len = data.len();
    }
    // A segment with RST set is not handed to the application protocols.
    let reset = byte(d, 13).is_some_and(|b| b & 0x04 != 0);
    if let (Some(src), Some(dst), Some(payload), false) =
        (be16(d, 0), be16(d, 2), d.get(hl..), reset)
    {
        let rep = reported.and_then(|r| r.checked_sub(hl));
        let above = f.11.len();
        tcp_app(payload, (src, dst), rep, quote, f);
        if fragmented || rep.is_some_and(|rep| rep > payload.len()) {
            f.unreassembled_from(above);
        }
    }
}

/// The segment `seg` as the protocol inside a CONNECT tunnel sees it: dissected again with the
/// ports in `seg`, its fields and layers alone.
pub(crate) fn tunnelled(payload: &[u8], seg: TcpSeg, compat: Compat, plan: &FieldPlan) -> Fields {
    let mut f = Fields::scratch_for(compat, plan);
    let (ports, rep) = ((seg.sport, seg.dport), seg.seglen);
    f.2 = Some(Box::new(seg));
    tcp_app(payload, ports, rep.map(|n| n as usize), Quote::No, &mut f);
    f
}

/// Whether HTTP reads a segment on port 80 to its end, whatever it makes of its start: it does if
/// the first byte is printable, behind one blank line if there is one (4.2.2, 4.4.7 and 4.6.4,
/// thirteen starts in front of seven contents, cut in several places). `reported`: its length.
pub(crate) fn reads_on(d: &[u8], reported: usize) -> bool {
    let rest = match d {
        [] => return false,
        // (the blank line is looked for in four bytes and more)
        [_] if reported >= 4 => return true,
        [b'\r', b'\n', rest @ ..] if reported >= 4 => rest,
        _ => d,
    };
    rest.first().is_none_or(|b| matches!(b, 0x20..=0x7e))
}

/// A TCP payload that goes to the protocol of its port, or to TLS by its heuristic. `rep`: its bytes
/// on the wire; `ntp`: whether NTP is enabled.
#[inline]
fn tcp_by_port(
    payload: &[u8],
    (src, dst): (u16, u16),
    rep: usize,
    (owner, ntp): (crate::http::Owner, bool),
    quote: Quote,
    f: &mut Fields,
) {
    let wire = rep.max(payload.len());
    match tcp_name(src, dst, f.compat(), ntp) {
        PortOwner::Named("tls") if quote == Quote::No && crate::tls::is_text(payload) => {
            // The flow table needs to know the port is TLS's: the bytes may be the
            // middle of a record.
            tls_payload(&[], 0, true, (src, dst), f);
            if crate::tls::cut_text(payload, wire) {
                f.exception(true);
            } else {
                f.proto("data");
            }
        }
        PortOwner::Named(name) => {
            let takes = name != "saphdb" || saphdb_takes(payload);
            f.proto(if takes { name } else { "data" });
            if name == "tls" {
                tls_payload(payload, wire, true, (src, dst), f);
            } else if let Some(sg) = f.2.as_deref_mut() {
                sg.waits = Waits::of(name);
            }
            // Observed: the SSH dissector wants more than four bytes.
            if name == "ssh" && rep <= 4 {
                f.exception(false);
            } else if payload.len() < rep && crate::protoports::reads_all(name, true, f.compat()) {
                f.exception(true);
            }
        }
        // (one byte of two or three is `data` all the same)
        _ if rep >= 4 && payload.len() < 4 => {
            if owner == crate::http::Owner::Other {
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.tls_data = true;
                }
            }
            f.exception(true);
        }
        // An unclaimed payload inside an ICMP quote is not a hierarchy node.
        _ if quote != Quote::No => {}
        _ if owner == crate::http::Owner::Other && crate::tls::heuristic(payload) => {
            f.proto("tls");
            tls_payload(payload, wire, false, (src, dst), f);
        }
        port => {
            if owner == crate::http::Owner::Other {
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.tls_data = true;
                }
            }
            // (RDP is on no port table, its heuristic waits on 3389 only)
            if port == PortOwner::Unnamed || [src, dst].contains(&3389) {
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.waits = Waits::Maybe;
                }
            }
            f.proto("data");
        }
    }
}

/// The payload of a segment. `reported`: its length on the wire.
#[inline]
fn tcp_app(
    payload: &[u8],
    (src, dst): (u16, u16),
    reported: Option<usize>,
    quote: Quote,
    f: &mut Fields,
) {
    let cut = reported.is_some_and(|r| r > payload.len());
    let ntp = !f
        .10
        .as_ref()
        .is_some_and(|binding| binding.ports.disabled(UdpProtocol::Ntp));
    let owner = crate::http::segment_owner(src, dst, payload, f.compat(), ntp);
    let candidate = owner == crate::http::Owner::Http;
    let hart = crate::http::hart_reached(src, dst, f.compat());
    if let Some(sg) = f.2.as_deref_mut() {
        // Where the payload is, for the reassembly (which sees it again, through the frame).
        sg.app = true;
        sg.http_candidate = candidate;
        sg.alljoyn = owner == crate::http::Owner::Alljoyn;
        sg.dns = owner == crate::http::Owner::Dns;
        sg.mdns = [src, dst].contains(&5353);
        sg.hart = hart;
        sg.cut = cut;
        sg.payload_at = payload.as_ptr() as usize;
        sg.payload_len = payload.len();
    }
    if owner == crate::http::Owner::Http2 {
        if let Some(sg) = f.2.as_deref_mut() {
            sg.http_switch = true;
        }
    }
    if candidate {
        crate::http::dissect(payload, false, cut, f);
        if cut && reads_on(payload, reported.unwrap_or(0)) {
            f.exception(true);
        }
        let read = f.7;
        if let Some(sg) = f.2.as_deref_mut() {
            sg.http_switch = read.switched;
            sg.http_read = read.read;
        }
    }
    if owner == crate::http::Owner::Ntp && !payload.is_empty() {
        ntp_udp(payload, reported.unwrap_or(payload.len()), f);
    }
    if owner == crate::http::Owner::Dns {
        let wire = reported.unwrap_or(payload.len());
        crate::dns::dissect_tcp(payload, 0, wire, [src, dst].contains(&5353), f);
    }
    if matches!(
        owner,
        crate::http::Owner::Other | crate::http::Owner::Alljoyn | crate::http::Owner::Http2
    ) && !payload.is_empty()
    {
        let rep = reported.unwrap_or(payload.len());
        match owner {
            crate::http::Owner::Http2 => f.proto("http2"),
            crate::http::Owner::Alljoyn => {
                f.proto("ardp");
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.waits = Waits::Maybe;
                }
            }
            _ => tcp_by_port(payload, (src, dst), rep, (owner, ntp), quote, f),
        }
    }
}

#[cfg(test)]
mod ah_tests {
    use super::{Fields, authentication_header};

    #[test]
    fn the_headers_are_walked_to_the_protocol_behind_them() {
        // Two headers (12 and 16 bytes), then a UDP header.
        let mut data = vec![51, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];
        data.extend_from_slice(&[17, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 9, 9, 9, 9]);
        data.extend_from_slice(&[0, 53, 0, 53, 0, 8, 0, 0]);
        let mut fields = Fields::default();
        let rest = super::ah_chain(51, &data, Some(data.len()), false, false, &mut fields);
        let (proto, payload, reported) = rest.expect("complete headers");
        assert_eq!((proto, payload.len(), reported), (17, 8, Some(8)));
        assert_eq!(fields.get_all("ah.next_header").count(), 2);
        assert_eq!(fields.get("ah.icv"), Some("<MISSING>"));
        // A header cut inside its check value stops the walk.
        let mut fields = Fields::default();
        let cut = data.get(..20).unwrap_or_default();
        assert!(super::ah_chain(51, cut, Some(data.len()), false, false, &mut fields).is_none());
        // A quote is not walked.
        let mut fields = Fields::default();
        let kept = super::ah_chain(51, &data, Some(data.len()), true, false, &mut fields);
        assert_eq!(kept.map(|r| r.0), Some(51));
    }

    #[test]
    fn ipv6_extension_headers_behind_ah_are_dissected() {
        let ah = |next: u8, len_words: u8| {
            let size = (usize::from(len_words) + 2) * 4;
            let mut h = vec![next, len_words, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9];
            h.resize(size, 0xab);
            h
        };
        let opt_hdr = |next: u8| vec![next, 0, 1, 4, 0, 0, 0, 0];
        let udp = [0x03, 0xe8, 0x07, 0xd0, 0, 12, 0, 0, b'a', b'b', b'c', b'd'];
        let icmpv6 = [128, 0, 0, 0, 0, 1, 0, 2, b'p', b'i', b'n', b'g'];
        let wrap = |nh: u8, payload: &[u8]| {
            let mut pkt = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
            let plen = u16::try_from(payload.len()).unwrap_or(0).to_be_bytes();
            pkt.extend([0x60, 0, 0, 0, plen[0], plen[1], nh, 64]);
            pkt.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            pkt.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            pkt.extend(payload);
            pkt
        };
        let dissect = |pkt: &[u8]| {
            let fr = crate::Frame {
                number: 1,
                ts_sec: 1,
                ts_nsec: 0,
                orig_len: u32::try_from(pkt.len()).unwrap_or(0),
                linktype: 1,
                data: pkt,
            };
            super::dissect_as(&fr, super::Compat::V46)
        };

        // Destination options and hop-by-hop options behind AH continue to UDP.
        for ext_nh in [0u8, 60] {
            let pkt = wrap(51, &[ah(ext_nh, 4), opt_hdr(17), udp.to_vec()].concat());
            let f = dissect(&pkt);
            assert_eq!(f.get("udp.srcport"), Some("1000"), "ext {ext_nh}");
            assert_eq!(f.get("udp.dstport"), Some("2000"), "ext {ext_nh}");
            assert_eq!(f.get_all("ah.next_header").count(), 1, "ext {ext_nh}");
            assert_eq!(
                f.chain(),
                ["eth", "ipv6", "ah", "udp", "data"],
                "ext {ext_nh}"
            );
        }
        // Chained AH followed by destination options and ICMPv6.
        let pkt = wrap(
            51,
            &[ah(51, 1), ah(60, 2), opt_hdr(58), icmpv6.to_vec()].concat(),
        );
        let f = dissect(&pkt);
        assert_eq!(f.get_all("ah.next_header").count(), 2);
        assert_eq!(f.get("icmpv6.type"), Some("128"));
        // Destination options before AH still work.
        let pkt = wrap(60, &[opt_hdr(51), ah(17, 4), udp.to_vec()].concat());
        let f = dissect(&pkt);
        assert_eq!(f.get("udp.srcport"), Some("1000"));
        // Truncated AH still records the IP tap and throws malformed/short.
        let pkt = wrap(51, &[60, 4, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9, 1, 2]);
        let f = dissect(&pkt);
        assert_eq!(f.5.ip.len(), 1);
        assert!(f.thrown());
    }

    #[test]
    fn fixed_fields_appear_only_at_complete_boundaries() {
        let header = [59, 4, 0, 0, 0, 0, 0, 1, 255, 255, 255, 255];
        for end in 0..=header.len() {
            let mut fields = Fields::default();
            authentication_header(
                header.get(..end).unwrap_or_default(),
                None,
                false,
                &mut fields,
            );
            assert_eq!(fields.get("ah.next_header"), (end >= 2).then_some("59"));
            assert_eq!(fields.get("ah.length"), (end >= 2).then_some("4"));
            assert_eq!(fields.get("ah.spi"), (end >= 8).then_some("0x00000001"));
            assert_eq!(
                fields.get("ah.sequence"),
                (end >= 12).then_some("4294967295")
            );
        }
    }
}

#[cfg(test)]
mod address_tests {
    use super::{ipv4_addr, mac};
    use std::net::Ipv4Addr;

    #[test]
    fn every_octet_matches_standard_formatting() {
        for octet in 0..=u8::MAX {
            let ip = [0, octet, 100, 255];
            assert_eq!(ipv4_addr(&ip), Ipv4Addr::from(ip).to_string());
            assert_eq!(
                mac(&[0, 1, octet, 10, 16, 255]),
                format!("00:01:{octet:02x}:0a:10:ff")
            );
        }
    }
}

#[cfg(test)]
mod reuse_tests {
    use super::{Compat, Fields, Frame, dissect_as, dissect_into};

    #[test]
    fn reuse_clears_fields_and_taps_between_packets() {
        let packet = Frame {
            number: 1,
            ts_sec: 0,
            ts_nsec: 0,
            linktype: 101,
            orig_len: 28,
            data: &[
                0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2,
                0, 8, 0, 0,
            ],
        };
        let mut fields = Fields::default();
        let reference = dissect_as(&packet, Compat::V46);
        for enabled in [true, false, true] {
            dissect_into(&packet, Compat::V46, &mut fields, enabled);
            assert_eq!(fields.0, reference.0);
            assert_eq!(fields.5.ip.len(), usize::from(enabled));
            assert_eq!(fields.5.udp.len(), usize::from(enabled));
        }
        let capacity = fields.0.capacity();
        let empty = Frame {
            data: &[],
            orig_len: 0,
            ..packet
        };
        dissect_into(&empty, Compat::V42, &mut fields, true);
        assert_eq!(fields.0, dissect_as(&empty, Compat::V42).0);
        assert_eq!(fields.0.capacity(), capacity);
        assert!(fields.5.ip.is_empty() && fields.5.udp.is_empty());
    }

    /// The TCP segment's allocation of the frame before is filled again, not left as it was (#767).
    #[test]
    fn a_reused_fields_has_the_segment_of_its_frame() {
        let tcp = |seq: u8, sport: u8, flags: u8| -> Vec<u8> {
            let mut d = vec![
                0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, sport, 0,
                80, 0, 0, 0, seq, 0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0,
            ];
            d.truncate(40);
            d
        };
        let udp = [
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2, 0, 8,
            0, 0,
        ];
        let packets = [
            tcp(1, 10, 2),
            udp.to_vec(),
            tcp(9, 11, 16),
            tcp(5, 12, 24),
            udp.to_vec(),
        ];
        let mut reused = Fields::default();
        for (number, data) in packets.iter().cycle().take(20).enumerate() {
            let frame = Frame {
                number: number as u64 + 1,
                ts_sec: 0,
                ts_nsec: 0,
                linktype: 101,
                orig_len: data.len() as u32,
                data,
            };
            let mut fresh = Fields::default();
            dissect_into(&frame, Compat::V46, &mut fresh, true);
            dissect_into(&frame, Compat::V46, &mut reused, true);
            assert_eq!(reused.0, fresh.0, "frame {number}");
            assert_eq!(
                format!("{:?}", reused.segment()),
                format!("{:?}", fresh.segment()),
                "frame {number}"
            );
        }
        assert!(reused.segment().is_none(), "the last frame is UDP");
    }

    #[test]
    fn quotes_cut_by_the_snap_length() {
        let quote_cut_short = |data: &[u8], reported, v6, kind| {
            super::quote_cut_short(data, reported, v6, kind, Compat::V46)
        };
        let udp = |n: usize| -> Vec<u8> {
            let mut q = vec![
                0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
            ];
            q.extend([0, 1, 0, 2, 0, 8, 0, 0]);
            q.truncate(n);
            q
        };
        // cut inside the quoted UDP header: lost; whole: counted
        assert!(quote_cut_short(&udp(24), Some(28), false, Some(3)));
        assert!(!quote_cut_short(&udp(28), Some(28), false, Some(3)));
        let mut fragment = udp(20);
        fragment[7] = 5;
        assert!(!quote_cut_short(&fragment, Some(28), false, Some(3)));
        fragment.truncate(19);
        assert!(quote_cut_short(&fragment, Some(28), false, Some(3)));
        // nothing quoted: lost only for ICMPv6 and redirects
        assert!(quote_cut_short(&[], Some(0), true, Some(1)));
        assert!(quote_cut_short(&[], Some(0), false, Some(5)));
        assert!(!quote_cut_short(&[], Some(0), false, Some(3)));
        // a protocol tshark does not know, behind a complete header: counted
        let mut other = udp(24);
        other[9] = 253;
        assert!(!quote_cut_short(&other, Some(28), false, Some(3)));
        // an IPv4 packet quoted in ICMPv6 is never a problem
        assert!(!quote_cut_short(&udp(24), Some(28), true, Some(1)));
    }

    #[test]
    fn bridged_ethernet_needs_the_complete_inner_header() {
        let mut data = vec![0; 12];
        data.extend([
            8, 0, 0x45, 0, 0, 38, 0, 0, 0, 0, 64, 47, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
        ]);
        data.extend([0, 0, 0x65, 0x58]);
        data.extend([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x88, 0xb5]);
        let mut fields = Fields::default();
        for (size, enabled, expected) in [(52, true, 2), (51, true, 1), (52, false, 0)] {
            let frame = Frame {
                number: 1,
                ts_sec: 0,
                ts_nsec: 0,
                linktype: 1,
                orig_len: 52,
                data: data.get(..size).unwrap_or_default(),
            };
            dissect_into(&frame, Compat::V46, &mut fields, enabled);
            assert_eq!(fields.5.eth.len(), expected);
            assert_eq!(
                fields.get_all("eth.src").count(),
                if size == 52 { 2 } else { 1 }
            );
        }
    }

    #[test]
    fn reuse_clears_the_ethernet_tap() {
        let mut data = [0u8; 14];
        data[13] = 0x01;
        let frame = Frame {
            number: 1,
            ts_sec: 0,
            ts_nsec: 0,
            linktype: 1,
            orig_len: 14,
            data: &data,
        };
        let mut fields = Fields::default();
        for enabled in [true, true, false, true] {
            dissect_into(&frame, Compat::V46, &mut fields, enabled);
            assert_eq!(fields.5.eth.len(), usize::from(enabled));
        }
    }

    #[test]
    fn narrow_stats_plan_keeps_taps_without_rendering_all_fields() {
        let data = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17,
            0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2, 0, 8, 0, 0,
        ];
        let frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            linktype: 1,
            orig_len: data.len() as u32,
            data: &data,
        };

        let narrow = super::FieldPlan::new(std::iter::empty()).with_narrow_stats();
        let mut fields = Fields::default();
        narrow.extract_with_flags(&frame, Compat::V46, &mut fields, true, None, 0);
        assert_eq!(fields.0, []);
        assert_eq!(fields.chain(), &["eth", "ip", "udp"]);
        assert_eq!(fields.5.eth.len(), 1);
        assert_eq!(fields.5.ip.len(), 1);
        assert_eq!(fields.5.udp.len(), 1);

        let ordinary = super::FieldPlan::new(std::iter::empty());
        let mut fields = Fields::default();
        ordinary.extract_with_flags(&frame, Compat::V46, &mut fields, true, None, 0);
        assert!(fields.0.iter().any(|(name, _)| *name == "udp.srcport"));
    }
}

#[cfg(test)]
mod cut_udp_payload_tests {
    use super::{Compat, heuristics_need};

    #[test]
    fn heuristics_read_the_first_bytes() {
        let need = |payload: &[u8], n| {
            [Compat::V42, Compat::V44].map(|compat| heuristics_need(payload, n, true, compat))
        };
        // #204: a payload of 0x20 and eleven zeros is looked at as a whole on 4.4 and 4.6.
        assert_eq!(need(&[0x20, 0, 0, 0], 12), [4, 12]);
        assert_eq!(need(&[0x40, 0, 0, 0], 13), [10, 10]);
        assert_eq!(need(&[0x40, 0, 8, 0], 13), [4, 4]);
        // #1355: lengths, and the counts of a DNS message.
        assert_eq!([1, 3, 4].map(|n| need(&[], n)[0]), [1, 1, 4]);
        assert_eq!([12, 13].map(|n| need(&[0; 4], n)[0]), [4, 10]);
        assert_eq!([101, 102].map(|n| need(b"text", n)[0]), [4, 6]);
        let query = [1, 2, 1, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!([9, 10].map(|cut| need(&query[..cut], 40)[0]), [10, 12]);
        assert_eq!(heuristics_need(&query, 40, false, Compat::V42), 4);
    }
}

#[cfg(test)]
mod mpls_tests {
    use super::{Fields, mpls};

    #[test]
    fn unterminated_stack_has_bounded_field_count() {
        let mut fields = Fields::default();
        let data = [0, 1, 0, 64].repeat(1000);
        mpls(&data, &mut fields);
        assert_eq!(fields.get_all("mpls.label").count(), 64);
        assert_eq!(fields.get_all("mpls.ttl").count(), 64);
    }
}

#[cfg(test)]
mod quoted_fragment_tests {
    use super::Fields;

    fn fields() -> Fields {
        let mut f = Fields::default();
        for name in ["a", "b", "c", "d"] {
            f.set(name, 1);
        }
        f.11.extend(["eth", "ip", "icmp", "ip", "udp"]);
        f
    }

    #[test]
    fn cut_span_removes_the_stretch_only() {
        let mut f = fields();
        f.cut_span((1, 3, 0), (3, 5, 0));
        let names: Vec<_> = f.0.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["a", "d"]);
        assert_eq!(f.11, ["eth", "ip", "icmp"]);
    }

    #[test]
    fn cut_span_beyond_the_lists_is_clamped() {
        // A plan that keeps fewer fields than the dissection that made the span.
        let mut f = fields();
        f.cut_span((2, 4, 9), (40, 50, 90));
        assert_eq!(f.0.len(), 2);
        assert_eq!(f.11.len(), 4);
    }

    #[test]
    fn cut_span_starting_after_the_end_does_nothing() {
        let mut f = fields();
        f.cut_span((10, 10, 10), (20, 20, 20));
        assert_eq!(f.0.len(), 4);
        assert_eq!(f.11.len(), 5);
    }

    #[test]
    fn a_span_that_ends_before_it_starts_does_nothing() {
        let mut f = fields();
        f.cut_span((3, 4, 0), (1, 2, 0));
        assert_eq!(f.0.len(), 4);
    }
}

#[cfg(test)]
mod reassembled_extensions_tests {
    use super::{Addr, Compat, Fields, reassembled_extensions};

    fn fields() -> Fields {
        let mut f = Fields::scratch(Compat::V42);
        f.3 = Some((Addr::new(&[1; 16]).unwrap(), Addr::new(&[2; 16]).unwrap()));
        f
    }

    #[test]
    fn options_and_routing_headers_lead_to_the_upper_layer() {
        // Destination options (PadN), then a type 2 routing header with one segment left.
        let mut data = vec![43, 0, 1, 4, 0, 0, 0, 0];
        data.extend_from_slice(&[58, 2, 2, 1, 0, 0, 0, 0]);
        data.extend_from_slice(&[9; 16]);
        data.extend_from_slice(&[128, 0, 0, 0]);
        let mut f = fields();
        let (nh, rest) = reassembled_extensions(60, &data, &mut f).expect("walked");
        assert_eq!((nh, rest), (58, &[128, 0, 0, 0][..]));
        // The segment left puts the address of the routing header in place of the destination.
        assert_eq!(f.3.map(|(_, dst)| dst), Addr::new(&[9; 16]));
    }

    #[test]
    fn a_header_that_runs_past_the_data_ends_the_walk() {
        let mut f = fields();
        assert!(reassembled_extensions(60, &[58, 3, 1, 0], &mut f).is_none());
        // A routing header too short for its type is an exception too.
        let mut f = fields();
        assert!(reassembled_extensions(43, &[58, 0, 2, 0, 0, 0, 0, 0], &mut f).is_none());
    }

    #[test]
    fn no_extension_header_leaves_the_protocol_as_it_is() {
        let mut f = fields();
        let (nh, rest) = reassembled_extensions(58, &[1, 2, 3], &mut f).expect("no headers");
        assert_eq!((nh, rest), (58, &[1, 2, 3][..]));
    }
}

#[cfg(test)]
mod openvpn_tests {
    use super::{Compat, Fields, openvpn_udp};

    fn control() -> [u8; 83] {
        let mut payload = [0; 83];
        payload[0] = 0x3d;
        payload[9] = 3;
        payload[10] = 0x23;
        payload[12] = 0x49;
        payload[13] = 0x5a;
        payload[37] = 7;
        payload
    }

    #[test]
    fn measured_complete_alternate_layout_array_overrun() {
        let mut payload = control();
        for compat in [Compat::V46Early, Compat::V46] {
            let mut f = Fields::scratch(compat);
            openvpn_udp(&payload[..43], 43, &mut f);
            assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);
            assert!(f.fieldless_protocol("_ws.malformed"));
            assert!(!f.fieldless_protocol("_ws.short"));

            let mut f = Fields::scratch(compat);
            openvpn_udp(&payload, 83, &mut f);
            assert_eq!(f.chain(), &["openvpn"]);
            assert!(!f.fieldless_protocol("_ws.malformed"));
        }
        payload[37] = 0;
        let mut f = Fields::default();
        openvpn_udp(&payload[..43], 43, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
    }

    #[test]
    fn measured_complete_plain_layout_array_overrun() {
        let mut payload = control();
        // One of the first three ID bytes, plus the fourth: plain layout.
        payload[12] = 0;
        payload[9] = 128;
        for compat in [Compat::V46Early, Compat::V46] {
            for length in [43, 83] {
                let mut f = Fields::scratch(compat);
                let datagram = payload.get(..length).unwrap_or_default();
                openvpn_udp(datagram, length, &mut f);
                assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);
                assert!(f.fieldless_protocol("_ws.malformed"));
                assert!(!f.fieldless_protocol("_ws.short"));
            }
        }
        for (captured, reported) in [(37, 37), (14, 37)] {
            let mut f = Fields::default();
            openvpn_udp(
                payload.get(..captured).unwrap_or_default(),
                reported,
                &mut f,
            );
            assert_eq!(f.chain(), &["openvpn"]);
        }
        // The alternate count overflows 43 bytes, but is not selected here.
        for count in [0, 3] {
            payload[9] = count;
            let mut f = Fields::default();
            openvpn_udp(&payload[..43], 43, &mut f);
            assert_eq!(f.chain(), &["openvpn"]);
            assert!(!f.fieldless_protocol("_ws.malformed"));
        }
    }

    #[test]
    fn measured_short_complete_boundaries() {
        let mut payload = control();
        for compat in [Compat::V46Early, Compat::V46] {
            for length in [9, 10, 11, 12, 14, 16, 20, 24, 26, 28, 30, 32] {
                let mut f = Fields::scratch(compat);
                openvpn_udp(&payload[..length], length, &mut f);
                assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);
                assert!(f.fieldless_protocol("_ws.malformed"));
                assert!(!f.fieldless_protocol("_ws.short"));
            }
            // A complete alternate-prefix HMAC ends at 29 bytes and is not malformed.
            let complete_hmac = payload;
            let mut f = Fields::scratch(compat);
            openvpn_udp(&complete_hmac[..29], 29, &mut f);
            assert_eq!(f.chain(), &["openvpn"]);

            let mut plain = payload;
            plain[12] = 0;
            let mut f = Fields::scratch(compat);
            openvpn_udp(&plain[..14], 14, &mut f);
            assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);

            plain[9] = 1;
            for (bytes, length) in [
                (&plain[..14], 14),
                (&payload[..33], 33),
                (&payload[..36], 36),
                (&payload[..37], 37),
            ] {
                let mut f = Fields::scratch(compat);
                openvpn_udp(bytes, length, &mut f);
                assert_eq!(f.chain(), &["openvpn"]);
            }

            let mut f = Fields::scratch(compat);
            openvpn_udp(&payload[..14], 37, &mut f);
            assert_eq!(f.chain(), &["openvpn"]);
        }

        let mut f = Fields::scratch(Compat::V42);
        openvpn_udp(&payload[..14], 14, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);

        let mut f = Fields::scratch(Compat::V46);
        f.16 = Some(14);
        openvpn_udp(&payload[..14], 14, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);

        payload[0] = 0x83;
        let mut f = Fields::scratch(Compat::V46);
        openvpn_udp(&payload[..14], 14, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
    }

    #[test]
    fn measured_snapshot_read_order() {
        let mut payload = control();
        for compat in [Compat::V46Early, Compat::V46] {
            for count in [10, 60, 255] {
                payload[37] = count;
                for (captured, reported, exception) in [
                    (14, 76, "_ws.short"),
                    (38, 76, "_ws.short"),
                    (46, 76, "_ws.short"),
                    (74, 76, "_ws.malformed"),
                    (74, 78, "_ws.short"),
                ] {
                    let mut f = Fields::scratch(compat);
                    openvpn_udp(&payload[..captured], reported, &mut f);
                    assert_eq!(f.chain(), &["openvpn", exception]);
                    assert!(f.fieldless_protocol(exception));
                }
            }
            payload[37] = 7;
            let mut f = Fields::scratch(compat);
            openvpn_udp(&payload[..74], 76, &mut f);
            assert_eq!(f.chain(), &["openvpn", "_ws.short"]);

            // The same capture cut in the complementary plain layout.
            let mut plain = payload;
            plain[12] = 0;
            plain[9] = 128;
            let mut f = Fields::scratch(compat);
            openvpn_udp(&plain[..43], 83, &mut f);
            assert_eq!(f.chain(), &["openvpn", "_ws.short"]);
        }

        let mut f = Fields::scratch(Compat::V42);
        openvpn_udp(&payload[..43], 83, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);

        let mut f = Fields::scratch(Compat::V46);
        f.16 = Some(83);
        openvpn_udp(&payload[..43], 83, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);

        payload[0] = 0x83;
        let mut f = Fields::scratch(Compat::V46);
        openvpn_udp(&payload[..43], 83, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
    }

    #[test]
    fn unmeasured_layouts_keep_the_previous_boundary() {
        let payload = control();
        for (offset, value) in [(0, 0x83), (9, 0), (10, 0), (12, 0)] {
            let mut changed = payload;
            changed[offset] = value;
            let mut f = Fields::default();
            openvpn_udp(&changed[..43], 43, &mut f);
            assert_eq!(f.chain(), &["openvpn"]);
        }
        for (captured, reported) in [(37, 37), (14, 37)] {
            let mut f = Fields::default();
            openvpn_udp(&payload[..captured], reported, &mut f);
            assert_eq!(f.chain(), &["openvpn"]);
        }
        let mut f = Fields::scratch(Compat::V46);
        f.16 = Some(43);
        openvpn_udp(&payload[..43], 43, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);

        let mut f = Fields::scratch(Compat::V42);
        openvpn_udp(&payload[..43], 43, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
    }
}

#[cfg(test)]
mod udp_ports_tests {
    use super::{DnsPorts, UdpPorts, UdpProtocol};

    #[test]
    fn default_has_no_bindings_and_nothing_disabled() {
        let ports = UdpPorts::default();
        assert_eq!(ports.lookup(53), None);
        assert_eq!(ports.selected(53, 5353), None);
        assert!(!ports.skip_port(5353));
        assert!(!ports.has_ssdp());
        assert!(!ports.no_dns_heuristic);
        assert_eq!(ports.disabled_mask, 0);
    }

    #[test]
    fn single_range_is_inclusive_and_allocation_free() {
        let ports = UdpPorts::new(1000, 1002);
        assert!(ports.extra.is_none());
        assert_eq!(ports.lookup(999), None);
        assert_eq!(ports.lookup(1000), Some(UdpProtocol::Dns));
        assert_eq!(ports.lookup(1002), Some(UdpProtocol::Dns));
        assert_eq!(ports.lookup(1003), None);
        let alias: DnsPorts = ports.clone();
        assert_eq!(alias, ports);
    }

    #[test]
    fn range_endpoints_include_zero_and_max() {
        let mut ports = UdpPorts::binding(0, 0, UdpProtocol::Data);
        ports.bind(65535, 65535, UdpProtocol::Ntp);
        assert_eq!(ports.lookup(0), Some(UdpProtocol::Data));
        assert_eq!(ports.lookup(1), None);
        assert_eq!(ports.lookup(65534), None);
        assert_eq!(ports.lookup(65535), Some(UdpProtocol::Ntp));
    }

    #[test]
    fn reversed_first_range_matches_nothing_but_takes_the_first_slot() {
        let mut ports = UdpPorts::new(20, 10);
        assert_eq!(ports.lookup(10), None);
        assert_eq!(ports.lookup(15), None);
        assert_eq!(ports.lookup(20), None);
        assert!(ports.first.is_some());
        ports.include(5, 6);
        assert!(ports.extra.is_some());
        assert_eq!(ports.lookup(5), Some(UdpProtocol::Dns));
    }

    #[test]
    fn reversed_later_range_has_no_effect() {
        let mut ports = UdpPorts::new(10, 20);
        ports.include(40, 30);
        assert_eq!(ports.lookup(30), None);
        assert_eq!(ports.lookup(35), None);
        assert_eq!(ports.lookup(40), None);
        assert_eq!(ports.lookup(15), Some(UdpProtocol::Dns));
    }

    #[test]
    fn later_rule_replaces_earlier_binding_on_overlap() {
        let mut ports = UdpPorts::binding(100, 200, UdpProtocol::Dns);
        ports.bind(150, 250, UdpProtocol::Ntp);
        assert_eq!(ports.lookup(100), Some(UdpProtocol::Dns));
        assert_eq!(ports.lookup(149), Some(UdpProtocol::Dns));
        assert_eq!(ports.lookup(150), Some(UdpProtocol::Ntp));
        assert_eq!(ports.lookup(200), Some(UdpProtocol::Ntp));
        assert_eq!(ports.lookup(250), Some(UdpProtocol::Ntp));
        assert_eq!(ports.lookup(251), None);
        ports.bind(0, 1000, UdpProtocol::Data);
        assert_eq!(ports.lookup(120), Some(UdpProtocol::Data));
        assert_eq!(ports.lookup(1000), Some(UdpProtocol::Data));
    }

    #[test]
    fn selected_prefers_the_lower_port_and_skips_disabled_protocols() {
        let mut ports = UdpPorts::binding(10, 10, UdpProtocol::Dns);
        ports.bind(20, 20, UdpProtocol::Ntp);
        assert_eq!(ports.selected(20, 10), Some(UdpProtocol::Dns));
        assert_eq!(ports.selected(10, 20), Some(UdpProtocol::Dns));
        assert_eq!(ports.selected(30, 20), Some(UdpProtocol::Ntp));
        assert_eq!(ports.selected(30, 31), None);
        ports.set_ntp(false);
        assert_eq!(ports.selected(30, 20), None);
        assert_eq!(ports.selected(20, 10), Some(UdpProtocol::Dns));
        ports.set_ntp(true);
        assert_eq!(ports.selected(30, 20), Some(UdpProtocol::Ntp));
    }

    #[test]
    fn default_ports_are_skipped_only_when_their_protocol_is_disabled() {
        let mut ports = UdpPorts::default();
        ports.set_dhcp(false);
        assert!(ports.skip_port(67) && ports.skip_port(68));
        ports.set_ntp(false);
        assert!(ports.skip_port(123));
        ports.set_mdns(false);
        assert!(ports.skip_port(5353) && !ports.skip_port(5355));
        ports.set_llmnr(false);
        assert!(ports.skip_port(5355));
        ports.set_ssdp(false);
        assert!(ports.skip_port(1900));
        ports.set_vxlan(false);
        assert!(ports.skip_port(4789) && ports.skip_port(8472));
        assert!(!ports.skip_port(53));
        ports.set_dhcp(true);
        assert!(!ports.skip_port(67) && ports.skip_port(123));
    }

    #[test]
    fn explicit_binding_overrides_the_default_port_policy() {
        let mut ports = UdpPorts::binding(67, 67, UdpProtocol::Ntp);
        ports.set_dhcp(false);
        assert!(!ports.skip_port(67));
        assert!(ports.skip_port(68));
        ports.set_ntp(false);
        assert!(ports.skip_port(67));
    }

    #[test]
    fn has_ssdp_follows_bindings_and_the_disabled_flag() {
        let mut ports = UdpPorts::new(1, 2);
        assert!(!ports.has_ssdp());
        ports.bind(1900, 1900, UdpProtocol::Ssdp);
        assert!(ports.has_ssdp());
        ports.set_ssdp(false);
        assert!(!ports.has_ssdp());
        ports.set_ssdp(true);
        assert!(ports.has_ssdp());
        let first = UdpPorts::binding(5, 6, UdpProtocol::Ssdp);
        assert!(first.extra.is_none() && first.has_ssdp());
    }

    #[test]
    fn dns_heuristic_flag_is_independent_of_the_bindings() {
        let mut ports = UdpPorts::new(53, 53);
        ports.disable_dns_heuristic();
        assert!(ports.no_dns_heuristic);
        assert_eq!(ports.lookup(53), Some(UdpProtocol::Dns));
        assert_eq!(ports.disabled_mask, 0);
    }

    #[test]
    fn clones_do_not_share_later_changes() {
        let mut original = UdpPorts::new(10, 10);
        original.bind(20, 20, UdpProtocol::Ntp);
        let mut copy = original.clone();
        copy.bind(30, 30, UdpProtocol::Ssdp);
        copy.set_ntp(false);
        copy.disable_dns_heuristic();
        assert_eq!(original.lookup(30), None);
        assert_eq!(copy.lookup(30), Some(UdpProtocol::Ssdp));
        assert_eq!(original.selected(20, 21), Some(UdpProtocol::Ntp));
        assert_eq!(copy.selected(20, 21), None);
        assert!(!original.no_dns_heuristic && copy.no_dns_heuristic);
        assert!(!original.has_ssdp() && copy.has_ssdp());
    }

    #[test]
    fn every_protocol_has_its_own_disable_bit() {
        let all = [
            UdpProtocol::Data,
            UdpProtocol::Dns,
            UdpProtocol::Mdns,
            UdpProtocol::Llmnr,
            UdpProtocol::Dhcp,
            UdpProtocol::Ntp,
            UdpProtocol::Ssdp,
            UdpProtocol::Vxlan,
        ];
        let mut bits = 0u32;
        for protocol in all {
            bits |= 1 << protocol as u32;
        }
        assert_eq!(bits.count_ones(), 8);
    }
}
