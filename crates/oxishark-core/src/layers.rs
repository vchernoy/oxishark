//! The bytes of protocols, for display filters that read them: `tcp contains "x"`, `udp[0:2]`.
//!
//! A dissector notes the data it was given among the fields, under a name that no output knows and
//! that starts like the names of its fields. So the note stays with them when a message moves to
//! another frame or is taken back. Nothing is noted unless the plan asks for one of these names.

use crate::Compat;
use crate::dissect::{Fields, hex_text};

/// The protocols and the names of their notes.
pub const LAYERS: &[(&str, &str)] = &[
    ("eth", "eth.@"),
    ("vlan", "vlan.@"),
    ("arp", "arp.@"),
    ("ip", "ip.@"),
    ("ipv6", "ipv6.@"),
    ("icmp", "icmp.@"),
    ("icmpv6", "icmpv6.@"),
    ("tcp", "tcp.@"),
    ("udp", "udp.@"),
    ("dns", "dns.@"),
    ("mdns", "mdns.@"),
    ("llmnr", "llmnr.@"),
    ("dhcp", "dhcp.@"),
    ("dhcpv6", "dhcpv6.@"),
    ("ntp", "ntp.@"),
];

/// How many `DHCPv6` messages inside each other are noted. A real one passes at most 32 relays.
const MAX_RELAYS: usize = 32;

/// Whether `name` is the name of a note.
#[must_use]
pub fn is_note(name: &str) -> bool {
    name.ends_with(".@")
}

/// What a note says: the length of the protocol, which for most is that of the header, and the
/// data its dissector was given.
#[must_use]
pub fn read(note: &str) -> Option<(usize, Vec<u8>)> {
    let (length, hex) = note.split_once(':')?;
    Some((length.parse().ok()?, bytes(hex)?))
}

/// The bytes that `hex` writes with two digits each.
pub(crate) fn bytes(hex: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let pairs = hex.as_bytes().chunks_exact(2);
    let byte = |pair: &[u8]| match pair {
        [high, low] => Some(digit(*high)? << 4 | digit(*low)?),
        _ => None,
    };
    pairs.map(byte).collect()
}

/// The length of an IPv4 header that starts with the byte `b0`. An Ethernet type leads to the
/// dissector of IPv4 whatever the version is (`typed`), every other way asks for the version first:
/// 6 is no `ip` layer at all there.
fn ipv4_length(b0: u8, typed: bool) -> Option<usize> {
    match b0 >> 4 {
        version if version == 4 || typed => Some(usize::from(b0 & 0x0f) * 4),
        6 => None,
        _ => Some(1),
    }
}

/// The bytes of an IPv4 packet whose first one is `b0`, without what follows it in the frame. A
/// total length that is shorter than the header says nothing.
fn ipv4_data(d: &[u8], b0: u8) -> &[u8] {
    let header = usize::from(b0 & 0x0f) * 4;
    match (b0 >> 4, length_at(d, 2), length_at(d, 4)) {
        (4, Some(total), _) if header >= 20 && total >= header => d.get(..total).unwrap_or(d),
        (6, _, Some(payload)) => d.get(..40 + payload).unwrap_or(d),
        _ => d,
    }
}

fn length_at(d: &[u8], at: usize) -> Option<usize> {
    let bytes = d.get(at..at + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes).into())
}

/// The length of the headers of an IPv6 packet with its extension headers, in a frame with
/// `reported` bytes of it. A fragment in an ICMP error (`quoted`) ends them.
fn ipv6_length(d: &[u8], reported: usize, quoted: bool, compat: Compat) -> usize {
    let stated = length_at(d, 4).map_or(reported, |length| 40 + length);
    let next = d.get(6).filter(|_| is_version_6(d)).copied();
    let ends = (reported.min(stated), stated);
    let walked = extensions(d, 40, ends, next.unwrap_or(59), quoted);
    headers_length(walked, 40, d.len(), compat)
}

/// The bytes of an IPv6 packet, without what follows it in the frame.
fn ipv6_data(d: &[u8]) -> &[u8] {
    let payload = length_at(d, 4).filter(|_| is_version_6(d));
    payload.and_then(|length| d.get(..40 + length)).unwrap_or(d)
}

fn is_version_6(d: &[u8]) -> bool {
    d.first().is_some_and(|b| b >> 4 == 6)
}

/// What `tshark` takes for the length when the walk over the headers ended `at` a place, maybe
/// because there is no further header (`complete`): up to 4.2 it knows only a complete chain, later
/// what it came to, and 4.4 always reads the first header alone.
fn headers_length(
    (at, complete): (usize, bool),
    start: usize,
    captured: usize,
    compat: Compat,
) -> usize {
    match compat {
        Compat::V44 => 40,
        _ if complete => at,
        Compat::V40 | Compat::V42 => 40,
        _ => at.min(captured).max(start),
    }
}

/// Walks the extension headers from `at`, where the one with the number `next` starts: where that
/// ended, and whether at the protocol above. The packet ends at `claimed`, or at `stated` if what
/// it is in would have room for it. `stop` ends the walk behind a fragment header too.
fn extensions(
    d: &[u8],
    mut at: usize,
    (claimed, stated): (usize, usize),
    mut next: u8,
    stop: bool,
) -> (usize, bool) {
    let end = claimed.min(d.len());
    while matches!(next, 0 | 43 | 44 | 51 | 60) {
        let (Some(&after), Some(&size), true) = (d.get(at), d.get(at + 1), at + 2 <= end) else {
            return (at, false);
        };
        let size = match next {
            44 => 8,
            51 => (usize::from(size) + 2) * 4,
            _ => (usize::from(size) + 1) * 8,
        };
        if next == 44 {
            if at + size > end {
                return (at, false);
            }
            let word = length_at(d, at + 2).unwrap_or_default();
            if word & 0xfff9 != 0 && stated == at + size {
                return (stated, true);
            }
            if word & 0xfff8 != 0 || word & 1 != 0 && stop {
                return (at + size, false);
            }
        }
        (at, next) = (at + size, after);
        if at > end {
            return (at, false);
        }
    }
    (at, true)
}

/// Collects the `DHCPv6` messages in the options of `d`, in the order in which they start, down to
/// the given depth. An option that is not all there ends the list.
fn relayed<'a>(d: &'a [u8], depth: usize, found: &mut Vec<&'a [u8]>) {
    // (behind the addresses of a relay or the number of a transaction)
    let relay = d.first().is_some_and(|kind| matches!(kind, 12 | 13));
    let mut at = if relay { 34 } else { 4 };
    while let Some((code, length)) = length_at(d, at).zip(length_at(d, at + 2)) {
        let Some(option) = d.get(at + 4..at + 4 + length) else {
            return;
        };
        if code == 9 && !option.is_empty() && depth > 0 {
            found.push(option);
            relayed(option, depth - 1, found);
        }
        at += 4 + length;
    }
}

impl Fields {
    /// Corrects the length of the last IPv6 layer, whose packet is a fragment that waits for the
    /// others or completes its datagram: then `whole` is the protocol in the fragment header and
    /// the bytes of the datagram.
    pub(crate) fn fragment_layer(&mut self, whole: Option<(u8, &[u8])>) {
        let compat = self.1;
        let mut notes = self.0.iter_mut().rev();
        let Some((_, note)) = notes.find(|(name, _)| *name == "ipv6.@") else {
            return;
        };
        let Some((_, data)) = read(note) else { return };
        let next = data.get(6).copied().unwrap_or(59);
        let (at, _) = extensions(&data, 40, (data.len(), usize::MAX), next, true);
        let length = match whole {
            None => headers_length((at, false), 40, data.len(), compat),
            Some((next, all)) => {
                let (inner, complete) = extensions(all, 0, (all.len(), usize::MAX), next, false);
                headers_length((at + inner, complete), 40, at + all.len(), compat)
            }
        };
        if let Some((_, hex)) = note.split_once(':') {
            *note = format!("{length}:{hex}");
        }
    }

    /// The fields without the values of `names` that are in the wrong layer: `keep` gets the number
    /// of the layer, from 1, and the highest one with such a value. A layer starts at each item
    /// with one of the names in `starts`, which are notes or fields, each of another protocol with
    /// its own numbers. The protocols of a group have the highest number in common.
    #[must_use]
    pub fn in_layers(
        &self,
        starts: &[&[&str]],
        names: &[&str],
        keep: impl Fn(usize, usize) -> bool,
    ) -> Self {
        let numbered = starts.iter().enumerate();
        let mut counts: Vec<(&str, usize, usize)> = numbered
            .flat_map(|(group, starts)| starts.iter().map(move |start| (*start, group, 0)))
            .collect();
        let mut last = vec![0; starts.len()];
        let mut now = (0, 0);
        let layers: Vec<Option<(usize, usize)>> = (self.0.iter())
            .map(|(name, _)| {
                if let Some((_, group, n)) = counts.iter_mut().find(|(start, ..)| start == name) {
                    *n += 1;
                    now = (*group, *n);
                }
                let (group, n) = names.contains(name).then_some(now)?;
                let last = last.get_mut(group)?;
                *last = n.max(*last);
                Some(now)
            })
            .collect();
        let mut layers = layers.into_iter();
        let mut part = self.clone();
        part.0.retain(|_| match layers.next().flatten() {
            Some((group, n)) => n > 0 && last.get(group).is_some_and(|last| keep(n, *last)),
            None => true,
        });
        part
    }

    /// Notes an IPv4 packet; of a `quoted` one the chain does not have the `ip` layer.
    #[cold]
    pub(crate) fn note_ipv4(&mut self, d: &[u8], quoted: bool) {
        let below = self.chain().iter().rev().nth(1);
        let typed = !quoted && matches!(below, Some(&("eth" | "vlan" | "sll" | "raw")));
        let first = d.first().copied().unwrap_or_default();
        if let Some(length) = ipv4_length(first, typed) {
            self.note_layer("ip.@", length, ipv4_data(d, first));
        }
    }

    /// Notes an IPv6 packet in a frame with `reported` bytes of it.
    #[cold]
    pub(crate) fn note_ipv6(&mut self, d: &[u8], reported: usize, quoted: bool) {
        let length = ipv6_length(d, reported, quoted, self.1);
        self.note_layer("ipv6.@", length, ipv6_data(d));
    }

    /// Notes a TCP segment. A header length that cannot be takes all of it, and so does any on 4.4.
    #[cold]
    pub(crate) fn note_tcp(&mut self, d: &[u8]) {
        let header = d.get(12).map_or(20, |b| usize::from(b >> 4) * 4);
        let whole = header < 20 || self.1 == Compat::V44;
        let length = if whole { d.len() } else { header.min(d.len()) };
        self.note_layer("tcp.@", length, d);
    }

    /// Notes a DNS message of `length` bytes that came over TCP, and the two bytes in front of it
    /// that say so. `d` is what is there of it.
    #[cold]
    pub(crate) fn note_dns_over_tcp(&mut self, d: &[u8], length: usize) {
        let prefix = u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes();
        self.push_layer("dns.@", d.len() + 2, &[&prefix, d].concat());
    }

    /// Notes a `DHCPv6` message, which the datagram has `reported` bytes of, and the ones that relays
    /// put into it, each in the option 9 of the one around it.
    #[cold]
    pub(crate) fn note_dhcpv6(&mut self, d: &[u8], reported: usize) {
        self.push_layer("dhcpv6.@", reported, d);
        let mut found = Vec::new();
        relayed(d, MAX_RELAYS, &mut found);
        for message in found {
            self.push_layer("dhcpv6.@", message.len(), message);
        }
    }

    /// Notes the data that the dissector of a protocol was given, if a filter reads such notes;
    /// `name` is one of [`LAYERS`].
    #[inline]
    pub(crate) fn note_layer(&mut self, name: &'static str, length: usize, data: &[u8]) {
        if self.reads_layers() {
            self.push_layer(name, length, data);
        }
    }

    /// A conversation whose notes are kept holds the bytes of its messages for a filter to come.
    #[cold]
    fn push_layer(&mut self, name: &'static str, length: usize, data: &[u8]) {
        if self.wants(name) || self.reads_later() {
            self.0.push((name, format!("{length}:{}", hex_text(data))));
        }
    }
}
