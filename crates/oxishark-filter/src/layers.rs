//! One layer of a protocol: `ip.addr#1`, `tcp.port#[2-3]`, `ip.ttl#[-1]`.

use crate::registry::FieldDef;
use crate::slice::SliceRange;
use crate::value::{Val, Value};
use oxishark_core::Fields;
use std::ops::Deref;
use std::sync::Arc;

/// A field of a filter: its values in the whole frame or, behind a `#`, in some layers of its
/// protocol.
#[derive(Debug, Clone)]
pub struct FieldRef {
    def: &'static FieldDef,
    layers: Option<Arc<Layers>>,
}

/// Which layers of a protocol.
#[derive(Debug)]
struct Layers {
    /// The names of what starts a layer, see [`Fields::in_layers`]. None for a protocol that is in a
    /// frame once.
    starts: &'static [&'static [&'static str]],
    ranges: Vec<SliceRange>,
}

impl Layers {
    fn holds(&self, layer: usize, last: usize) -> bool {
        self.ranges.iter().any(|range| range.holds(layer, last))
    }
}

impl From<&'static FieldDef> for FieldRef {
    fn from(def: &'static FieldDef) -> Self {
        Self { def, layers: None }
    }
}

impl Deref for FieldRef {
    type Target = FieldDef;

    fn deref(&self) -> &FieldDef {
        self.def
    }
}

/// What starts the layers that the values of `field` belong to. `None` if that is not known: DNS
/// over TCP and HTTP can have several messages in one layer, and the bytes behind an Ethernet or VLAN
/// layer count for others.
fn starts(field: &FieldDef) -> Option<&'static [&'static [&'static str]]> {
    const HOP_BY_HOP: &str = "ipv6.hopopts.nxt";
    const DESTINATION: &str = "ipv6.dstopts.nxt";
    let mut parts = field.name.split('.');
    let (protocol, group) = (parts.next()?, parts.next().unwrap_or_default());
    Some(match (protocol, group) {
        (_, "padding" | "trailer" | "fcs") => return None,
        // (a datagram is one layer, whatever relays put into it)
        ("frame" | "dhcp" | "dhcpv6" | "ntp", _) => &[],
        ("eth", _) => &[&["eth.@"]],
        ("vlan", _) => &[&["vlan.@"]],
        ("arp", _) => &[&["arp.@"]],
        // (two fields with one name)
        ("ip", "version") => &[&["ip.@"], &["ipv6.@"]],
        ("ip", _) => &[&["ip.@"]],
        // Every extension header is a protocol, and the options are those of two of them.
        ("ipv6", "hopopts") => &[&[HOP_BY_HOP]],
        ("ipv6", "dstopts") => &[&[DESTINATION]],
        ("ipv6", "opt") => &[&[HOP_BY_HOP, DESTINATION]],
        ("ipv6", "routing") => &[&["ipv6.routing.nxt"]],
        ("ipv6", "fraghdr") => &[&["ipv6.fraghdr.nxt"]],
        ("ipv6", _) => &[&["ipv6.@"]],
        ("icmp", _) => &[&["icmp.@"]],
        ("icmpv6", _) => &[&["icmpv6.@"]],
        ("tcp", _) => &[&["tcp.@"]],
        ("udp", _) => &[&["udp.@"]],
        _ => return None,
    })
}

impl FieldRef {
    /// The same field in these layers alone. `None` if the layers of its protocol are not known.
    pub(crate) fn in_layers(&self, ranges: Vec<SliceRange>) -> Option<Self> {
        let starts = starts(self.def)?;
        let layers = Layers { starts, ranges };
        let all = starts.is_empty() && layers.holds(1, 1);
        Some(Self {
            def: self.def,
            layers: (!all).then(|| Arc::new(layers)),
        })
    }

    /// Whether only the values of some layers count.
    pub(crate) fn has_layers(&self) -> bool {
        self.layers.is_some()
    }

    /// The field, if its values in every layer count.
    pub(crate) fn whole(&self) -> Option<&'static FieldDef> {
        (!self.has_layers()).then_some(self.def)
    }

    /// The fields of a frame without the values of this one in other layers.
    fn part(&self, layers: &Layers, fields: &Fields) -> Fields {
        let mut names = Vec::new();
        self.def.each_dependency(|name| names.push(name));
        fields.in_layers(layers.starts, &names, |layer, last| {
            layers.holds(layer, last)
        })
    }

    /// Calls `f` with each dissector field name that the values come from.
    pub fn each_dependency(&self, mut f: impl FnMut(&'static str)) {
        self.def.each_dependency(&mut f);
        if let Some(layers) = &self.layers {
            layers
                .starts
                .iter()
                .copied()
                .flatten()
                .for_each(|name| f(name));
        }
    }

    /// See [`FieldDef::values`].
    #[must_use]
    pub fn values(&self, frame_number: u64, fields: &Fields) -> Vec<Value> {
        match &self.layers {
            None => self.def.values(frame_number, fields),
            Some(layers) if layers.starts.is_empty() => Vec::new(),
            Some(layers) => self.def.values(frame_number, &self.part(layers, fields)),
        }
    }

    /// See `FieldDef::any_value`.
    pub(crate) fn any_value(
        &self,
        frame_number: u64,
        fields: &Fields,
        f: &mut impl FnMut(Val<'_>) -> bool,
    ) -> bool {
        match &self.layers {
            None => self.def.any_value(frame_number, fields, f),
            Some(layers) if layers.starts.is_empty() => false,
            Some(layers) => (self.def).any_value(frame_number, &self.part(layers, fields), f),
        }
    }

    /// See `FieldDef::count`.
    pub(crate) fn count(&self, frame_number: u64, fields: &Fields) -> usize {
        match &self.layers {
            None => self.def.count(frame_number, fields),
            Some(layers) if layers.starts.is_empty() => 0,
            Some(layers) => self.def.count(frame_number, &self.part(layers, fields)),
        }
    }
}
