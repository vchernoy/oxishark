//! UDP Decode As policy: which application a UDP port range is bound to, which applications are
//! switched off, and whether DNS may be guessed from the payload.
//!
//! The policy only answers lookups for the ports it is given. It emits no fields and parses no
//! packets; `dissect.rs` supplies the ports and acts on the answer.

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

    /// Whether payload-based DNS detection on unclaimed ports is switched off.
    pub(super) fn dns_heuristic_disabled(&self) -> bool {
        self.no_dns_heuristic
    }

    fn set_enabled(&mut self, protocol: UdpProtocol, enabled: bool) {
        let mask = 1 << protocol as u32;
        if enabled {
            self.disabled_mask &= !mask;
        } else {
            self.disabled_mask |= mask;
        }
    }

    pub(super) fn disabled(&self, protocol: UdpProtocol) -> bool {
        self.disabled_mask & (1 << protocol as u32) != 0
    }

    pub(super) fn skip_port(&self, port: u16) -> bool {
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

    pub(super) fn selected(&self, a: u16, b: u16) -> Option<UdpProtocol> {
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

#[cfg(test)]
mod tests {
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
        let bits = [
            (UdpProtocol::Data, 0),
            (UdpProtocol::Dns, 1),
            (UdpProtocol::Mdns, 2),
            (UdpProtocol::Llmnr, 3),
            (UdpProtocol::Dhcp, 4),
            (UdpProtocol::Ntp, 5),
            (UdpProtocol::Ssdp, 6),
            (UdpProtocol::Vxlan, 7),
        ];
        for (protocol, bit) in bits {
            assert_eq!(protocol as u32, bit);
            let mut ports = UdpPorts::default();
            ports.set_enabled(protocol, false);
            assert_eq!(ports.disabled_mask, 1 << bit);
            assert!(ports.disabled(protocol));
            ports.set_enabled(protocol, true);
            assert_eq!(ports.disabled_mask, 0);
        }
    }
}
