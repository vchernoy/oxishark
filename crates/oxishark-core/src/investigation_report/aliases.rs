//! Report-local aliases for already typed network addresses (#989).
//!
//! This helper is deliberately separate from the aggregate-only report. A
//! producer must explicitly select alias mode and visit identities in a fixed
//! section, row and column order. No free text, names, ports, or raw reports are
//! accepted here. Aliases preserve relationships; they are not anonymization
//! and different reports can still be correlated by their content or order.
//! Never serialize the lookup table or combine raw and alias output for the
//! same namespace. A producer must abort a report on any alias error.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Hard upper bound on the total number of distinct addresses in one report.
pub const MAX_ADDRESS_ALIASES: usize = 10_000;

/// An opaque address alias. Only a fixed namespace and encounter ordinal are
/// retained, so formatting the alias cannot expose the original address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressAlias {
    prefix: &'static str,
    ordinal: usize,
}

impl fmt::Display for AddressAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.prefix, self.ordinal)
    }
}

/// Alias policy or capacity errors; no input identity is included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasError {
    /// The requested limit exceeds the hard maximum.
    InvalidLimit,
    /// The report exceeded its address budget and cannot continue.
    Exhausted,
}

impl fmt::Display for AliasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit => f.write_str("report address alias limit exceeds the maximum"),
            Self::Exhausted => f.write_str("report address alias limit exceeded"),
        }
    }
}

impl std::error::Error for AliasError {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AddressKey {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Mac([u8; 6]),
}

/// Private lookup for one report job, with no reverse lookup, debug formatting,
/// serialization, or global state. Drop it when the report ends (not a guarantee
/// of physical memory erasure).
///
/// IPv4, IPv6 and MAC addresses have separate ordinal sequences. In particular,
/// IPv4-mapped IPv6 addresses remain IPv6; there is no inferred relationship
/// between a MAC address and an IP address. The lookup is keyed by typed binary
/// values, not by presentation spelling.
pub struct AddressAliases {
    addresses: BTreeMap<AddressKey, AddressAlias>,
    limit: usize,
    ipv4: usize,
    ipv6: usize,
    mac: usize,
    failed: bool,
}

impl AddressAliases {
    /// Start a fresh report-local lookup, with a combined distinct-address limit.
    /// Zero is valid and admits no identities. Nothing is preallocated.
    ///
    /// # Errors
    ///
    /// Returns [`AliasError::InvalidLimit`] above [`MAX_ADDRESS_ALIASES`].
    pub fn new(limit: usize) -> Result<Self, AliasError> {
        if limit > MAX_ADDRESS_ALIASES {
            return Err(AliasError::InvalidLimit);
        }
        Ok(Self {
            addresses: BTreeMap::new(),
            limit,
            ipv4: 0,
            ipv6: 0,
            mac: 0,
            failed: false,
        })
    }

    /// Alias a typed IP address, preserving its address family.
    ///
    /// # Errors
    ///
    /// Returns [`AliasError::Exhausted`] if the combined budget is exceeded or
    /// this job has already failed. Abort the report; never fall back to raw.
    pub fn alias_ip(&mut self, address: IpAddr) -> Result<AddressAlias, AliasError> {
        let key = match address {
            IpAddr::V4(v4) => AddressKey::Ipv4(v4),
            IpAddr::V6(v6) => AddressKey::Ipv6(v6),
        };
        self.alias(key)
    }

    /// Alias a typed six-byte MAC address.
    ///
    /// # Errors
    ///
    /// Returns [`AliasError::Exhausted`] under the same conditions as
    /// [`Self::alias_ip`].
    pub fn alias_mac(&mut self, address: [u8; 6]) -> Result<AddressAlias, AliasError> {
        self.alias(AddressKey::Mac(address))
    }

    fn alias(&mut self, key: AddressKey) -> Result<AddressAlias, AliasError> {
        if self.failed {
            return Err(AliasError::Exhausted);
        }
        if let Some(alias) = self.addresses.get(&key) {
            return Ok(*alias);
        }
        if self.addresses.len() >= self.limit {
            self.addresses.clear();
            self.failed = true;
            return Err(AliasError::Exhausted);
        }
        let (prefix, count) = match key {
            AddressKey::Ipv4(_) => ("ipv4", &mut self.ipv4),
            AddressKey::Ipv6(_) => ("ipv6", &mut self.ipv6),
            AddressKey::Mac(_) => ("mac", &mut self.mac),
        };
        // All counters are bounded by the combined hard maximum.
        *count += 1;
        let alias = AddressAlias {
            prefix,
            ordinal: *count,
        };
        self.addresses.insert(key, alias);
        Ok(alias)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_encounter_order_in_separate_namespaces() -> Result<(), AliasError> {
        let mut aliases = AddressAliases::new(5)?;
        let first = Ipv4Addr::new(192, 0, 2, 99);
        let second = Ipv4Addr::new(192, 0, 2, 1);
        let mac = [0x02, 0x00, 0xde, 0xad, 0xbe, 0xef];

        let a = aliases.alias_ip(first.into())?;
        let m = aliases.alias_mac(mac)?;
        let b = aliases.alias_ip(second.into())?;
        let mapped = aliases.alias_ip(first.to_ipv6_mapped().into())?;
        let other_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42);
        let v6 = aliases.alias_ip(other_v6.into())?;

        assert_eq!(a.to_string(), "ipv4-1");
        assert_eq!(b.to_string(), "ipv4-2");
        assert_eq!(m.to_string(), "mac-1");
        assert_eq!(mapped.to_string(), "ipv6-1");
        assert_eq!(v6.to_string(), "ipv6-2");
        assert_ne!(a, mapped);
        assert_ne!(a, m);
        assert_eq!(aliases.alias_ip(first.into())?, a);
        assert_eq!(aliases.alias_mac(mac)?, m);
        assert_eq!(
            aliases.alias_ip(Ipv6Addr::from(other_v6.octets()).into())?,
            v6
        );
        // The token and its debug representation have no original address.
        let formatted = format!("{a} {a:?} {m} {m:?} {mapped} {mapped:?}");
        for sentinel in ["192.0.2.99", "de:ad:be:ef", "::ffff:192.0.2.99"] {
            assert!(!formatted.contains(sentinel));
        }
        Ok(())
    }

    #[test]
    fn fresh_report_restarts_without_a_global_mapping() -> Result<(), AliasError> {
        let a = Ipv4Addr::new(192, 0, 2, 99);
        let b = Ipv4Addr::new(192, 0, 2, 1);
        let mut first = AddressAliases::new(2)?;
        let mut same_order = AddressAliases::new(2)?;
        let mut reversed = AddressAliases::new(2)?;

        let a1 = first.alias_ip(a.into())?;
        let b1 = first.alias_ip(b.into())?;
        assert_eq!(same_order.alias_ip(a.into())?, a1);
        assert_eq!(same_order.alias_ip(b.into())?, b1);
        assert_eq!(reversed.alias_ip(b.into())?, a1);
        assert_eq!(reversed.alias_ip(a.into())?, b1);
        Ok(())
    }

    #[test]
    fn combined_limit_is_sticky_and_never_returns_raw() -> Result<(), AliasError> {
        let a = Ipv4Addr::new(192, 0, 2, 99);
        let b = Ipv6Addr::LOCALHOST;
        let mut aliases = AddressAliases::new(2)?;
        let first = aliases.alias_ip(a.into())?;
        let second = aliases.alias_ip(b.into())?;
        // Repeated identities do not use additional budget.
        assert_eq!(aliases.alias_ip(a.into())?, first);
        assert_eq!(aliases.alias_ip(b.into())?, second);
        assert_eq!(aliases.alias_mac([0; 6]), Err(AliasError::Exhausted));
        assert!(aliases.addresses.is_empty());
        assert_eq!(aliases.alias_ip(a.into()), Err(AliasError::Exhausted));
        assert_eq!(aliases.alias_ip(b.into()), Err(AliasError::Exhausted));
        assert_eq!(aliases.alias_mac([0; 6]), Err(AliasError::Exhausted));

        let mut zero = AddressAliases::new(0)?;
        assert_eq!(zero.alias_ip(a.into()), Err(AliasError::Exhausted));
        assert!(matches!(
            AddressAliases::new(MAX_ADDRESS_ALIASES + 1),
            Err(AliasError::InvalidLimit)
        ));
        Ok(())
    }

    #[test]
    fn hard_maximum_admits_exactly_that_many_distinct_addresses() -> Result<(), AliasError> {
        let mut aliases = AddressAliases::new(MAX_ADDRESS_ALIASES)?;
        for ordinal in 1..=MAX_ADDRESS_ALIASES {
            let address = Ipv4Addr::from(ordinal as u32);
            let alias = aliases.alias_ip(address.into())?;
            assert_eq!(alias.ordinal, ordinal);
        }
        assert_eq!(aliases.addresses.len(), MAX_ADDRESS_ALIASES);
        assert_eq!(
            aliases.alias_ip(Ipv4Addr::UNSPECIFIED.into()),
            Err(AliasError::Exhausted)
        );
        Ok(())
    }
}
