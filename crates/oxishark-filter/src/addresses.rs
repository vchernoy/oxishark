//! What tshark 4.4 and later tell about an address: `ip_rfc1918(ip.src)`, `ip_multicast(ip.dst)`,
//! `ip_special_name(ip.addr)`.
//!
//! The blocks and their names are those of the IANA registries of special-purpose addresses
//! (RFC 6890), as 4.4.19 and 4.6.10 show them; a sweep over both address families gave their ends.

use crate::value::{FieldType, Value};

/// What a function tells about an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum About {
    /// `ip_linklocal`: whether it is for one link.
    LinkLocal,
    /// `ip_multicast`: whether it is the address of a group.
    Multicast,
    /// `ip_rfc1918`: whether it is an IPv4 address for private use.
    Private,
    /// `ip_ula`: whether it is a unique local IPv6 address.
    UniqueLocal,
    /// `ip_special_name`: the name of the special-purpose block that it is in.
    Name,
    /// `ip_special_mask`: the properties of that block.
    Mask,
}

/// A block of addresses: its first one, the length of the prefix, the name and the properties.
type Block<T> = (T, u32, &'static str, u64);

// The properties, from the last bit on: reserved by protocol, globally reachable, forwardable,
// destination, source. A block comes before the one that it is a part of.
const V4: &[Block<[u8; 4]>] = &[
    // (with the quotation marks)
    ([0, 0, 0, 0], 32, "\"This host on this network\"", 0b10001),
    ([10, 0, 0, 0], 8, "Private-Use", 0b11100),
    ([100, 64, 0, 0], 10, "Shared Address Space", 0b11100),
    ([127, 0, 0, 0], 8, "Loopback", 0b00001),
    ([169, 254, 0, 0], 16, "Link Local", 0b11001),
    ([172, 16, 0, 0], 12, "Private-Use", 0b11100),
    (
        [192, 0, 0, 0],
        29,
        "IPv4 Service Continuity Prefix",
        0b11100,
    ),
    ([192, 0, 0, 8], 32, "IPv4 dummy address", 0b10000),
    ([192, 0, 0, 9], 32, "Port Control Protocol Anycast", 0b11110),
    (
        [192, 0, 0, 10],
        32,
        "Traversal Using Relays around NAT Anycast",
        0b11110,
    ),
    ([192, 0, 0, 170], 31, "NAT64/DNS64 Discovery", 0b00001),
    ([192, 0, 2, 0], 24, "Documentation (TEST-NET-1)", 0),
    ([192, 31, 196, 0], 24, "AS112-v4", 0b11110),
    ([192, 52, 193, 0], 24, "AMT", 0b11110),
    ([192, 168, 0, 0], 16, "Private-Use", 0b11100),
    (
        [192, 175, 48, 0],
        24,
        "Direct Delegation AS112 Service",
        0b11110,
    ),
    ([198, 18, 0, 0], 15, "Benchmarking", 0b11100),
    ([198, 51, 100, 0], 24, "Documentation (TEST-NET-2)", 0),
    ([203, 0, 113, 0], 24, "Documentation (TEST-NET-3)", 0),
    ([255, 255, 255, 255], 32, "Limited Broadcast", 0b01001),
    ([240, 0, 0, 0], 4, "Reserved", 0b00001),
];
const V6: &[Block<[u16; 8]>] = &[
    ([0; 8], 128, "Unspecified Address", 0b10001),
    ([0, 0, 0, 0, 0, 0, 0, 1], 128, "Loopback Address", 0b00001),
    (
        [0, 0, 0, 0, 0, 0xffff, 0, 0],
        96,
        "IPv4-mapped Address",
        0b00001,
    ),
    (
        [0x64, 0xff9b, 0, 0, 0, 0, 0, 0],
        96,
        "IPv4-IPv6 Translat.",
        0b11110,
    ),
    (
        [0x64, 0xff9b, 1, 0, 0, 0, 0, 0],
        48,
        "IPv4-IPv6 Translat.",
        0b11100,
    ),
    (
        [0x100, 0, 0, 0, 0, 0, 0, 0],
        64,
        "Discard-Only Address Block",
        0b11100,
    ),
    (
        [0x100, 0, 0, 1, 0, 0, 0, 0],
        64,
        "Dummy IPv6 Prefix",
        0b10000,
    ),
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 32, "TEREDO", 0b11100),
    (
        [0x2001, 1, 0, 0, 0, 0, 0, 1],
        128,
        "Port Control Protocol Anycast",
        0b11110,
    ),
    (
        [0x2001, 1, 0, 0, 0, 0, 0, 2],
        128,
        "Traversal Using Relays around NAT Anycast",
        0b11110,
    ),
    (
        [0x2001, 1, 0, 0, 0, 0, 0, 3],
        128,
        "DNS-SD Service Registration Protocol Anycast",
        0b11110,
    ),
    ([0x2001, 2, 0, 0, 0, 0, 0, 0], 48, "Benchmarking", 0b11100),
    ([0x2001, 3, 0, 0, 0, 0, 0, 0], 32, "AMT", 0b11110),
    ([0x2001, 4, 0x112, 0, 0, 0, 0, 0], 48, "AS112-v6", 0b11110),
    ([0x2001, 0x20, 0, 0, 0, 0, 0, 0], 28, "ORCHIDv2", 0b11110),
    (
        [0x2001, 0x30, 0, 0, 0, 0, 0, 0],
        28,
        "Drone Remote ID Protocol Entity Tags (DETs) Prefix",
        0b11110,
    ),
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32, "Documentation", 0),
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16, "6to4", 0b11100),
    (
        [0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0],
        48,
        "Direct Delegation AS112 Service",
        0b11110,
    ),
    ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20, "Documentation", 0),
    (
        [0x5f00, 0, 0, 0, 0, 0, 0, 0],
        16,
        "Segment Routing (SRv6) SIDs",
        0b11100,
    ),
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7, "Unique-Local", 0b11100),
    (
        [0xfe80, 0, 0, 0, 0, 0, 0, 0],
        10,
        "Link-Local Unicast",
        0b11001,
    ),
];

/// The name and the properties of the block that an address is in.
fn block(address: &Value) -> Option<(&'static str, u64)> {
    match *address {
        Value::V4(a, _) => V4.iter().find_map(|&(first, length, name, mask)| {
            let differs = (a ^ u32::from_be_bytes(first)) >> (32 - length);
            (differs == 0).then_some((name, mask))
        }),
        Value::V6(a, _) => V6.iter().find_map(|&(first, length, name, mask)| {
            let differs = (a ^ u128::from(std::net::Ipv6Addr::from(first))) >> (128 - length);
            (differs == 0).then_some((name, mask))
        }),
        _ => None,
    }
}

impl About {
    /// The function with this name.
    pub(crate) fn of(word: &str) -> Option<Self> {
        Some(match word {
            "ip_linklocal" => Self::LinkLocal,
            "ip_multicast" => Self::Multicast,
            "ip_rfc1918" => Self::Private,
            "ip_ula" => Self::UniqueLocal,
            "ip_special_name" => Self::Name,
            "ip_special_mask" => Self::Mask,
            _ => return None,
        })
    }

    /// The name of the function.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::LinkLocal => "ip_linklocal",
            Self::Multicast => "ip_multicast",
            Self::Private => "ip_rfc1918",
            Self::UniqueLocal => "ip_ula",
            Self::Name => "ip_special_name",
            Self::Mask => "ip_special_mask",
        }
    }

    /// The type of what the function gives.
    pub(crate) fn ty(self) -> FieldType {
        match self {
            Self::LinkLocal | Self::Multicast | Self::Private | Self::UniqueLocal => {
                FieldType::Bool
            }
            Self::Name => FieldType::Str,
            Self::Mask => FieldType::Uint(32),
        }
    }

    /// The fields that the function takes, if it does not take those of type `ty`.
    pub(crate) fn refuses(self, ty: FieldType) -> Option<&'static str> {
        match (self, ty) {
            (Self::Private, FieldType::Ipv4) | (Self::UniqueLocal, FieldType::Ipv6) => None,
            (Self::Private, _) => Some("IPv4"),
            (Self::UniqueLocal, _) => Some("IPv6"),
            (_, FieldType::Ipv4 | FieldType::Ipv6) => None,
            _ => Some("IPv4 or IPv6"),
        }
    }

    /// What the function gives for an address; nothing for a block that is not special.
    pub(crate) fn value(self, address: &Value) -> Option<Value> {
        let yes = match (self, address) {
            (Self::Name, _) => return block(address).map(|(name, _)| Value::Str(name.into())),
            (Self::Mask, _) => return block(address).map(|(_, mask)| Value::Uint(mask)),
            (Self::LinkLocal, Value::V4(a, _)) => a >> 16 == 0xa9fe,
            (Self::LinkLocal, Value::V6(a, _)) => a >> 118 == 0xfe80 >> 6,
            (Self::Multicast, Value::V4(a, _)) => a >> 28 == 0xe,
            (Self::Multicast, Value::V6(a, _)) => a >> 120 == 0xff,
            (Self::Private, Value::V4(a, _)) => {
                a >> 24 == 10 || a >> 20 == 0xac1 || a >> 16 == 0xc0a8
            }
            (Self::UniqueLocal, Value::V6(a, _)) => a >> 121 == 0xfc >> 1,
            _ => return None,
        };
        Some(Value::Bool(yes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn value(address: &str) -> Value {
        match address.parse() {
            Ok(IpAddr::V4(a)) => Value::V4(a.into(), !0),
            Ok(IpAddr::V6(a)) => Value::V6(a.into(), !0),
            Err(e) => panic!("{address}: {e}"),
        }
    }

    #[test]
    fn ends_of_the_blocks() {
        for (address, name, mask) in [
            ("0.0.0.0", "\"This host on this network\"", 17),
            ("100.127.255.255", "Shared Address Space", 28),
            ("172.31.255.255", "Private-Use", 28),
            ("192.0.0.7", "IPv4 Service Continuity Prefix", 28),
            ("192.0.0.171", "NAT64/DNS64 Discovery", 1),
            ("198.19.255.255", "Benchmarking", 28),
            ("255.255.255.254", "Reserved", 1),
            ("255.255.255.255", "Limited Broadcast", 9),
            ("::", "Unspecified Address", 17),
            ("::ffff:8.8.8.8", "IPv4-mapped Address", 1),
            ("64:ff9b::1", "IPv4-IPv6 Translat.", 30),
            ("64:ff9b:1::1", "IPv4-IPv6 Translat.", 28),
            ("2001:2f:ffff::", "ORCHIDv2", 30),
            ("3fff:fff::1", "Documentation", 0),
            ("febf:ffff::", "Link-Local Unicast", 25),
        ] {
            let (address, name) = (value(address), Value::Str(name.into()));
            assert_eq!(About::Name.value(&address), Some(name));
            assert_eq!(About::Mask.value(&address), Some(Value::Uint(mask)));
        }
        for address in [
            "0.0.0.1",
            "172.32.0.0",
            "192.0.0.11",
            "192.88.99.1",
            "224.0.0.1",
            "::2",
            "2001:1::",
            "2001:10::1",
            "3fff:1000::",
            "fec0::",
            "ff02::1",
        ] {
            assert_eq!(About::Name.value(&value(address)), None, "{address}");
            assert_eq!(About::Mask.value(&value(address)), None, "{address}");
        }
    }

    #[test]
    fn kinds_of_addresses() {
        for (about, address, want) in [
            (About::Private, "10.255.255.255", true),
            (About::Private, "172.15.255.255", false),
            (About::Private, "172.16.0.0", true),
            (About::Private, "192.169.0.0", false),
            (About::LinkLocal, "169.254.0.1", true),
            (About::LinkLocal, "febf::1", true),
            (About::LinkLocal, "fec0::1", false),
            (About::Multicast, "239.255.255.255", true),
            (About::Multicast, "240.0.0.0", false),
            (About::Multicast, "ff02::1", true),
            (About::UniqueLocal, "fdff::1", true),
            (About::UniqueLocal, "fe00::1", false),
        ] {
            let got = about.value(&value(address));
            assert_eq!(got, Some(Value::Bool(want)), "{address}");
        }
    }
}
