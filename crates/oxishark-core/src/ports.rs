//! Which UDP ports other tshark dissectors own.
//!
//! tshark tries the lower port of a datagram first, then the higher one, and only then its
//! heuristic dissectors (DNS among them). A port that has its own dissector claims even a datagram
//! that looks like DNS, so DNS must not be reported there. The list was found by scanning all
//! 65535 ports with DNS-shaped datagrams (queries and responses, once as destination and once as
//! source port, each datagram in a conversation of its own) on tshark 4.0.17, 4.2.2, 4.4.19, 4.6.4
//! and 4.6.10; ports 53, 5353 and 5355 are DNS itself and are not in it.
//! `tools/oracle/scan_ports.py` redoes it.

use crate::dissect::Compat;

/// Ports claimed on every release, in either role, for queries and responses.
const CLAIMED: &[u16] = &[
    7, 13, 19, 37, 49, 67, 68, 69, 111, 123, 137, 138, 173, 213, 269, 319, 320, 389, 427, 434, 464,
    496, 513, 514, 520, 521, 524, 525, 546, 547, 654, 664, 701, 854, 910, 921, 925, 1001, 1113,
    1153, 1194, 1293, 1628, 1629, 1718, 1719, 1745, 1900, 2099, 2123, 2152, 2157, 2221, 2222, 2246,
    2268, 2269, 2313, 2345, 2887, 2944, 2945, 2948, 2949, 3000, 3130, 3250, 3343, 3357, 3386, 3389,
    3452, 3455, 3544, 3567, 3671, 3784, 3785, 3804, 3863, 4305, 4306, 4307, 4341, 4342, 4500, 4551,
    4555, 4569, 4729, 4754, 4784, 4789, 4790, 4791, 4991, 5072, 5246, 5247, 5404, 5405, 5436, 5567,
    5683, 5684, 5868, 6073, 6081, 6118, 6160, 6635, 6784, 6970, 7074, 7075, 7255, 7275, 7784, 8200,
    8600, 8767, 8805, 8848, 9200, 9201, 9202, 9203, 9214, 9875, 9877, 9899, 9901, 9955, 9956,
    10253, 11211, 11273, 12000, 12001, 12002, 12003, 12004, 12220, 12222, 12223, 13400, 17220,
    17500, 17755, 17756, 19132, 19948, 19999, 23272, 24576, 24577, 25826, 26000, 27500, 27910,
    27950, 27951, 27952, 27953, 27960, 27961, 27962, 27963, 32000, 32512, 37008, 41170, 44818,
    47000, 54328,
];

/// Claimed by 4.0 and 4.2 only.
const CLAIMED_42: &[u16] = &[853, 5678];

/// Claimed by 4.4 only (4.4.19): three of 4.6's new ports, and two of 4.2's.
const CLAIMED_44: &[u16] = &[853, 3702, 5678, 8472, 30511];

/// Claimed by 4.6 only.
const CLAIMED_46: &[u16] = &[502, 2002, 2003, 3702, 4059, 6277, 7010, 7943, 8472, 30511];

/// Whether another dissector owns `port` for a DNS-shaped datagram of `len` bytes. `dst`: the
/// port is the datagram's destination port; `response`: its QR bit is set.
pub(crate) fn claimed(port: u16, dst: bool, response: bool, len: usize, compat: Compat) -> bool {
    CLAIMED.binary_search(&port).is_ok()
        || match compat {
            Compat::V40 | Compat::V42 => CLAIMED_42.binary_search(&port).is_ok(),
            Compat::V44 => CLAIMED_44.binary_search(&port).is_ok(),
            Compat::V46 | Compat::V46Early => CLAIMED_46.binary_search(&port).is_ok(),
        }
        // A few ports depend on the direction, on the kind of message or on its length, and some on
        // the release in another way (#1475).
        || match port {
            // (the header of ISAKMP has 28 bytes)
            500 => len >= 28,
            9 | 902 | 4937 | 5201 => compat != Compat::V40,
            34962 | 34980 => !matches!(compat, Compat::V40 | Compat::V46Early),
            21105 | 21106 => compat == Compat::V42,
            1755 => dst || response,
            1985 | 2029 => dst,
            8755 => !dst,
            6543 => matches!(len, 32 | 52 | 56 | 64),
            17224 | 17225 => len >= 40 && compat != Compat::V40,
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Compat; 5] = [
        Compat::V40,
        Compat::V42,
        Compat::V44,
        Compat::V46Early,
        Compat::V46,
    ];

    /// The releases on which the port is claimed for a query of 64 bytes.
    fn releases(port: u16) -> Vec<Compat> {
        let on = |compat: &Compat| claimed(port, true, false, 64, *compat);
        assert!(
            ALL.iter()
                .all(|c| on(c) == claimed(port, false, false, 64, *c))
        );
        ALL.into_iter().filter(on).collect()
    }

    /// #1475: 4.0 and the first releases of 4.6 do not know the dissector of every port.
    #[test]
    fn ports_that_some_releases_leave_free() {
        use Compat::{V40, V42, V44, V46, V46Early};
        for port in [9, 902, 4937, 5201, 17224, 17225] {
            assert_eq!(releases(port), [V42, V44, V46Early, V46], "{port}");
        }
        for port in [34962, 34980] {
            assert_eq!(releases(port), [V42, V44, V46], "{port}");
        }
        for port in [21105, 21106] {
            assert_eq!(releases(port), [V42], "{port}");
        }
        assert_eq!(releases(5678), [V40, V42, V44]);
        assert_eq!(releases(69), ALL);
    }

    /// A datagram without room for the header of ISAKMP is left to the heuristics.
    #[test]
    fn port_500_needs_28_bytes() {
        for compat in ALL {
            assert!(!claimed(500, true, false, 27, compat));
            assert!(claimed(500, true, false, 28, compat));
        }
    }

    /// The table of names tells the releases apart in the same way.
    #[test]
    fn names_of_ports_by_release() {
        use crate::protoports::{TCP, UDP, name};
        let tcp = |port| ALL.map(|c| name(TCP, port, true, c));
        let udp = |port| ALL.map(|c| name(UDP, port, true, c));
        let (bgp, uci, gryphon) = (Some("bgp"), Some("uci"), Some("gryphon"));
        assert_eq!(tcp(179), [bgp, None, None, None, None]);
        assert_eq!(tcp(7000), [None, gryphon, gryphon, uci, gryphon]);
        let sap = Some("sapni");
        assert_eq!(tcp(3200), [None, sap, sap, sap, sap]);
        let profinet = Some("pn_rt");
        assert_eq!(udp(34962), [None, profinet, profinet, None, profinet]);
    }
}
