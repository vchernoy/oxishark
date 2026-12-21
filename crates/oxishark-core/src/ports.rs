//! Which UDP ports other tshark dissectors own.
//!
//! tshark tries the lower port of a datagram first, then the higher one, and only then its
//! heuristic dissectors (DNS among them). A port that has its own dissector claims even a datagram
//! that looks like DNS, so DNS must not be reported there. The list was found by scanning all
//! 65535 ports with DNS-shaped datagrams (queries and responses, once as destination and once as
//! source port, each datagram in a conversation of its own) on tshark 4.2.2, 4.4.19 and 4.6.10; ports
//! 53, 5353 and 5355 are DNS itself and are not in it. `tools/oracle/scan_ports.py` redoes it.

use crate::dissect::Compat;

/// Ports claimed on every release, in either role, for queries and responses.
const CLAIMED: &[u16] = &[
    7, 9, 13, 19, 37, 49, 67, 68, 69, 111, 123, 137, 138, 173, 213, 269, 319, 320, 389, 427, 434,
    464, 496, 500, 513, 514, 520, 521, 524, 525, 546, 547, 654, 664, 701, 854, 902, 910, 921, 925,
    1001, 1113, 1153, 1194, 1293, 1628, 1629, 1718, 1719, 1745, 1900, 2099, 2123, 2152, 2157, 2221,
    2222, 2246, 2268, 2269, 2313, 2345, 2887, 2944, 2945, 2948, 2949, 3000, 3130, 3250, 3343, 3357,
    3386, 3389, 3452, 3455, 3544, 3567, 3671, 3784, 3785, 3804, 3863, 4305, 4306, 4307, 4341, 4342,
    4500, 4551, 4555, 4569, 4729, 4754, 4784, 4789, 4790, 4791, 4937, 4991, 5072, 5201, 5246, 5247,
    5404, 5405, 5436, 5567, 5683, 5684, 5868, 6073, 6081, 6118, 6160, 6635, 6784, 6970, 7074, 7075,
    7255, 7275, 7784, 8200, 8600, 8767, 8805, 8848, 9200, 9201, 9202, 9203, 9214, 9875, 9877, 9899,
    9901, 9955, 9956, 10253, 11211, 11273, 12000, 12001, 12002, 12003, 12004, 12220, 12222, 12223,
    13400, 17220, 17500, 17755, 17756, 19132, 19948, 19999, 23272, 24576, 24577, 25826, 26000,
    27500, 27910, 27950, 27951, 27952, 27953, 27960, 27961, 27962, 27963, 32000, 32512, 34962,
    34980, 37008, 41170, 44818, 47000, 54328,
];

/// Claimed by 4.2 only.
const CLAIMED_42: &[u16] = &[853, 5678, 21105, 21106];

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
        // A few ports depend on the direction, on the kind of message or on its length.
        || match port {
            1755 => dst || response,
            1985 | 2029 => dst,
            8755 => !dst,
            6543 => matches!(len, 32 | 52 | 56 | 64),
            17224 | 17225 => len >= 40,
            _ => false,
        }
}
