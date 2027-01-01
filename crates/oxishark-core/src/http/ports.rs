//! Which dissector tshark gives a TCP segment: the ports HTTP and the other dissectors own, the
//! rule that the lower port is tried first, the HART-IP and `AllJoyn` exceptions, and the HTTP
//! heuristic for a payload on a port nobody owns.
//!
//! Every function here is pure: it reads the ports, the payload and the compat level, and
//! answers with an [`Owner`]. The callers are the TCP layer of the dissector (through
//! `tcp_owner`/`segment_owner`), the conversation tables (`claimed`, `owns`, `by_heuristic`)
//! and HART-IP (`hart_reached`).

use super::H2_MAGIC;
use crate::dissect::Compat;

/// TCP ports that other tshark dissectors own (found by scanning tshark 4.2.2 and 4.6.10 with one
/// request per port): the HTTP heuristic does not run there.
const OTHER_PORTS: &[u16] = &[
    7, 9, 13, 19, 20, 21, 22, 23, 25, 37, 42, 43, 49, 53, 70, 79, 88, 102, 110, 111, 119, 123, 139,
    143, 161, 162, 210, 323, 389, 427, 445, 464, 502, 512, 513, 514, 515, 524, 547, 548, 554, 564,
    587, 639, 647, 674, 705, 854, 862, 873, 925, 988, 1080, 1090, 1099, 1102, 1153, 1194, 1213,
    1433, 1533, 1547, 1723, 1755, 1861, 1863, 1883, 1935, 2099, 2123, 2126, 2152, 2234, 2240, 2269,
    2321, 2322, 2345, 2401, 2404, 2433, 2501, 2502, 2571, 2575, 2812, 2905, 2944, 2945, 3014, 3016,
    3017, 3018, 3019, 3200, 3245, 3246, 3247, 3248, 3268, 3288, 3300, 3306, 3357, 3369, 3452, 3478,
    3632, 3671, 3724, 3804, 3860, 3863, 3868, 3918, 4002, 4059, 4155, 4189, 4223, 4342, 4420, 4551,
    4555, 4556, 4712, 4730, 4739, 4788, 4840, 4880, 5010, 5060, 5084, 5201, 5222, 5253, 5353, 5432,
    5445, 5500, 5501, 5534, 5672, 5683, 5701, 5900, 5901, 5997, 6000, 6001, 6002, 6003, 6004, 6005,
    6006, 6007, 6008, 6009, 6010, 6011, 6012, 6013, 6014, 6015, 6016, 6017, 6018, 6019, 6020, 6021,
    6022, 6023, 6024, 6025, 6026, 6027, 6028, 6029, 6030, 6031, 6032, 6033, 6034, 6035, 6036, 6037,
    6038, 6039, 6040, 6041, 6042, 6043, 6044, 6045, 6046, 6047, 6048, 6049, 6050, 6051, 6052, 6053,
    6054, 6055, 6056, 6057, 6058, 6059, 6060, 6061, 6062, 6063, 6068, 6084, 6121, 6160, 6346, 6379,
    6417, 6566, 6653, 6667, 6668, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 7000, 7075,
    7171, 7172, 7236, 7275, 7276, 7680, 7871, 7911, 8009, 8023, 8074, 8554, 8567, 8600, 9009, 9042,
    9092, 9300, 9389, 9418, 9956, 10288, 10809, 11211, 13400, 14001, 15740, 16321, 17500, 17755,
    17756, 19006, 19042, 19043, 19506, 19543, 21064, 22222, 24800, 29418, 34980, 40000, 44321,
    44322, 44818, 48049, 48898, 57000,
];

/// Ports whose dissector takes a segment by its payload, so that a segment it does not take goes on
/// to the next port and to HTTP (found with the oracle, identical on 4.2.2, 4.4.19 and 4.6.10;
/// #210): 500 (ISAKMP) takes 28 bytes and more, 199 (SMUX) takes a payload that starts with 0x41
/// to 0x44 (the tags of the close, register and commit PDUs; of HTTP's first letters `B`, `C` and
/// `D` are among them).
fn takes_payload(port: u16, d: &[u8]) -> bool {
    match port {
        500 => d.len() >= 28,
        199 => matches!(d.first(), Some(0x41..=0x44)),
        _ => false,
    }
}

/// TCP ports tshark hands to its HTTP dissector; elsewhere it guesses, see [`heuristic`].
const HTTP_TCP_PORTS: [u16; 10] = [80, 3128, 3132, 5985, 8080, 8088, 11371, 1900, 2869, 2710];

/// Which dissector tshark gives a TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    Http,
    Dns,
    Ntp,
    /// 4.4 and later: the HTTP/2 heuristic takes the connection preface on any free port.
    Http2,
    /// A dissector this crate does not have: nothing is added.
    Other,
    /// Port 9955 and a payload `AllJoyn` takes: like [`Owner::Other`], and the conversation stays
    /// with that dissector, so later segments are not HTTP either.
    Alljoyn,
}

/// Whether another dissector owns `port` of a segment (`dst`: it is the destination port). The
/// table is the union over releases; found by scanning all ports (`tools/oracle/scan_tcp.py`) on
/// 4.2.2, 4.4.19 and 4.6.10: a few ports belong to some releases only, one only as source port.
pub(crate) fn claimed(port: u16, dst: bool, compat: Compat) -> bool {
    if OTHER_PORTS.binary_search(&port).is_err() {
        return false;
    }
    let (v42, v44, v46) = (
        compat.is_40_or_42(),
        compat == Compat::V44,
        matches!(compat, Compat::V46 | Compat::V46Early),
    );
    match port {
        502 | 4059 | 8600 | 9042 | 10809 => v46,
        2905 | 3300 | 6566 => v44 || v46,
        925 | 4420 | 8009 => v42 || v44,
        29418 => v42,
        1755 => !dst,
        _ => true,
    }
}

/// The TCP port of HART-IP.
const HART_IP_PORT: u16 = 5094;

/// Whether the port search of [`tcp_owner`] gets as far as HART-IP's port: no lower port of the
/// segment belongs to HTTP, DNS or another dissector. Its dissector then decides first (see
/// `hart::feed`); a segment it does not take goes on to the next port.
pub(crate) fn hart_reached(src: u16, dst: u16, compat: Compat) -> Hart {
    let order = if src < dst {
        [(src, false), (dst, true)]
    } else {
        [(dst, true), (src, false)]
    };
    for (port, is_dst) in order {
        if port == HART_IP_PORT {
            // HTTP by port is tried after HART-IP; HTTP by the heuristic binds the conversation,
            // which is looked up before any port.
            let other = if port == src { dst } else { src };
            return if HTTP_TCP_PORTS.contains(&other) {
                Hart::Always
            } else {
                Hart::UntilBound
            };
        }
        if HTTP_TCP_PORTS.contains(&port)
            || matches!(port, 53 | 5353)
            || claimed(port, is_dst, compat)
        {
            return Hart::No;
        }
    }
    Hart::No
}

/// Whether and when HART-IP looks at a segment first (see `hart_reached`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Hart {
    /// Its port is not reached.
    #[default]
    No,
    /// Every segment; the other port is one of HTTP's.
    Always,
    /// Until the HTTP heuristic has bound the conversation.
    UntilBound,
}

/// The TCP port of `AllJoyn` (ARDP) that takes some payloads before HTTP can see them.
const ALLJOYN_PORT: u16 = 9955;

/// Whether the dissector of [`ALLJOYN_PORT`] takes a payload: found by trying every value of the
/// first two bytes (tshark 4.2.2, 4.4.19, 4.6.4, 4.6.10 agree): the first byte is even and not 0, the
/// second one is at least 17 without its top bit. Nothing else in the payload matters, not even
/// its length beyond the two bytes. Any HTTP method that starts with an even letter (`POST`, `HEAD`,
/// `PUT`, `DELETE`, ...) is taken; `GET` and `OPTIONS` start with an odd one.
fn alljoyn_takes(d: &[u8]) -> bool {
    matches!(d, [b0, b1, ..] if b0 % 2 == 0 && *b0 != 0 && b1 & 0x7f >= 17)
}

/// Whether the HTTP dissector owns the TCP port.
pub(crate) fn owns(port: u16) -> bool {
    HTTP_TCP_PORTS.contains(&port)
}

/// Whether the HTTP that [`tcp_owner`] found was found by the heuristic (neither port is HTTP's):
/// only then does tshark bind the conversation to HTTP. A segment of a conversation that went to
/// HTTP by its port is looked up by port again, so another dissector's port can still take it.
#[inline]
pub(crate) fn by_heuristic(src: u16, dst: u16) -> bool {
    !HTTP_TCP_PORTS.contains(&src) && !HTTP_TCP_PORTS.contains(&dst)
}

/// The dissector for a segment with these ports: the lower port is tried first, then the higher
/// one, each against the table of ports; a port owned by another dissector ends the search. Only
/// when neither port is owned does the HTTP heuristic look at the payload.
pub(crate) fn tcp_owner(src: u16, dst: u16, d: &[u8], compat: Compat) -> Owner {
    segment_owner(src, dst, d, compat, true)
}

pub(crate) fn segment_owner(src: u16, dst: u16, d: &[u8], compat: Compat, ntp: bool) -> Owner {
    let order = if src < dst {
        [(src, false), (dst, true)]
    } else {
        [(dst, true), (src, false)]
    };
    for (port, is_dst) in order {
        if HTTP_TCP_PORTS.contains(&port) {
            // The lower port may be one of TLS, which takes everything but text (observed, #304).
            let lower = src.min(dst);
            let tls = port != lower
                && crate::protoports::name(crate::protoports::TCP, lower, lower == dst, compat)
                    == Some("tls")
                && !d.is_empty()
                && !crate::tls::is_text(d);
            return if tls { Owner::Other } else { Owner::Http };
        }
        if matches!(port, 53 | 5353) {
            return Owner::Dns;
        }
        if port == 123 {
            if !ntp {
                continue;
            }
            return Owner::Ntp;
        }
        if port == ALLJOYN_PORT && alljoyn_takes(d) {
            return Owner::Alljoyn;
        }
        if claimed(port, is_dst, compat) || takes_payload(port, d) {
            return Owner::Other;
        }
    }
    if heuristic(d) {
        Owner::Http
    } else if !compat.is_40_or_42() && d.starts_with(H2_MAGIC) {
        Owner::Http2
    } else {
        Owner::Other
    }
}

/// Whether tshark's heuristic takes a TCP segment on a port nobody owns for HTTP: the first line
/// is terminated and ends in `HTTP/1.x` (a request, or anything that looks like one) or starts with
/// `HTTP/1.` (a status line).
pub(super) fn heuristic(d: &[u8]) -> bool {
    let Some(end) = memchr::memchr2(b'\r', b'\n', d) else {
        return false;
    };
    // a CR at the very end may be the start of CRLF: tshark waits for more
    if d.get(end) == Some(&b'\r') && end + 1 == d.len() {
        return false;
    }
    let Some(l) = d.get(..end) else { return false };
    // Observed on 4.2.2: behind an empty first line (or one of one byte) the last eight (seven)
    // bytes of the segment are looked at instead of the end of that line.
    if let 0 | 1 = l.len() {
        return d
            .len()
            .checked_sub(8 - l.len())
            .and_then(|at| d.get(at..at + 7))
            .is_some_and(|t| t.eq_ignore_ascii_case(b"HTTP/1."));
    }
    // Found with the oracle: no method is needed. A line that ends in `HTTP/1.x` (any case, any
    // last character) and is longer than that is taken, a bare `HTTP/1.x` is not; otherwise a
    // line starting with `HTTP/1.` (any case) is.
    let tail = l.len().checked_sub(8).and_then(|at| l.get(at..));
    if tail.is_some_and(|t| {
        t.get(..7)
            .is_some_and(|h| h.eq_ignore_ascii_case(b"HTTP/1."))
    }) {
        return l.len() > 8;
    }
    l.get(..7)
        .is_some_and(|h| h.eq_ignore_ascii_case(b"HTTP/1."))
}
