//! Zeek's tab-separated log format, for `conn.log`.
use crate::conn::{Conn, Uid};
use crate::writer::{Builder, Row, UNSET};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::OnceLock;

/// The columns of `conn.log`, for [`crate::writer`].
pub static SPEC: crate::writer::LogSpec = crate::writer::LogSpec {
    path: "conn",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("proto", "enum"),
        ("service", "string"),
        ("duration", "interval"),
        ("orig_bytes", "count"),
        ("resp_bytes", "count"),
        ("conn_state", "string"),
        ("local_orig", "bool"),
        ("local_resp", "bool"),
        ("missed_bytes", "count"),
        ("history", "string"),
        ("orig_pkts", "count"),
        ("orig_ip_bytes", "count"),
        ("resp_pkts", "count"),
        ("resp_ip_bytes", "count"),
        ("tunnel_parents", "set[string]"),
        ("ip_proto", "count"),
    ],
};

const FIELDS: &str = "ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t\
orig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\t\
orig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto";
const TYPES: &str = "time\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\t\
string\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount";

/// Zeek's default `Site::private_address_space`, as printed by Zeek 9.0.2
/// (`zeek -e 'print Site::private_address_space;'`). Addresses in it count as local.
const PRIVATE: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/24",
    "239.0.0.0/8",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::/128",
    "::1/128",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:2::/48",
    "2001:db8::/32",
    "2002::/24",
    "2002:a00::/24",
    "2002:7f00::/24",
    "2002:6440::/26",
    "2002:a9fe::/32",
    "2002:ac10::/28",
    "2002:c000::/40",
    "2002:c000:200::/40",
    "2002:c0a8::/32",
    "2002:c612::/31",
    "2002:c633:6400::/40",
    "2002:cb00:7100::/40",
    "2002:e000::/40",
    "2002:ef00::/24",
    "2002:f000::/20",
    "2002:ffff:ffff::/48",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
];

fn bits(a: IpAddr) -> (u128, u32) {
    match a {
        IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

/// Whether `a` is in Zeek's default private address space.
#[must_use]
pub fn is_local(a: IpAddr) -> bool {
    /// The networks of [`PRIVATE`]: base address, address width and the bits after the prefix.
    static NETS: OnceLock<Vec<(u128, u32, u32)>> = OnceLock::new();
    let (value, width) = bits(a);
    let nets = NETS.get_or_init(|| {
        let net = |net: &&str| {
            let (addr, len) = net.split_once('/')?;
            let (base, width) = bits(addr.parse().ok()?);
            Some((base, width, width.checked_sub(len.parse().ok()?)?))
        };
        PRIVATE.iter().filter_map(net).collect()
    });
    nets.iter()
        .any(|&(base, w, shift)| w == width && (shift >= w || (value >> shift) == (base >> shift)))
}

/// A time in nanoseconds as the double-precision seconds Zeek computes with.
#[allow(clippy::cast_precision_loss)]
fn double(nanos: u64) -> f64 {
    (nanos / 1_000_000_000) as f64 + f64::from((nanos % 1_000_000_000) as u32) / 1e9
}

/// A time as the double Zeek computes with, in a `time` cell (see [`crate::writer`]: the
/// tab-separated log rounds it to six decimals, the JSON log prints all of it).
#[must_use]
pub fn seconds(nanos: u64) -> String {
    double(nanos).to_string()
}

/// The time between two packets like Zeek: the difference of the two doubles, never negative,
/// in an `interval` cell.
#[must_use]
pub fn interval(first: u64, last: u64) -> String {
    (double(last) - double(first)).max(0.0).to_string()
}

/// The time from `from` to `to` like Zeek, the difference of the two doubles, which is negative
/// when capture times step back.
#[must_use]
pub fn signed_interval(from: u64, to: u64) -> String {
    (double(to) - double(from)).to_string()
}

/// A civil UTC date and time from Unix seconds, as Zeek writes it in `#open` (`%Y-%m-%d-%H-%M-%S`).
#[must_use]
pub fn stamp(unix: u64) -> String {
    let days = unix / 86_400;
    let rest = unix % 86_400;
    // Days to a proleptic Gregorian date (era-based conversion, epoch 0000-03-01).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = era * 400 + yoe + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}-{:02}-{:02}-{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// A connection id in Zeek's style (`C` and 17 base-62 characters). It is derived from the
/// connection itself, so the same capture always gives the same ids; Zeek's own ids are random.
#[must_use]
pub fn uid(c: &Conn) -> Uid {
    let mut h = FNV_START;
    fnv(&mut h, &c.first.to_le_bytes());
    fnv(&mut h, &c.index.to_le_bytes());
    fnv(
        &mut h,
        format!("{:?}{:?}{}", c.orig, c.resp, c.proto.name()).as_bytes(),
    );
    id_from(b'C', h)
}

/// An id like [`uid`]'s, with its own first letter, that `of` alone decides.
pub(crate) fn random_id(letter: u8, of: &[u8]) -> Uid {
    let mut h = FNV_START;
    fnv(&mut h, of);
    id_from(letter, h)
}

const FNV_START: u64 = 0xcbf2_9ce4_8422_2325;

fn fnv(h: &mut u64, bytes: &[u8]) {
    for b in bytes {
        *h ^= u64::from(*b);
        *h = h.wrapping_mul(0x0100_0000_01b3);
    }
}

/// `letter` and 17 base-62 characters drawn from `state`.
fn id_from(letter: u8, mut state: u64) -> Uid {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut next = || {
        // splitmix64
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let mut out = [letter; 18];
    for c in out.iter_mut().skip(1) {
        let i = usize::try_from(next() % 62).unwrap_or(0);
        *c = *ALPHABET.get(i).unwrap_or(&b'0');
    }
    Uid(out)
}

fn flag(b: bool) -> &'static str {
    if b { "T" } else { "F" }
}

/// Writes the header lines of `conn.log`; `opened` is the `#open` stamp.
///
/// # Errors
/// Any write error.
pub fn header(out: &mut impl Write, opened: &str) -> io::Result<()> {
    write!(
        out,
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n\
         #open\t{opened}\n#fields\t{FIELDS}\n#types\t{TYPES}\n"
    )
}

/// Writes the closing line of `conn.log`.
///
/// # Errors
/// Any write error.
pub fn footer(out: &mut impl Write, closed: &str) -> io::Result<()> {
    writeln!(out, "#close\t{closed}")
}

/// The cells of one `conn.log` row, in the order of the `#fields` line, as the tab-separated log
/// shows them.
#[must_use]
pub fn cells(c: &Conn) -> Vec<String> {
    crate::writer::ascii(&SPEC, &values(c))
        .map(std::borrow::Cow::into_owned)
        .collect()
}

/// One `conn.log` row for [`crate::writer`] (times with all their digits).
#[must_use]
pub fn values(c: &Conn) -> Row {
    row_in(&mut Builder::default(), c)
}

/// [`values`], with a builder to use again for the next row.
pub(crate) fn row_in(row: &mut Builder, c: &Conn) -> Row {
    row.cell(seconds(c.first))
        .cell(c.uid)
        .cell(c.orig.0)
        .cell(c.orig.1)
        .cell(c.resp.0)
        .cell(c.resp.1)
        .cell(c.proto.name())
        .cell(c.service.unwrap_or(UNSET));
    // Zeek leaves duration and byte counts unset when the duration is zero (a single packet,
    // or packets all with the same time).
    if c.last <= c.first {
        row.cell(UNSET).cell(UNSET).cell(UNSET);
    } else {
        row.cell(interval(c.first, c.last))
            .cell(c.bytes[0])
            .cell(c.bytes[1]);
    }
    row.cell(c.state)
        .cell(flag(is_local(c.orig.0)))
        .cell(flag(is_local(c.resp.0)))
        .cell(c.missed)
        .cell(if c.history.is_empty() {
            UNSET
        } else {
            &c.history
        })
        .cell(c.pkts[0])
        .cell(c.ip_bytes[0])
        .cell(c.pkts[1])
        .cell(c.ip_bytes[1])
        .cell(UNSET)
        .cell(c.ip_proto)
        .row()
}

/// Writes one `conn.log` row.
///
/// # Errors
/// Any write error.
pub fn row(out: &mut impl Write, c: &Conn) -> io::Result<()> {
    writeln!(out, "{}", cells(c).join("\t"))
}

/// A display filter (the language of `oxishark -Y`) that selects the packets of a connection: its
/// addresses and ports, between its first and its last frame ([`Conn::frames`]), as another
/// connection may use the same addresses and ports before or after it.
#[must_use]
pub fn selector(c: &Conn) -> String {
    format!("{} && {}", endpoints(c), numbers(&[c.frames()]))
}

/// The most connections for which [`selector_of`] adds the frame numbers: a filter may have 5000
/// operators, and a pair of endpoints takes four without them.
const MAX_BOUNDED: usize = 1000;

/// A display filter that selects the packets of all these connections; empty for none. For more than
/// 1000 of them it has only the addresses and ports.
#[must_use]
pub fn selector_of(conns: &[&Conn]) -> String {
    if let [one] = conns {
        return selector(one);
    }
    let mut places: HashMap<Box<str>, usize> = HashMap::new();
    // The connections of the same endpoints share one part, in the order of the first of them.
    let mut parts: Vec<(String, Vec<(u64, u64)>)> = Vec::new();
    let mut count = 0;
    for c in conns {
        let ends = endpoints(c);
        let at = *places.entry(ends.as_str().into()).or_insert(parts.len());
        if at == parts.len() {
            parts.push((ends, Vec::new()));
        }
        // A connection may be there more than once.
        if let Some((_, frames)) = parts.get_mut(at) {
            if count <= MAX_BOUNDED && !frames.contains(&c.frames()) {
                frames.push(c.frames());
                count += 1;
            }
        }
    }
    if count <= MAX_BOUNDED {
        for (part, frames) in &mut parts {
            part.push_str(" && ");
            part.push_str(&numbers(frames));
        }
    }
    match parts.as_slice() {
        [(one, _)] => one.clone(),
        many => {
            let many: Vec<String> = many.iter().map(|(p, _)| format!("({p})")).collect();
            many.join(" || ")
        }
    }
}

/// Like [`selector_of`], with the capture frame numbers counted for each [`Conn::index`].
/// For large selections, use those numbers instead of exceeding the filter's operator limit.
/// Supply one list per connection index. A missing list leaves a large selection empty.
#[must_use]
pub fn selector_with_frames<S: std::hash::BuildHasher>(
    conns: &[&Conn],
    counted: &HashMap<u64, Vec<u32>, S>,
) -> String {
    if conns.len() <= MAX_BOUNDED {
        return selector_of(conns);
    }
    // A trigger may mention the same connection many times. Read its packets only once.
    let indices: std::collections::HashSet<_> = conns.iter().map(|c| c.index).collect();
    if indices.len() <= MAX_BOUNDED {
        return selector_of(conns);
    }
    let mut frames = Vec::new();
    for index in indices {
        let Some(ids) = counted.get(&index) else {
            return String::new();
        };
        frames.extend_from_slice(ids);
    }
    if frames.is_empty() {
        return String::new();
    }
    frames.sort_unstable();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for n in frames.into_iter().map(u64::from) {
        match ranges.last_mut() {
            Some((_, last)) if n == *last + 1 => *last = n,
            _ => ranges.push((n, n)),
        }
    }
    numbers(&ranges)
}

/// The filter for a frame number in one of the `ranges`.
fn numbers(ranges: &[(u64, u64)]) -> String {
    if let [(first, last)] = ranges {
        if first == last {
            return format!("frame.number == {first}");
        }
    }
    let mut out = String::from("frame.number in {");
    for (i, (first, last)) in ranges.iter().enumerate() {
        out.push_str(if i > 0 { ", " } else { "" });
        out.push_str(&first.to_string());
        if first != last {
            out.push_str("..");
            out.push_str(&last.to_string());
        }
    }
    out.push('}');
    out
}

/// The filter for a connection's addresses and ports.
fn endpoints(c: &Conn) -> String {
    let v6 = c.orig.0.is_ipv6();
    let addr = if v6 { "ipv6.addr" } else { "ip.addr" };
    let hosts = format!("{addr} == {} && {addr} == {}", c.orig.0, c.resp.0);
    match c.proto {
        crate::Proto::Tcp | crate::Proto::Udp => {
            let p = c.proto.name();
            format!(
                "{hosts} && {p}.port == {} && {p}.port == {}",
                c.orig.1, c.resp.1
            )
        }
        crate::Proto::Icmp => format!("{hosts} && {}", if v6 { "icmpv6" } else { "icmp" }),
        crate::Proto::Unknown => format!(
            "{hosts} && {} == {}",
            if v6 { "ipv6.nxt" } else { "ip.proto" },
            c.ip_proto
        ),
    }
}

/// The whole `conn.log` text for `rows`, with `opened` and `closed` as the `#open` and `#close`
/// stamps.
#[must_use]
pub fn text(rows: &[Conn], opened: &str, closed: &str) -> String {
    let rows: Vec<Row> = rows.iter().map(values).collect();
    crate::writer::text(&SPEC, &rows, opened, closed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses() {
        for (a, local) in [
            ("10.0.0.5", true),
            ("127.0.0.1", true),
            ("93.184.216.34", false),
            ("232.0.0.5", false),
            ("224.0.0.251", true),
            ("fe80::1", true),
            ("2001:4860::1", false),
        ] {
            assert_eq!(
                is_local(a.parse().unwrap_or(IpAddr::from([0; 4]))),
                local,
                "{a}"
            );
        }
    }

    #[test]
    fn times() {
        let six = |s: String| crate::writer::ascii_cell("time", &s).into_owned();
        assert_eq!(seconds(1_797_748_113_374_405_000), "1797748113.374405");
        assert_eq!(six(seconds(999_999_500)), "1.000000");
        assert_eq!(six(interval(2_000_000_000, 1_000_000_000)), "0.000000");
        assert_eq!(signed_interval(2_000_000_000, 1_000_000_000), "-1");
        assert_eq!(stamp(0), "1970-01-01-00-00-00");
        assert_eq!(stamp(1_797_748_113), "2026-12-20-06-28-33");
    }
}
