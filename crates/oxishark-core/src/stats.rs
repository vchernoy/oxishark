//! `tshark -z conv,*` and `-z endpoints,*`: conversation and endpoint tables.
//!
//! A [`Table`] is one statistic. Feed it every frame (in file order, already dissected with the
//! conversation table so that `tcp.stream` is known) with [`Table::add`]; at the end
//! [`Table::render`] gives tshark's text, byte for byte.
//!
//! The output matches `tshark -z conv,*` / `-z endpoints,*` of tshark 4.2 and 4.6 byte for byte,
//! checked by `make oracle` (`tools/oracle/stats.py`).
//!
//! # Memory
//!
//! The tables are the one place where the memory grows with the capture: a row per conversation
//! (about 100 bytes), as in tshark, whose own tables are unbounded. The frames themselves are
//! never kept.

mod clock;
mod data;
pub(crate) mod icmp;
pub use icmp::{EchoHistory, IcmpSrt, number_text, response_time};
pub(crate) mod fragments;
mod hosts;
mod times;
use crate::capture::Frame;
use crate::dissect::{Compat, Fields, TapIp};
use crate::flow::Addr;
pub use clock::StatClock;
pub use data::{Cell, TableData};
pub use fragments::{UdpFragments, UdpPayloads};
pub use hosts::{DNS_NAME_FIELDS, dns_answer_names, hosts_report, learn_dns_names, learn_name};
use std::collections::HashMap;
use std::fmt::Write as _;
pub use times::{Times, WriteTime};

/// Address and port of one transport endpoint.
pub type Endpoint = (Addr, u16);

/// UDP tap endpoints, excluding quoted datagrams as in conversation counts.
pub fn udp_endpoints(fields: &Fields) -> impl Iterator<Item = (Endpoint, Endpoint)> + '_ {
    fields
        .5
        .udp
        .iter()
        .filter(|u| !u.error)
        .map(|u| ((u.src, u.sport), (u.dst, u.dport)))
}

/// UDP endpoints and captured payloads, excluding quoted datagrams.
/// Use the fields from this frame before applying fragment statistics.
pub fn udp_datagrams<'a>(
    frame: &'a Frame<'_>,
    fields: &'a Fields,
) -> impl Iterator<Item = (Endpoint, Endpoint, &'a [u8])> + 'a {
    fields
        .5
        .udp
        .iter()
        .filter(|u| !u.error)
        .filter_map(move |u| {
            let end = u.payload_at.checked_add(u.payload_len)?;
            Some((
                (u.src, u.sport),
                (u.dst, u.dport),
                frame.data.get(u.payload_at..end)?,
            ))
        })
}

/// Which table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `-z conv,<proto>`: one row per conversation.
    Conv,
    /// `-z endpoints,<proto>`: one row per host (and port).
    Endpoints,
}

/// The protocol whose packets are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// `eth`: Ethernet addresses.
    Eth,
    /// `ip`: IPv4 addresses.
    Ip,
    /// `ipv6`.
    Ipv6,
    /// `tcp`: addresses and ports; a conversation is a TCP stream (`tcp.stream`).
    Tcp,
    /// `udp`: addresses and ports.
    Udp,
}

impl Proto {
    /// The protocol's short name, as tshark titles the table.
    fn title(self) -> &'static str {
        match self {
            Self::Eth => "Ethernet",
            Self::Ip => "IPv4",
            Self::Ipv6 => "IPv6",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    /// Whether the table has a port column.
    fn ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

/// A parsed `-z` argument of the conversation family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// Conversations or endpoints.
    pub kind: Kind,
    /// The protocol.
    pub proto: Proto,
    /// The display filter after the protocol (`conv,tcp,ip.addr==10.0.0.1`), as written.
    pub filter: Option<String>,
}

impl Spec {
    /// Reads `conv,tcp`, `endpoints,udp,<filter>` and the like; `None` for anything else.
    #[must_use]
    pub fn parse(arg: &str) -> Option<Self> {
        let (kind, rest) = arg.split_once(',')?;
        let kind = match kind {
            "conv" => Kind::Conv,
            "endpoints" => Kind::Endpoints,
            _ => return None,
        };
        let (proto, filter) = match rest.split_once(',') {
            Some((p, f)) => (p, Some(f.to_string())),
            None => (rest, None),
        };
        let proto = match proto {
            "eth" => Proto::Eth,
            "ip" => Proto::Ip,
            "ipv6" => Proto::Ipv6,
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => return None,
        };
        Some(Self {
            kind,
            proto,
            filter,
        })
    }
}

/// One packet as the tap sees it.
struct Hit {
    src: Addr,
    dst: Addr,
    sport: u16,
    dport: u16,
    /// The stream number (TCP) or 0.
    id: u32,
}

/// A conversation or an endpoint: counters for the two directions.
#[derive(Debug, Clone)]
struct Row {
    /// Conversation: source (A) and destination (B) of its first packet. Endpoint: the host.
    a: Addr,
    b: Addr,
    aport: u16,
    bport: u16,
    /// Packets and bytes A to B (`->`, tx) and B to A (`<-`, rx).
    tx_frames: u64,
    tx_bytes: u64,
    rx_frames: u64,
    rx_bytes: u64,
    /// Relative times of the first and the last packet, nanoseconds.
    start: i64,
    stop: i64,
}

/// Conversation key; looked up in both directions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    a: Addr,
    b: Addr,
    aport: u16,
    bport: u16,
    id: u32,
}

/// One statistic being computed.
#[derive(Debug, Clone)]
pub struct Table {
    spec: Spec,
    rows: Vec<Row>,
    index: HashMap<Key, usize>,
    /// Timestamp of the first frame of the capture, nanoseconds since the epoch.
    base: Option<i64>,
    /// No new row is made once there are this many (the CLI has no bound); see [`Table::with_limit`].
    max_rows: usize,
    /// A row was refused because of `max_rows`.
    truncated: bool,
}

/// `secs + nanos / 1e9`, as tshark prints relative times (both parts of a negative time are negative).
#[allow(clippy::cast_precision_loss)] // seconds and nanoseconds are far below 2^52
fn to_sec(ns: i64) -> f64 {
    (ns / 1_000_000_000) as f64 + (ns % 1_000_000_000) as f64 / 1e9
}

/// A byte count as tshark prints it in these tables: `7556 bytes`, `11 kB`, `3 MB`.
fn format_size(n: u64) -> String {
    let n = i64::try_from(n).unwrap_or(i64::MAX);
    let p = 1000i64;
    let (v, unit) = if n / p / p / p / p >= 10 {
        (n / p / p / p / p, "TB")
    } else if n / p / p / p >= 10 {
        (n / p / p / p, "GB")
    } else if n / p / p >= 10 {
        (n / p / p, "MB")
    } else if n / p >= 10 {
        (n / p, "kB")
    } else {
        return format!("{n} bytes");
    };
    format!("{v} {unit}")
}

impl Table {
    /// An empty table.
    #[must_use]
    pub fn new(spec: Spec) -> Self {
        Self {
            spec,
            rows: Vec::new(),
            index: HashMap::new(),
            base: None,
            max_rows: usize::MAX,
            truncated: false,
        }
    }

    /// An empty table that stops making rows at `max_rows` (the web page bounds its memory this
    /// way). Packets of rows already there are still counted; whether any packet was left out is
    /// [`Table::truncated`].
    #[must_use]
    pub fn with_limit(spec: Spec, max_rows: usize) -> Self {
        Self {
            max_rows,
            ..Self::new(spec)
        }
    }

    /// Whether a new row was refused because of the limit of [`Table::with_limit`].
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The statistic this table computes.
    #[must_use]
    pub fn spec(&self) -> &Spec {
        &self.spec
    }

    /// Notes a frame of the capture, shown or not: the first one is the origin of the relative
    /// times. Call it for every frame before [`Table::add`].
    pub fn frame(&mut self, fr: &Frame<'_>) {
        if self.base.is_none() {
            self.base = Some(Self::time(fr));
        }
    }

    fn time(fr: &Frame<'_>) -> i64 {
        i64::try_from(fr.ts_sec)
            .unwrap_or(i64::MAX / 2_000_000_000)
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(fr.ts_nsec))
    }

    /// The packets of `f` the tables count: every IP header, TCP and UDP once per segment or
    /// datagram. A packet quoted in an ICMP or `ICMPv6` error is not one of its conversation:
    /// tshark gives it no row and it moves neither the counts nor the times (#649, #731).
    fn hits(&self, f: &Fields) -> Vec<Hit> {
        let plain = |p: &TapIp| Hit {
            src: p.src,
            dst: p.dst,
            sport: 0,
            dport: 0,
            id: 0,
        };
        let sent = |v4| {
            f.5.ip
                .iter()
                .filter(move |p| !p.error && !p.cut && p.src.is_v4() == v4)
                .map(plain)
                .collect()
        };
        match self.spec.proto {
            Proto::Eth => {
                f.5.eth
                    .iter()
                    .map(|&(src, dst)| {
                        plain(&TapIp {
                            ttl: 0,
                            src,
                            dst,
                            error: false,
                            cut: false,
                        })
                    })
                    .collect()
            }
            Proto::Ip => sent(true),
            Proto::Ipv6 => sent(false),
            Proto::Tcp => {
                let Some(seg) = f.segment() else {
                    return Vec::new();
                };
                // Up to 4.4 an exception in the options (or their being cut short) keeps the
                // segment from the tap; 4.6 queues it as soon as the header length is sane.
                if seg.in_error
                    || seg.bogus_header
                    || !(seg.options_ok || f.compat().taps_unfinished_tcp())
                {
                    return Vec::new();
                }
                let Some(id) = f.get("tcp.stream").and_then(|v| v.parse().ok()) else {
                    return Vec::new();
                };
                vec![Hit {
                    src: seg.src,
                    dst: seg.dst,
                    sport: seg.sport,
                    dport: seg.dport,
                    id,
                }]
            }
            Proto::Udp => {
                f.5.udp
                    .iter()
                    .filter(|u| !u.error)
                    .map(|u| Hit {
                        src: u.src,
                        dst: u.dst,
                        sport: u.sport,
                        dport: u.dport,
                        id: 0,
                    })
                    .collect()
            }
        }
    }

    /// Counts one frame, which must have passed the table's display filter.
    pub fn add(&mut self, fr: &Frame<'_>, f: &Fields) {
        let hits = self.hits(f);
        if hits.is_empty() {
            return;
        }
        let ts = Self::time(fr) - self.base.unwrap_or_else(|| Self::time(fr));
        let bytes = u64::from(fr.orig_len);
        for h in hits {
            match self.spec.kind {
                Kind::Conv => self.add_conv(&h, bytes, ts),
                Kind::Endpoints => {
                    self.add_endpoint(h.src, h.sport, true, bytes);
                    self.add_endpoint(h.dst, h.dport, false, bytes);
                }
            }
        }
    }

    fn add_conv(&mut self, h: &Hit, bytes: u64, ts: i64) {
        let fwd = Key {
            a: h.src,
            b: h.dst,
            aport: h.sport,
            bport: h.dport,
            id: h.id,
        };
        let (i, forward) = if let Some(&i) = self.index.get(&fwd) {
            (i, true)
        } else {
            let rev = Key {
                a: h.dst,
                b: h.src,
                aport: h.dport,
                bport: h.sport,
                id: h.id,
            };
            if let Some(&i) = self.index.get(&rev) {
                (i, false)
            } else {
                if self.rows.len() >= self.max_rows {
                    self.truncated = true;
                    return;
                }
                self.rows.push(Row {
                    a: h.src,
                    b: h.dst,
                    aport: h.sport,
                    bport: h.dport,
                    tx_frames: 0,
                    tx_bytes: 0,
                    rx_frames: 0,
                    rx_bytes: 0,
                    start: ts,
                    stop: ts,
                });
                self.index.insert(fwd, self.rows.len() - 1);
                (self.rows.len() - 1, true)
            }
        };
        let Some(row) = self.rows.get_mut(i) else {
            return;
        };
        if forward {
            row.tx_frames += 1;
            row.tx_bytes += bytes;
        } else {
            row.rx_frames += 1;
            row.rx_bytes += bytes;
        }
        if ts > row.stop {
            row.stop = ts;
        } else if ts < row.start {
            row.start = ts;
        }
    }

    fn add_endpoint(&mut self, addr: Addr, port: u16, sender: bool, bytes: u64) {
        let key = Key {
            a: addr,
            b: addr,
            aport: port,
            bport: 0,
            id: 0,
        };
        let i = if let Some(&i) = self.index.get(&key) {
            i
        } else {
            if self.rows.len() >= self.max_rows {
                self.truncated = true;
                return;
            }
            self.rows.push(Row {
                a: addr,
                b: addr,
                aport: port,
                bport: 0,
                tx_frames: 0,
                tx_bytes: 0,
                rx_frames: 0,
                rx_bytes: 0,
                start: 0,
                stop: 0,
            });
            self.index.insert(key, self.rows.len() - 1);
            self.rows.len() - 1
        };
        if let Some(row) = self.rows.get_mut(i) {
            if sender {
                row.tx_frames += 1;
                row.tx_bytes += bytes;
            } else {
                row.rx_frames += 1;
                row.rx_bytes += bytes;
            }
        }
    }

    /// tshark's output for the table: rows by falling packet count, ties in order of appearance.
    #[must_use]
    pub fn render(&self, compat: Compat) -> String {
        self.render_with_addresses(compat, |addr| addr.text())
    }

    /// Render the same rows with caller-supplied address labels. Names affect
    /// only the display, never grouping, ordering or filters.
    #[must_use]
    pub fn render_with_addresses(&self, compat: Compat, label: impl Fn(Addr) -> String) -> String {
        self.render_with_labels(compat, label, |_, _| None)
    }

    /// Render optional transport service names without changing numeric grouping or filters.
    #[must_use]
    pub fn render_with_labels<'a>(
        &self,
        compat: Compat,
        label: impl Fn(Addr) -> String,
        service: impl Fn(Proto, u16) -> Option<&'a str>,
    ) -> String {
        self.render_with_times(compat, label, service, Times::Relative)
    }

    /// Like [`Table::render_with_labels`], with the start of a conversation as `times` shows it.
    #[must_use]
    pub fn render_with_times<'a>(
        &self,
        compat: Compat,
        label: impl Fn(Addr) -> String,
        service: impl Fn(Proto, u16) -> Option<&'a str>,
        times: Times<'_>,
    ) -> String {
        let port = |number| Port(number, service(self.spec.proto, number));
        let mut order: Vec<&Row> = self.rows.iter().collect();
        order.sort_by_key(|r| std::cmp::Reverse(r.tx_frames + r.rx_frames));
        let ports = self.spec.proto.ports();
        let mut s = String::new();
        let rule = "=".repeat(80);
        let what = match self.spec.kind {
            Kind::Conv => "Conversations",
            Kind::Endpoints => "Endpoints",
        };
        let _ = writeln!(s, "{rule}");
        let _ = writeln!(s, "{} {what}", self.spec.proto.title());
        let _ = writeln!(
            s,
            "Filter:{}",
            self.spec.filter.as_deref().unwrap_or("<No Filter>")
        );
        match self.spec.kind {
            Kind::Conv => {
                let pad = if ports { "            " } else { "" };
                let (total, kind, start) = match times {
                    Times::Relative => ("Bytes", "   Relative    ", "     Start     "),
                    Times::Epoch => ("Bytes", "      Relative       ", "        Start        "),
                    Times::Local(_) | Times::Utc(_) => {
                        ("Size ", "Absolute Time  ", "     Start     ")
                    }
                    Times::LocalDate(_) | Times::UtcDate(_) => {
                        ("Size ", "Absolute Date  ", "    Start      ")
                    }
                };
                let _ = writeln!(
                    s,
                    "{pad}                                               |       <-      | |       ->      | |     Total     | {kind}|   Duration   |"
                );
                let _ = writeln!(
                    s,
                    "{pad}                                               | Frames  {total} | | Frames  {total} | | Frames  {total} | {start}|              |"
                );
                let base = self.base.unwrap_or(0);
                for r in order {
                    conv_line(&mut s, r, ports, label(r.a), label(r.b), &port);
                    let start = base.saturating_add(r.start);
                    let _ = match times.write() {
                        Some(text) => write!(s, "{}", text(i128::from(start), 0)),
                        None if matches!(times, Times::Epoch) => {
                            write!(s, "{:20.9}", to_sec(start))
                        }
                        None => write!(s, "{:14.9}", to_sec(r.start)),
                    };
                    let _ = writeln!(s, "   {:12.4}", to_sec(r.stop) - to_sec(r.start));
                }
            }
            Kind::Endpoints => {
                let wide = compat.wide_endpoints();
                let port_head = match (ports, wide) {
                    (true, true) => " Port  | | ",
                    (true, false) => "Port  ||  ",
                    (false, _) => "",
                };
                let pad = if wide { " " } else { "  " };
                let _ = writeln!(
                    s,
                    "                       |{pad}{port_head}Packets{pad}| |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |"
                );
                for r in order {
                    endpoint_line(&mut s, r, ports.then(|| port(r.aport)), wide, &label(r.a));
                }
            }
        }
        let _ = writeln!(s, "{rule}");
        s
    }
}

// The reference pads to a byte width. Rust counts Unicode characters.
fn label_width(text: &str, width: usize) -> usize {
    width.saturating_sub(text.len() - text.chars().count())
}

struct Port<'a>(u16, Option<&'a str>);

impl std::fmt::Display for Port<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.1 {
            Some(name) => f.pad(name),
            None => std::fmt::Display::fmt(&self.0, f),
        }
    }
}

fn conv_line<'a>(
    s: &mut String,
    r: &Row,
    ports: bool,
    mut src: String,
    mut dst: String,
    port: &impl Fn(u16) -> Port<'a>,
) {
    if ports {
        let _ = write!(src, ":{}", port(r.aport));
        let _ = write!(dst, ":{}", port(r.bport));
    }
    let w = if ports { 26 } else { 20 };
    let src_width = label_width(&src, w);
    let dst_width = label_width(&dst, w);
    let _ = write!(
        s,
        "{src:<src_width$} <-> {dst:<dst_width$}  {:>6} {:<9}  {:>6} {:<9}  {:>6} {:<9}  ",
        r.rx_frames,
        format_size(r.rx_bytes),
        r.tx_frames,
        format_size(r.tx_bytes),
        r.tx_frames + r.rx_frames,
        format_size(r.tx_bytes + r.rx_bytes),
    );
}

fn endpoint_line(s: &mut String, r: &Row, port: Option<Port<'_>>, wide: bool, address: &str) {
    let width = label_width(address, 20);
    let total_frames = r.tx_frames + r.rx_frames;
    let total_bytes = r.tx_bytes + r.rx_bytes;
    if wide {
        let host = if let Some(port) = port {
            format!("{address:<width$}      {port:>5}")
        } else {
            format!("{address:<width$}")
        };
        let _ = writeln!(
            s,
            "{host}     {total_frames:>8}   {:<11}  {:>8}      {:<11}   {:>8}      {:<11} ",
            format_size(total_bytes),
            r.tx_frames,
            format_size(r.tx_bytes),
            r.rx_frames,
            format_size(r.rx_bytes),
        );
    } else if let Some(port) = port {
        let _ = writeln!(
            s,
            "{:<width$}      {:>5}     {:>6}     {:>9}     {:>6}       {:>9}      {:>6}       {:>9}   ",
            address,
            port,
            total_frames,
            total_bytes,
            r.tx_frames,
            r.tx_bytes,
            r.rx_frames,
            r.rx_bytes
        );
    } else {
        let _ = writeln!(
            s,
            "{:<width$}      {:>6}     {:>9}     {:>6}       {:>9}      {:>6}       {:>9}   ",
            address, total_frames, total_bytes, r.tx_frames, r.tx_bytes, r.rx_frames, r.rx_bytes
        );
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_padding_counts_bytes() {
        assert_eq!(super::label_width("café.test", 20), 19);
        assert_eq!(super::label_width("host.test", 20), 20);
        assert_eq!(super::label_width("東京", 2), 0);
    }

    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(format_size(0), "0 bytes");
        assert_eq!(format_size(9999), "9999 bytes");
        assert_eq!(format_size(10_000), "10 kB");
        assert_eq!(format_size(11_999_999), "11 MB");
        assert_eq!(format_size(10_000_000_000), "10 GB");
    }

    #[test]
    fn spec() {
        let s = Spec::parse("conv,tcp,ip.addr==1.2.3.4").unwrap_or_else(|| unreachable!());
        assert_eq!(s.kind, Kind::Conv);
        assert_eq!(s.proto, Proto::Tcp);
        assert_eq!(s.filter.as_deref(), Some("ip.addr==1.2.3.4"));
        assert!(Spec::parse("conv,foo").is_none());
        assert!(Spec::parse("io,stat,1").is_none());
    }
}
