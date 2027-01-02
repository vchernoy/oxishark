//! IPv4 transport types, packet length distribution and burst rates for `-z plen,tree`.

mod dns;
use crate::Frame;
pub use dns::DnsTree;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const BOUNDS: [u32; 10] = [0, 20, 40, 80, 160, 320, 640, 1280, 2560, 5120];

/// A streaming table. Each histogram row retains at most twenty burst buckets.
#[derive(Default)]
pub struct Lengths {
    base: Option<i128>,
    first: Option<i128>,
    elapsed: i128,
    all: Row,
    rows: [Row; BOUNDS.len()],
}

#[derive(Default)]
struct Row {
    count: u64,
    sum: u128,
    min: u32,
    max: u32,
    window: BTreeMap<i128, (u64, i128)>,
    peak: u64,
    start: i128,
}

impl Row {
    fn add(&mut self, len: u32, ns: i128) {
        self.min = if self.count == 0 {
            len
        } else {
            self.min.min(len)
        };
        self.max = self.max.max(len);
        self.sum += u128::from(len);
        self.count += 1;
        // Even an unused length class starts with a zero-count slot at time zero.
        if self.window.is_empty() {
            self.window.insert(0, (0, 0));
        }
        let slot = ns / 5_000_000;
        let latest = self
            .window
            .last_key_value()
            .map_or(slot, |(&k, _)| k.max(slot));
        if slot <= latest - 20 {
            return;
        }
        self.window.retain(|&k, _| k > latest - 20);
        let (n, first) = self.window.entry(slot).or_insert((0, ns));
        *n += 1;
        *first = (*first).min(ns);
        let count = self.window.values().map(|&(n, _)| n).sum();
        if count > self.peak {
            self.peak = count;
            self.start = self.window.values().next().map_or(ns, |&(_, t)| t);
        }
    }

    fn write(
        &self,
        out: &mut String,
        name: &str,
        total: Option<u64>,
        elapsed: i128,
        type_width: Option<usize>,
    ) {
        self.write_columns(
            out,
            name,
            total,
            elapsed,
            type_width.unwrap_or(19),
            type_width.is_none(),
        );
    }

    #[allow(clippy::cast_precision_loss)] // Display values are rounded to two to four decimals.
    fn write_columns(
        &self,
        out: &mut String,
        name: &str,
        total: Option<u64>,
        elapsed: i128,
        width: usize,
        measure: bool,
    ) {
        let count = self.count as f64;
        let absent = if total.is_none() { "" } else { "-" };
        let (avg, min, max, burst, start) = if self.count == 0 {
            (
                absent.to_owned(),
                absent.to_owned(),
                absent.to_owned(),
                "-".to_owned(),
                "-".to_owned(),
            )
        } else {
            (
                format!("{:.2}", self.sum as f32 / self.count as f32),
                self.min.to_string(),
                self.max.to_string(),
                format!("{:.4}", self.peak as f64 / 100.0),
                format!("{:.3}", self.start as f64 / 1e9),
            )
        };
        let (avg, min, max) = if measure {
            (avg, min, max)
        } else {
            Default::default()
        };
        let rate = if elapsed == 0 {
            String::new()
        } else {
            format!("{:.4}", count / (elapsed as f64 / 1e6))
        };
        let percent = match total {
            None => "100%".to_owned(),
            Some(0) => String::new(),
            Some(n) => format!("{:.2}%", count * 100.0 / n as f64),
        };
        let _ = writeln!(
            out,
            "{name:<width$}{:<14}{avg:<14}{min:<14}{max:<14}{rate:<14}{percent:<14}{burst:<14}{start:<13}",
            self.count
        );
    }
}

impl Lengths {
    /// Feed every captured frame in order. The first frame defines time zero.
    pub fn add(&mut self, frame: &Frame<'_>, tapped: bool) {
        let ns = i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec);
        let elapsed = ns - *self.base.get_or_insert(ns);
        if tapped {
            self.elapsed = elapsed - *self.first.get_or_insert(elapsed);
            self.all.add(frame.orig_len, elapsed);
            let i = BOUNDS.partition_point(|&n| n <= frame.orig_len);
            if let Some(row) = self.rows.get_mut(i.saturating_sub(1)) {
                row.add(frame.orig_len, elapsed);
            }
        }
    }

    /// Render all ten size classes, including empty ones.
    #[must_use]
    pub fn render(&self) -> String {
        let rule = "-".repeat(130);
        let mut out = format!(
            "\n{}\nPacket Lengths:\nTopic / Item       Count         Average       Min Val       Max Val       Rate (ms)     Percent       Burst Rate    Burst Start  \n{rule}\n",
            "=".repeat(130)
        );
        self.all
            .write(&mut out, "Packet Lengths", None, self.elapsed, None);
        for (i, (row, lo)) in self.rows.iter().zip(BOUNDS).enumerate() {
            let name = BOUNDS.get(i + 1).map_or_else(
                || format!(" {lo} and greater"),
                |hi| format!(" {lo}-{}", hi - 1),
            );
            row.write(&mut out, &name, Some(self.all.count), self.elapsed, None);
        }
        let _ = writeln!(out, "\n{rule}");
        out
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PathKey {
    Address(crate::flow::Addr),
    Number(u16),
    Transport(&'static str),
}

#[derive(Default)]
struct PathNode {
    row: Row,
    children: BTreeMap<PathKey, PathNode>,
}

impl PathNode {
    fn add(&mut self, path: [PathKey; 3], elapsed: i128) {
        let mut node = self;
        for key in path {
            node = node.children.entry(key).or_default();
            node.row.add(0, elapsed);
        }
    }

    // Siblings sort by descending count, then descending display text.
    fn flatten<'a>(&'a self, rows: &mut Vec<(String, &'a Row, u64)>, parent: u64, depth: usize) {
        let mut children: Vec<_> = self
            .children
            .iter()
            .map(|(key, node)| {
                let text = match key {
                    PathKey::Address(addr) => addr.text(),
                    PathKey::Transport(t) => (*t).to_owned(),
                    PathKey::Number(n) => n.to_string(),
                };
                (text, node)
            })
            .collect();
        children.sort_unstable_by(|(a, x), (b, y)| (y.row.count, b).cmp(&(x.row.count, a)));
        for (key, child) in children {
            rows.push((format!("{:depth$}{key}", ""), &child.row, parent));
            child.flatten(rows, child.row.count, depth + 1);
        }
    }
}

fn transport(fields: &crate::Fields) -> (&'static str, u16) {
    let legacy = fields.compat().is_40_or_42();
    let outer =
        legacy || (fields.get("icmp.type").is_none() && fields.get("icmpv6.type").is_none());
    if let Some(udp) = fields.5.udp.iter().find(|udp| legacy || !udp.error) {
        (" UDP", udp.dport)
    } else if let Some(port) = fields.get("tcp.dstport").filter(|_| outer) {
        (" TCP", port.parse().unwrap_or_default())
    } else if let Some(port) = fields.5.sctp_destination {
        (" SCTP", port)
    } else if let Some(port) = fields.get("dccp.dstport").filter(|_| outer) {
        (" DCCP", port.parse().unwrap_or_default())
    } else {
        (" NONE", 0)
    }
}

/// Transport types (IPv4 by default) or address counts for one IP family.
#[derive(Default)]
pub struct Types {
    first: Option<i128>,
    base: Option<i128>,
    elapsed: i128,
    all: Row,
    rows: Vec<(&'static str, Row)>,
    ipv6: bool,
    hosts: Option<BTreeMap<crate::flow::Addr, Row>>,
    destinations: Option<BTreeMap<crate::flow::Addr, Row>>,
    hops: Option<Box<PathNode>>,
    ports: Option<Box<PathNode>>,
    filtered: bool,
}

impl Types {
    /// Count transport types on the selected IP family.
    #[must_use]
    pub fn protocols(ipv6: bool) -> Self {
        Self {
            ipv6,
            ..Self::default()
        }
    }

    /// Count both endpoints instead of classifying the packet by transport.
    #[must_use]
    pub fn hosts() -> Self {
        Self {
            hosts: Some(BTreeMap::new()),
            ..Self::default()
        }
    }

    /// Count both IPv6 endpoints for `-z ipv6_hosts,tree`.
    #[must_use]
    pub fn ipv6_hosts() -> Self {
        Self {
            ipv6: true,
            ..Self::hosts()
        }
    }

    /// Tells the table whether the run has a filter anywhere (see [`Types::add`]).
    pub fn set_filtered(&mut self, on: bool) {
        self.filtered = on;
    }

    /// Group by destination address, transport type and destination port.
    #[must_use]
    pub fn destination_ports(ipv6: bool) -> Self {
        Self {
            ipv6,
            ports: Some(Box::default()),
            ..Self::default()
        }
    }

    /// Group packets by source, TTL or hop limit, then destination.
    #[must_use]
    pub fn hop_limits(ipv6: bool) -> Self {
        Self {
            ipv6,
            hops: Some(Box::default()),
            ..Self::default()
        }
    }

    /// Count source and destination addresses in separate groups.
    #[must_use]
    pub fn source_destination(ipv6: bool) -> Self {
        Self {
            ipv6,
            destinations: Some(BTreeMap::new()),
            ..Self::hosts()
        }
    }

    /// Use every frame for the time origin and count outer taps of the selected family.
    pub fn add(&mut self, frame: &Frame<'_>, fields: &crate::Fields) {
        self.add_filtered(frame, fields, true);
    }

    /// Preserve the capture time origin even for frames rejected by the filter.
    pub fn add_filtered(&mut self, frame: &Frame<'_>, fields: &crate::Fields, matched: bool) {
        let ns = i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec);
        let elapsed = ns - *self.base.get_or_insert(ns);
        if !matched {
            return;
        }
        // In a tunnel every header of the family counts, with the addresses of the innermost one,
        // of whatever family.
        let headers = || fields.5.ip.iter().filter(|ip| !ip.error);
        let Some((src, dst)) = headers().next_back().map(|ip| (ip.src, ip.dst)) else {
            return;
        };
        for ip in headers().filter(|ip| !ip.cut && ip.src.is_v4() != self.ipv6) {
            self.elapsed = elapsed - *self.first.get_or_insert(elapsed);
            self.all.add(0, elapsed);
            if let Some(hops) = &mut self.hops {
                hops.add(
                    [
                        PathKey::Address(src),
                        PathKey::Number(u16::from(ip.ttl)),
                        PathKey::Address(dst),
                    ],
                    elapsed,
                );
                continue;
            }
            if let Some(hosts) = &mut self.hosts {
                hosts.entry(src).or_default().add(0, elapsed);
                self.destinations
                    .as_mut()
                    .unwrap_or(hosts)
                    .entry(dst)
                    .or_default()
                    .add(0, elapsed);
                continue;
            }
            let (mut name, mut port) = transport(fields);
            // With a filter anywhere in the run (a table's or -Y), tshark 4.0 and 4.2 do not
            // count a TCP header quoted in an ICMPv4 error as TCP unless the quote reaches the
            // sequence number (8 bytes); without a filter they do (#659). An IPv6 packet quoted
            // in the error is not affected.
            if name == " TCP"
                && self.filtered
                && fields.compat().is_40_or_42()
                && fields.get("icmp.type").is_some()
                && fields.get_all("ip.version").nth(1) == Some("4")
                && fields.get("tcp.seq").is_none()
            {
                (name, port) = (" NONE", 0);
            }
            if let Some(ports) = &mut self.ports {
                ports.add(
                    [
                        PathKey::Address(dst),
                        PathKey::Transport(name.trim_start()),
                        PathKey::Number(port),
                    ],
                    elapsed,
                );
                continue;
            }
            if let Some((_, row)) = self.rows.iter_mut().find(|(k, _)| *k == name) {
                row.add(0, elapsed);
            } else {
                let mut row = Row::default();
                row.add(0, elapsed);
                self.rows.push((name, row));
            }
        }
    }

    /// Render only the types or addresses encountered in the capture.
    #[must_use]
    pub fn render(&self, compat: crate::Compat) -> String {
        let mut nested = Vec::new();
        let (label, rows): (_, Vec<(_, _)>) = if let Some(ports) = &self.ports {
            ports.flatten(&mut nested, self.all.count, 1);
            ("Destinations and Ports", Vec::new())
        } else if let Some(hops) = &self.hops {
            hops.flatten(&mut nested, self.all.count, 1);
            (
                if self.ipv6 {
                    "Source Hop Limits"
                } else {
                    "Source TTLs"
                },
                Vec::new(),
            )
        } else if let Some(hosts) = &self.hosts {
            (
                if self.destinations.is_some() {
                    "Source and Destination Addresses"
                } else {
                    "All Addresses"
                },
                hosts
                    .iter()
                    .map(|(addr, row)| (format!(" {}", addr.text()), row))
                    .collect(),
            )
        } else {
            (
                "IP Protocol Types",
                self.rows
                    .iter()
                    .map(|(key, row)| ((*key).to_owned(), row))
                    .collect(),
            )
        };
        let family = if self.ipv6 { "IPv6" } else { "IPv4" };
        let (title, name) = if compat.is_40_or_42() {
            (format!("{family} Statistics/{label}"), label.to_owned())
        } else {
            (
                format!("{family} Statistics / {label}"),
                format!("{family} Statistics/{label}"),
            )
        };
        let mut groups = if let Some(destinations) = &self.destinations {
            let dst = destinations
                .iter()
                .map(|(addr, row)| (format!(" {}", addr.text()), row))
                .collect();
            vec![
                (format!("Source {family} Addresses"), rows),
                (format!("Destination {family} Addresses"), dst),
            ]
        } else {
            vec![(name.clone(), rows)]
        };
        // The two-group tree reserves one extra column for the title.
        let minimum = name.len() + if self.destinations.is_some() { 1 } else { 2 };
        let width = groups
            .iter()
            .flat_map(|(_, entries)| entries)
            .map(|(k, _)| k.len() + 2)
            .chain(nested.iter().map(|(k, _, _)| k.len() + 2))
            .fold(minimum, usize::max);
        let rule = "-".repeat(width + 111);
        let mut out = format!(
            "\n{}\n{title}:\n{:<width$}Count         Average       Min Val       Max Val       Rate (ms)     Percent       Burst Rate    Burst Start  \n{rule}\n",
            "=".repeat(width + 111),
            "Topic / Item"
        );
        for (heading, rows) in &mut groups {
            self.all
                .write(&mut out, heading, None, self.elapsed, Some(width));
            rows.sort_unstable_by(|(a, x), (b, y)| (y.count, b).cmp(&(x.count, a)));
            for (k, row) in rows {
                row.write(&mut out, k, Some(self.all.count), self.elapsed, Some(width));
            }
        }
        for (key, row, parent) in nested {
            row.write(&mut out, &key, Some(parent), self.elapsed, Some(width));
        }
        let _ = writeln!(out, "\n{rule}");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_boundary_and_late_frames() {
        for (second, peak, start) in [(104, 2, 200), (105, 3, 105)] {
            let mut row = Row::default();
            for t in [0, second, 200, 201] {
                row.add(60, t * 1_000_000);
            }
            assert_eq!((row.peak, row.start), (peak, start * 1_000_000));
        }
        let mut row = Row::default();
        for t in [0, 112, 113, 22] {
            row.add(60, t * 1_000_000);
        }
        assert_eq!((row.peak, row.start), (3, 22_000_000));
        for slot in 0..1000 {
            row.add(60, slot * 5_000_000);
        }
        assert!(row.window.len() <= 20);
    }

    #[test]
    fn types_use_versioned_headings_and_omit_absent_rows() {
        let types = Types::default();
        for (compat, width) in [(crate::Compat::V42, 130), (crate::Compat::V46, 146)] {
            let text = types.render(compat);
            assert_eq!(text.lines().count(), 8);
            assert_eq!(text.lines().nth(1).map(str::len), Some(width));
            assert!(!text.contains(" NONE"));
        }
    }

    #[test]
    fn loopback_is_counted_at_both_ends() {
        let mut table = Types::hosts();
        let frame = Frame {
            number: 1,
            linktype: 1,
            ts_sec: 0,
            ts_nsec: 0,
            orig_len: 60,
            data: &[],
        };
        let mut fields = crate::Fields::default();
        let addr = crate::flow::Addr::new(&[127, 0, 0, 1]).unwrap_or_default();
        fields.5.ip.push(crate::dissect::TapIp {
            ttl: 64,
            src: addr,
            dst: addr,
            error: false,
            cut: false,
        });
        table.add(&frame, &fields);
        let text = table.render(crate::Compat::V46);
        assert!(text.contains("200.00%"));
        assert_eq!(text.matches("127.0.0.1").count(), 1);
    }

    #[test]
    fn empty_table_has_no_rates() {
        let text = Lengths::default().render();
        assert_eq!(text.lines().count(), 18);
        assert!(text.contains("Packet Lengths     0 "));
        assert!(text.contains(" 5120 and greater  0 "));
        assert!(!text.contains("0.0000"));
        assert!(!text.contains("NaN"));
    }
}
