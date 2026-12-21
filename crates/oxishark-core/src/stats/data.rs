//! The conversation and endpoint tables as cells, for a page that draws them itself.
//!
//! [`Table::data`] holds the same rows, in the same order and with the same text per cell, as
//! [`Table::render`] prints (the web check compares both against `oxishark -z conv,*`); each cell
//! also carries a number to sort by, and each row the display filter that selects its packets.

use super::{Kind, Proto, Row, Table, format_size, to_sec};
use crate::dissect::Compat;
use std::fmt::Write as _;

/// One cell: the text the CLI prints and, for a number, its value (for sorting).
#[derive(Debug, Clone, PartialEq)]
pub struct Cell {
    /// The text, without padding.
    pub text: String,
    /// The value of a numeric column.
    pub key: Option<f64>,
}

/// A table ready to be drawn.
#[derive(Debug, Clone, PartialEq)]
pub struct TableData {
    /// `TCP Conversations`, `IPv4 Endpoints`, ...
    pub title: String,
    /// The display filter the table was made with.
    pub filter: Option<String>,
    /// Column headings.
    pub columns: Vec<&'static str>,
    /// Rows by falling packet count, ties in order of appearance, as the CLI prints them.
    pub rows: Vec<Vec<Cell>>,
    /// For each row, a display filter that selects its packets.
    pub selectors: Vec<String>,
    /// Rows were refused because of the limit of [`Table::with_limit`].
    pub truncated: bool,
}

fn text(s: impl Into<String>) -> Cell {
    Cell {
        text: s.into(),
        key: None,
    }
}

#[allow(clippy::cast_precision_loss)] // counts far below 2^52
fn num(n: u64, shown: String) -> Cell {
    Cell {
        text: shown,
        key: Some(n as f64),
    }
}

fn count(n: u64) -> Cell {
    num(n, n.to_string())
}

fn secs(ns: i64, places: usize) -> Cell {
    let v = to_sec(ns);
    Cell {
        text: format!("{v:.places$}"),
        key: Some(v),
    }
}

/// `ip.addr == 10.0.0.1 && tcp.port == 80`.
fn host_filter(proto: Proto, who: &super::Addr, port: Option<u16>) -> String {
    let field = match proto {
        Proto::Eth => "eth",
        _ if who.is_v4() => "ip",
        _ => "ipv6",
    };
    let mut s = format!("{field}.addr == {}", who.text());
    if let (Some(port), Proto::Tcp | Proto::Udp) = (port, proto) {
        let t = if proto == Proto::Tcp { "tcp" } else { "udp" };
        let _ = write!(s, " && {t}.port == {port}");
    }
    s
}

impl Table {
    /// The rows of the table as cells.
    #[must_use]
    pub fn data(&self, compat: Compat) -> TableData {
        let mut order: Vec<&Row> = self
            .rows
            .iter()
            .filter(|r| r.tx_frames + r.rx_frames > 0)
            .collect();
        order.sort_by_key(|r| std::cmp::Reverse(r.tx_frames + r.rx_frames));
        let proto = self.spec.proto;
        let what = match self.spec.kind {
            Kind::Conv => "Conversations",
            Kind::Endpoints => "Endpoints",
        };
        let mut data = TableData {
            title: format!("{} {what}", proto.title()),
            filter: self.spec.filter.clone(),
            columns: Vec::new(),
            rows: Vec::new(),
            selectors: Vec::new(),
            truncated: self.truncated,
        };
        match self.spec.kind {
            Kind::Conv => conv_rows(&mut data, &order, proto),
            Kind::Endpoints => endpoint_rows(&mut data, &order, proto, compat.wide_endpoints()),
        }
        data
    }
}

fn conv_rows(data: &mut TableData, order: &[&Row], proto: Proto) {
    let ports = proto.ports();
    data.columns = vec![
        "Address A",
        "Address B",
        "Frames <-",
        "Bytes <-",
        "Frames ->",
        "Bytes ->",
        "Frames",
        "Bytes",
        "Rel Start",
        "Duration",
    ];
    for r in order.iter().copied() {
        let addr = |a: &super::Addr, p: u16| {
            if ports {
                format!("{}:{p}", a.text())
            } else {
                a.text()
            }
        };
        let size = |n: u64| num(n, format_size(n));
        data.rows.push(vec![
            text(addr(&r.a, r.aport)),
            text(addr(&r.b, r.bport)),
            count(r.rx_frames),
            size(r.rx_bytes),
            count(r.tx_frames),
            size(r.tx_bytes),
            count(r.tx_frames + r.rx_frames),
            size(r.tx_bytes + r.rx_bytes),
            secs(r.start, 9),
            Cell {
                text: format!("{:.4}", to_sec(r.stop) - to_sec(r.start)),
                key: Some(to_sec(r.stop) - to_sec(r.start)),
            },
        ]);
        data.selectors.push(format!(
            "{} && {}",
            host_filter(proto, &r.a, ports.then_some(r.aport)),
            host_filter(proto, &r.b, ports.then_some(r.bport)),
        ));
    }
}

fn endpoint_rows(data: &mut TableData, order: &[&Row], proto: Proto, wide: bool) {
    let ports = proto.ports();
    data.columns.push("Address");
    if ports {
        data.columns.push("Port");
    }
    data.columns.extend([
        "Packets",
        "Bytes",
        "Tx Packets",
        "Tx Bytes",
        "Rx Packets",
        "Rx Bytes",
    ]);
    for r in order.iter().copied() {
        let bytes = |n: u64| {
            if wide {
                num(n, format_size(n))
            } else {
                count(n)
            }
        };
        let mut row = vec![text(r.a.text())];
        if ports {
            row.push(num(u64::from(r.aport), r.aport.to_string()));
        }
        row.extend([
            count(r.tx_frames + r.rx_frames),
            bytes(r.tx_bytes + r.rx_bytes),
            count(r.tx_frames),
            bytes(r.tx_bytes),
            count(r.rx_frames),
            bytes(r.rx_bytes),
        ]);
        data.rows.push(row);
        data.selectors
            .push(host_filter(proto, &r.a, ports.then_some(r.aport)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Frame;
    use crate::dissect::dissect;
    use crate::stats::Spec;

    /// An Ethernet/IPv4/UDP frame from 10.0.0.`src` to 10.0.0.`dst`.
    fn udp_frame(src: u8, dst: u8) -> Vec<u8> {
        let mut f = vec![0u8; 14];
        f[12] = 8;
        f.extend([
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, src, 10, 0, 0, dst,
        ]);
        f.extend([0, 53, 0, 53, 0, 8, 0, 0]);
        f
    }

    fn feed(t: &mut Table, pairs: &[(u8, u8)]) {
        for (i, &(src, dst)) in (0u64..).zip(pairs) {
            let data = udp_frame(src, dst);
            let fr = Frame {
                number: i + 1,
                ts_sec: i,
                ts_nsec: 0,
                orig_len: u32::try_from(data.len()).unwrap_or(0),
                linktype: 1,
                data: &data,
            };
            t.frame(&fr);
            t.add(&fr, &dissect(&fr));
        }
    }

    fn table(spec: &str, limit: usize) -> Table {
        let spec = Spec::parse(spec).unwrap_or_else(|| unreachable!());
        Table::with_limit(spec, limit)
    }

    /// The cells say what the text of the CLI says.
    #[test]
    fn cells_are_the_printed_text() {
        for kind in ["conv,ip", "endpoints,ip"] {
            let mut t = table(kind, usize::MAX);
            feed(&mut t, &[(1, 2), (2, 1), (1, 3), (1, 2)]);
            let text = t.render(Compat::default()).replace(" <-> ", " ");
            let printed: Vec<Vec<&str>> = text
                .lines()
                .filter(|l| l.starts_with("10."))
                .map(|l| l.split_whitespace().collect())
                .collect();
            let d = t.data(Compat::default());
            assert_eq!(d.rows.len(), printed.len());
            assert!(d.rows.len() > 1);
            assert_eq!(printed.len(), d.rows.len());
            for (p, row) in printed.iter().zip(&d.rows) {
                let cells: Vec<&str> = row.iter().flat_map(|c| c.text.split_whitespace()).collect();
                assert_eq!(*p, cells, "{kind}");
            }
            assert_eq!(d.rows.len(), d.selectors.len());
        }
    }

    #[test]
    fn rows_stop_at_the_limit() {
        let mut t = table("endpoints,ip", 2);
        feed(&mut t, &[(1, 2), (1, 3), (1, 4), (1, 5)]);
        assert!(t.truncated());
        let d = t.data(Compat::default());
        assert_eq!(d.rows.len(), 2);
        assert!(d.truncated);
        assert_eq!(d.selectors[0], "ip.addr == 10.0.0.1");
    }
}
