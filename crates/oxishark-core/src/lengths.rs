//! IPv4 transport types, packet length distribution and burst rates for `-z plen,tree`.

use crate::Frame;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const BOUNDS: [u32; 10] = [0, 20, 40, 80, 160, 320, 640, 1280, 2560, 5120];

/// A streaming table. Each histogram row retains at most twenty burst buckets.
#[derive(Default)]
pub struct Lengths {
    base: Option<i128>,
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

    #[allow(clippy::cast_precision_loss)] // Display values are rounded to two to four decimals.
    fn write(
        &self,
        out: &mut String,
        name: &str,
        total: Option<u64>,
        elapsed: i128,
        type_width: Option<usize>,
    ) {
        let width = type_width.unwrap_or(19);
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
        let (avg, min, max) = if type_width.is_none() {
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
            self.elapsed = elapsed;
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

/// IPv4 protocol type statistics for `-z ptype,tree`.
#[derive(Default)]
pub struct Types {
    first: Option<i128>,
    base: Option<i128>,
    elapsed: i128,
    all: Row,
    rows: Vec<(&'static str, Row)>,
}

impl Types {
    /// Use every frame for the time origin and count each outer IPv4 tap.
    pub fn add(&mut self, frame: &Frame<'_>, fields: &crate::Fields) {
        let ns = i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec);
        let elapsed = ns - *self.base.get_or_insert(ns);
        for _ in fields.5.ip.iter().filter(|ip| ip.src.is_v4() && !ip.error) {
            let legacy = fields.compat() == crate::Compat::V42;
            let name = if fields.5.udp.iter().any(|udp| legacy || !udp.error) {
                " UDP"
            } else if fields.get("tcp.dstport").is_some()
                && (legacy || fields.get("icmp.type").is_none())
            {
                " TCP"
            } else {
                " NONE"
            };
            self.elapsed = elapsed - *self.first.get_or_insert(elapsed);
            self.all.add(0, elapsed);
            if let Some((_, row)) = self.rows.iter_mut().find(|(k, _)| *k == name) {
                row.add(0, elapsed);
            } else {
                let mut row = Row::default();
                row.add(0, elapsed);
                self.rows.push((name, row));
            }
        }
    }

    /// Render only the transport types encountered in the capture.
    #[must_use]
    pub fn render(&self, compat: crate::Compat) -> String {
        let (title, name, width) = if matches!(compat, crate::Compat::V42) {
            ("IPv4 Statistics/IP Protocol Types", "IP Protocol Types", 19)
        } else {
            (
                "IPv4 Statistics / IP Protocol Types",
                "IPv4 Statistics/IP Protocol Types",
                35,
            )
        };
        let rule = "-".repeat(width + 111);
        let mut out = format!(
            "\n{}\n{title}:\n{:<width$}Count         Average       Min Val       Max Val       Rate (ms)     Percent       Burst Rate    Burst Start  \n{rule}\n",
            "=".repeat(width + 111),
            "Topic / Item"
        );
        self.all
            .write(&mut out, name, None, self.elapsed, Some(width));
        let mut rows: Vec<_> = self.rows.iter().collect();
        rows.sort_by_key(|(name, row)| std::cmp::Reverse((row.count, *name)));
        for (k, row) in rows {
            row.write(&mut out, k, Some(self.all.count), self.elapsed, Some(width));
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
    fn empty_table_has_no_rates() {
        let text = Lengths::default().render();
        assert_eq!(text.lines().count(), 18);
        assert!(text.contains("Packet Lengths     0 "));
        assert!(text.contains(" 5120 and greater  0 "));
        assert!(!text.contains("0.0000"));
        assert!(!text.contains("NaN"));
    }
}
