use super::Row;
use crate::{Compat, Fields, Frame};
use std::fmt::Write as _;

/// Streaming DNS statistics for standard UDP queries.
#[derive(Default)]
pub struct DnsTree {
    base: Option<i128>,
    first: Option<i128>,
    elapsed: i128,
    unsupported: bool,
    payload: Row,
    names: Row,
    a: Row,
    aaaa: Row,
    second: Row,
    third: Row,
    other: Row,
}

impl DnsTree {
    /// Feed all frames to preserve the capture-relative burst clock.
    pub fn add(&mut self, frame: &Frame<'_>, fields: &Fields, selected: bool) {
        let ns = i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec);
        let relative = ns - *self.base.get_or_insert(ns);
        if !selected || !fields.chain().contains(&"dns") {
            return;
        }
        let query = fields.5.udp.first().and_then(|udp| {
            let data = frame.data.get(udp.payload_at..)?.get(..udp.payload_len)?;
            fields.simple_dns_question(data)
        });
        let Some((kind, name)) = query else {
            self.unsupported = true;
            return;
        };
        self.elapsed = relative - *self.first.get_or_insert(relative);
        let size = u32::try_from(name.len()).unwrap_or_default();
        self.payload.add(size + 18, relative);
        self.names.add(size, relative);
        let ty = if kind == "A" {
            &mut self.a
        } else {
            &mut self.aaaa
        };
        ty.add(0, relative);
        let level = match name.split('.').count() {
            2 => &mut self.second,
            3 => &mut self.third,
            _ => &mut self.other,
        };
        level.add(0, relative);
    }

    /// Return no table if a selected DNS message falls outside the supported subset.
    #[must_use]
    pub fn render(&self, compat: Compat) -> Option<String> {
        if self.unsupported {
            return None;
        }
        let old = compat.is_40_or_42();
        let title = if old { "Topic / Item" } else { "Packet Type" };
        let rule = "-".repeat(142);
        let mut out = format!(
            "\n{}\nDNS:\n{title:<31}Count         Average       Min Val       Max Val       Rate (ms)     Percent       Burst Rate    Burst Start  \n{rule}\n",
            "=".repeat(142)
        );
        let all = &self.payload;
        let empty = &Row::default();
        let child = Some(all.count);
        let mut row = |name: &str, r: &Row, total: Option<u64>| {
            let measure = r.count > 0 && matches!(name, "Payload size" | " Qname Len");
            r.write_columns(&mut out, name, total, self.elapsed, 31, measure);
        };
        row("Total Packets", all, None);
        let sections = if old {
            [
                (" rcode", "  No error"),
                (" opcodes", "  Standard query"),
                (" Query/Response", "  Query"),
                (" Query Type", ""),
                (" Class", "  IN"),
            ]
        } else {
            [
                ("Response", " Query"),
                ("Query Type", ""),
                ("Class", " IN"),
                ("rcode", " No error"),
                ("opcodes", " Standard query"),
            ]
        };
        for (name, value) in sections {
            row(name, all, if old { child } else { None });
            if value.is_empty() {
                let (a, aaaa) = match compat {
                    Compat::V40 => ("  A (Host Address)", "  AAAA (IPv6 Address)"),
                    _ if old => ("  A", "  AAAA"),
                    _ => (" A", " AAAA"),
                };
                let mut types = [(a, &self.a), (aaaa, &self.aaaa)];
                types.sort_unstable_by_key(|(label, r)| std::cmp::Reverse((r.count, *label)));
                for (label, r) in types {
                    if r.count > 0 {
                        row(label, r, child);
                    }
                }
                if !old {
                    row("Answer Type", empty, None);
                    row("Query Name", empty, None);
                }
            } else if all.count > 0 {
                row(value, all, child);
            }
        }
        row("Payload size", all, None);
        row("Query Stats", empty, None);
        row(" Qname Len", &self.names, Some(0));
        row(" Label Stats", empty, Some(0));
        let mut levels = [
            ("  1st Level", empty),
            ("  2nd Level", &self.second),
            ("  3rd Level", &self.third),
            ("  4th Level or more", &self.other),
        ];
        levels.sort_unstable_by_key(|(label, r)| std::cmp::Reverse((r.count, *label)));
        for (name, r) in levels {
            row(name, r, Some(0));
        }
        row("Response Stats", empty, None);
        for name in [
            " no. of questions",
            " no. of authorities",
            " no. of answers",
            " no. of additionals",
        ] {
            row(name, empty, Some(0));
        }
        row("Service Stats", empty, None);
        for name in [
            " request-response time (msec)",
            " no. of unsolicited responses",
            " no. of retransmissions",
        ] {
            row(name, empty, Some(0));
        }
        let _ = writeln!(out, "\n{rule}");
        Some(out)
    }
}
