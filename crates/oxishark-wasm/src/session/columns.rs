//! The columns and the time format of the page's table (issue #225): which fields a row has and how
//! the time column reads. By default a row has every column of [`COLUMNS`] with the raw `frame.time_epoch`,
//! as `oxishark table` prints it. [`Session::set_columns`] replaces them by a list of supported fields (what
//! `-T fields -e <field>` takes) and [`Session::set_time_format`] changes the time column to one of the CLI's
//! `-t` formats (see `time.rs`).
//!
//! Rows are produced on demand for the window the page draws and for exports, nothing is stored per frame, so
//! the memory does not depend on the number of columns. The page colors a row from a few fields (see
//! `web/legend.mjs`, `classify`); they are appended to every row after the requested columns when the list does
//! not contain them, and [`Session::set_columns`] says how many columns are the requested ones.

use super::Session;
use super::time::{self, TimeMode};
use crate::{push_json_str, row_cells};
use oxishark_core::Frame;
use oxishark_core::dissect::Fields;
use oxishark_core::table::{COLUMNS, field_values, is_supported_field};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// The most columns of a custom list.
const MAX_COLUMNS: usize = 32;

/// The fields the page needs in every row to color it (`classify` in `web/legend.mjs`).
const COLORING: &[&str] = &[
    "arp.opcode",
    "icmp.type",
    "icmpv6.type",
    "dns.id",
    "http.request.method",
    "http.response.code",
    "tcp.srcport",
    "udp.srcport",
    "tcp.analysis.flags",
    "frame.cap_len",
    "frame.len",
];

const TIME_FIELD: &str = "frame.time_epoch";

/// A custom list: the requested columns, then the coloring fields they lack.
struct Layout {
    names: Vec<String>,
    /// Index of the time column, if the list has one.
    time: Option<usize>,
}

/// The columns and the time format in force.
#[derive(Default)]
pub(super) struct ColumnSet {
    layout: Option<Layout>,
    mode: TimeMode,
    previous: Vec<u32>,
}

impl ColumnSet {
    fn time_index(&self) -> Option<usize> {
        match &self.layout {
            Some(l) => l.time,
            None => COLUMNS.iter().position(|c| *c == TIME_FIELD),
        }
    }
}

/// The decimal digits to show of a timestamp when the capture does not say: nanoseconds as soon as one
/// frame has them below the microsecond, else microseconds.
pub(super) fn infer_digits(nsec: impl Iterator<Item = u32>) -> u32 {
    if nsec.into_iter().any(|n| n % 1000 != 0) {
        9
    } else {
        6
    }
}

fn error(message: &str, index: usize) -> String {
    let mut out = format!("{{\"ok\":false,\"index\":{index},\"message\":");
    push_json_str(&mut out, message);
    out.push('}');
    out
}

impl Session {
    /// The cells of frame `i` (bytes in `fr`, dissected into `fields`): the columns in force, the
    /// coloring fields after them for a custom list, and the time column in the time format.
    pub(super) fn cells(
        &self,
        i: usize,
        fr: &Frame<'_>,
        fields: &Fields,
        slot: usize,
    ) -> Vec<String> {
        let mut cells = match &self.cols.layout {
            None => row_cells(fr, fields),
            Some(l) => l
                .names
                .iter()
                .map(|n| field_values(fr, fields, n).join("|"))
                .collect(),
        };
        if self.cols.mode != TimeMode::Raw {
            if let (Some(k), Some(m)) = (self.cols.time_index(), self.store.metas.get(i)) {
                let at =
                    |m: &super::Meta| i128::from(m.ts_sec) * 1_000_000_000 + i128::from(m.ts_nsec);
                let then = match self.cols.mode {
                    TimeMode::Relative => self
                        .store
                        .first_timed
                        .and_then(|p| self.store.metas.get(p))
                        .map(at),
                    TimeMode::DisplayedDelta => self
                        .cols
                        .previous
                        .get(slot)
                        .map_or(i, |n| *n as usize)
                        .checked_sub(1)
                        .and_then(|p| self.store.metas.get(p))
                        .filter(|prev| prev.precision != Some(super::NO_TIME))
                        .map(at),
                    TimeMode::Delta => i
                        .checked_sub(1)
                        .and_then(|p| self.store.metas.get(p))
                        .filter(|prev| prev.precision != Some(super::NO_TIME))
                        .map(at),
                    _ => None,
                };
                if let Some(cell) = cells.get_mut(k) {
                    let digits = m.precision.map_or(self.time_digits(), u32::from);
                    *cell = if digits == u32::from(super::NO_TIME) {
                        String::new()
                    } else {
                        time::format(self.cols.mode, at(m), then, digits)
                    };
                }
            }
        }
        cells
    }
}

#[wasm_bindgen]
impl Session {
    /// Sets the columns of the rows, one field name per line (what `-T fields -e` takes; at most 32, no
    /// repeats); blank text restores every column. Returns `{"ok":true,"columns":[...],"visible":N}`: all the
    /// names of a row's cells, of which the first `visible` are the requested ones, or
    /// `{"ok":false,"index":k,"message":".."}` and the columns stay as they were.
    pub fn set_columns(&mut self, names: &str) -> String {
        if names.trim().is_empty() {
            self.cols.layout = None;
            let mut out = String::from("{\"ok\":true,\"columns\":[");
            for (i, c) in COLUMNS.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, c);
            }
            let _ = write!(out, "],\"visible\":{}}}", COLUMNS.len());
            return out;
        }
        let mut list: Vec<String> = Vec::new();
        for (k, line) in names.lines().enumerate() {
            let name = line.trim();
            if list.len() == MAX_COLUMNS {
                return error(&format!("at most {MAX_COLUMNS} columns"), k);
            }
            if !is_supported_field(name)
                && !oxishark_core::capture::RecordInfo::PACKET_COLUMNS.contains(&name)
            {
                return error(
                    &format!("\"{name}\" is not a field this build can show as a column"),
                    k,
                );
            }
            if list.iter().any(|n| n == name) {
                return error(&format!("\"{name}\" is already a column"), k);
            }
            list.push(name.to_owned());
        }
        let visible = list.len();
        for extra in COLORING {
            if !list.iter().any(|n| n == extra) {
                list.push((*extra).to_owned());
            }
        }
        let mut out = String::from("{\"ok\":true,\"columns\":[");
        for (i, c) in list.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, c);
        }
        let _ = write!(out, "],\"visible\":{visible}}}");
        let time = list.iter().position(|n| n == TIME_FIELD);
        self.cols.layout = Some(Layout { names: list, time });
        out
    }

    /// Previous displayed frame numbers for a batch of rows in order, zero for
    /// the first displayed row. An empty slice selects unfiltered capture order.
    pub fn set_previous_frames(&mut self, numbers: &[u32]) {
        self.cols.previous.clear();
        self.cols.previous.extend_from_slice(numbers);
    }

    /// Sets the format of the time column: `raw` (the default, `frame.time_epoch` as the table has it) or
    /// one of the CLI's `-t` arguments `e`, `r`, `d`, `dd`, `a`, `ad`, `adoy`, `u`, `ud`, `udoy`. Returns false for another name.
    pub fn set_time_format(&mut self, mode: &str) -> bool {
        let Some(mode) = TimeMode::parse(mode) else {
            return false;
        };
        self.cols.mode = mode;
        true
    }

    /// The decimal digits of the timestamps in the formats of [`Session::set_time_format`] (the capture's own
    /// precision, 6 for microseconds), which a capture restored from storage infers (see `infer_digits`).
    #[must_use]
    pub fn time_digits(&self) -> u32 {
        self.time_digits.unwrap_or(9)
    }

    /// Declares the digits of a capture restored from storage, whose manifest recorded them.
    pub fn set_time_digits(&mut self, digits: u32) {
        self.time_digits = Some(digits.min(9));
    }

    /// The most columns a custom list may have.
    #[must_use]
    pub fn max_columns() -> u32 {
        MAX_COLUMNS as u32
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::capture;
    use super::*;

    /// The cells of frame `i` as the session has them now.
    fn cells_of(s: &Session, i: usize) -> Vec<String> {
        let fr = s.store.frame(i).unwrap();
        let fields = s.store.fields(i, &fr);
        s.cells(i, &fr, &fields, 0)
    }

    #[test]
    fn custom_columns_and_time() {
        let mut s = Session::from_bytes(&capture()).unwrap();
        assert_eq!(cells_of(&s, 0).len(), COLUMNS.len());
        let res = s.set_columns("frame.number\nip.addr\nudp.dstport");
        assert!(
            res.starts_with(
                "{\"ok\":true,\"columns\":[\"frame.number\",\"ip.addr\",\"udp.dstport\",\"arp.opcode\""
            ),
            "{res}"
        );
        assert!(res.ends_with("\"visible\":3}"), "{res}");
        assert_eq!(cells_of(&s, 0)[..3], ["1", "10.0.0.1|10.0.0.2", "53"]);
        assert!(
            s.set_columns("frame.number\nnosuch.field")
                .contains("\"index\":1")
        );
        assert!(
            s.set_columns("frame.number\nframe.number")
                .contains("already")
        );
        // A refused list leaves the columns alone.
        assert_eq!(cells_of(&s, 0)[2], "53");
        // The time column.
        assert!(
            s.set_columns("frame.time_epoch\nframe.number")
                .contains("\"visible\":2")
        );
        assert!(s.set_time_format("r"));
        assert!(!s.set_time_format("nonsense"));
        assert_eq!(cells_of(&s, 0)[0], "0.000000");
        assert_eq!(cells_of(&s, 1)[0], "0.000000");
        assert!(s.set_time_format("d"));
        assert_eq!(cells_of(&s, 0)[0], "");
        assert_eq!(cells_of(&s, 1)[0], "0.000000");
        s.set_columns("");
        assert_eq!(cells_of(&s, 0).len(), COLUMNS.len());
    }
}
