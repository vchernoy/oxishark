//! The seven columns of the packet list as fields: `-e _ws.col.protocol -e _ws.col.info`.
//!
//! Every release knows a column by its title (`_ws.col.Info`). From 4.2 on it also has a name of its
//! own (`_ws.col.info`), which the output then shows for both.
use crate::args::{CliError, Options};
use crate::text::Row;
use oxishark_core::info::Context;
use oxishark_core::{Compat, Fields, Frame};
use oxishark_filter::{Filter, registry};

/// The name by title and the one of its own, in the order of the list.
const COLUMNS: [[&str; 2]; 7] = [
    ["_ws.col.No.", registry::COLUMNS[0]],
    ["_ws.col.Time", registry::COLUMNS[1]],
    ["_ws.col.Source", registry::COLUMNS[2]],
    ["_ws.col.Destination", registry::COLUMNS[3]],
    ["_ws.col.Protocol", registry::COLUMNS[4]],
    ["_ws.col.Length", registry::COLUMNS[5]],
    ["_ws.col.Info", INFO],
];
const INFO: &str = registry::COLUMNS[6];

fn titled(compat: Compat) -> bool {
    crate::reports::family(compat) == "4.0"
}

/// The columns by the names that the output of this release shows.
pub(crate) fn names(compat: Compat) -> impl Iterator<Item = &'static str> {
    let at = usize::from(!titled(compat));
    COLUMNS
        .iter()
        .filter_map(move |column| column.get(at).copied())
}

/// The name in an `-e` argument, without the spaces behind it and the number of `name#N` (from 4.4
/// on; earlier releases refuse both).
fn asked(argument: &str) -> &str {
    let name = argument.rsplit_once('#').map_or(argument, |(name, _)| name);
    name.trim_end()
}

/// The field of the layers of a frame. It is no column, but it needs what the packet list knows
/// of the data that another dissector may take: its value has the same doubt as the line of the list.
const PROTOCOLS: &str = "frame.protocols";

/// Whether this argument is the field of the layers of a frame.
pub(crate) fn is_protocols(name: &str) -> bool {
    asked(name.trim_start()) == PROTOCOLS
}

/// Whether the value of this column can differ from tshark's: not the number, the time and the length.
pub(crate) fn is_judged(name: &str) -> bool {
    let name = asked(name.trim_start());
    if name == PROTOCOLS {
        return true;
    }
    let judged = COLUMNS.iter().enumerate();
    judged
        .filter(|(at, _)| ![0, 1, 5].contains(at))
        .any(|(_, column)| column.contains(&name))
}

/// Whether this argument makes the run read the columns. One with a space in front does not, as with
/// tshark: it has a value only beside another that does.
pub(crate) fn is_column(name: &str) -> bool {
    COLUMNS
        .iter()
        .flatten()
        .any(|column| *column == asked(name))
}

/// Gives the columns among the `-e` arguments the names that the release shows.
pub(crate) fn rename(fields: &mut [String], compat: Compat) {
    if titled(compat) {
        return;
    }
    for field in fields {
        if let Some([_, name]) = COLUMNS.iter().find(|[title, _]| title == field) {
            (*name).clone_into(field);
        }
    }
}

/// What a run with columns cannot do yet; `named` when addresses have names of hosts.
pub(crate) fn check(o: &Options, named: bool) -> Result<(), CliError> {
    let missing = if o.two_pass {
        "-2"
    } else if o.reset_count.is_some() {
        "-M"
    } else if named || o.capture_dns {
        "-H, -N n or -N d"
    } else {
        return Ok(());
    };
    Err(crate::args::unsupported(format!(
        "the columns of the packet list (_ws.col.*) cannot be combined with {missing} yet"
    )))
}

/// Whether this filter names a column, or has such a name in a text, which is rare enough. The
/// layers of a frame count: `frame.protocols`, and the protocol `data`, which is one of them.
pub(crate) fn in_filter(text: &str) -> bool {
    text.contains("_ws.col.") || text.contains(PROTOCOLS) || names_data(text)
}

/// Whether `data` stands in the text as a name: alone or in front of `.len` and `.data`.
fn names_data(text: &str) -> bool {
    let name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let bytes = text.as_bytes();
    text.match_indices("data").any(|(at, _)| {
        let before = at.checked_sub(1).and_then(|i| bytes.get(i));
        let after = &text[at + 4..];
        !before.is_some_and(|b| name(*b))
            && (after.bytes().next().is_none_or(|b| !name(b))
                || after.starts_with(".len")
                || after.starts_with(".data"))
    })
}

/// What the filters of a run read of the list.
#[derive(Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Read {
    pub(crate) any: bool,
    info: bool,
    /// The layers of the frame (`frame.protocols`, `data`).
    protocols: bool,
    /// Another column that tshark may have another value for.
    judged: bool,
}

impl Read {
    pub(crate) fn by(filters: &[&Filter]) -> Self {
        let reads = |name: &str| filters.iter().any(|f| f.references_field(name));
        let [number, time, source, destination, protocol, length, info] = registry::COLUMNS;
        let judged = reads(source) || reads(destination) || reads(protocol);
        let info = reads(info);
        let protocols = filters
            .iter()
            .any(|f| f.references_field(PROTOCOLS) || f.needs().protocols.contains(&"data"))
            || reads("data.len")
            || reads("data.data");
        Self {
            any: info || judged || protocols || reads(number) || reads(time) || reads(length),
            info,
            protocols,
            judged,
        }
    }

    /// Adds the columns of a frame to its fields, for the filters. Returns false if tshark may have
    /// another value in a column that they read.
    pub(crate) fn supply(
        self,
        (frame, fields): (&Frame<'_>, &mut Fields),
        time: &str,
        (context, mac_names): (Context, bool),
        compat: Compat,
    ) -> bool {
        let row = Row::new(frame, fields, (context, mac_names));
        let layers =
            !row.line.exact || row.line.guessed || context.claimed || fields.protocols_unsure();
        let doubted = (row.line.guessed && self.judged) || (layers && self.protocols);
        let sure = (row.line.exact || !self.info) && !doubted;
        let values = values(row, time, "");
        add(fields, values, compat);
        sure
    }
}

/// Takes the columns out again: the output has one only where it is asked for it.
pub(crate) fn withdraw(fields: &mut Fields) {
    fields.0.retain(|(name, _)| !name.starts_with("_ws.col."));
}

/// The columns of a frame. A line that tshark may word differently has the mark in the Info text, as
/// in the list, and a protocol that is not read here in its name.
pub(crate) fn values(row: Row<'_>, time: &str, mark: &str) -> [String; 7] {
    let line = row.line;
    let marked = |text: String, sure: bool| {
        if sure { text } else { format!("{mark}{text}") }
    };
    let info = marked(line.info, line.exact);
    [
        row.number.to_string(),
        time.to_owned(),
        line.source.into_owned(),
        line.destination.into_owned(),
        marked(line.protocol.into_owned(), !line.guessed),
        row.length.to_string(),
        info,
    ]
}

/// Puts the mark in front of the layers of a frame that tshark may list otherwise.
pub(crate) fn mark_protocols(fields: &mut Fields) {
    for (name, value) in &mut fields.0 {
        if *name == PROTOCOLS {
            *value = format!("{}{value}", crate::text::MARK);
        }
    }
}

/// Adds the columns of a frame to its fields.
pub(crate) fn add(fields: &mut Fields, values: [String; 7], compat: Compat) {
    for (name, value) in names(compat).zip(values) {
        fields.0.push((name, value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles_become_names_from_4_2_on() {
        let given = ["_ws.col.Info", "_ws.col.info", "_ws.col.No. ", "ip.src"];
        let shown = |compat| {
            let mut fields = given.map(str::to_owned);
            rename(&mut fields, compat);
            fields
        };
        assert_eq!(shown(Compat::V40), given);
        let [info, same, number, other] = given;
        assert_eq!(shown(Compat::V42), [INFO, same, number, other]);
        assert_eq!(shown(Compat::V46), [INFO, same, number, other]);
        assert!(names(Compat::V40).any(|name| name == info));
        assert!(!names(Compat::V42).any(|name| name == info));
        assert!(is_column(info) && is_column(same) && !is_column(other));
        assert!(is_column("_ws.col.info ") && is_judged("_ws.col.info #1"));
        assert!(!is_column(" _ws.col.info") && is_judged(" _ws.col.info"));
        let judged: Vec<_> = names(Compat::V42).filter(|name| is_judged(name)).collect();
        let sources = ["_ws.col.def_src", "_ws.col.def_dst"];
        assert_eq!(judged, [sources[0], sources[1], "_ws.col.protocol", INFO]);
    }
}
