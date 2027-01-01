//! The seven columns of the packet list as fields: `-e _ws.col.protocol -e _ws.col.info`.
//!
//! Every release knows a column by its title (`_ws.col.Info`). From 4.2 on it also has a name of its
//! own (`_ws.col.info`), which the output then shows for both.
use crate::args::{CliError, Options};
use crate::text::{MARK, Row};
use oxishark_core::{Compat, Fields};

/// The name by title and the one of its own, in the order of the list.
const COLUMNS: [[&str; 2]; 7] = [
    ["_ws.col.No.", "_ws.col.number"],
    ["_ws.col.Time", "_ws.col.cls_time"],
    ["_ws.col.Source", "_ws.col.def_src"],
    ["_ws.col.Destination", "_ws.col.def_dst"],
    ["_ws.col.Protocol", "_ws.col.protocol"],
    ["_ws.col.Length", "_ws.col.packet_length"],
    ["_ws.col.Info", INFO],
];
const INFO: &str = "_ws.col.info";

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

/// Whether the value of this column can differ from tshark's: not the number, the time and the length.
pub(crate) fn is_judged(name: &str) -> bool {
    let name = asked(name.trim_start());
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

/// The columns of a frame. A line that tshark may word differently says so in the Info text, as in
/// the list, and a protocol that is not read here in its name.
pub(crate) fn values(row: Row<'_>, time: &str) -> [String; 7] {
    let line = row.line;
    let marked = |text: String, sure: bool| {
        if sure { text } else { format!("{MARK}{text}") }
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
